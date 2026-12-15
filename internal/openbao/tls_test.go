package openbao

import (
	"crypto/elliptic"
	"crypto/tls"
	"crypto/x509"
	"net"
	"strings"
	"testing"
	"time"
)

func TestInternalCAIssuesVerifiableServerCerts(t *testing.T) {
	ca, err := GenerateCA("teploy openbao test CA")
	if err != nil {
		t.Fatal(err)
	}
	caCert, key, err := ca.parse()
	if err != nil {
		t.Fatal(err)
	}
	if key.Curve != elliptic.P256() || !caCert.MaxPathLenZero || caCert.MaxPathLen != 0 {
		t.Fatal("expected a P-256 CA restricted to issuing leaf certificates")
	}
	certPEM, keyPEM, err := ca.IssueServerCert([]string{"app-openbao", "localhost"}, []net.IP{net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tls.X509KeyPair(certPEM, keyPEM); err != nil {
		t.Fatalf("cert/key pair: %v", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca.CertPEM) {
		t.Fatal("CA PEM not loadable")
	}
	leaf, err := parseCertPEM(certPEM)
	if err != nil {
		t.Fatal(err)
	}
	if lifetime := leaf.NotAfter.Sub(leaf.NotBefore); lifetime < 365*24*time.Hour || lifetime > 367*24*time.Hour {
		t.Fatalf("expected a one-year leaf certificate, got %v", lifetime)
	}
	for _, name := range []string{"app-openbao", "localhost", "127.0.0.1"} {
		if _, err := leaf.Verify(x509.VerifyOptions{DNSName: name, Roots: pool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}); err != nil {
			t.Fatalf("verify %s: %v", name, err)
		}
	}
	if _, err := leaf.Verify(x509.VerifyOptions{DNSName: "evil.example", Roots: pool}); err == nil {
		t.Fatal("cert verified for a name it does not carry")
	}
	// A leaf cannot act as a CA.
	if _, _, err := (CA{CertPEM: certPEM, KeyPEM: keyPEM}).IssueServerCert([]string{"x"}, nil); err == nil {
		t.Fatal("a leaf certificate issued another")
	}
	if _, _, err := ca.IssueServerCert(nil, nil); err == nil {
		t.Fatal("a cert with no names was issued")
	}
}

func TestRenderServerConfig_RaftRetryJoinTLS(t *testing.T) {
	got := RenderServerConfig(ServerConfig{NodeID: "n0", StoragePath: "/d", RetryJoin: []string{"https://n1:8200"}, RetryJoinCACertFile: "/openbao/tls/ca.pem", TLSCertFile: "/c", TLSKeyFile: "/k"})
	if !strings.Contains(got, `leader_ca_cert_file = "/openbao/tls/ca.pem"`) ||
		!strings.Contains(got, `leader_tls_servername = "n1"`) ||
		!strings.Contains(got, `leader_api_addr = "https://n1:8200"`) {
		t.Fatalf("retry_join TLS missing:\n%s", got)
	}
	// Existing (plain) HA configs render exactly as before.
	plain := RenderServerConfig(ServerConfig{NodeID: "n0", StoragePath: "/d", RetryJoin: []string{"http://n1:8200"}, TLSDisable: true})
	if strings.Contains(plain, "leader_ca_cert_file") || !strings.Contains(plain, "  retry_join {\n    leader_api_addr = \"http://n1:8200\"\n  }\n") {
		t.Fatalf("plain retry_join changed:\n%s", plain)
	}
}

func TestCertificateRenewalThreshold(t *testing.T) {
	ca, err := GenerateCA("test CA")
	if err != nil {
		t.Fatal(err)
	}
	const node = "app-openbao"
	cert, _, err := ca.IssueServerCert([]string{node, "localhost"}, []net.IP{net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := parseCertPEM(cert)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		remaining time.Duration
		renew     bool
	}{
		{30*24*time.Hour + time.Second, false},
		{30 * 24 * time.Hour, false},
		{30*24*time.Hour - time.Second, true},
		{0, true},
	} {
		now := leaf.NotAfter.Add(-tc.remaining)
		if got := needsRenewal(cert, ca.CertPEM, node, now); got != tc.renew {
			t.Errorf("with %s remaining, needsRenewal = %t, want %t", tc.remaining, got, tc.renew)
		}
	}
	if !needsRenewal(cert, ca.CertPEM, "wrong-node", leaf.NotBefore.Add(time.Hour)) {
		t.Error("a certificate for another node should be replaced")
	}
}

func TestPostgresConnURLSSLMode(t *testing.T) {
	if got := postgresConnURL("app-postgres", "app", false); !strings.HasSuffix(got, "@app-postgres:5432/app?sslmode=disable") {
		t.Fatalf("local: %s", got)
	}
	if got := postgresConnURL("db.example.com", "app", true); !strings.HasSuffix(got, "?sslmode=verify-full") {
		t.Fatalf("remote: %s", got)
	}
}
