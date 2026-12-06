package openbao

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"net"
	"strings"
	"testing"
)

func TestInternalCAIssuesVerifiableServerCerts(t *testing.T) {
	ca, err := GenerateCA("teploy openbao test CA")
	if err != nil {
		t.Fatal(err)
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
	b, _ := pem.Decode(certPEM)
	leaf, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		t.Fatal(err)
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
	if !strings.Contains(got, `leader_ca_cert_file = "/openbao/tls/ca.pem"`) || !strings.Contains(got, `leader_api_addr = "https://n1:8200"`) {
		t.Fatalf("retry_join TLS missing:\n%s", got)
	}
	// Existing (plain) HA configs render exactly as before.
	plain := RenderServerConfig(ServerConfig{NodeID: "n0", StoragePath: "/d", RetryJoin: []string{"http://n1:8200"}, TLSDisable: true})
	if strings.Contains(plain, "leader_ca_cert_file") || !strings.Contains(plain, "  retry_join {\n    leader_api_addr = \"http://n1:8200\"\n  }\n") {
		t.Fatalf("plain retry_join changed:\n%s", plain)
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
