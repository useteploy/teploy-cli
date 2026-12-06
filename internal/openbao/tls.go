package openbao

// Internal CA for OpenBao listener/Raft TLS (step 1 of the TLS migration).
//
// Design (not wired into Setup yet, so every deployment, new or existing,
// renders exactly the config it did before):
//   - Setup generates one internal CA per app+accessory and stores the CA key
//     and cert in the app's age secret store (like the seal key), then issues a
//     server cert per node whose SANs are the node's container name/alias,
//     "localhost" and 127.0.0.1, and uploads cert+key+CA next to config.hcl.
//   - NEW deployments render the listener with tls_cert_file/tls_key_file,
//     https api_addr/cluster_addr, and Raft retry_join with leader_ca_cert_file;
//     every client (bao CLI via BAO_ADDR=https + BAO_CACERT, the agent sidecar's
//     ca_cert, injected VAULT_ADDR/VAULT_CACERT) trusts that CA.
//   - EXISTING deployments are detected by `tls_disable = true` in their
//     uploaded config.hcl and keep plain HTTP on the private teploy network;
//     Setup prints a migration hint instead of switching them.
//   - The Raft cluster port (8201) is already mutually authenticated TLS with
//     OpenBao's own request-forwarding certs; the gap is the API port (8200)
//     and retry_join, which this CA closes.

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"time"
)

// TLSMigrationHint is what Setup will print for a deployment still on the
// plain-HTTP listener once TLS is the default for new deployments.
const TLSMigrationHint = "OpenBao listener runs without TLS (an existing deployment, kept as is). New deployments use TLS from an internal CA; re-provision this accessory to move it to TLS."

// CA is a PEM-encoded internal certificate authority.
type CA struct {
	CertPEM []byte
	KeyPEM  []byte
}

// GenerateCA creates a P-256 internal CA valid for ten years, constrained to
// issue only leaf certificates (MaxPathLen 0).
func GenerateCA(commonName string) (CA, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return CA{}, fmt.Errorf("generating CA key: %w", err)
	}
	serial, err := randSerial()
	if err != nil {
		return CA{}, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: commonName},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.AddDate(10, 0, 0),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return CA{}, fmt.Errorf("self-signing CA: %w", err)
	}
	keyPEM, err := ecKeyPEM(key)
	if err != nil {
		return CA{}, err
	}
	return CA{CertPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), KeyPEM: keyPEM}, nil
}

// IssueServerCert signs a two-year server+client cert (Raft peers authenticate
// as both) for the given DNS names and IPs.
func (ca CA) IssueServerCert(dnsNames []string, ips []net.IP) (certPEM, keyPEM []byte, err error) {
	caCert, caKey, err := ca.parse()
	if err != nil {
		return nil, nil, err
	}
	if len(dnsNames) == 0 && len(ips) == 0 {
		return nil, nil, fmt.Errorf("a server certificate needs at least one DNS name or IP")
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("generating server key: %w", err)
	}
	serial, err := randSerial()
	if err != nil {
		return nil, nil, err
	}
	cn := ""
	if len(dnsNames) > 0 {
		cn = dnsNames[0]
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: cn},
		DNSNames:     dnsNames,
		IPAddresses:  ips,
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.AddDate(2, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &key.PublicKey, caKey)
	if err != nil {
		return nil, nil, fmt.Errorf("signing server certificate: %w", err)
	}
	keyPEM, err = ecKeyPEM(key)
	if err != nil {
		return nil, nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), keyPEM, nil
}

func (ca CA) parse() (*x509.Certificate, *ecdsa.PrivateKey, error) {
	cb, _ := pem.Decode(ca.CertPEM)
	kb, _ := pem.Decode(ca.KeyPEM)
	if cb == nil || kb == nil {
		return nil, nil, fmt.Errorf("CA certificate or key is not PEM")
	}
	cert, err := x509.ParseCertificate(cb.Bytes)
	if err != nil {
		return nil, nil, fmt.Errorf("parsing CA certificate: %w", err)
	}
	key, err := x509.ParseECPrivateKey(kb.Bytes)
	if err != nil {
		return nil, nil, fmt.Errorf("parsing CA key: %w", err)
	}
	if !cert.IsCA {
		return nil, nil, fmt.Errorf("certificate is not a CA")
	}
	return cert, key, nil
}

func ecKeyPEM(k *ecdsa.PrivateKey) ([]byte, error) {
	der, err := x509.MarshalECPrivateKey(k)
	if err != nil {
		return nil, fmt.Errorf("encoding key: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}), nil
}

func randSerial() (*big.Int, error) {
	s, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, fmt.Errorf("generating serial: %w", err)
	}
	return s, nil
}
