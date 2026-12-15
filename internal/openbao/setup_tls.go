package openbao

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net"
	"regexp"
	"strings"
	"time"

	"github.com/useteploy/teploy/internal/accessories"
	"github.com/useteploy/teploy/internal/secret"
	"github.com/useteploy/teploy/internal/ssh"
	"github.com/useteploy/teploy/internal/state"
)

const (
	caFileName     = "openbao-ca.pem"
	listenerTLSDir = "/openbao/tls"
	listenerCAFile = "/openbao/" + caFileName
	renewBefore    = 30 * 24 * time.Hour

	// Set BAO_CACERT only for CLI calls. Setting it on the server process
	// can override the CA for an upstream OpenBao used as a transit seal.
	baoClientEnv = `if [ "${TEPLOY_OPENBAO_TLS:-}" = 1 ]; then export BAO_ADDR=https://127.0.0.1:8200 BAO_CACERT=` +
		listenerCAFile + `; else export BAO_ADDR=http://127.0.0.1:8200; fi; `
)

type listenerMode uint8

const (
	listenerAbsent listenerMode = iota
	listenerHTTP
	listenerHTTPS
)

var tlsDisabledLine = regexp.MustCompile(`(?m)^[ \t]*tls_disable[ \t]*=[ \t]*true[ \t\r]*(?:#.*|//.*)?$`)

func accessoryDir(app, accessory string) string {
	return fmt.Sprintf("/deployments/%s/accessories/%s", app, accessory)
}

// The primary's config survives a stopped or removed container. Check both
// layouts so changing --replicas cannot silently switch its listener protocol.
func (c *Client) listenerMode(ctx context.Context, dir string) (listenerMode, error) {
	mode := listenerAbsent
	for _, name := range []string{"config.hcl", "config-0.hcl"} {
		cfg, present, err := state.ReadRemoteFile(ctx, c.exec, dir+"/"+name)
		if err != nil {
			return listenerAbsent, err
		}
		if !present {
			continue
		}
		next := listenerHTTPS
		if tlsDisabledLine.Match(cfg) {
			next = listenerHTTP
		}
		if mode != listenerAbsent && mode != next {
			return listenerAbsent, fmt.Errorf("conflicting OpenBao listener modes in %s", dir)
		}
		mode = next
	}
	return mode, nil
}

// Keep the CA key and certificate in one age record so neither can be stored
// without the other. Only the public certificate is staged on the host.
func (c *Client) ensureCA(ctx context.Context, opts SetupOptions, dir string, mode listenerMode) (*CA, error) {
	certPath := dir + "/" + caFileName
	publicCert, present, err := state.ReadRemoteFile(ctx, c.exec, certPath)
	if err != nil {
		return nil, err
	}
	value, err := c.ensureSecret(ctx, opts.App, secret.OpenBaoCAKeyPrefix+opts.Accessory, func() (string, error) {
		if mode == listenerHTTPS || present {
			return "", fmt.Errorf("the stored OpenBao CA is missing; restore it before running Setup")
		}
		ca, err := GenerateCA(opts.App + "/" + opts.Accessory + " OpenBao CA")
		if err != nil {
			return "", err
		}
		record, err := json.Marshal(ca)
		return string(record), err
	})
	if err != nil {
		return nil, err
	}
	var ca CA
	if err := json.Unmarshal([]byte(value), &ca); err != nil {
		return nil, fmt.Errorf("invalid OpenBao CA record in the age secret store")
	}
	if _, _, err := ca.parse(); err != nil {
		return nil, err
	}
	if present {
		if !bytes.Equal(bytes.TrimSpace(publicCert), bytes.TrimSpace(ca.CertPEM)) {
			return nil, fmt.Errorf("uploaded OpenBao CA differs from the CA in the age secret store")
		}
	} else if err := c.exec.Upload(ctx, bytes.NewReader(ca.CertPEM), certPath, "0644"); err != nil {
		return nil, fmt.Errorf("uploading OpenBao CA certificate: %w", err)
	}
	return &ca, nil
}

func (c *Client) ensureNodeCertificate(ctx context.Context, image, dir, node string, ca CA) error {
	cert, present, err := state.ReadRemoteFile(ctx, c.exec, dir+"/current/server.crt")
	if err != nil {
		return err
	}
	if present && !needsRenewal(cert, ca.CertPEM, node, time.Now()) {
		return nil
	}

	leaf, key, err := ca.IssueServerCert([]string{node, "localhost"}, []net.IP{net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return err
	}
	id, err := GenerateKeyID()
	if err != nil {
		return err
	}
	generation := "cert-" + id
	stage := dir + "/" + generation
	if err := c.exec.Upload(ctx, bytes.NewReader(leaf), stage+"/server.crt", "0644"); err != nil {
		return fmt.Errorf("uploading server certificate: %w", err)
	}
	if err := c.exec.Upload(ctx, bytes.NewReader(key), stage+"/server.key", "0600"); err != nil {
		return fmt.Errorf("uploading server key: %w", err)
	}

	// Traverse the directories as uid 100. Only the owner of the 0600 key
	// file can read it. Publish the matched pair together via one rename in
	// the bind-mounted directory, visible to both running and new containers.
	prepare := "chmod 0755 -- " + ssh.ShellQuote(dir) + " " + ssh.ShellQuote(stage) +
		" && docker run --rm --user 0:0 --entrypoint chown -v " + ssh.ShellQuote(stage) +
		":/tls " + ssh.ShellQuote(image) + " 100:1000 /tls/server.crt /tls/server.key"
	if _, err := c.exec.Run(ctx, prepare); err != nil {
		return fmt.Errorf("preparing TLS file ownership: %w", err)
	}
	next := ssh.ShellQuote(stage + ".link")
	publish := "ln -s -- " + ssh.ShellQuote(generation) + " " + next +
		" && mv -fT -- " + next + " " + ssh.ShellQuote(dir+"/current") +
		" && find " + ssh.ShellQuote(dir) + " -mindepth 1 -maxdepth 1 -type d -name 'cert-*' ! -name " +
		ssh.ShellQuote(generation) + " -exec rm -rf -- {} +"
	if _, err := c.exec.Run(ctx, publish); err != nil {
		return fmt.Errorf("publishing TLS files: %w", err)
	}
	return nil
}

func needsRenewal(certPEM, caPEM []byte, node string, now time.Time) bool {
	cert, err := parseCertPEM(certPEM)
	if err != nil || cert.NotAfter.Sub(now) < renewBefore {
		return true
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(caPEM) {
		return true
	}
	if _, err := cert.Verify(x509.VerifyOptions{DNSName: node, Roots: roots, CurrentTime: now}); err != nil {
		return true
	}
	return cert.VerifyHostname("localhost") != nil || cert.VerifyHostname("127.0.0.1") != nil
}

// listenerAddress returns the address shared by sidecars and applications
// and the host path of the public CA file when TLS is configured.
func (c *Client) listenerAddress(ctx context.Context, app, accessory string) (address, caPath string, err error) {
	if accessory == "" {
		accessory = defaultAccessory
	}
	dir := accessoryDir(app, accessory)
	mode, err := c.listenerMode(ctx, dir)
	if err != nil {
		return "", "", err
	}
	host := accessories.ContainerName(app, accessory) + ":8200"
	if mode != listenerHTTPS {
		return "http://" + host, "", nil
	}
	caPath = dir + "/" + caFileName
	certPEM, present, err := state.ReadRemoteFile(ctx, c.exec, caPath)
	if err != nil {
		return "", "", err
	}
	cert, err := parseCertPEM(certPEM)
	if !present || err != nil || !cert.IsCA {
		return "", "", fmt.Errorf("OpenBao CA certificate unavailable at %s; run Setup to restore it", caPath)
	}
	return "https://" + host, caPath, nil
}

// leafExpiryWarnings reports OpenBao node certificates under dir that expire
// within renewBefore or cannot be read. Setup is the only place that renews
// them, so deploys surface this before secrets stop resolving.
func (c *Client) leafExpiryWarnings(ctx context.Context, dir string, now time.Time) []string {
	out, err := c.exec.Run(ctx, "find "+ssh.ShellQuote(dir)+" -mindepth 1 -maxdepth 1 -type d -name 'tls-*'")
	if err != nil {
		return []string{fmt.Sprintf("could not list OpenBao node certificates in %s: %v", dir, err)}
	}
	var warns []string
	for _, nodeDir := range strings.Fields(out) {
		node := strings.TrimPrefix(nodeDir[strings.LastIndex(nodeDir, "/")+1:], "tls-")
		certPEM, present, err := state.ReadRemoteFile(ctx, c.exec, nodeDir+"/current/server.crt")
		if err != nil || !present {
			warns = append(warns, fmt.Sprintf("OpenBao node %s has no readable TLS certificate; run 'teploy vault setup'", node))
			continue
		}
		cert, err := parseCertPEM(certPEM)
		if err != nil {
			warns = append(warns, fmt.Sprintf("OpenBao node %s has an invalid TLS certificate; run 'teploy vault setup'", node))
			continue
		}
		if left := cert.NotAfter.Sub(now); left < renewBefore {
			warns = append(warns, fmt.Sprintf("OpenBao node %s TLS certificate expires %s (%d days); run 'teploy vault setup' to renew it",
				node, cert.NotAfter.UTC().Format("2006-01-02"), int(left.Hours()/24)))
		}
	}
	return warns
}
