// Package vault integrates OpenBao (a Vault-compatible secrets manager) as a
// first-class Teploy accessory: provision, initialize, auto-unseal, and wire
// per-app least-privilege secret access. It reuses the accessory container
// plumbing for run/network/volume/restart and the age secret store for the
// seal key, root token, and AppRole credentials.
package openbao

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/url"
	"strings"
)

// SealType selects the auto-unseal mechanism.
type SealType string

const (
	// SealStatic: key provided at boot (env://BAO_SEAL_KEY). Auto-unseals on
	// every restart with no ceremony. The universal self-host default; the key
	// is recoverable on the box (fine for the self-host threat model).
	SealStatic SealType = "static"
	// SealAWSKMS / SealTransit: key held off-box in a KMS or another Bao. The
	// upgrade for disk-theft/root-compromise threat models.
	SealAWSKMS  SealType = "awskms"
	SealTransit SealType = "transit"
)

// SealSpec configures the seal stanza.
type SealSpec struct {
	Type SealType
	// Static:
	KeyID string // current_key_id (stable UUID)
	// AWS KMS:
	KMSKeyID  string
	KMSRegion string
	// Transit:
	TransitAddress string
	TransitKeyName string
	TransitMount   string
}

// ServerConfig is the input to the OpenBao server config.hcl.
type ServerConfig struct {
	StoragePath string // container path for storage, e.g. /openbao/data
	ListenAddr  string // e.g. 0.0.0.0:8200
	ClusterAddr string // node's own cluster_addr, e.g. http://<node>:8201 (raft HA)
	TLSDisable  bool   // true for legacy HTTP listeners
	TLSCertFile string // container path (when TLSDisable is false)
	TLSKeyFile  string
	APIAddr     string
	Seal        SealSpec
	// AuditFilePath, when set, declares a file audit device (OpenBao 2.6+
	// manages audit devices declaratively in config, not via the API).
	AuditFilePath string
	// Raft: when NodeID is set, storage is integrated-Raft HA (a multi-node
	// quorum) instead of single-node file storage. RetryJoin lists peer API
	// addresses this node auto-joins on boot.
	NodeID    string
	RetryJoin []string
	// RetryJoinCACertFile, when set, is the container path of the internal CA
	// that signs every node's listener cert: retry_join then verifies the
	// leader (https leader_api_addr) instead of joining over plain HTTP.
	RetryJoinCACertFile string
}

func (c *ServerConfig) enableTLS(apiAddr string) {
	c.TLSDisable = false
	c.TLSCertFile = listenerTLSDir + "/current/server.crt"
	c.TLSKeyFile = listenerTLSDir + "/current/server.key"
	c.APIAddr = apiAddr
}

// RenderServerConfig produces the OpenBao config.hcl. disable_mlock is set
// because containers rarely grant IPC_LOCK. Storage is single-node file by
// default, or integrated Raft (HA quorum) when NodeID is set.
func RenderServerConfig(c ServerConfig) string {
	var b strings.Builder

	if c.NodeID != "" {
		fmt.Fprintf(&b, "storage \"raft\" {\n  path    = %q\n  node_id = %q\n", c.StoragePath, c.NodeID)
		for _, peer := range c.RetryJoin {
			fmt.Fprintf(&b, "  retry_join {\n    leader_api_addr = %q\n", peer)
			if c.RetryJoinCACertFile != "" {
				fmt.Fprintf(&b, "    leader_ca_cert_file = %q\n", c.RetryJoinCACertFile)
				if addr, err := url.Parse(peer); err == nil && addr.Hostname() != "" {
					fmt.Fprintf(&b, "    leader_tls_servername = %q\n", addr.Hostname())
				}
			}
			b.WriteString("  }\n")
		}
		b.WriteString("}\n\n")
	} else {
		fmt.Fprintf(&b, "storage \"file\" {\n  path = %q\n}\n\n", c.StoragePath)
	}

	b.WriteString("listener \"tcp\" {\n")
	fmt.Fprintf(&b, "  address = %q\n", c.ListenAddr)
	if c.ClusterAddr != "" {
		b.WriteString("  cluster_address = \"0.0.0.0:8201\"\n")
	}
	if c.TLSDisable {
		b.WriteString("  tls_disable = true\n")
	} else {
		fmt.Fprintf(&b, "  tls_cert_file = %q\n", c.TLSCertFile)
		fmt.Fprintf(&b, "  tls_key_file  = %q\n", c.TLSKeyFile)
		b.WriteString("  tls_min_version = \"tls13\"\n")
	}
	b.WriteString("}\n\n")

	b.WriteString(renderSeal(c.Seal))

	if c.AuditFilePath != "" {
		// Declarative file audit device (OpenBao 2.6+): audit "<type>" "<name>"
		// with an options block. log_raw=false keeps secret values HMAC'd in the
		// log (the default), so shipping it to observe never leaks plaintext.
		fmt.Fprintf(&b, "\naudit \"file\" \"teploy\" {\n  options {\n    file_path = %q\n  }\n}\n", c.AuditFilePath)
	}

	fmt.Fprintf(&b, "\napi_addr      = %q\n", c.APIAddr)
	if c.ClusterAddr != "" {
		fmt.Fprintf(&b, "cluster_addr  = %q\n", c.ClusterAddr)
	}
	b.WriteString("disable_mlock = true\n")
	return b.String()
}

func renderSeal(s SealSpec) string {
	var b strings.Builder
	switch s.Type {
	case SealAWSKMS:
		b.WriteString("seal \"awskms\" {\n")
		fmt.Fprintf(&b, "  region     = %q\n", s.KMSRegion)
		fmt.Fprintf(&b, "  kms_key_id = %q\n", s.KMSKeyID)
		b.WriteString("}\n")
	case SealTransit:
		b.WriteString("seal \"transit\" {\n")
		fmt.Fprintf(&b, "  address   = %q\n", s.TransitAddress)
		fmt.Fprintf(&b, "  key_name  = %q\n", s.TransitKeyName)
		fmt.Fprintf(&b, "  mount_path = %q\n", s.TransitMount)
		b.WriteString("}\n")
	default: // static
		b.WriteString("seal \"static\" {\n")
		fmt.Fprintf(&b, "  current_key_id = %q\n", s.KeyID)
		b.WriteString("  current_key    = \"env://BAO_SEAL_KEY\"\n")
		b.WriteString("}\n")
	}
	return b.String()
}

// GenerateSealKey returns a base64-encoded 32-byte key (AES-256) for the static
// seal.
func GenerateSealKey() (string, error) {
	var k [32]byte
	if _, err := rand.Read(k[:]); err != nil {
		return "", fmt.Errorf("generating seal key: %w", err)
	}
	return base64.StdEncoding.EncodeToString(k[:]), nil
}

// GenerateKeyID returns a stable UUID-shaped identifier for the seal key.
func GenerateKeyID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("generating key id: %w", err)
	}
	// RFC-4122 v4 shape.
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	h := hex.EncodeToString(b[:])
	return fmt.Sprintf("%s-%s-%s-%s-%s", h[0:8], h[8:12], h[12:16], h[16:20], h[20:32]), nil
}
