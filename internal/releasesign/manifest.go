package releasesign

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

const (
	ManifestSchema  = "teploy-cli-manifest/v1"
	ManifestContext = "teploy-cli-manifest-v1"
	Product         = "teploy-cli"
	// Channel is the staging channel; tags are staging-vVERSION.
	Channel = "staging"
	// ChannelStable is the production channel; tags are vVERSION.
	ChannelStable   = "stable"
	maxMetadataSize = 64 << 10
)

type Manifest struct {
	Schema         string   `json:"schema"`
	Product        string   `json:"product"`
	Channel        string   `json:"channel"`
	Version        string   `json:"version"`
	SourceRevision string   `json:"source_revision"`
	Sequence       uint64   `json:"sequence"`
	IssuedAt       string   `json:"issued_at"`
	ExpiresAt      string   `json:"expires_at"`
	Signers        Signers  `json:"signers"`
	Targets        []Target `json:"targets"`
}

type Signers struct {
	Ed25519 string `json:"ed25519"`
	MLDSA65 string `json:"mldsa65"`
}

type Target struct {
	Filename string `json:"filename"`
	OS       string `json:"os,omitempty"`
	Arch     string `json:"arch,omitempty"`
	Size     int64  `json:"size"`
	SHA256   string `json:"sha256"`
}

type RootBundle struct {
	RootEpoch uint64    `json:"root_epoch"`
	Product   string    `json:"product"`
	Channel   string    `json:"channel"`
	Keys      []RootKey `json:"keys"`
}

type RootKey struct {
	Algorithm string `json:"algorithm"`
	ID        string `json:"id"`
	Active    bool   `json:"active"`
	SPKI      []byte `json:"spki"`
}

type Root struct {
	bundle  RootBundle
	ed      ed25519.PublicKey
	pq      *mldsa65.PublicKey
	signers Signers
}

var (
	hexDigest  = regexp.MustCompile(`^[a-f0-9]{64}$`)
	mldsa65OID = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 18}
)

// TagPrefix maps a channel to its immutable release tag prefix.
func TagPrefix(channel string) (string, bool) {
	switch channel {
	case Channel:
		return "staging-v", true
	case ChannelStable:
		return "v", true
	}
	return "", false
}

// Channel reports the channel this root authorises.
func (r *Root) Channel() string { return r.bundle.Channel }

func Digest(data []byte) string {
	hash := sha256.Sum256(data)
	return hex.EncodeToString(hash[:])
}

// Round-tripping the typed value rejects duplicate and unknown fields and
// alternative spellings of identical values.
func decodeCanonical(data []byte, destination any) error {
	if len(data) > maxMetadataSize {
		return errors.New("metadata exceeds size limit")
	}
	if err := json.Unmarshal(data, destination); err != nil {
		return err
	}
	canonical, err := json.Marshal(destination)
	if err != nil {
		return err
	}
	if !bytes.Equal(canonical, data) {
		return errors.New("noncanonical JSON")
	}
	return nil
}

type publicKeyInfo struct {
	Algorithm pkix.AlgorithmIdentifier
	PublicKey asn1.BitString
}

func decodeMLDSASPKI(der []byte) (*mldsa65.PublicKey, error) {
	var info publicKeyInfo
	rest, err := asn1.Unmarshal(der, &info)
	if err != nil || len(rest) != 0 || !info.Algorithm.Algorithm.Equal(mldsa65OID) ||
		len(info.Algorithm.Parameters.FullBytes) != 0 || info.PublicKey.BitLength != mldsa65.PublicKeySize*8 {
		return nil, errors.New("invalid ML-DSA-65 SPKI")
	}
	canonical, err := asn1.Marshal(info)
	if err != nil || !bytes.Equal(canonical, der) {
		return nil, errors.New("noncanonical ML-DSA-65 SPKI")
	}
	key := new(mldsa65.PublicKey)
	return key, key.UnmarshalBinary(info.PublicKey.Bytes)
}

func ParseRoot(data []byte) (*Root, error) {
	root := &Root{}
	if err := decodeCanonical(data, &root.bundle); err != nil {
		return nil, fmt.Errorf("invalid release root: %w", err)
	}
	b := root.bundle
	if _, ok := TagPrefix(b.Channel); b.Product != Product || !ok || b.RootEpoch == 0 {
		return nil, errors.New("unsupported release root")
	}
	seen := make(map[string]bool)
	for _, entry := range b.Keys {
		if entry.ID != Digest(entry.SPKI) || seen[entry.ID] {
			return nil, errors.New("invalid or duplicate root key ID")
		}
		seen[entry.ID] = true
		switch entry.Algorithm {
		case "ed25519":
			parsed, err := x509.ParsePKIXPublicKey(entry.SPKI)
			key, ok := parsed.(ed25519.PublicKey)
			if err != nil || !ok {
				return nil, errors.New("invalid Ed25519 SPKI")
			}
			canonical, err := x509.MarshalPKIXPublicKey(key)
			if err != nil || !bytes.Equal(canonical, entry.SPKI) {
				return nil, errors.New("noncanonical Ed25519 SPKI")
			}
			if entry.Active {
				if root.ed != nil {
					return nil, errors.New("multiple active Ed25519 keys")
				}
				root.ed, root.signers.Ed25519 = key, entry.ID
			}
		case "mldsa65":
			key, err := decodeMLDSASPKI(entry.SPKI)
			if err != nil {
				return nil, err
			}
			if entry.Active {
				if root.pq != nil {
					return nil, errors.New("multiple active ML-DSA-65 keys")
				}
				root.pq, root.signers.MLDSA65 = key, entry.ID
			}
		default:
			return nil, errors.New("unknown root key algorithm")
		}
	}
	if root.ed == nil || root.pq == nil {
		return nil, errors.New("release root requires both active keys")
	}
	return root, nil
}

func utcSecond(s string) (time.Time, error) {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil || t.UTC().Format(time.RFC3339) != s {
		return time.Time{}, errors.New("timestamp must use RFC3339 UTC whole seconds")
	}
	return t, nil
}

// checkFreshness enforces the publication window. allowExpired keeps every
// check except expiry: the self-updater installs the latest release long
// after its seven-day promotion window and relies on version ordering, not
// expiry, against replay.
func (m Manifest) checkFreshness(now time.Time, allowExpired bool) error {
	issued, err := utcSecond(m.IssuedAt)
	if err != nil {
		return err
	}
	expires, err := utcSecond(m.ExpiresAt)
	if err != nil {
		return err
	}
	if !expires.After(issued) || (!allowExpired && !expires.After(now)) || issued.After(now.Add(5*time.Minute)) || expires.Sub(issued) > 7*24*time.Hour {
		return errors.New("release manifest violates freshness policy")
	}
	return nil
}

var (
	versionPattern  = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[a-zA-Z0-9-]+(\.[a-zA-Z0-9-]+)*)?$`)
	revisionPattern = regexp.MustCompile(`^[a-f0-9]{40}$`)
)

func validVersion(version string) bool {
	if !versionPattern.MatchString(version) {
		return false
	}
	_, suffix, _ := strings.Cut(version, "-")
	for _, part := range strings.Split(suffix, ".") {
		if len(part) > 1 && part[0] == '0' && strings.Trim(part, "0123456789") == "" {
			return false
		}
	}
	return true
}

func targets() []Target {
	var result []Target
	for _, os := range []string{"darwin", "linux", "windows"} {
		extension := ".tar.gz"
		if os == "windows" {
			extension = ".zip"
		}
		for _, arch := range []string{"amd64", "arm64"} {
			result = append(result, Target{Filename: "teploy_" + os + "_" + arch + extension, OS: os, Arch: arch})
		}
	}
	return append(result, Target{Filename: "checksums.txt"})
}

func (r *Root) parseManifest(data []byte, tag string, now time.Time) (Manifest, error) {
	return r.parseManifestPolicy(data, tag, now, false)
}

func (r *Root) parseManifestPolicy(data []byte, tag string, now time.Time, allowExpired bool) (Manifest, error) {
	var m Manifest
	if err := decodeCanonical(data, &m); err != nil {
		return m, err
	}
	prefix, _ := TagPrefix(r.bundle.Channel)
	if m.Schema != ManifestSchema || m.Product != Product || m.Channel != r.bundle.Channel ||
		m.Sequence == 0 || m.Signers != r.signers || !revisionPattern.MatchString(m.SourceRevision) ||
		!validVersion(m.Version) || tag != prefix+m.Version {
		return m, errors.New("invalid manifest scope, revision, sequence, version, or signers")
	}
	if err := m.checkFreshness(now, allowExpired); err != nil {
		return m, err
	}
	expected := make(map[string]Target)
	for _, target := range targets() {
		expected[target.Filename] = target
	}
	for _, target := range m.Targets {
		want, ok := expected[target.Filename]
		if !ok || target.OS != want.OS || target.Arch != want.Arch || target.Size <= 0 || target.Size > 1<<30 ||
			!hexDigest.MatchString(target.SHA256) || (target.OS == "" && target.Size > maxMetadataSize) {
			return m, fmt.Errorf("invalid or duplicate target %q", target.Filename)
		}
		delete(expected, target.Filename)
	}
	if len(expected) != 0 {
		return m, errors.New("missing release targets")
	}
	return m, nil
}

func (r *Root) VerifyManifest(raw, ed, pq []byte, product, channel, tag string, now time.Time) (Manifest, error) {
	return r.verifyManifest(raw, ed, pq, product, channel, tag, now, false)
}

// VerifyInstalledUpdate verifies a stable release manifest for the
// self-updater. Both signatures are always required; only the promotion
// window's expiry is waived (see checkFreshness).
func (r *Root) VerifyInstalledUpdate(raw, ed, pq []byte, tag string, now time.Time) (Manifest, error) {
	return r.verifyManifest(raw, ed, pq, Product, ChannelStable, tag, now, true)
}

func (r *Root) verifyManifest(raw, ed, pq []byte, product, channel, tag string, now time.Time, allowExpired bool) (Manifest, error) {
	if product != Product || channel != r.bundle.Channel {
		return Manifest{}, errors.New("invalid expected product or channel")
	}
	m, err := r.parseManifestPolicy(raw, tag, now, allowExpired)
	if err != nil {
		return m, err
	}
	if !ed25519.Verify(r.ed, raw, ed) {
		return m, errors.New("invalid Ed25519 manifest signature")
	}
	if len(pq) != mldsa65.SignatureSize || !mldsa65.Verify(r.pq, raw, []byte(ManifestContext), pq) {
		return m, errors.New("invalid ML-DSA-65 manifest signature")
	}
	return m, nil
}
