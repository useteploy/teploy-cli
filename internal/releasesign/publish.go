package releasesign

import (
	"crypto/ed25519"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

type OfflineApproval struct {
	SourceRevision string `json:"source_revision"`
	ManifestSHA256 string `json:"manifest_sha256"`
	GateSHA256     string `json:"gate_sha256"`
}

type GateReceipt struct {
	Filename      string `json:"filename"`
	ArchiveSHA256 string `json:"archive_sha256"`
	Passed        bool   `json:"passed"`
}

func MLDSASPKI(pq *mldsa65.PublicKey) ([]byte, error) {
	pqBytes := pq.Bytes()
	return asn1.Marshal(publicKeyInfo{
		Algorithm: pkix.AlgorithmIdentifier{Algorithm: mldsa65OID},
		PublicKey: asn1.BitString{Bytes: pqBytes, BitLength: len(pqBytes) * 8},
	})
}

// Bundle builds a staging root.
func Bundle(epoch uint64, edDER, pqDER []byte) ([]byte, error) {
	return BundleFor(Channel, epoch, edDER, pqDER)
}

// BundleFor builds a root for channel (staging or stable).
func BundleFor(channel string, epoch uint64, edDER, pqDER []byte) ([]byte, error) {
	raw, err := json.Marshal(RootBundle{RootEpoch: epoch, Product: Product, Channel: channel, Keys: []RootKey{
		{Algorithm: "ed25519", ID: Digest(edDER), Active: true, SPKI: edDER},
		{Algorithm: "mldsa65", ID: Digest(pqDER), Active: true, SPKI: pqDER},
	}})
	if err != nil {
		return nil, err
	}
	_, err = ParseRoot(raw)
	return raw, err
}

func (r *Root) Assemble(tag, revision string, sequence uint64, dir string, key ed25519.PrivateKey, now time.Time) ([]byte, []byte, error) {
	prefix, _ := TagPrefix(r.bundle.Channel)
	m := Manifest{Schema: ManifestSchema, Product: Product, Channel: r.bundle.Channel,
		Version: strings.TrimPrefix(tag, prefix), SourceRevision: revision, Sequence: sequence,
		IssuedAt: now.UTC().Format(time.RFC3339), ExpiresAt: now.Add(7 * 24 * time.Hour).UTC().Format(time.RFC3339),
		Signers: r.signers, Targets: targets()}
	for i := range m.Targets {
		target := &m.Targets[i]
		if err := target.measure(filepath.Join(dir, target.Filename), 0); err != nil {
			return nil, nil, err
		}
	}
	if err := m.VerifyChecksums(filepath.Join(dir, "checksums.txt")); err != nil {
		return nil, nil, err
	}
	raw, err := json.Marshal(m)
	if err != nil {
		return nil, nil, err
	}
	if _, err := r.parseManifest(raw, tag, now); err != nil {
		return nil, nil, err
	}
	if len(key) != ed25519.PrivateKeySize || !r.ed.Equal(key.Public()) {
		return nil, nil, errors.New("publisher key is not the active Ed25519 key")
	}
	return raw, ed25519.Sign(key, raw), nil
}

func (r *Root) CoSign(raw, ed, approvalData, gateData, seed []byte, tag, revision, dir string, now time.Time) ([]byte, error) {
	m, err := r.parseManifest(raw, tag, now)
	if err != nil {
		return nil, err
	}
	if !ed25519.Verify(r.ed, raw, ed) {
		return nil, errors.New("valid publisher signature required")
	}
	var approval OfflineApproval
	if err := decodeCanonical(approvalData, &approval); err != nil {
		return nil, err
	}
	if revision != m.SourceRevision || approval != (OfflineApproval{revision, Digest(raw), Digest(gateData)}) {
		return nil, errors.New("offline approval does not bind revision, manifest and gate")
	}
	var receipts []GateReceipt
	if err := decodeCanonical(gateData, &receipts); err != nil {
		return nil, err
	}
	expected := make(map[string]string)
	for _, t := range m.Targets {
		if t.OS != "" {
			expected[t.Filename] = t.SHA256
		}
	}
	for _, receipt := range receipts {
		if !receipt.Passed || expected[receipt.Filename] == "" || expected[receipt.Filename] != receipt.ArchiveSHA256 {
			return nil, fmt.Errorf("invalid gate receipt for %s", receipt.Filename)
		}
		delete(expected, receipt.Filename)
	}
	if len(expected) != 0 {
		return nil, errors.New("missing gate receipts")
	}
	if _, err := m.VerifyDistribution(dir, filepath.Join(dir, "checksums.txt")); err != nil {
		return nil, err
	}
	for _, target := range m.Targets {
		if target.OS != "" {
			if err := target.validateArchive(filepath.Join(dir, target.Filename)); err != nil {
				return nil, err
			}
		}
	}
	if len(seed) != mldsa65.SeedSize {
		return nil, errors.New("invalid ML-DSA-65 seed length")
	}
	public, key := mldsa65.NewKeyFromSeed((*[mldsa65.SeedSize]byte)(seed))
	if !r.pq.Equal(public) {
		return nil, errors.New("co-signer key is not the active ML-DSA-65 key")
	}
	sig := make([]byte, mldsa65.SignatureSize)
	return sig, mldsa65.SignTo(key, raw, []byte(ManifestContext), true, sig)
}
