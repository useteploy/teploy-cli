package releasesign

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

func TestSignedManifestRejections(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	edPub, ed, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var seed [mldsa65.SeedSize]byte
	pqPub, pq := mldsa65.NewKeyFromSeed(&seed)
	edDER, err := x509.MarshalPKIXPublicKey(edPub)
	if err != nil {
		t.Fatal(err)
	}
	pqDER, err := MLDSASPKI(pqPub)
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := Bundle(1, edDER, pqDER)
	if err != nil {
		t.Fatal(err)
	}
	root, err := ParseRoot(bundle)
	if err != nil {
		t.Fatal(err)
	}
	inactive := strings.Replace(string(bundle), `"active":true`, `"active":false`, 1)
	if _, err := ParseRoot([]byte(inactive)); err == nil {
		t.Fatal("accepted inactive root signer")
	}
	const tag = "staging-v1.2.3"
	revision := strings.Repeat("a", 40)
	dir := t.TempDir()
	var checksums strings.Builder
	var receipts []GateReceipt
	for _, target := range targets() {
		if target.OS == "" {
			continue
		}
		data := fixtureArchive(t, target)
		if err := os.WriteFile(filepath.Join(dir, target.Filename), data, 0600); err != nil {
			t.Fatal(err)
		}
		checksums.WriteString(Digest(data) + "  " + target.Filename + "\n")
		receipts = append(receipts, GateReceipt{target.Filename, Digest(data), true})
	}
	if err := os.WriteFile(filepath.Join(dir, "checksums.txt"), []byte(checksums.String()), 0600); err != nil {
		t.Fatal(err)
	}
	raw, edSig, err := root.Assemble(tag, revision, 1, dir, ed, now)
	if err != nil {
		t.Fatal(err)
	}
	gate, _ := json.Marshal(receipts)
	approval, _ := json.Marshal(OfflineApproval{revision, Digest(raw), Digest(gate)})
	pqSig, err := root.CoSign(raw, edSig, approval, gate, seed[:], tag, revision, dir, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := root.CoSign(raw, edSig, approval, gate, seed[:], tag, strings.Repeat("b", 40), dir, now); err == nil {
		t.Fatal("signed an unapproved revision")
	}
	receipts[0].Passed = false
	badGate, _ := json.Marshal(receipts)
	badApproval, _ := json.Marshal(OfflineApproval{revision, Digest(raw), Digest(badGate)})
	if _, err := root.CoSign(raw, edSig, badApproval, badGate, seed[:], tag, revision, dir, now); err == nil {
		t.Fatal("signed a failed gate")
	}
	m, err := root.VerifyManifest(raw, edSig, pqSig, Product, Channel, tag, now)
	if err != nil {
		t.Fatal(err)
	}
	duplicate := append([]Target{m.Targets[0]}, m.Targets...)
	duplicateRaw := append([]byte(`{"schema":"teploy-cli-manifest/v1",`), raw[1:]...)
	cases := []struct {
		name    string
		edit    func(*Manifest)
		raw     []byte
		context string
		now     time.Time
	}{
		{name: "duplicate platform", edit: func(m *Manifest) { m.Targets = duplicate }},
		{name: "missing platform", edit: func(m *Manifest) { m.Targets = m.Targets[1:] }},
		{name: "wrong signer role", edit: func(m *Manifest) { m.Signers.Ed25519, m.Signers.MLDSA65 = m.Signers.MLDSA65, m.Signers.Ed25519 }},
		{name: "unsafe filename", edit: func(m *Manifest) {
			m.Targets = append([]Target(nil), m.Targets...)
			m.Targets[0].Filename = "../archive"
		}},
		{name: "unknown schema", edit: func(m *Manifest) { m.Schema = "v9" }},
		{name: "duplicate JSON key", raw: duplicateRaw},
		{name: "noncanonical spacing", raw: append(append([]byte(nil), raw...), '\n')},
		{name: "wrong context", context: "teploy-observe-manifest-v1"},
		{name: "expired", now: now.Add(8 * 24 * time.Hour)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			data := raw
			if tc.edit != nil {
				changed := m
				tc.edit(&changed)
				data, err = json.Marshal(changed)
				if err != nil {
					t.Fatal(err)
				}
			}
			if tc.raw != nil {
				data = tc.raw
			}
			context := ManifestContext
			if tc.context != "" {
				context = tc.context
			}
			at := now
			if !tc.now.IsZero() {
				at = tc.now
			}
			sig := make([]byte, mldsa65.SignatureSize)
			if err := mldsa65.SignTo(pq, data, []byte(context), false, sig); err != nil {
				t.Fatal(err)
			}
			if _, err := root.VerifyManifest(data, ed25519.Sign(ed, data), sig, Product, Channel, tag, at); err == nil {
				t.Fatal("invalid manifest verified")
			}
		})
	}
}

func TestCanonicalVersion(t *testing.T) {
	for _, invalid := range []string{"01.2.3", "1.2.3-01", "1.2.3-rc.01", "1.2.3+build"} {
		if validVersion(invalid) {
			t.Fatalf("accepted noncanonical version %q", invalid)
		}
	}
	for _, valid := range []string{"1.2.3", "1.2.3-rc.1", "1.2.3-01rc"} {
		if !validVersion(valid) {
			t.Fatalf("rejected canonical version %q", valid)
		}
	}
}

func fixtureArchive(t *testing.T, target Target) []byte {
	t.Helper()
	var data bytes.Buffer
	switch target.OS {
	case "windows":
		exe := make([]byte, 70)
		copy(exe, "MZ")
		binary.LittleEndian.PutUint32(exe[60:], 64)
		copy(exe[64:], "PE\x00\x00")
		binary.LittleEndian.PutUint16(exe[68:], map[string]uint16{"amd64": 0x8664, "arm64": 0xaa64}[target.Arch])
		archive := zip.NewWriter(&data)
		member, err := archive.Create("teploy.exe")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := member.Write(exe); err != nil {
			t.Fatal(err)
		}
		if err := archive.Close(); err != nil {
			t.Fatal(err)
		}
	case "darwin", "linux":
		exe := make([]byte, 20)
		if target.OS == "darwin" {
			copy(exe, "\xcf\xfa\xed\xfe")
			binary.LittleEndian.PutUint32(exe[4:], map[string]uint32{"amd64": 0x01000007, "arm64": 0x0100000c}[target.Arch])
		} else {
			copy(exe, "\x7fELF\x02\x01")
			binary.LittleEndian.PutUint16(exe[18:], map[string]uint16{"amd64": 62, "arm64": 183}[target.Arch])
		}
		compressed := gzip.NewWriter(&data)
		archive := tar.NewWriter(compressed)
		if err := archive.WriteHeader(&tar.Header{Name: "teploy", Mode: 0755, Size: int64(len(exe))}); err != nil {
			t.Fatal(err)
		}
		if _, err := archive.Write(exe); err != nil {
			t.Fatal(err)
		}
		if err := archive.Close(); err != nil {
			t.Fatal(err)
		}
		if err := compressed.Close(); err != nil {
			t.Fatal(err)
		}
	}
	return data.Bytes()
}
