package releasesign

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

func TestEmbeddedStableRoot(t *testing.T) {
	root, err := StableRoot()
	if err != nil {
		t.Fatal(err)
	}
	if root.Channel() != ChannelStable || root.signers.Ed25519 == "" || root.signers.MLDSA65 == "" {
		t.Fatalf("embedded root: channel %q signers %+v", root.Channel(), root.signers)
	}
}

func TestStableChannelDualSignature(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	edPub, ed, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var seed [mldsa65.SeedSize]byte
	if _, err := rand.Read(seed[:]); err != nil {
		t.Fatal(err)
	}
	pqPub, _ := mldsa65.NewKeyFromSeed(&seed)
	edDER, _ := x509.MarshalPKIXPublicKey(edPub)
	pqDER, err := MLDSASPKI(pqPub)
	if err != nil {
		t.Fatal(err)
	}
	stableRaw, err := BundleFor(ChannelStable, 1, edDER, pqDER)
	if err != nil {
		t.Fatal(err)
	}
	stable, _ := ParseRoot(stableRaw)
	stagingRaw, _ := Bundle(1, edDER, pqDER)
	staging, _ := ParseRoot(stagingRaw)
	if _, err := BundleFor("nightly", 1, edDER, pqDER); err == nil {
		t.Fatal("accepted unknown channel")
	}

	const tag = "v1.2.3"
	revision := strings.Repeat("c", 40)
	dir := t.TempDir()
	var checksums strings.Builder
	var receipts []GateReceipt
	archives := map[string][]byte{}
	for _, target := range targets() {
		if target.OS == "" {
			continue
		}
		data := fixtureArchive(t, target)
		archives[target.Filename] = data
		if err := os.WriteFile(filepath.Join(dir, target.Filename), data, 0600); err != nil {
			t.Fatal(err)
		}
		checksums.WriteString(Digest(data) + "  " + target.Filename + "\n")
		receipts = append(receipts, GateReceipt{target.Filename, Digest(data), true})
	}
	if err := os.WriteFile(filepath.Join(dir, "checksums.txt"), []byte(checksums.String()), 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := stable.Assemble("staging-v1.2.3", revision, 1, dir, ed, now); err == nil {
		t.Fatal("stable root assembled a staging tag")
	}
	raw, edSig, err := stable.Assemble(tag, revision, 1, dir, ed, now)
	if err != nil {
		t.Fatal(err)
	}
	gate, _ := json.Marshal(receipts)
	approval, _ := json.Marshal(OfflineApproval{revision, Digest(raw), Digest(gate)})
	pqSig, err := stable.CoSign(raw, edSig, approval, gate, seed[:], tag, revision, dir, now)
	if err != nil {
		t.Fatal(err)
	}
	m, err := stable.VerifyManifest(raw, edSig, pqSig, Product, ChannelStable, tag, now)
	if err != nil || m.Channel != ChannelStable || m.Version != "1.2.3" {
		t.Fatalf("stable verify: %+v %v", m, err)
	}
	if _, err := staging.VerifyManifest(raw, edSig, pqSig, Product, Channel, "staging-v1.2.3", now); err == nil {
		t.Fatal("staging root accepted a stable manifest")
	}
	later := now.Add(60 * 24 * time.Hour)
	if _, err := stable.VerifyManifest(raw, edSig, pqSig, Product, ChannelStable, tag, later); err == nil {
		t.Fatal("expired manifest verified for publication")
	}
	m, err = stable.VerifyInstalledUpdate(raw, edSig, pqSig, tag, later)
	if err != nil {
		t.Fatalf("self-update must accept a signed release after its promotion window: %v", err)
	}
	if err := m.VerifyChecksumsData([]byte(checksums.String())); err != nil {
		t.Fatal(err)
	}
	if err := m.VerifyArchiveData("teploy_linux_amd64.tar.gz", archives["teploy_linux_amd64.tar.gz"]); err != nil {
		t.Fatal(err)
	}
	if err := m.VerifyArchiveData("teploy_linux_amd64.tar.gz", archives["teploy_linux_arm64.tar.gz"]); err == nil {
		t.Fatal("accepted the wrong archive bytes")
	}
	for name, sigs := range map[string][2][]byte{
		"ed25519 only":    {edSig, nil},
		"ml-dsa only":     {nil, pqSig},
		"bad ed25519":     {make([]byte, ed25519.SignatureSize), pqSig},
		"truncated mldsa": {edSig, pqSig[:len(pqSig)-1]},
	} {
		if _, err := stable.VerifyInstalledUpdate(raw, sigs[0], sigs[1], tag, now); err == nil {
			t.Fatalf("%s: accepted", name)
		}
	}
	if _, err := stable.VerifyInstalledUpdate(raw, edSig, pqSig, "v1.2.4", now); err == nil {
		t.Fatal("accepted manifest for another tag")
	}
	if _, err := staging.VerifyInstalledUpdate(raw, edSig, pqSig, tag, now); err == nil {
		t.Fatal("staging root used for self-update")
	}
}
