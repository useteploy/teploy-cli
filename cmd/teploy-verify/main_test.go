package main

import (
	"bytes"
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
	"github.com/useteploy/teploy/internal/releasesign"
)

func TestVerifierFailsClosedWithoutTrustedMetadata(t *testing.T) {
	for _, args := range [][]string{
		nil,
		{"--archive", "teploy_linux_arm64.tar.gz", "--emit-checksums", "."},
		{"--archive", "teploy_linux_arm64.tar.gz", "--root", filepath.Join(t.TempDir(), "missing")},
		{"--emit-checksums", "."},
	} {
		var output bytes.Buffer
		if err := run(args, &output, time.Now()); err == nil || output.Len() != 0 {
			t.Fatalf("invalid invocation returned err=%v, output=%q", err, output.String())
		}
	}
}

func TestVerifierSignedDistribution(t *testing.T) {
	dir := t.TempDir()
	write := func(name string, data []byte) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	var checksums strings.Builder
	var receipts []releasesign.GateReceipt
	for _, name := range []string{"teploy_darwin_amd64.tar.gz", "teploy_darwin_arm64.tar.gz", "teploy_linux_amd64.tar.gz", "teploy_linux_arm64.tar.gz", "teploy_windows_amd64.zip", "teploy_windows_arm64.zip"} {
		data := []byte(name)
		write(name, data)
		digest := releasesign.Digest(data)
		checksums.WriteString(digest + "  " + name + "\n")
		receipts = append(receipts, releasesign.GateReceipt{Filename: name, ArchiveSHA256: digest, Passed: true})
	}
	checksumPath := write("checksums.txt", []byte(checksums.String()))
	edPub, edKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	edDER, err := x509.MarshalPKIXPublicKey(edPub)
	if err != nil {
		t.Fatal(err)
	}
	var seed [mldsa65.SeedSize]byte
	pqPub, _ := mldsa65.NewKeyFromSeed(&seed)
	pqDER, err := releasesign.MLDSASPKI(pqPub)
	if err != nil {
		t.Fatal(err)
	}
	rootData, err := releasesign.Bundle(1, edDER, pqDER)
	if err != nil {
		t.Fatal(err)
	}
	root, err := releasesign.ParseRoot(rootData)
	if err != nil {
		t.Fatal(err)
	}
	now, tag, revision := time.Now(), "staging-v0.1.0-rc.1", strings.Repeat("1", 40)
	raw, ed, err := root.Assemble(tag, revision, 1, dir, edKey, now)
	if err != nil {
		t.Fatal(err)
	}
	gate, err := json.Marshal(receipts)
	if err != nil {
		t.Fatal(err)
	}
	approval, err := json.Marshal(releasesign.OfflineApproval{
		SourceRevision: revision, ManifestSHA256: releasesign.Digest(raw), GateSHA256: releasesign.Digest(gate),
	})
	if err != nil {
		t.Fatal(err)
	}
	pq, err := root.CoSign(raw, ed, approval, gate, seed[:], tag, revision, dir, now)
	if err != nil {
		t.Fatal(err)
	}
	args := []string{
		"--root", write("root.json", rootData), "--product", releasesign.Product,
		"--channel", releasesign.Channel, "--tag", tag, "--manifest", write("manifest.json", raw),
		"--ed25519-sig", write("manifest.ed25519.sig", ed), "--mldsa65-sig", write("manifest.mldsa65.sig", pq),
		"--emit-checksums", dir, "--checksums", checksumPath,
	}
	var output bytes.Buffer
	if err := run(args, &output, now); err != nil || output.String() != checksums.String() {
		t.Fatalf("valid distribution returned err=%v, output=%q", err, output.String())
	}
	output.Reset()
	write("teploy_windows_arm64.zip", []byte("changed"))
	if err := run(args, &output, now); err == nil || output.Len() != 0 {
		t.Fatalf("modified distribution returned err=%v, output=%q", err, output.String())
	}
}
