package cli

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// TestExtractBinary_BoundedAndSingleRegular is the T48 regression: archive
// members are read under a decompressed-size bound, non-regular and
// duplicate matches are refused, and the entry count is capped — the old
// bare io.ReadAll let a small compressed member expand without limit.
func TestExtractBinary_BoundedAndSingleRegular(t *testing.T) {
	// A legitimate archive with the binary plus metadata extracts fine.
	var tarBuf bytes.Buffer
	gz := gzip.NewWriter(&tarBuf)
	tw := tar.NewWriter(gz)
	payload := []byte("binary-bytes")
	tw.WriteHeader(&tar.Header{Name: "teploy", Mode: 0o755, Size: int64(len(payload)), Typeflag: tar.TypeReg})
	tw.Write(payload)
	tw.WriteHeader(&tar.Header{Name: "checksums.txt", Mode: 0o644, Size: 4, Typeflag: tar.TypeReg})
	tw.Write([]byte("abcd"))
	tw.Close()
	gz.Close()
	got, err := extractBinary(tarBuf.Bytes(), "tar.gz", "teploy")
	if err != nil || string(got) != "binary-bytes" {
		t.Fatalf("extractBinary: (%q, %v)", got, err)
	}

	// A member whose declared size exceeds the bound is refused WITHOUT
	// reading it.
	var big bytes.Buffer
	gz2 := gzip.NewWriter(&big)
	tw2 := tar.NewWriter(gz2)
	tw2.WriteHeader(&tar.Header{Name: "teploy", Size: maxUpdateBinarySize + 1, Typeflag: tar.TypeReg})
	tw2.Close()
	gz2.Close()
	if _, err := extractBinary(big.Bytes(), "tar.gz", "teploy"); err == nil {
		t.Error("oversized declared member accepted")
	}

	// Duplicate names are refused.
	var dup bytes.Buffer
	gz3 := gzip.NewWriter(&dup)
	tw3 := tar.NewWriter(gz3)
	for i := 0; i < 2; i++ {
		tw3.WriteHeader(&tar.Header{Name: "teploy", Size: 1, Typeflag: tar.TypeReg})
		tw3.Write([]byte("x"))
	}
	tw3.Close()
	gz3.Close()
	if _, err := extractBinary(dup.Bytes(), "tar.gz", "teploy"); err == nil {
		t.Error("duplicate binary accepted")
	}

	// A directory masquerading as the binary is refused.
	var dir bytes.Buffer
	gz4 := gzip.NewWriter(&dir)
	tw4 := tar.NewWriter(gz4)
	tw4.WriteHeader(&tar.Header{Name: "teploy", Typeflag: tar.TypeDir})
	tw4.Close()
	gz4.Close()
	if _, err := extractBinary(dir.Bytes(), "tar.gz", "teploy"); err == nil {
		t.Error("directory entry accepted as the binary")
	}
}

// TestVerifySignedRelease_RejectsForeignOrPartialSignatures: a manifest
// that is not signed by the embedded stable root never verifies, and both
// signatures are mandatory once a manifest is present.
func TestVerifySignedRelease_RejectsForeignOrPartialSignatures(t *testing.T) {
	manifest := []byte(`{"schema":"teploy-cli-manifest/v1"}`)
	for name, sigs := range map[string][2][]byte{
		"no signatures": {nil, nil},
		"ed25519 only":  {make([]byte, 64), nil},
		"garbage both":  {make([]byte, 64), make([]byte, 3309)},
	} {
		if err := verifySignedRelease(manifest, sigs[0], sigs[1], "v0.1.60", "teploy_linux_amd64.tar.gz", nil, nil, time.Now()); err == nil {
			t.Fatalf("%s: accepted", name)
		}
	}
}

// TestVerifyReleaseSignatures_RefusesLegacyAndPartialReleases is the PQ N+1
// gate: a release with no manifest (legacy, checksum only) or with only one
// of the two signatures is refused instead of installed.
func TestVerifyReleaseSignatures_RefusesLegacyAndPartialReleases(t *testing.T) {
	cases := map[string]map[string]bool{
		"legacy, no manifest":    {},
		"manifest, no sigs":      {"manifest.json": true},
		"manifest + ed25519":     {"manifest.json": true, "manifest.ed25519.sig": true},
		"manifest + ml-dsa only": {"manifest.json": true, "manifest.mldsa65.sig": true},
		"all present, bad sigs":  {"manifest.json": true, "manifest.ed25519.sig": true, "manifest.mldsa65.sig": true},
	}
	for name, present := range cases {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				file := r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:]
				if !present[file] {
					http.NotFound(w, r)
					return
				}
				_, _ = w.Write([]byte("{}"))
			}))
			defer srv.Close()
			err := verifyReleaseSignatures(context.Background(), srv.URL, "v9.9.9", "teploy_linux_amd64.tar.gz", []byte("a"), []byte("c"), time.Now())
			if err == nil {
				t.Fatal("expected the release to be refused")
			}
		})
	}
}
