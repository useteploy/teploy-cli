package cli

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"github.com/useteploy/teploy/internal/releasesign"
)

const (
	githubRepo   = "useteploy/teploy"
	releaseAPI   = "https://api.github.com/repos/" + githubRepo + "/releases/latest"
	downloadBase = "https://github.com/" + githubRepo + "/releases/download"
)

type githubRelease struct {
	TagName string `json:"tag_name"`
	Name    string `json:"name"`
}

func newUpdateCmd(currentVersion string) *cobra.Command {
	var force bool

	cmd := &cobra.Command{
		Use:   "update",
		Short: "Update teploy to the latest version",
		RunE: func(cmd *cobra.Command, args []string) error {
			// Derive from the command's context (audit T49's cancellation
			// half): a background context ignored Ctrl-C for the whole
			// check/download/verify sequence.
			return runUpdate(cmd.Context(), currentVersion, force)
		},
	}

	cmd.Flags().BoolVar(&force, "force", false, "force update even if already on latest")

	return cmd
}

func runUpdate(ctx context.Context, currentVersion string, force bool) error {
	fmt.Printf("Current version: %s\n", currentVersion)

	// Fetch latest release info.
	fmt.Println("Checking for updates...")
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()

	latest, err := fetchLatestRelease(ctx)
	if err != nil {
		return fmt.Errorf("checking for updates: %w", err)
	}

	latestVersion := strings.TrimPrefix(latest.TagName, "v")
	fmt.Printf("Latest version: %s\n", latestVersion)

	if !force && latestVersion == currentVersion {
		fmt.Println("Already up to date")
		return nil
	}
	// Signed manifests stay valid after their promotion window, so an
	// older signed release replayed as "latest" must not downgrade.
	if !force && releaseCompare(latestVersion, currentVersion) < 0 {
		return fmt.Errorf("latest release %s is older than the installed %s — refusing to downgrade (use --force to override)", latestVersion, currentVersion)
	}

	goos := runtime.GOOS
	goarch := runtime.GOARCH

	// goreleaser publishes archives named teploy_{os}_{arch}.tar.gz (zip on
	// Windows) plus a checksums.txt — not bare per-platform binaries.
	ext := "tar.gz"
	binName := "teploy"
	if goos == "windows" {
		ext = "zip"
		binName = "teploy.exe"
	}
	assetName := fmt.Sprintf("teploy_%s_%s.%s", goos, goarch, ext)

	archiveURL := fmt.Sprintf("%s/%s/%s", downloadBase, latest.TagName, assetName)
	checksumURL := fmt.Sprintf("%s/%s/checksums.txt", downloadBase, latest.TagName)

	// Download the checksum manifest and the archive.
	fmt.Printf("Downloading %s...\n", assetName)
	archive, err := downloadToBytes(ctx, archiveURL)
	if err != nil {
		return fmt.Errorf("downloading update: %w", err)
	}
	checksums, err := downloadToBytes(ctx, checksumURL)
	if err != nil {
		return fmt.Errorf("downloading checksums: %w", err)
	}

	// Verify the archive against the published checksum before trusting it.
	want, err := checksumFor(checksums, assetName)
	if err != nil {
		return err
	}
	got := fmt.Sprintf("%x", sha256.Sum256(archive))
	if !strings.EqualFold(got, want) {
		return fmt.Errorf("checksum mismatch for %s — refusing to install (want %s, got %s)", assetName, want, got)
	}
	fmt.Println("  Checksum verified")

	signed, err := verifyReleaseSignatures(ctx, latest.TagName, assetName, archive, checksums, time.Now())
	if err != nil {
		return fmt.Errorf("release signature verification failed — refusing to install: %w", err)
	}
	if signed {
		fmt.Println("  Release signatures verified (Ed25519 + ML-DSA-65)")
	} else {
		fmt.Println("  Warning: legacy release without dual signatures; verified by checksum only")
	}

	// Extract the teploy binary from the archive.
	binData, err := extractBinary(archive, ext, binName)
	if err != nil {
		return fmt.Errorf("extracting binary: %w", err)
	}

	// Write to a temp file, make executable, and sanity-check it runs.
	tmpFile, err := os.CreateTemp("", "teploy-update-*")
	if err != nil {
		return fmt.Errorf("creating temp file: %w", err)
	}
	tmpPath := tmpFile.Name()
	defer os.Remove(tmpPath)
	if _, err := tmpFile.Write(binData); err != nil {
		tmpFile.Close()
		return fmt.Errorf("writing update: %w", err)
	}
	tmpFile.Close()

	if err := os.Chmod(tmpPath, 0755); err != nil {
		return fmt.Errorf("setting permissions: %w", err)
	}

	// Sanity-check the downloaded binary runs — bounded, so a hanging
	// artifact cannot stall the updater indefinitely (it ran with no
	// context at all before, TCL-58). The reported version must MATCH the
	// release we downloaded: a wrong-version artifact used to pass any
	// successful exit. `teploy version` prints "teploy <version>".
	checkCtx, checkCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer checkCancel()
	out, err := exec.CommandContext(checkCtx, tmpPath, "version").Output()
	if err != nil {
		return fmt.Errorf("downloaded binary is invalid: %w", err)
	}
	reported := strings.TrimSpace(string(out))
	if reported != "teploy "+latestVersion {
		return fmt.Errorf("downloaded binary reports %q, expected %q — refusing to install", reported, "teploy "+latestVersion)
	}
	fmt.Printf("  Verified: %s\n", reported)

	currentBinary, err := os.Executable()
	if err != nil {
		return fmt.Errorf("finding current binary: %w", err)
	}

	fmt.Printf("Replacing %s...\n", currentBinary)
	if err := replaceBinary(tmpPath, currentBinary); err != nil {
		return fmt.Errorf("replacing binary: %w", err)
	}

	fmt.Printf("Updated to %s\n", latestVersion)
	return nil
}

func fetchLatestRelease(ctx context.Context) (*githubRelease, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, releaseAPI, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "teploy-updater")

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode == 404 {
		return nil, fmt.Errorf("no releases found — update manually from GitHub")
	}
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("GitHub API returned status %d", resp.StatusCode)
	}

	var release githubRelease
	if err := json.NewDecoder(resp.Body).Decode(&release); err != nil {
		return nil, fmt.Errorf("parsing release info: %w", err)
	}
	return &release, nil
}

// maxUpdateBytes bounds every update download (archive + checksums). The
// read was previously unbounded, so a hostile or broken CDN response could
// exhaust memory before any checksum ran (audit F62).
const maxUpdateBytes = 256 << 20 // 256 MB

// downloadToBytes fetches url into memory (bounded), following the redirect
// GitHub issues to its asset CDN.
func downloadToBytes(ctx context.Context, url string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "teploy-updater")

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound {
		return nil, fmt.Errorf("GET %s: %w", url, errAssetNotFound)
	}
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("GET %s returned status %d", url, resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxUpdateBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxUpdateBytes {
		return nil, fmt.Errorf("download from %s exceeds the %d MB update size limit", url, maxUpdateBytes>>20)
	}
	return data, nil
}

// errAssetNotFound marks a release asset that does not exist (HTTP 404).
var errAssetNotFound = errors.New("release asset not found")

// requireDualSignature is the staged PQ rollout switch. Release N (v0.1.60)
// verifies a dual-signed release whenever it carries manifest.json and
// then requires BOTH the Ed25519 and the ML-DSA-65 signature, but still
// installs a legacy release that has no manifest at all (checksum only),
// so it can be rolled back to and older clients can update through it.
// Release N+1 sets this to true: from then on a release without a valid
// dual-signed manifest is refused.
const requireDualSignature = false

// verifyReleaseSignatures checks the release's dual-signed manifest
// against the embedded stable root and binds the downloaded archive and
// checksums.txt to it. It reports whether the release was dual-signed.
// Once a manifest exists, a missing or invalid signature is fatal: there
// is no single-signature acceptance path.
func verifyReleaseSignatures(ctx context.Context, tag, assetName string, archive, checksums []byte, now time.Time) (bool, error) {
	base := fmt.Sprintf("%s/%s/", downloadBase, tag)
	manifest, err := downloadToBytes(ctx, base+"manifest.json")
	if errors.Is(err, errAssetNotFound) {
		if requireDualSignature {
			return false, errors.New("release has no dual-signed manifest")
		}
		return false, nil
	}
	if err != nil {
		return false, err
	}
	edSig, err := downloadToBytes(ctx, base+"manifest.ed25519.sig")
	if err != nil {
		return false, fmt.Errorf("dual-signed release is missing its Ed25519 signature: %w", err)
	}
	pqSig, err := downloadToBytes(ctx, base+"manifest.mldsa65.sig")
	if err != nil {
		return false, fmt.Errorf("dual-signed release is missing its ML-DSA-65 signature: %w", err)
	}
	return true, verifySignedRelease(manifest, edSig, pqSig, tag, assetName, archive, checksums, now)
}

func verifySignedRelease(manifest, edSig, pqSig []byte, tag, assetName string, archive, checksums []byte, now time.Time) error {
	root, err := releasesign.StableRoot()
	if err != nil {
		return err
	}
	m, err := root.VerifyInstalledUpdate(manifest, edSig, pqSig, tag, now)
	if err != nil {
		return err
	}
	if err := m.VerifyChecksumsData(checksums); err != nil {
		return err
	}
	return m.VerifyArchiveData(assetName, archive)
}

// checksumFor returns the hex sha256 recorded for asset in a goreleaser
// checksums.txt ("<sha256>  <filename>" per line).
func checksumFor(checksums []byte, asset string) (string, error) {
	for _, line := range strings.Split(string(checksums), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 2 && path.Base(fields[1]) == asset {
			return fields[0], nil
		}
	}
	return "", fmt.Errorf("no checksum entry for %s — refusing to install unverified binary", asset)
}

// Extraction policy bounds (audit T48): the compressed download is capped
// by maxUpdateBytes, but decompressed members were previously read with a
// bare io.ReadAll — a small, highly compressible archive member could
// expand until memory exhaustion before any checksum ran.
const (
	maxUpdateBinarySize = 128 << 20 // 128 MB decompressed binary
	maxUpdateEntries    = 4096      // whole-archive entry count
)

// extractBinary pulls binName out of a tar.gz or zip archive held in
// memory, under a bounded, single-binary policy (audit T48, narrowing the
// A47 deferral): the member's DECLARED size is checked before any byte is
// read, the read itself is bounded, non-regular entries are refused, a
// duplicate matching name is refused (exactly one binary or the archive is
// not what we published), and the total entry count is capped so a
// millions-of-empty-entries archive cannot stall the walk.
func extractBinary(archive []byte, ext, binName string) ([]byte, error) {
	if ext == "zip" {
		zr, err := zip.NewReader(bytes.NewReader(archive), int64(len(archive)))
		if err != nil {
			return nil, err
		}
		if len(zr.File) > maxUpdateEntries {
			return nil, fmt.Errorf("archive has %d entries (limit %d)", len(zr.File), maxUpdateEntries)
		}
		var found bool
		var binary []byte
		for _, f := range zr.File {
			if path.Base(f.Name) != binName {
				continue
			}
			if found {
				return nil, fmt.Errorf("archive contains %s more than once — refusing to pick arbitrarily", binName)
			}
			if f.FileInfo().IsDir() {
				return nil, fmt.Errorf("%s in the archive is a directory", binName)
			}
			size := f.UncompressedSize64
			if size == 0 || size > maxUpdateBinarySize {
				return nil, fmt.Errorf("%s declares %d decompressed bytes (limit %d)", binName, size, maxUpdateBinarySize)
			}
			rc, err := f.Open()
			if err != nil {
				return nil, err
			}
			binary, err = io.ReadAll(io.LimitReader(rc, maxUpdateBinarySize+1))
			rc.Close()
			if err != nil {
				return nil, err
			}
			if int64(len(binary)) > maxUpdateBinarySize {
				return nil, fmt.Errorf("%s expands beyond the %d MB extraction limit", binName, maxUpdateBinarySize>>20)
			}
			found = true
		}
		if !found {
			return nil, fmt.Errorf("%s not found in archive", binName)
		}
		return binary, nil
	}

	gz, err := gzip.NewReader(bytes.NewReader(archive))
	if err != nil {
		return nil, err
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	var found bool
	var binary []byte
	entries := 0
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		entries++
		if entries > maxUpdateEntries {
			return nil, fmt.Errorf("archive exceeds %d entries", maxUpdateEntries)
		}
		if path.Base(hdr.Name) != binName {
			continue
		}
		if found {
			return nil, fmt.Errorf("archive contains %s more than once — refusing to pick arbitrarily", binName)
		}
		if hdr.Typeflag != tar.TypeReg {
			return nil, fmt.Errorf("%s in the archive is not a regular file", binName)
		}
		if hdr.Size <= 0 || hdr.Size > maxUpdateBinarySize {
			return nil, fmt.Errorf("%s declares %d decompressed bytes (limit %d)", binName, hdr.Size, maxUpdateBinarySize)
		}
		binary, err = io.ReadAll(io.LimitReader(tr, maxUpdateBinarySize+1))
		if err != nil {
			return nil, err
		}
		if int64(len(binary)) > maxUpdateBinarySize {
			return nil, fmt.Errorf("%s expands beyond the %d MB extraction limit", binName, maxUpdateBinarySize>>20)
		}
		found = true
	}
	if !found {
		return nil, fmt.Errorf("%s not found in archive", binName)
	}
	return binary, nil
}

// replaceBinary installs the verified update atomically: a sibling
// temporary file is written, synced, chmod'd, and renamed over dst.
//
// The old os.WriteFile(dst, …) opened the RUNNING executable for a
// truncating write — on Linux that fails outright with ETXTBSY, and where
// permitted an interrupted write left a truncated/corrupt binary at dst
// (audit F61). The rename swap never leaves a partial file: readers of the
// old inode keep their mapping, new executions get the complete new binary.
func replaceBinary(src, dst string) error {
	// Resolve a symlinked install to the real file so the rename targets
	// the binary itself, not the link.
	if resolved, err := filepath.EvalSymlinks(dst); err == nil {
		dst = resolved
	}
	data, err := os.ReadFile(src)
	if err != nil {
		return err
	}

	tmp, err := os.CreateTemp(filepath.Dir(dst), ".teploy-update-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	defer os.Remove(tmpPath)
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o755); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, dst); err != nil {
		if os.IsPermission(err) {
			// Do NOT point at src (the download temp file): the deferred
			// os.Remove in the caller deletes it on return, so the old
			// `sudo cp <src> <dst>` hint named a file that no longer
			// existed by the time the operator read it (TCL-58). Suggest a
			// privileged re-run instead — that path re-downloads and
			// re-verifies rather than copying an unverified file over a
			// running binary.
			return fmt.Errorf("permission denied replacing %s — re-run with sudo (or: sudo env HOME=%s teploy update) so the verified binary can be installed", dst, os.Getenv("HOME"))
		}
		return err
	}
	return nil
}
