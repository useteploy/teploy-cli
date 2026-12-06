package releasesign

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

func ReadMetadata(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxMetadataSize+1))
	if len(b) > maxMetadataSize {
		return nil, fmt.Errorf("metadata too large: %s", path)
	}
	return b, err
}

func (t *Target) measure(path string, limit int64) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("expected regular file: %s", path)
	}
	hash := sha256.New()
	var reader io.Reader = f
	if limit > 0 {
		reader = io.LimitReader(f, limit)
	}
	size, err := io.Copy(hash, reader)
	t.Size, t.SHA256 = size, hex.EncodeToString(hash.Sum(nil))
	return err
}

func (t Target) verify(path string) error {
	var actual Target
	if err := actual.measure(path, t.Size+1); err != nil {
		return err
	}
	if actual.Size != t.Size || actual.SHA256 != t.SHA256 {
		return fmt.Errorf("size or SHA-256 mismatch for %s", t.Filename)
	}
	return nil
}

func (m Manifest) VerifyArchive(path string) error {
	for _, t := range m.Targets {
		if t.OS != "" && t.Filename == filepath.Base(path) {
			return t.verify(path)
		}
	}
	return errors.New("archive filename is absent from manifest")
}

// VerifyArchiveData checks in-memory archive bytes against the signed target.
func (m Manifest) VerifyArchiveData(filename string, data []byte) error {
	for _, t := range m.Targets {
		if t.OS != "" && t.Filename == filename {
			if int64(len(data)) != t.Size || Digest(data) != t.SHA256 {
				return fmt.Errorf("size or SHA-256 mismatch for %s", t.Filename)
			}
			return nil
		}
	}
	return errors.New("archive filename is absent from manifest")
}

// VerifyChecksums checks the signed checksum bytes against the signed matrix.
func (m Manifest) VerifyChecksums(path string) error {
	raw, err := ReadMetadata(path)
	if err != nil {
		return err
	}
	return m.VerifyChecksumsData(raw)
}

// VerifyChecksumsData is VerifyChecksums for in-memory checksums.txt bytes.
func (m Manifest) VerifyChecksumsData(raw []byte) error {
	if len(raw) > maxMetadataSize {
		return errors.New("checksums.txt exceeds size limit")
	}
	expected := make(map[string]string)
	for _, t := range m.Targets {
		if t.OS == "" {
			if int64(len(raw)) != t.Size || Digest(raw) != t.SHA256 {
				return errors.New("signed checksums.txt size or SHA-256 mismatch")
			}
		} else {
			expected[t.Filename] = t.SHA256
		}
	}
	seen := make(map[string]bool)
	lines := bufio.NewScanner(strings.NewReader(string(raw)))
	for lines.Scan() {
		fields := strings.Fields(lines.Text())
		if len(fields) == 2 && seen[fields[1]] {
			return fmt.Errorf("duplicate checksum entry for %s", fields[1])
		}
		if len(fields) != 2 || expected[fields[1]] == "" || expected[fields[1]] != fields[0] {
			return errors.New("checksums.txt differs from signed archive matrix")
		}
		seen[fields[1]] = true
		delete(expected, fields[1])
	}
	if len(expected) != 0 {
		return errors.New("checksums.txt is missing archives")
	}
	return lines.Err()
}

// VerifyDistribution checks the entire on-disk matrix before emitting hashes.
func (m Manifest) VerifyDistribution(dir, checksums string) (string, error) {
	if err := m.VerifyChecksums(checksums); err != nil {
		return "", err
	}
	var result strings.Builder
	for _, t := range m.Targets {
		if t.OS == "" {
			continue
		}
		if err := t.verify(filepath.Join(dir, t.Filename)); err != nil {
			return "", err
		}
		fmt.Fprintf(&result, "%s  %s\n", t.SHA256, t.Filename)
	}
	return result.String(), nil
}
