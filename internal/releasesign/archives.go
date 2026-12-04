package releasesign

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

const maxArchiveExpansion = 256 << 20

// GateArchives checks every release archive and emits the receipts approved offline.
func GateArchives(dir string) ([]GateReceipt, error) {
	var receipts []GateReceipt
	for _, target := range targets() {
		if target.OS == "" {
			continue
		}
		path := filepath.Join(dir, target.Filename)
		if err := target.measure(path, 0); err != nil {
			return nil, err
		}
		if err := target.validateArchive(path); err != nil {
			return nil, err
		}
		receipts = append(receipts, GateReceipt{target.Filename, target.SHA256, true})
	}
	return receipts, nil
}

func (t Target) validateArchive(path string) error {
	binaryName := "teploy"
	if t.OS == "windows" {
		binaryName = "teploy.exe"
	}
	seen := make(map[string]bool)
	var total int64
	member := func(name string, mode os.FileMode, size int64, data io.Reader) error {
		if (name != binaryName && name != "README.md" && name != "LICENSE" && name != "CHANGELOG.md") ||
			seen[name] || !mode.IsRegular() || mode&(os.ModeSetuid|os.ModeSetgid) != 0 {
			return fmt.Errorf("invalid archive member %q", name)
		}
		if size < 0 || size > maxArchiveExpansion-total {
			return fmt.Errorf("archive expansion exceeds %d bytes", maxArchiveExpansion)
		}
		total += size
		seen[name] = true
		if name == binaryName {
			if t.OS != "windows" && mode.Perm()&0111 == 0 {
				return fmt.Errorf("archive executable lacks execute permission")
			}
			if err := t.checkExecutable(data); err != nil {
				return err
			}
		}
		// Read through EOF to check compressed data integrity (including ZIP CRC).
		_, err := io.Copy(io.Discard, data)
		return err
	}
	var err error
	if t.OS == "windows" {
		err = visitZIP(path, member)
	} else {
		err = visitTar(path, member)
	}
	if err != nil {
		return fmt.Errorf("%s: %w", t.Filename, err)
	}
	if !seen[binaryName] {
		return fmt.Errorf("%s: missing %s", t.Filename, binaryName)
	}
	return nil
}

func visitZIP(path string, member func(string, os.FileMode, int64, io.Reader) error) error {
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return err
	}
	if info.Size() > maxArchiveExpansion+1<<20 {
		return fmt.Errorf("oversized ZIP archive")
	}
	archive, err := zip.NewReader(file, info.Size())
	if err != nil {
		return err
	}
	var offset int64
	for _, entry := range archive.File {
		// Some ZIP creators omit Unix type bits. If they supply a type,
		// it must identify a regular file, irrespective of creator ID.
		if kind := entry.ExternalAttrs >> 16 & 0170000; (kind != 0 && kind != 0100000) ||
			entry.ExternalAttrs&0x18 != 0 {
			return fmt.Errorf("invalid archive member %q", entry.Name)
		}
		if entry.UncompressedSize64 > maxArchiveExpansion || entry.CompressedSize64 > uint64(info.Size()) {
			return fmt.Errorf("oversized ZIP member %q", entry.Name)
		}
		if err := checkZIPExtra(entry.Extra); err != nil {
			return err
		}
		offset, err = checkZIPLocalHeader(file, entry, offset)
		if err != nil {
			return err
		}
		data, err := entry.Open()
		if err != nil {
			return err
		}
		err = member(entry.Name, entry.Mode(), int64(entry.UncompressedSize64), data)
		data.Close()
		if err != nil {
			return err
		}
	}
	var endRecord [22]byte
	recordOffset := info.Size() - int64(len(endRecord)+len(archive.Comment))
	if _, err := file.ReadAt(endRecord[:], recordOffset); err != nil ||
		string(endRecord[:4]) != "PK\x05\x06" ||
		binary.LittleEndian.Uint32(endRecord[4:]) != 0 ||
		int(binary.LittleEndian.Uint16(endRecord[8:])) != len(archive.File) ||
		int(binary.LittleEndian.Uint16(endRecord[10:])) != len(archive.File) ||
		int64(binary.LittleEndian.Uint32(endRecord[16:])) != offset ||
		offset+int64(binary.LittleEndian.Uint32(endRecord[12:])) != recordOffset {
		return fmt.Errorf("invalid ZIP central directory boundaries")
	}
	return nil
}

// Inspect local records as well as the central directory so streaming and
// indexed readers see the same members and names.
func checkZIPLocalHeader(file *os.File, entry *zip.File, offset int64) (int64, error) {
	var header [30]byte
	u16 := binary.LittleEndian.Uint16
	u32 := binary.LittleEndian.Uint32
	if _, err := file.ReadAt(header[:], offset); err != nil ||
		string(header[:4]) != "PK\x03\x04" || u16(header[6:]) != entry.Flags ||
		u16(header[8:]) != entry.Method {
		return 0, fmt.Errorf("unexpected ZIP local header for %q", entry.Name)
	}
	nameLen, extraLen := int(u16(header[26:])), int(u16(header[28:]))
	fields := make([]byte, nameLen+extraLen)
	if _, err := file.ReadAt(fields, offset+30); err != nil || string(fields[:nameLen]) != entry.Name {
		return 0, fmt.Errorf("ZIP local filename differs from central directory for %q", entry.Name)
	}
	if err := checkZIPExtra(fields[nameLen:]); err != nil {
		return 0, err
	}
	start := offset + 30 + int64(len(fields))
	actual, err := entry.DataOffset()
	if err != nil || actual != start {
		return 0, fmt.Errorf("ZIP local member offset differs from central directory for %q", entry.Name)
	}
	end := start + int64(entry.CompressedSize64)
	if entry.Flags&8 == 0 {
		if u32(header[14:]) != entry.CRC32 || uint64(u32(header[18:])) != entry.CompressedSize64 ||
			uint64(u32(header[22:])) != entry.UncompressedSize64 {
			return 0, fmt.Errorf("ZIP local member metadata differs from central directory for %q", entry.Name)
		}
		return end, nil
	}
	var descriptor [12]byte
	if _, err := file.ReadAt(descriptor[:4], end); err != nil {
		return 0, err
	}
	if string(descriptor[:4]) == "PK\x07\x08" {
		end += 4
	}
	if _, err := file.ReadAt(descriptor[:], end); err != nil ||
		u32(descriptor[:]) != entry.CRC32 || uint64(u32(descriptor[4:])) != entry.CompressedSize64 ||
		uint64(u32(descriptor[8:])) != entry.UncompressedSize64 {
		return 0, fmt.Errorf("invalid ZIP data descriptor for %q", entry.Name)
	}
	return end + int64(len(descriptor)), nil
}

func checkZIPExtra(extra []byte) error {
	for len(extra) > 0 {
		if len(extra) < 4 {
			return fmt.Errorf("truncated ZIP extra field")
		}
		kind := binary.LittleEndian.Uint16(extra)
		size := int(binary.LittleEndian.Uint16(extra[2:]))
		// Permit timestamp metadata only. Alternate path and Unix link
		// metadata can change how other ZIP readers interpret an entry.
		if (kind != 0x5455 && kind != 0x000a) || size > len(extra)-4 {
			return fmt.Errorf("unsupported ZIP extra field %#04x", kind)
		}
		extra = extra[4+size:]
	}
	return nil
}

func visitTar(path string, member func(string, os.FileMode, int64, io.Reader) error) error {
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()
	gzipReader, err := gzip.NewReader(file)
	if err != nil {
		return err
	}
	defer gzipReader.Close()
	const limit = maxArchiveExpansion + 1<<20
	bounded := &io.LimitedReader{R: gzipReader, N: limit + 1}
	archive := tar.NewReader(bounded)
	var padding int64
	for {
		before := bounded.N
		entry, err := archive.Next()
		if err == io.EOF {
			if before-bounded.N != padding+1024 {
				return fmt.Errorf("invalid tar terminator")
			}
			break
		}
		if err != nil {
			return err
		}
		// archive/tar consumes PAX and GNU metadata internally. Count raw
		// bytes to require exactly one header and exclude hidden records.
		if before-bounded.N != padding+512 ||
			(entry.Typeflag != tar.TypeReg && entry.Typeflag != tar.TypeRegA) ||
			entry.Linkname != "" {
			return fmt.Errorf("unsupported tar member %q", entry.Name)
		}
		if err := member(entry.Name, entry.FileInfo().Mode(), entry.Size, archive); err != nil {
			return err
		}
		padding = (512 - entry.Size%512) % 512
	}
	// Tar writers may pad the final block with zeros. Drain to verify gzip
	// integrity and reject a second archive or hidden data after the end.
	var block [4096]byte
	var zero [4096]byte
	for {
		n, err := bounded.Read(block[:])
		if !bytes.Equal(block[:n], zero[:n]) || bounded.N == 0 {
			return fmt.Errorf("invalid or oversized tar trailer")
		}
		if err != nil {
			if err == io.EOF {
				return nil
			}
			return err
		}
	}
}

func (t Target) checkExecutable(data io.Reader) error {
	var prefix [64]byte
	var want, got []byte
	switch t.OS {
	case "windows":
		if _, err := io.ReadFull(data, prefix[:]); err != nil || string(prefix[:2]) != "MZ" {
			return fmt.Errorf("invalid PE executable")
		}
		offset := binary.LittleEndian.Uint32(prefix[60:])
		if offset < 64 || offset > maxArchiveExpansion {
			return fmt.Errorf("invalid PE header offset")
		}
		if _, err := io.CopyN(io.Discard, data, int64(offset)-64); err != nil {
			return err
		}
		machine := map[string]uint16{"amd64": 0x8664, "arm64": 0xaa64}[t.Arch]
		want = binary.LittleEndian.AppendUint16([]byte("PE\x00\x00"), machine)
		got = prefix[:len(want)]
		if _, err := io.ReadFull(data, got); err != nil {
			return err
		}
	case "linux":
		if _, err := io.ReadFull(data, prefix[:20]); err != nil {
			return err
		}
		want = binary.LittleEndian.AppendUint16([]byte("\x7fELF\x02\x01"), map[string]uint16{"amd64": 62, "arm64": 183}[t.Arch])
		got = append(prefix[:6], prefix[18:20]...)
	case "darwin":
		want = binary.LittleEndian.AppendUint32([]byte("\xcf\xfa\xed\xfe"), map[string]uint32{"amd64": 0x01000007, "arm64": 0x0100000c}[t.Arch])
		got = prefix[:len(want)]
		if _, err := io.ReadFull(data, got); err != nil {
			return err
		}
	}
	if !bytes.Equal(got, want) {
		return fmt.Errorf("executable platform mismatch")
	}
	return nil
}
