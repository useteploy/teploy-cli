#!/usr/bin/env python3
"""Check release archive structure and executable platform without running downloaded code."""
import hashlib
import json
import pathlib
import stat
import struct
import sys
import tarfile
import zipfile


def gate(path, platform, arch):
    with path.open("rb") as source:
        digest = hashlib.sha256()
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
        source.seek(0)
        if platform == "windows":
            with zipfile.ZipFile(source) as archive:
                entries = [info for info in archive.infolist() if info.filename == "teploy.exe"]
                if len(entries) != 1 or stat.S_ISLNK(entries[0].external_attr >> 16):
                    raise ValueError(f"{path}: expected one regular teploy.exe")
                if archive.testzip() is not None:
                    raise ValueError(f"{path}: corrupt ZIP member")
                with archive.open(entries[0]) as binary:
                    dos = binary.read(64)
                    if not dos.startswith(b"MZ"):
                        raise ValueError(f"{path}: invalid PE executable")
                    binary.seek(struct.unpack_from("<I", dos, 60)[0])
                    expected = b"PE\0\0" + struct.pack("<H", {"amd64": 0x8664, "arm64": 0xAA64}[arch])
                    header = binary.read(len(expected))
        else:
            with tarfile.open(fileobj=source, mode="r:gz") as archive:
                entries = [entry for entry in archive.getmembers() if entry.name == "teploy"]
                if len(entries) != 1 or not entries[0].isfile() or not entries[0].mode & 0o111:
                    raise ValueError(f"{path}: expected one executable teploy file")
                with archive.extractfile(entries[0]) as binary:
                    if platform == "linux":
                        prefix = binary.read(20)
                        expected = b"\x7fELF\x02\x01" + struct.pack("<H", {"amd64": 62, "arm64": 183}[arch])
                        header = prefix[:6] + prefix[18:20]
                    else:
                        header = binary.read(8)
                        expected = struct.pack("<II", 0xFEEDFACF, {"amd64": 0x01000007, "arm64": 0x0100000C}[arch])
        if header != expected:
            raise ValueError(f"{path}: executable platform mismatch")
    return {"filename": path.name, "archive_sha256": digest.hexdigest(), "passed": True}


def main():
    artifacts = pathlib.Path(sys.argv[1])
    receipts = [
        gate(artifacts / f"teploy_{platform}_{arch}.{extension}", platform, arch)
        for platform, extension in (("darwin", "tar.gz"), ("linux", "tar.gz"), ("windows", "zip"))
        for arch in ("amd64", "arm64")
    ]
    print(json.dumps(receipts, separators=(",", ":")), end="")


if __name__ == "__main__":
    main()
