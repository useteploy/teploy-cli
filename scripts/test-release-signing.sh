#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
art="$tmp/artifacts"
mkdir -p "$art" "$tmp/tap" "$tmp/bucket" "$tmp/rejected-tap" "$tmp/rejected-bucket"
go build -o "$tmp/teploy-release" ./cmd/teploy-release
go build -o "$tmp/teploy-verify" ./cmd/teploy-verify
release="$tmp/teploy-release"
verify="$tmp/teploy-verify"
tag=staging-v1.2.3-rc.1
revision=0123456789abcdef0123456789abcdef01234567
printf 'package main\nfunc main() {}\n' > "$tmp/main.go"
for os in darwin linux windows; do
    for arch in amd64 arm64; do
        if [[ "$os" == windows ]]; then
            CGO_ENABLED=0 GOOS="$os" GOARCH="$arch" go build -o "$tmp/teploy.exe" "$tmp/main.go"
            python3 -m zipfile -c "$art/teploy_${os}_${arch}.zip" "$tmp/teploy.exe"
        else
            CGO_ENABLED=0 GOOS="$os" GOARCH="$arch" go build -o "$tmp/teploy" "$tmp/main.go"
            tar -czf "$art/teploy_${os}_${arch}.tar.gz" -C "$tmp" teploy
        fi
    done
done
(cd "$art" && shasum -a 256 teploy_* > checksums.txt)
python3 scripts/gate-release-archives.py "$art" > "$tmp/gate.json"
"$release" keygen-ed "$tmp/ed.pkcs8" "$tmp/ed.der"
"$release" keygen-pq "$tmp/pq.seed" "$tmp/pq.der"
"$release" root 1 "$tmp/ed.der" "$tmp/pq.der" "$tmp/root.json"
"$release" assemble "$tmp/root.json" "$tag" "$revision" 1 "$art" "$tmp/ed.pkcs8"
python3 - "$revision" "$art/manifest.json" "$tmp/gate.json" > "$tmp/approval.json" <<'PY'
import hashlib
import json
import pathlib
import sys

revision, manifest, gate = sys.argv[1:]
print(json.dumps({
    "source_revision": revision,
    "manifest_sha256": hashlib.sha256(pathlib.Path(manifest).read_bytes()).hexdigest(),
    "gate_sha256": hashlib.sha256(pathlib.Path(gate).read_bytes()).hexdigest(),
}, separators=(",", ":")), end="")
PY
"$release" cosign "$tmp/root.json" "$tag" "$revision" "$art" "$tmp/approval.json" "$tmp/gate.json" "$tmp/pq.seed"

ed="$art/manifest.ed25519.sig"
pq="$art/manifest.mldsa65.sig"
manifest="$art/manifest.json"
archive="$art/teploy_linux_amd64.tar.gz"
scope=(--product teploy-cli --channel staging --tag "$tag")
metadata=(--root "$tmp/root.json" --manifest "$manifest" --ed25519-sig "$ed" --mldsa65-sig "$pq")
"$verify" "${scope[@]}" "${metadata[@]}" --archive "$archive" --checksums "$art/checksums.txt"
render() {
    python3 scripts/render-distribution.py --verifier "$verify" --root "$tmp/root.json" \
        --tag "$tag" --artifacts "$art" --tap "$1" --bucket "$2"
}
render "$tmp/tap" "$tmp/bucket"
ruby -c "$tmp/tap/teploy.rb"
python3 - "$art/checksums.txt" "$tmp/tap/teploy.rb" "$tmp/bucket/teploy.json" "$tag" <<'PY'
import json
import pathlib
import re
import sys

checksums, formula, scoop, tag = sys.argv[1:]
hashes = {name: digest for digest, name in (line.split() for line in pathlib.Path(checksums).read_text().splitlines())}
base = f"https://github.com/useteploy/teploy-cli/releases/download/{tag}/"
links = re.findall(r'url "([^"]+)"\s+sha256 "([0-9a-f]+)"', pathlib.Path(formula).read_text())
manifest = json.loads(pathlib.Path(scoop).read_text())
assert manifest["version"] == tag.removeprefix("staging-v")
assert manifest["architecture"]["64bit"]["url"] == base + "teploy_windows_amd64.zip"
assert manifest["architecture"]["arm64"]["url"] == base + "teploy_windows_arm64.zip"
assert all(item["bin"] == ["teploy.exe"] for item in manifest["architecture"].values())
links.extend((item["url"], item["hash"]) for item in manifest["architecture"].values())
assert len(links) == 6 and dict(links) == {base + name: digest for name, digest in hashes.items()}
PY

blocked() {
    local label=$1
    shift
    if "$@" > "$tmp/rejection.log" 2>&1; then
        echo "unexpected promotion success: $label" >&2
        exit 1
    fi
    test ! -e "$tmp/rejected-tap/teploy.rb"
    test ! -e "$tmp/rejected-bucket/teploy.json"
    echo "BLOCKED $label"
}
for signature in "$ed" "$pq"; do
    mv "$signature" "$tmp/saved.sig"
    blocked "missing ${signature##*/}" render "$tmp/rejected-tap" "$tmp/rejected-bucket"
    printf invalid > "$signature"
    blocked "invalid ${signature##*/}" render "$tmp/rejected-tap" "$tmp/rejected-bucket"
    mv "$tmp/saved.sig" "$signature"
done
"$release" keygen-ed "$tmp/other.pkcs8" "$tmp/other.der"
"$release" root 1 "$tmp/other.der" "$tmp/pq.der" "$tmp/other-root.json"
blocked 'substituted root' "$verify" "${scope[@]}" "${metadata[@]}" --root "$tmp/other-root.json" --archive "$archive"
for field in product channel tag; do
    blocked "wrong $field" "$verify" "${scope[@]}" "${metadata[@]}" "--$field" wrong --archive "$archive"
done
mv "$archive" "$tmp/saved.archive"
blocked 'missing platform archive' render "$tmp/rejected-tap" "$tmp/rejected-bucket"
cp "$tmp/saved.archive" "$archive"
printf tamper >> "$archive"
blocked 'modified archive' render "$tmp/rejected-tap" "$tmp/rejected-bucket"
mv "$tmp/saved.archive" "$archive"
cp "$art/checksums.txt" "$tmp/saved.checksums"
head -n 1 "$tmp/saved.checksums" >> "$art/checksums.txt"
blocked 'duplicate platform checksum' render "$tmp/rejected-tap" "$tmp/rejected-bucket"
printf tamper > "$art/checksums.txt"
blocked 'modified checksums.txt' render "$tmp/rejected-tap" "$tmp/rejected-bucket"
mv "$tmp/saved.checksums" "$art/checksums.txt"

context=teploy-cli-manifest-v1
openssl pkeyutl -verify -pubin -keyform DER -inkey "$tmp/ed.der" -rawin -in "$manifest" -sigfile "$ed"
openssl pkeyutl -verify -pubin -keyform DER -inkey "$tmp/pq.der" -rawin -in "$manifest" -sigfile "$pq" -pkeyopt "context-string:$context"
# Construct a seed-only PKCS#8 fixture for OpenSSL using the FIPS 204 OID.
python3 - "$tmp/pq.seed" "$tmp/pq.pkcs8" <<'PY'
import pathlib
import sys

seed, output = map(pathlib.Path, sys.argv[1:])
output.write_bytes(bytes.fromhex("3034020100300b060960864801650304031204228020") + seed.read_bytes())
PY
openssl pkeyutl -sign -keyform DER -inkey "$tmp/ed.pkcs8" -rawin -in "$manifest" -out "$tmp/openssl.ed"
openssl pkeyutl -sign -keyform DER -inkey "$tmp/pq.pkcs8" -rawin -in "$manifest" -out "$tmp/openssl.pq" -pkeyopt "context-string:$context"
"$verify" "${scope[@]}" "${metadata[@]}" --ed25519-sig "$tmp/openssl.ed" --mldsa65-sig "$tmp/openssl.pq" --archive "$archive"
echo 'PASS OpenSSL ↔ CIRCL interoperability and staging distribution'
