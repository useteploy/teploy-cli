#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
go test ./internal/releasesign/... ./cmd/teploy-verify/... ./cmd/teploy-release/...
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
            COPYFILE_DISABLE=1 tar --format ustar -czf "$art/teploy_${os}_${arch}.tar.gz" -C "$tmp" teploy
        fi
    done
done
write_checksums() {
    python3 - "$1" <<'PYTHON'
import hashlib
import pathlib
import sys

directory = pathlib.Path(sys.argv[1])
with (directory / "checksums.txt").open("w") as output:
    for path in sorted(directory.glob("teploy_*")):
        print(f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.name}", file=output)
PYTHON
}
write_checksums "$art"
python3 scripts/gate-release-archives.py "$art" "$release" > "$tmp/gate.json"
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
printf tamper > "$art/checksums.txt"
blocked 'modified checksums.txt' render "$tmp/rejected-tap" "$tmp/rejected-bucket"
cp "$tmp/saved.checksums" "$art/checksums.txt"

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
# Update the signed checksum target and sign the modified manifest with both
# fixture keys. The verifier must get past digest and signature checks.
head -n 1 "$art/checksums.txt" >> "$art/checksums.txt"
python3 - "$manifest" "$art/checksums.txt" "$tmp/duplicate.json" <<'PYTHON'
import hashlib
import json
import pathlib
import sys

original, checksums, output = map(pathlib.Path, sys.argv[1:])
manifest = json.loads(original.read_bytes())
raw = checksums.read_bytes()
target = next(t for t in manifest["targets"] if t["filename"] == "checksums.txt")
target.update(size=len(raw), sha256=hashlib.sha256(raw).hexdigest())
output.write_text(json.dumps(manifest, separators=(",", ":")))
PYTHON
openssl pkeyutl -sign -keyform DER -inkey "$tmp/ed.pkcs8" -rawin -in "$tmp/duplicate.json" -out "$tmp/duplicate.ed"
openssl pkeyutl -sign -keyform DER -inkey "$tmp/pq.pkcs8" -rawin -in "$tmp/duplicate.json" -out "$tmp/duplicate.pq" -pkeyopt "context-string:$context"
blocked 'dual-signed duplicate platform checksum' "$verify" "${scope[@]}" --root "$tmp/root.json" \
    --manifest "$tmp/duplicate.json" --ed25519-sig "$tmp/duplicate.ed" --mldsa65-sig "$tmp/duplicate.pq" \
    --checksums "$art/checksums.txt" --emit-checksums "$art"
grep -F 'duplicate checksum entry' "$tmp/rejection.log"
mv "$tmp/saved.checksums" "$art/checksums.txt"

# Make the archive, publisher signature, checksums, and receipt agree. The
# offline co-signer must still inspect the archive for itself.
for kind in symlink traversal unexpected; do
    bad="$tmp/bad-$kind"
    mkdir "$bad"
    cp "$art"/teploy_* "$bad/"
    if [[ "$kind" == unexpected ]]; then
        name=teploy_windows_amd64.zip
    else
        name=teploy_linux_amd64.tar.gz
    fi
    python3 - "$kind" "$bad/$name" "$tmp/gate.json" "$bad/gate.json" <<'PYTHON'
import hashlib
import io
import json
import pathlib
import sys
import tarfile
import zipfile

kind = sys.argv[1]
path, original, forged = map(pathlib.Path, sys.argv[2:])
if kind == "unexpected":
    with zipfile.ZipFile(path, "a") as archive:
        archive.writestr("unexpected.txt", b"unexpected")
else:
    with tarfile.open(path, "r:gz") as archive:
        executable = archive.extractfile("teploy").read()
    with tarfile.open(path, "w:gz", format=tarfile.USTAR_FORMAT) as archive:
        entry = tarfile.TarInfo("teploy")
        entry.size, entry.mode = len(executable), 0o755
        archive.addfile(entry, io.BytesIO(executable))
        if kind == "symlink":
            entry = tarfile.TarInfo("README.md")
            entry.type, entry.linkname = tarfile.SYMTYPE, "../target"
        else:
            entry = tarfile.TarInfo("../evil")
        archive.addfile(entry)
receipts = json.loads(original.read_bytes())
next(r for r in receipts if r["filename"] == path.name)["archive_sha256"] = hashlib.sha256(path.read_bytes()).hexdigest()
forged.write_text(json.dumps(receipts, separators=(",", ":")))
PYTHON
    blocked "archive gate rejects $kind extra member" python3 scripts/gate-release-archives.py "$bad" "$release"
    grep -E 'invalid archive member|unsupported tar member' "$tmp/rejection.log"
    write_checksums "$bad"
    "$release" assemble "$tmp/root.json" "$tag" "$revision" 1 "$bad" "$tmp/ed.pkcs8"
    python3 - "$bad" "$revision" <<'PYTHON'
import hashlib
import json
import pathlib
import sys

directory = pathlib.Path(sys.argv[1])
approval = {"source_revision": sys.argv[2]}
for item in ("manifest", "gate"):
    approval[item + "_sha256"] = hashlib.sha256((directory / (item + ".json")).read_bytes()).hexdigest()
(directory / "approval.json").write_text(json.dumps(approval, separators=(",", ":")))
PYTHON
    blocked "offline co-signer rejects $kind extra member" "$release" cosign "$tmp/root.json" "$tag" \
        "$revision" "$bad" "$bad/approval.json" "$bad/gate.json" "$tmp/pq.seed"
    grep -E 'invalid archive member|unsupported tar member' "$tmp/rejection.log"
    test ! -e "$bad/manifest.mldsa65.sig"
done

# Exercise verify-staging-release.sh against a stubbed gh CLI: downloadCount
# increments between views must pass, while asset digest/ID changes must fail.
cp "$tmp/gate.json" "$art/gate.json"
stub_bin="$tmp/stub-bin"
mkdir -p "$stub_bin"
cat > "$stub_bin/gh" <<'SH'
#!/usr/bin/env bash
set -euo pipefail
if [[ "$1" == release && "$2" == view ]]; then
    count_file="$STUB_STATE/views"
    views=0
    [[ -f "$count_file" ]] && views=$(cat "$count_file")
    views=$((views + 1))
    printf '%s\n' "$views" > "$count_file"
    python3 - "$STUB_ART" "$STUB_DRAFT" "$STUB_REV" "$views" "${STUB_MUTATE:-none}" <<'PY'
import hashlib, json, pathlib, sys
art = pathlib.Path(sys.argv[1])
draft = sys.argv[2] == "true"
rev = sys.argv[3]
views = int(sys.argv[4])
mutate = sys.argv[5]
assets = []
for idx, path in enumerate(sorted(art.iterdir()), 1):
    digest = "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()
    asset_id = f"RA_{idx}"
    if mutate == "digest" and views > 1 and path.name == "checksums.txt":
        digest = "sha256:" + "0" * 64
    assets.append({
        "apiUrl": f"https://api.github.com/repos/useteploy/teploy-cli/releases/assets/{idx}",
        "contentType": "application/octet-stream",
        "createdAt": "2026-12-04T00:00:00Z",
        "digest": digest,
        "downloadCount": views,
        "id": asset_id,
        "label": "",
        "name": path.name,
        "size": path.stat().st_size,
        "state": "uploaded",
        "updatedAt": "2026-12-04T00:00:00Z",
        "url": f"https://github.com/useteploy/teploy-cli/releases/download/tag/{path.name}",
    })
print(json.dumps({"assets": assets, "isDraft": draft, "isPrerelease": True, "targetCommitish": rev}))
PY
elif [[ "$1" == release && "$2" == download ]]; then
    shift 3
    dir=""
    while [[ $# -gt 0 ]]; do
        if [[ "$1" == --dir ]]; then dir="$2"; shift 2; else shift; fi
    done
    cp "$STUB_ART"/* "$dir/"
elif [[ "$1" == api ]]; then
    printf '%s\n' "$STUB_REV"
else
    exit 2
fi
SH
chmod +x "$stub_bin/gh"
vtemp="$tmp/verify-runner"
mkdir -p "$vtemp" "$tmp/stub-state-draft" "$tmp/stub-state-pub" "$tmp/stub-state-mut" "$tmp/stub-state-stable"
cp "$verify" "$vtemp/teploy-verify"
cp "$release" "$vtemp/teploy-release"
cp "$tmp/root.json" "$vtemp/root.json"
PATH="$stub_bin:$PATH" RUNNER_TEMP="$vtemp" TAG="$tag" GITHUB_REPOSITORY="useteploy/teploy-cli" \
    STUB_ART="$art" STUB_DRAFT="true" STUB_REV="$revision" STUB_STATE="$tmp/stub-state-draft" \
    bash scripts/verify-staging-release.sh draft
PATH="$stub_bin:$PATH" RUNNER_TEMP="$vtemp" TAG="$tag" GITHUB_REPOSITORY="useteploy/teploy-cli" \
    STUB_ART="$art" STUB_DRAFT="false" STUB_REV="$revision" STUB_STATE="$tmp/stub-state-pub" \
    bash scripts/verify-staging-release.sh published
rm -rf "$vtemp/draft"
blocked 'mutated asset digest during verification' env \
    PATH="$stub_bin:$PATH" RUNNER_TEMP="$vtemp" TAG="$tag" GITHUB_REPOSITORY="useteploy/teploy-cli" \
    STUB_ART="$art" STUB_DRAFT="true" STUB_REV="$revision" STUB_STATE="$tmp/stub-state-mut" STUB_MUTATE="digest" \
    bash scripts/verify-staging-release.sh draft
grep -F 'Staging release assets changed during verification' "$tmp/rejection.log"
rm -rf "$vtemp/draft"
blocked 'staging prerelease verified as a stable release' env \
    PATH="$stub_bin:$PATH" RUNNER_TEMP="$vtemp" TAG="$tag" GITHUB_REPOSITORY="useteploy/teploy-cli" CHANNEL=stable \
    STUB_ART="$art" STUB_DRAFT="true" STUB_REV="$revision" STUB_STATE="$tmp/stub-state-stable" \
    bash scripts/verify-staging-release.sh draft
echo 'PASS OpenSSL ↔ CIRCL interoperability and staging distribution'
