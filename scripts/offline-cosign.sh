#!/usr/bin/env bash
# Offline ML-DSA-65 co-signature for a publisher-signed draft release.
#
#   scripts/offline-cosign.sh TAG ROOT.json OFFLINE.seed
#
# TAG is staging-vX.Y.Z[-pre] (root channel staging) or vX.Y.Z (stable).
# ROOT.json must be the independently provisioned root for that channel
# (stable: byte-identical to internal/releasesign/roots/stable.json).
# Run from a reviewed checkout. The script downloads the draft assets into a
# private directory, binds the approval to the tag's commit, the exact
# manifest and the exact gate receipt, runs `teploy-release cosign` (which
# re-checks the publisher signature, every archive digest and structure)
# and prints the base64 signature plus the promote command. The seed never
# leaves this machine. Co-sign within seven days of `prepare`.
set -euo pipefail
[[ $# -eq 3 ]] || { sed -n '4,5p' "$0" >&2; exit 2; }
tag=$1 root=$(cd "$(dirname "$2")" && pwd)/$(basename "$2") seed=$(cd "$(dirname "$3")" && pwd)/$(basename "$3")
repo=useteploy/teploy-cli
case "$tag" in
    staging-v*) promote=(gh workflow run release-staging.yml -R "$repo" --ref staging/pq-hardening -f phase=promote -f "tag=$tag") ;;
    v*) promote=(gh workflow run release.yml -R "$repo" --ref main -f "tag=$tag") ;;
    *) echo "unsupported tag $tag" >&2; exit 2 ;;
esac
cd "$(dirname "$0")/.."
umask 077
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
go build -o "$work/teploy-release" ./cmd/teploy-release
mkdir "$work/artifacts"
gh release download "$tag" -R "$repo" --dir "$work/artifacts" \
    --pattern 'teploy_*' --pattern checksums.txt --pattern manifest.json \
    --pattern manifest.ed25519.sig --pattern gate.json
revision=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["source_revision"])' "$work/artifacts/manifest.json")
# The approved revision is what the tag (stable) or the staging branch
# commit recorded in the draft resolves to in this reviewed checkout.
git fetch -q github --tags 2>/dev/null || git fetch -q --tags
if [[ "$tag" == v* ]]; then
    approved=$(git rev-parse "refs/tags/$tag^{commit}")
else
    approved=$(gh release view "$tag" -R "$repo" --json targetCommitish --jq .targetCommitish)
    git cat-file -e "$approved^{commit}"
fi
[[ "$approved" == "$revision" ]] || { echo "manifest revision $revision != approved $approved" >&2; exit 1; }
manifest_sha=$(shasum -a 256 "$work/artifacts/manifest.json" | cut -d' ' -f1)
gate_sha=$(shasum -a 256 "$work/artifacts/gate.json" | cut -d' ' -f1)
printf '{"source_revision":"%s","manifest_sha256":"%s","gate_sha256":"%s"}' \
    "$approved" "$manifest_sha" "$gate_sha" > "$work/approval.json"
echo "tag:      $tag" >&2
echo "revision: $approved" >&2
echo "manifest: $manifest_sha" >&2
echo "gate:     $gate_sha" >&2
if [[ "${COSIGN_ASSUME_YES:-}" != 1 ]]; then
    read -r -p "Co-sign these exact bytes? [y/N] " answer
    [[ "$answer" == y ]] || exit 1
fi
"$work/teploy-release" cosign "$root" "$tag" "$approved" "$work/artifacts" "$work/approval.json" "$work/artifacts/gate.json" "$seed"
sig=$(openssl base64 -A -in "$work/artifacts/manifest.mldsa65.sig")
echo "Promote with:" >&2
printf '%q ' "${promote[@]}" -f "signature=$sig"
echo
