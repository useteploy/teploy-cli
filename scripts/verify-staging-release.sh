#!/usr/bin/env bash
# Verify the exact assets of a signed draft or published release.
# CHANNEL=staging (default) expects a prerelease; CHANNEL=stable expects a
# full release verified against the stable root.
set -euo pipefail
channel="${CHANNEL:-staging}"
case "$channel" in
    staging) prerelease=true ;;
    stable) prerelease=false ;;
    *) exit 2 ;;
esac
case "$1" in
    draft) draft=true ;;
    published) draft=false ;;
    *) exit 2 ;;
esac
dir="$RUNNER_TEMP/$1"
mkdir "$dir"
assets=(teploy_{darwin,linux}_{amd64,arm64}.tar.gz teploy_windows_{amd64,arm64}.zip
        checksums.txt manifest.json manifest.ed25519.sig manifest.mldsa65.sig gate.json)
expected=$(jq -cn '$ARGS.positional | sort' --args "${assets[@]}")
check_inventory() {
    release=$(gh release view "$TAG" --json assets,isDraft,isPrerelease,targetCommitish)
    jq -e --argjson draft "$draft" --argjson pre "$prerelease" '.isDraft == $draft and .isPrerelease == $pre' <<< "$release" >/dev/null
    actual=$(jq -c '[.assets[].name] | sort' <<< "$release")
    [[ "$actual" == "$expected" ]] || { echo "Unexpected staging release asset inventory" >&2; exit 1; }
}
asset_snapshot() {
    jq -c '[.assets[] | {id, name, size, digest, url, apiUrl, contentType, createdAt, updatedAt, state}] | sort_by(.name)' <<< "$release"
}
check_inventory
snapshot=$(asset_snapshot)
patterns=()
for asset in "${assets[@]}"; do
    patterns+=(--pattern "$asset")
done
gh release download "$TAG" --dir "$dir" "${patterns[@]}"
"$RUNNER_TEMP/teploy-verify" --root "$RUNNER_TEMP/root.json" \
    --product teploy-cli --channel "$channel" --tag "$TAG" \
    --manifest "$dir/manifest.json" --ed25519-sig "$dir/manifest.ed25519.sig" \
    --mldsa65-sig "$dir/manifest.mldsa65.sig" --checksums "$dir/checksums.txt" \
    --emit-checksums "$dir" >/dev/null
python3 scripts/gate-release-archives.py "$dir" "$RUNNER_TEMP/teploy-release" > "$RUNNER_TEMP/$1-gate.json"
cmp "$RUNNER_TEMP/$1-gate.json" "$dir/gate.json"
check_inventory
[[ "$snapshot" == "$(asset_snapshot)" ]] || {
    echo "Staging release assets changed during verification" >&2
    exit 1
}
revision=$(jq -er .source_revision "$dir/manifest.json")
[[ "$revision" == "$(jq -er .targetCommitish <<< "$release")" ]]
if [[ "$1" == published ]]; then
    [[ "$revision" == "$(gh api "repos/$GITHUB_REPOSITORY/commits/$TAG" --jq .sha)" ]]
fi
