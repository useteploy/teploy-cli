# CLI release signing (staging and production)

Staging publishes immutable version names such as `staging-v1.2.3-rc.1`. The
manifest carries the version without the `staging-v` prefix. The separate
`release-staging.yml` workflow runs manually on `staging/pq-hardening`.
Production `v*` releases still use their existing workflow and distribution
process. GitHub requires the staging workflow definition on the default branch
before accepting a manual dispatch. The workflow job itself only runs on the
staging ref.

## Provision trust

Build `./cmd/teploy-release` and `./cmd/teploy-verify` from a reviewed revision.
Generate the Ed25519 publisher key on the provisioning host and the ML-DSA-65
key on the offline signing host. Exchange only the public DER files.

```sh
teploy-release keygen-ed publisher.pkcs8 ed25519.der
teploy-release keygen-pq offline.seed mldsa65.der
teploy-release root 1 ed25519.der mldsa65.der root.json
```

Provision the verifier and the exact root bytes out of band. Authenticate both
using the provisioning record. Set `CLI_STAGING_ROOT_JSON` and
`CLI_STAGING_ED25519_PKCS8_BASE64` in the protected `cli-staging-release`
GitHub environment as a variable and secret, respectively. Limit the
environment to the staging branch and require approval. Distribution
credentials are two repository-scoped deploy keys with write access,
`CLI_STAGING_TAP_DEPLOY_KEY` (useteploy/homebrew-tap) and
`CLI_STAGING_BUCKET_DEPLOY_KEY` (useteploy/scoop-bucket), in the same
environment. GitHub refuses one deploy key on two repositories, and a personal
token cannot be kept off production branches, so each repository has a
`protect-main` ruleset (restrict updates, deletions and force pushes on `main`,
bypass for repository admins only) that rejects the deploy keys on `main`.
Provision the `staging` branches. `CLI_STAGING_DISTRIBUTION_TOKEN` is not used. Keep the ML-DSA-65
seed offline. Root rotation requires independently provisioning the new root
with an increased epoch before verifying a release signed by its keys.

The canonical JSON uses the Go struct field order, compact UTF-8 and no
trailing newline. It binds version, 40-character Git revision, positive
sequence, UTC whole-second timestamps, active signer IDs and seven targets.
Signer IDs are lowercase SHA-256 of DER SPKI. The raw detached signatures
cover those exact bytes using ordinary Ed25519 and pure ML-DSA-65 with the
ASCII context `teploy-cli-manifest-v1`. The co-signer uses hedged signing.
Manifests expire after seven days and permit five minutes of clock skew for
the issue time. This verifier checks an expected release tag and has no
persistent sequence or root rollback state.

## Prepare and co-sign

1. Dispatch `prepare` with the staging tag. CI tests the source, builds once
   with GoReleaser, validates every member of the six archives and checks the executables' format and architecture,
   hashes the exact archives and stages an Ed25519-signed draft and gate
   receipt.
2. Transfer the draft assets and receipt to the offline custodian. Independently
   authenticate the approved Git revision, provenance and CI gate run, and
   review the exact manifest and gate bytes against that record. The offline
   approval file must itself arrive through an authenticated process. Use
   compact JSON in this order, without a trailing newline.

   ```json
   {"source_revision":"APPROVED_GIT_SHA","manifest_sha256":"MANIFEST_SHA256","gate_sha256":"GATE_SHA256"}
   ```

3. Run the co-signer offline using the independently provisioned root and
   approved Git revision. It checks the publisher signature, approval,
   passing exact-archive receipts, every artifact digest, and archive structure before signing.

   ```sh
   teploy-release cosign root.json "$TAG" "$APPROVED_REVISION" artifacts approval.json gate.json offline.seed
   openssl base64 -A -in artifacts/manifest.mldsa65.sig
   ```

4. Dispatch `promote` with the same tag and the base64 signature. CI fetches the
   draft assets and verifies both signatures, the checksum file and all six
   downloaded archives. Before publication and again from the live prerelease,
   CI requires exactly six archives, `checksums.txt`, `manifest.json`, both
   detached signatures and `gate.json`. It then renders the Homebrew and Scoop
   manifests from the verified published assets and updates both `staging`
   refs. To retry a distribution failure, dispatch `promote` for the published
   tag again while its signed manifest is still valid.

## Verify before extraction

Use the trusted verifier and root with the downloaded manifest, signatures
and archive. Keep downloads in a private directory through verification and
extraction.

```sh
teploy-verify --root /trusted/root.json --product teploy-cli --channel staging \
  --tag staging-v1.2.3-rc.1 --manifest manifest.json \
  --ed25519-sig manifest.ed25519.sig --mldsa65-sig manifest.mldsa65.sig \
  --archive teploy_linux_amd64.tar.gz --checksums checksums.txt
```

For rendering, use `--emit-checksums ARTIFACT_DIR` in place of `--archive`
and supply `--checksums`. The renderer invokes the verifier itself so the
digest stream is authenticated before either destination is written.
`scripts/test-release-signing.sh` runs local acceptance with ephemeral fixture
keys, six cross-compiled fixture executables, Ruby, Python, jq and OpenSSL 3.5+.

## Production (stable channel)

Production `vX.Y.Z` releases use the same manifest, signatures and checks
with channel `stable`. The stable root (epoch 1) is embedded in the client at
`internal/releasesign/roots/stable.json` and must equal the
`CLI_ROOT_JSON` variable of the protected `cli-release` environment, which
also holds the publisher key `CLI_ED25519_PKCS8_BASE64`. The environment
allows `v*` tags and `main` and requires owner approval. The ML-DSA-65
co-signer seed is the same offline root key as staging; roots are
channel-scoped and the signed manifest binds channel and tag, so a staging
signature never verifies as stable.

1. Update CHANGELOG.md, tag `vX.Y.Z` on reviewed `main` and push the tag to
   Forgejo (see `_internal/RELEASING.md`). `release.yml` runs CI, waits for
   environment approval, builds once, gates the exact archives and stages a
   publisher-signed draft.
2. Offline: `scripts/offline-cosign.sh vX.Y.Z stable-root.json offline.seed`
   from a reviewed checkout, within seven days. It prints the promote command.
3. Run that command (`gh workflow run release.yml --ref main -f tag=... -f
   signature=...`) and approve the environment. Promote verifies both
   signatures and every asset, publishes the release as latest, re-verifies
   the published assets and renders Homebrew and Scoop from them.

`teploy update` verifies the stable manifest against the embedded root and
requires both signatures. The promotion window's expiry is waived for
self-update (a release stays installable after seven days); version ordering
prevents a replayed older release from downgrading. Rollout: v0.1.60 still
installs a legacy release without `manifest.json` (checksum only, warned) so
existing clients update through it; the next release sets
`requireDualSignature` in `internal/cli/update.go` and refuses any release
without a valid dual-signed manifest.

Verify a production archive by hand:

```sh
teploy-verify --root internal/releasesign/roots/stable.json --product teploy-cli \
  --channel stable --tag vX.Y.Z --manifest manifest.json \
  --ed25519-sig manifest.ed25519.sig --mldsa65-sig manifest.mldsa65.sig \
  --archive teploy_linux_amd64.tar.gz --checksums checksums.txt
```

`teploy-verify` enforces the seven-day promotion window; add
`--allow-expired` (stable only) to apply `teploy update`'s policy to an older
release.
