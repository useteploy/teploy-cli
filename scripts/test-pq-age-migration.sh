#!/bin/sh
# Exercises production Go paths against real age binaries in isolated Linux containers.
set -eu
repo=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
dash=${TEPLOY_DASH_REPO:-"$repo/../teploy-dash"}
image=${TEPLOY_PQ_TEST_IMAGE:-python:3.13-slim}
case "$(docker info --format '{{.Architecture}}')" in
  aarch64|arm64) GOARCH=arm64;;
  x86_64|amd64) GOARCH=amd64;;
  *) echo "unsupported Docker architecture" >&2; exit 1;;
esac
export GOARCH GOOS=linux CGO_ENABLED=0
work=$(mktemp -d)
container=
built_image=
cleanup() {
  if [ -n "$container" ]; then docker rm -f "$container" >/dev/null; fi
  if [ -n "$built_image" ]; then docker image rm "$built_image" >/dev/null; fi
  rm -rf "$work"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
mkdir "$work/image-context"
docker build --build-arg "BASE=$image" --iidfile "$work/image-id" "$work/image-context" -f - <<'DOCKERFILE'
ARG BASE
FROM ${BASE}
RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends \
    cron git openssh-server rsync sudo && rm -rf /var/lib/apt/lists/*
DOCKERFILE
built_image=$(cat "$work/image-id")
for version in 1.2.1 1.4.0; do
  mkdir "$work/$version"
  (
    cd "$work/$version"
    go mod init acceptance.test/age
    go get "filippo.io/age/cmd/age@v$version" "filippo.io/age/cmd/age-keygen@v$version"
    go build -ldflags "-X main.Version=v$version" -o . filippo.io/age/cmd/age filippo.io/age/cmd/age-keygen
  )
done
(cd "$repo" && go test -c -o "$work/backup.test" ./internal/backup &&
 go test -c -o "$work/secret.test" ./internal/secret &&
 go build -o "$work/teploy" ./cmd/teploy)
(cd "$dash" && go test -c -o "$work/dash.test" ./internal/server)
cp -R "$dash/internal/server/testdata" "$work/testdata"
cp "$repo/scripts/pq-age-nonroot-fixture.sh" "$work/nonroot.sh"
rm -rf "$work/image-context"
rm "$work/image-id"
for version in 1.2.1 1.4.0; do
  echo "=== Linux age $version ==="
  container=$(docker create --network none \
    -e "TEPLOY_TEST_LINUX_AGE=$version" "$built_image" sh -ec '
      install -m 755 "/fixture/$TEPLOY_TEST_LINUX_AGE/age" "/fixture/$TEPLOY_TEST_LINUX_AGE/age-keygen" /usr/local/bin
      test "$(age --version)" = "v$TEPLOY_TEST_LINUX_AGE"
      test "$(age-keygen --version)" = "v$TEPLOY_TEST_LINUX_AGE"
      if [ "$TEPLOY_TEST_LINUX_AGE" = 1.4.0 ]; then sh /fixture/nonroot.sh; fi
      /fixture/secret.test -test.v -test.run "^Test(RemoveWaitsForRekeyPublication|MigrateIdentityScript.*|InstallBundledKeyScript|ResumeBundledKeyScript)$"
      /fixture/backup.test -test.v -test.run "^TestLinuxAgeMigration$"
      cd /fixture
      /fixture/dash.test -test.v -test.run "^Test(SetupRecovery_OnlyAPublicKey|BackupPolicySubmissionNativeRecipients)$"
    ')
  docker cp "$work/." "$container:/fixture"
  docker start -a "$container" || :
  status=$(docker wait "$container")
  docker rm "$container" >/dev/null
  container=
  [ "$status" -eq 0 ] || exit "$status"
done
