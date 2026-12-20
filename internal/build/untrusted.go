package build

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/useteploy/teploy/internal/previewnet"
	"github.com/useteploy/teploy/internal/ssh"
)

// Untrusted builds: `teploy build --untrusted` (preview isolation, 2026-12).
//
// The checkout is a branch nobody has reviewed. Its Dockerfile runs commands,
// so where those run, and what they can reach from there, must not depend on
// anything the branch contains. An ordinary server build runs them on the
// docker daemon's own builder: on the default bridge with the LAN, the
// tailnet and the metadata address in reach, and sharing its cache mounts
// with production builds. An untrusted build runs them in a BuildKit
// container on a confined network (internal/previewnet).
//
// The build's CLIENT runs in that container too. BuildKit asks its client to
// do things: above all to fetch registry tokens, from an address the
// registry names, with the client's own registry logins. `docker buildx` on
// the server would do that from the host's network as the SSH user, so a
// branch's `FROM registry.example/x` could have it fetch a private address
// and hand over the answer. Nothing on the server itself acts for the branch
// but `docker load` of the finished image.
//
// The container lives for one build, and one build runs at a time on a
// server: build steps of two builds would otherwise meet on the builder's
// loopback or its bridge. Only the cache outlives it, in a disk file per app.
//
// That file is also the build's disk limit. Everything BuildKit writes for a
// branch (layers, cache mounts, the finished image) goes into a filesystem of
// fixed size inside it, so a build that fills its disk fails there and not on
// the server's. `docker load` then writes the image to the server's own disk,
// layers and unpacked files, and a few KB can unpack to any size. So a second
// BuildKit that has never seen any of the image unpacks all of it inside the
// file first, and writes the copy that is loaded. The one that built it is no
// judge: it does not unpack a base image no step runs in, stores a layer that
// is used twice once, and takes a registry's word for what a layer it has
// already seen contains. Nor is its output what docker should read: the branch
// picks its frontend and its layers' formats, and docker may read those
// differently. The copy has gzip layers only, all written or unpacked here.

const (
	// untrustedBuilderPrefix + app names the builder container.
	untrustedBuilderPrefix = "teploy-preview-builder-"
	// Pinned by digest: this container is privileged on the server.
	untrustedBuilderImage = "moby/buildkit:v0.35.2@sha256:806a47f64ca083ba5729962932a9a5221cce2caf09948e20e671161835091f0c"
	// The build disk of one app, in MB: at most this, less on a server with
	// little room, and no build at all below the minimum.
	untrustedDiskMax, untrustedDiskMin = "20000", "4000"
	// What a build must leave free on the server's own disk, in MB.
	untrustedDiskReserve = "3000"
	// A cache unused for this many days is removed by the next build.
	untrustedCacheDays = "7"
	// How long a build waits for its turn, and may run, in seconds. A client
	// that goes away does not stop its build, so the limit is below the 15
	// minutes teploy-ship gives one: an abandoned build cannot hold the lock
	// for longer than a watched one.
	untrustedWait, untrustedLimit = "900", "840"
)

// CheckUntrustedSource refuses a checkout whose build inputs are reached
// through a symlink. The context directory and the Dockerfile are named by
// the operator's config but supplied by the branch, and following a link in
// either reads a file of THIS machine, or of the server, into the build (or
// into an error message). Symlinks inside the context stay links and are
// resolved within it by BuildKit, so they are left alone.
func CheckUntrustedSource(dir, contextSub, dockerfile string) error {
	if dockerfile == "" {
		dockerfile = "Dockerfile"
	}
	context := filepath.ToSlash(contextSub)
	df := path.Join(context, filepath.ToSlash(dockerfile))
	for _, f := range []struct {
		rel     string
		regular bool
	}{
		{context, false},
		{df, true},
		{df + ".dockerignore", true},
		{path.Join(context, ".dockerignore"), true},
		{".teployignore", true},
	} {
		rel := strings.Trim(path.Clean("/"+f.rel), "/")
		if rel == "" {
			continue
		}
		parts := strings.Split(rel, "/")
		for i := range parts {
			at := path.Join(parts[:i+1]...)
			info, err := os.Lstat(filepath.Join(dir, filepath.FromSlash(at)))
			if errors.Is(err, fs.ErrNotExist) {
				break // the build says so itself
			}
			if err != nil {
				return err
			}
			if info.Mode()&os.ModeSymlink != 0 {
				return fmt.Errorf("%s is a symlink: an untrusted build does not follow links to its context, Dockerfile or ignore files", at)
			}
			if f.regular && i == len(parts)-1 && !info.Mode().IsRegular() {
				return fmt.Errorf("%s is not a regular file", at)
			}
		}
	}
	return nil
}

// BuildUntrusted builds cfg's Dockerfile in a confined builder and loads the
// image into the server's docker. Dockerfile builds only: Nixpacks plans the
// build by reading the source in a process on the server itself.
func (b *Builder) BuildUntrusted(ctx context.Context, cfg BuildConfig) (string, error) {
	if cfg.Mode != ModeDockerfile {
		return "", fmt.Errorf("an untrusted build needs a Dockerfile (got %s)", cfg.Mode)
	}
	// Rules first, on every build: a reboot since the last one drops them.
	if err := previewnet.New(b.exec, "docker").Ensure(ctx, previewnet.Build); err != nil {
		return "", fmt.Errorf("the isolated builder is not available, so nothing was built: %w", err)
	}
	tag := ImageTag(cfg.App, cfg.Version)
	return tag, b.exec.RunStream(ctx, "sh -c "+ssh.ShellQuote(untrustedScript(tag, cfg)), b.stdout, b.stdout)
}

// untrustedScript is the whole build as one server-side command, so that the
// lock and the cleanup cover all of it.
func untrustedScript(tag string, cfg BuildConfig) string {
	q := ssh.ShellQuote
	dockerfile := cfg.Dockerfile
	if dockerfile == "" {
		dockerfile = "Dockerfile"
	}
	contextDir := path.Join("/src", path.Clean("/"+cfg.Context))
	dockerfile = path.Join(contextDir, dockerfile)
	client := "buildctl build --progress plain --frontend dockerfile.v0" +
		" --local context=" + q(contextDir) + " --local dockerfile=" + q(path.Dir(dockerfile)) +
		" --opt filename=" + q(path.Base(dockerfile)) + " --opt image-resolve-mode=pull" +
		" --output type=docker,name=" + q(tag) + ",tar=false,dest=/var/lib/buildkit/image"
	check := ""
	if cfg.Platform != "" {
		client += " --opt platform=" + q(cfg.Platform)
		check = " --opt platform=" + q(cfg.Platform)
	}
	dns := ""
	for _, d := range previewnet.DNS {
		dns += " --dns " + d
	}
	return `set -eu
builder=` + q(untrustedBuilderPrefix+cfg.App) + `
used=` + q("/deployments/"+cfg.App+"/.preview-build") + `
disk="$used.img"
exec 9</deployments
flock -w ` + untrustedWait + ` 9 || { echo "another untrusted build is still running on this server" >&2; exit 1; }
load=
stop() {
  [ -z "$load" ] || kill "$load" 2>/dev/null || true
  docker stop -t 10 "$builder" >/dev/null 2>&1 || true; docker rm -f "$builder" >/dev/null 2>&1 || true
}
trap stop EXIT
trap 'exit 1' HUP INT TERM PIPE
# Left by a build that was killed: the lock says none is running. The name
# decides, not the label alone: a container inherits its image's labels, and
# a branch writes those.
for c in $(docker ps -aq --filter 'name=^/` + untrustedBuilderPrefix + `' --filter label=teploy.role=preview-builder); do docker rm -f "$c" >/dev/null; done
mkdir -p "${used%/*}"; touch "$used"
for f in /deployments/*/.preview-build.img; do
  [ -f "$f" ] || continue
  [ -n "$(find "${f%.img}" -mtime -` + untrustedCacheDays + ` 2>/dev/null)" ] || rm -f "$f" 2>/dev/null || true
done
# Free MB where the disk files, docker and its image store live: the least.
# A directory this user cannot enter is measured at the nearest one it can.
root=$(docker info -f '{{.DockerRootDir}}')
free() {
  for d in /deployments "$root" /var/lib/containerd; do
    while ! df -Pm "$d" >/dev/null 2>&1; do d=${d%/*}; d=${d:-/}; done
    df -Pm "$d" | awk 'NR==2{print $4}'
  done | sort -n | head -1
}
PATH="$PATH:/usr/sbin:/sbin"
command -v mkfs.ext4 >/dev/null || { echo "an untrusted build needs mkfs.ext4 (e2fsprogs) on the server for its disk limit, so nothing was built" >&2; exit 1; }
# The file is sparse: the server must have room for all it may still grow to,
# and as much again for the load. A new file takes less than that allows, so
# that the next few images do not make it too big and cost the app its cache.
fits() { [ $(( $(stat -c %s "$disk") / 1048576 * 2 - $(du -m "$disk" | cut -f1) + ` + untrustedDiskReserve + ` )) -le "$(free)" ]; }
size=0
start() {
  if [ ! -f "$disk" ] || ! fits; then
    rm -f "$disk"
    size=$(( ($(free) - ` + untrustedDiskReserve + `) * 2 / 5 ))
    [ "$size" -le ` + untrustedDiskMax + ` ] || size=` + untrustedDiskMax + `
    [ "$size" -ge ` + untrustedDiskMin + ` ] || { echo "not enough free disk on the server for an untrusted build: it needs $((` + untrustedDiskMin + ` * 5 / 2 + ` + untrustedDiskReserve + `)) MB" >&2; return 1; }
    (umask 077; truncate -s "${size}M" "$disk") && mkfs.ext4 -q -F -m 0 "$disk" || return 1
  fi
  size=$(( $(stat -c %s "$disk") / 1048576 ))
  # The disk is mounted inside the container only, so it goes when that does.
  # /dev there may lack the node of the next free loop device.
  docker run -d --name "$builder" --privileged --restart no --network ` + previewnet.Build.Name + dns + ` --label teploy.role=preview-builder --log-opt max-size=10m --tmpfs /var/lib/buildkit --mount type=bind,src="$disk",dst=/disk.img --mount type=bind,src=` + q(cfg.BuildDir) + `,dst=/src,readonly --entrypoint sh ` + untrustedBuilderImage + ` -euc 'l=$(losetup -f); [ -b "$l" ] || mknod "$l" b 7 "${l#/dev/loop}"
mount -t ext4 -o loop /disk.img /var/lib/buildkit; rm -rf /var/lib/buildkit/image /var/lib/buildkit/copy; exec buildkitd-entrypoint "$@"' sh --oci-worker-gc --oci-worker-gc-keepstorage "0,$((size * 6 / 10)),$((size * 4 / 10))" >/dev/null || return 1
  for _ in $(seq 30); do
    docker exec "$builder" buildctl debug workers >/dev/null 2>&1 && return 0
    [ "$(docker inspect -f '{{.State.Running}}' "$builder")" = true ] || break
    sleep 1
  done
  docker logs --tail 5 "$builder" >&2 || true
  return 1
}
# A second try starts from nothing: a cache cut off mid-write must not keep
# the builder down for good.
start || { stop; rm -f "$disk"; start; } || { echo "the isolated builder did not start, so nothing was built" >&2; exit 1; }
failed() {
  code=$?
  [ "$code" != 124 ] || set -- "$1: it took more than ` + untrustedLimit + ` seconds"
  echo "$1 (the disk limit of a build on this server is $size MB)" >&2
  exit $code
}
until=$(( $(date +%s) + ` + untrustedLimit + ` ))
timeout ` + untrustedLimit + ` docker exec "$builder" ` + client + ` || failed "the build failed"
# The tar output is thrown away: writing it is what has every layer unpacked.
digest=$(docker exec "$builder" sed -n 's/.*"digest":"\(sha256:[0-9a-f]\{64\}\)".*/\1/p' /var/lib/buildkit/image/index.json)
left=$(( until - $(date +%s) ))
timeout "$(( left > 1 ? left : 1 ))" docker exec "$builder" sh -euc 'c=/var/lib/buildkit/copy; s=unix:///run/copy.sock; mkdir -p $c/src
echo "FROM image" > $c/src/Dockerfile
buildkitd --root $c/root --addr $s --oci-worker-gc=false >/run/copy.log 2>&1 & d=$!
for _ in $(seq 30); do buildctl --addr $s debug workers >/dev/null 2>&1 && break; sleep 1; done
buildctl --addr $s build --progress plain --frontend dockerfile.v0 --local context=$c/src --local dockerfile=$c/src --oci-layout image=/var/lib/buildkit/image --opt build-arg:BUILDKIT_DISABLE_ONBUILD=1 --output type=tar,dest=/dev/null "$@"
kill $d; wait $d || true' sh --opt "context:image=oci-layout://image@$digest"` + check + ` --output type=docker,name=` + q(tag) + `,compression=gzip,force-compression=true,dest=/var/lib/buildkit/copy/image.tar || failed "the image could not be unpacked within the limit, so it was not loaded"
# There was room for this when the build started. Something else on the server
# may have used it since, so the load is stopped when the disk runs low.
low="the server's disk is nearly full, so the image was not loaded"
[ $(( size + ` + untrustedDiskReserve + ` / 2 )) -le "$(free)" ] || { echo "$low" >&2; exit 1; }
docker exec "$builder" cat /var/lib/buildkit/copy/image.tar | docker load >/dev/null &
load=$!
while kill -0 "$load" 2>/dev/null; do
  [ "$(free)" -ge $(( ` + untrustedDiskReserve + ` / 2 )) ] || { echo "$low" >&2; exit 1; }
  sleep 1
done
wait "$load"
load=
docker image inspect ` + q(tag) + ` >/dev/null
`
}
