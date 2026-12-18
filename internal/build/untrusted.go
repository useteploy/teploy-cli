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
// loopback or its bridge. Only the cache outlives it, in a volume per app.

const (
	// untrustedBuilderPrefix + app names the builder container.
	untrustedBuilderPrefix = "teploy-preview-builder-"
	// untrustedCachePrefix + app names the app's cache volume.
	untrustedCachePrefix = "teploy-preview-cache-"
	// Pinned by digest: this container is privileged on the server.
	untrustedBuilderImage = "moby/buildkit:v0.35.2@sha256:806a47f64ca083ba5729962932a9a5221cce2caf09948e20e671161835091f0c"
	// Reserved, minimum free and maximum size of one app's cache, in MB.
	untrustedCacheLimits = "0,12000,10000"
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
		" --output type=docker,name=" + q(tag) + ",dest=/image.tar"
	if cfg.Platform != "" {
		client += " --opt platform=" + q(cfg.Platform)
	}
	dns := ""
	for _, d := range previewnet.DNS {
		dns += " --dns " + d
	}
	return `set -eu
builder=` + q(untrustedBuilderPrefix+cfg.App) + `
cache=` + q(untrustedCachePrefix+cfg.App) + `
used=` + q("/deployments/"+cfg.App+"/.preview-build") + `
exec 9</deployments
flock -w ` + untrustedWait + ` 9 || { echo "another untrusted build is still running on this server" >&2; exit 1; }
stop() { docker stop -t 10 "$builder" >/dev/null 2>&1 || true; docker rm -f "$builder" >/dev/null 2>&1 || true; }
trap stop EXIT
trap 'exit 1' HUP INT TERM PIPE
# Left by a build that was killed: the lock says none is running. The name
# decides, not the label alone: a container inherits its image's labels, and
# a branch writes those.
for c in $(docker ps -aq --filter 'name=^/` + untrustedBuilderPrefix + `' --filter label=teploy.role=preview-builder); do docker rm -f "$c" >/dev/null; done
mkdir -p "${used%/*}"; touch "$used"
for v in $(docker volume ls -q --filter label=teploy.role=preview-build-cache); do
  mark="/deployments/${v#` + untrustedCachePrefix + `}/.preview-build"
  [ -n "$(find "$mark" -mtime -` + untrustedCacheDays + ` 2>/dev/null)" ] || docker volume rm "$v" >/dev/null 2>&1 || true
done
start() {
  docker volume create --label teploy.role=preview-build-cache "$cache" >/dev/null || return 1
  docker run -d --name "$builder" --privileged --restart no --network ` + previewnet.Build.Name + dns + ` --label teploy.role=preview-builder --log-opt max-size=10m -v "$cache":/var/lib/buildkit --mount type=bind,src=` + q(cfg.BuildDir) + `,dst=/src,readonly ` + untrustedBuilderImage + ` --oci-worker-gc --oci-worker-gc-keepstorage ` + untrustedCacheLimits + ` >/dev/null || return 1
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
start || { stop; docker volume rm -f "$cache" >/dev/null 2>&1 || true; start; } || { echo "the isolated builder did not start, so nothing was built" >&2; exit 1; }
timeout ` + untrustedLimit + ` docker exec "$builder" ` + client + `
docker exec "$builder" cat /image.tar | docker load >/dev/null
docker image inspect ` + q(tag) + ` >/dev/null
`
}
