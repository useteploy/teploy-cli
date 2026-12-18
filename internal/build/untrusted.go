package build

import (
	"context"
	"errors"
	"fmt"
	"io"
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
// with production builds. An untrusted build runs them in a separate
// BuildKit container on a confined network (internal/previewnet).

const (
	untrustedBuilder = "teploy-preview-builder"
	// Pinned by digest: this container is privileged on the server.
	untrustedBuilderImage = "moby/buildkit:v0.35.2@sha256:806a47f64ca083ba5729962932a9a5221cce2caf09948e20e671161835091f0c"
	// Reserved, minimum free and maximum cache size, in MB.
	untrustedBuilderCache = "0,12000,10000"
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

// BuildUntrusted builds cfg's Dockerfile on the confined builder and loads
// the image into the server's docker. Dockerfile builds only: Nixpacks plans
// the build by reading the source in a process on the server itself.
func (b *Builder) BuildUntrusted(ctx context.Context, cfg BuildConfig) (string, error) {
	if cfg.Mode != ModeDockerfile {
		return "", fmt.Errorf("an untrusted build needs a Dockerfile (got %s)", cfg.Mode)
	}
	if err := b.ensureUntrustedBuilder(ctx); err != nil {
		return "", fmt.Errorf("the isolated builder is not available, so nothing was built: %w", err)
	}
	tag := ImageTag(cfg.App, cfg.Version)
	cmd := "docker buildx build --builder " + untrustedBuilder + " --load --pull --provenance=false -t " + ssh.ShellQuote(tag)
	if cfg.Platform != "" {
		cmd += " --platform " + ssh.ShellQuote(cfg.Platform)
	}
	cmd += remoteBuildTail(cfg.BuildDir, cfg.Context, cfg.Dockerfile)
	return tag, b.exec.RunStream(ctx, cmd, b.stdout, b.stdout)
}

func (b *Builder) ensureUntrustedBuilder(ctx context.Context) error {
	if _, err := b.exec.Run(ctx, "docker buildx version"); err != nil {
		return fmt.Errorf("docker buildx is not installed on the server (package docker-buildx-plugin): %w", err)
	}
	// Rules first, on every build: the builder is started on this network,
	// and a reboot since the last build has dropped them.
	if err := previewnet.New(b.exec, "docker").Ensure(ctx, previewnet.Build); err != nil {
		return err
	}
	// No restart policy, so it never runs before the line above has. A
	// container of another image (an older teploy's) is replaced.
	run := "docker run -d --name " + untrustedBuilder + " --privileged --restart no --network " + previewnet.Build.Name
	for _, d := range previewnet.DNS {
		run += " --dns " + d
	}
	run += " --label teploy.role=preview-builder --log-opt max-size=10m -v " + untrustedBuilder + ":/var/lib/buildkit " +
		untrustedBuilderImage + " --oci-worker-gc --oci-worker-gc-keepstorage " + untrustedBuilderCache
	script := `have=$(docker inspect -f '{{.Config.Image}} {{.State.Running}}' ` + untrustedBuilder + ` 2>/dev/null || true); ` +
		`case "$have" in ` +
		`"` + untrustedBuilderImage + ` true") ;; ` +
		`"` + untrustedBuilderImage + ` false") docker start ` + untrustedBuilder + ` >/dev/null ;; ` +
		`"") ` + run + ` >/dev/null ;; ` +
		`*) docker rm -f ` + untrustedBuilder + ` >/dev/null && ` + run + ` >/dev/null ;; esac && ` +
		`{ docker buildx inspect ` + untrustedBuilder + ` >/dev/null 2>&1 || ` +
		`docker buildx create --name ` + untrustedBuilder + ` --driver remote docker-container://` + untrustedBuilder + ` >/dev/null; } && ` +
		`docker buildx inspect --bootstrap ` + untrustedBuilder + ` >/dev/null`
	if err := b.exec.RunStream(ctx, script, io.Discard, b.stdout); err != nil {
		return fmt.Errorf("starting it: %w", err)
	}
	return nil
}
