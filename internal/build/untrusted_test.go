package build

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/useteploy/teploy/internal/ssh"
)

func TestCheckUntrustedSourceRefusesLinks(t *testing.T) {
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "Dockerfile"), []byte("FROM scratch\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := func(target, at string) func(*testing.T, string) {
		return func(t *testing.T, dir string) {
			p := filepath.Join(dir, at)
			os.RemoveAll(p)
			if err := os.Symlink(target, p); err != nil {
				t.Fatal(err)
			}
		}
	}
	for _, c := range []struct {
		name    string
		prepare func(*testing.T, string)
		wantErr string
	}{
		{"plain tree", func(*testing.T, string) {}, ""},
		{"a link elsewhere in the context", link("/etc/passwd", "app/data"), ""},
		{"Dockerfile", link(filepath.Join(outside, "Dockerfile"), "app/Dockerfile"), "app/Dockerfile is a symlink"},
		{"context", link(outside, "app"), "app is a symlink"},
		{".teployignore", link("/proc/self/environ", ".teployignore"), ".teployignore is a symlink"},
		{".dockerignore", link("/etc/passwd", "app/.dockerignore"), "is a symlink"},
		{"Dockerfile is a directory", func(t *testing.T, dir string) {
			os.Remove(filepath.Join(dir, "app/Dockerfile"))
			os.Mkdir(filepath.Join(dir, "app/Dockerfile"), 0o755)
		}, "not a regular file"},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			os.Mkdir(filepath.Join(dir, "app"), 0o755)
			os.WriteFile(filepath.Join(dir, "app/Dockerfile"), []byte("FROM scratch\n"), 0o644)
			c.prepare(t, dir)
			err := CheckUntrustedSource(dir, "app", "")
			if c.wantErr == "" && err != nil || c.wantErr != "" && (err == nil || !strings.Contains(err.Error(), c.wantErr)) {
				t.Errorf("got %v, want %q", err, c.wantErr)
			}
		})
	}
}

const confinedBuildNetwork = `{"Driver":"bridge","IPAM":{"Config":[{"Subnet":"172.20.0.0/16","IPRange":"172.20.0.0/17"}]},"Options":{"com.docker.network.bridge.name":"teploy-pb0"}}`

func TestBuildUntrustedFailsClosed(t *testing.T) {
	cfg := BuildConfig{App: "a", Version: "v", Mode: ModeDockerfile, BuildDir: "/deployments/a/build"}

	// The rules cannot be installed: no builder is started.
	mock := ssh.NewMockExecutor("h",
		ssh.MockCommand{Match: "docker network ls", Output: "teploy-preview-build\n"},
		ssh.MockCommand{Match: "docker network inspect", Output: confinedBuildNetwork},
		ssh.MockCommand{Match: "if [ \"$(id -u)\" = 0 ]", Err: errors.New("sudo: a password is required")})
	if _, err := NewBuilder(mock, &bytes.Buffer{}).BuildUntrusted(context.Background(), cfg); err == nil || !strings.Contains(err.Error(), "nothing was built") {
		t.Errorf("no rules: got %v", err)
	}
	for _, c := range mock.Calls {
		if strings.Contains(c, "docker run") {
			t.Errorf("ran %q without rules", c)
		}
	}

	cfg.Mode = ModeNixpacks
	mock = ssh.NewMockExecutor("h")
	if _, err := NewBuilder(mock, &bytes.Buffer{}).BuildUntrusted(context.Background(), cfg); err == nil || len(mock.Calls) != 0 {
		t.Errorf("nixpacks: got %v after %v", err, mock.Calls)
	}
}

// Everything that acts on the branch's instructions is inside the builder
// container, the build client included: the server's own docker and buildx
// would fetch registry tokens from the host's network.
func TestUntrustedScript(t *testing.T) {
	s := untrustedScript("a-build-v", BuildConfig{App: "a", Version: "v", BuildDir: "/b dir", Context: "web", Dockerfile: "docker/Prod", Platform: "linux/amd64"})
	if out, err := exec.Command("sh", "-n", "-c", s).CombinedOutput(); err != nil {
		t.Fatalf("does not parse: %v %s", err, out)
	}
	for _, bad := range []string{"buildx", "docker build ", "DOCKER_CONFIG"} {
		if strings.Contains(s, bad) {
			t.Errorf("the server itself runs %q", bad)
		}
	}
	for _, want := range []string{
		`docker exec "$builder" buildctl build `,
		"--local context='/src/web' --local dockerfile='/src/web/docker' --opt filename='Prod'",
		"--opt platform='linux/amd64'",
		"--network teploy-preview-build ", "--restart no ", "src='/b dir',dst=/src,readonly", "@sha256:",
		"--filter 'name=^/teploy-preview-builder-' --filter label=teploy.role=preview-builder",
		"builder='teploy-preview-builder-a'", "used='/deployments/a/.preview-build'",
		// The disk limit: nothing is written outside the app's disk file, and
		// the image is unpacked there before the server's docker gets it.
		`src="$disk",dst=/disk.img`, "mount -t ext4 -o loop /disk.img /var/lib/buildkit",
		"tar=false,dest=/var/lib/buildkit/image ", `--opt "context:image=oci-layout://image@$digest" --opt platform='linux/amd64'`,
		`docker exec "$builder" cat /var/lib/buildkit/copy/image.tar | docker load`,
	} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %q in:\n%s", want, s)
		}
	}
	if lock, start := strings.Index(s, "flock -w"), strings.Index(s, "docker run"); lock == -1 || lock > start {
		t.Error("the builder starts outside the lock")
	}
	if check, load := strings.Index(s, "--oci-layout image="), strings.Index(s, "docker load"); check == -1 || check > load {
		t.Error("the image is loaded before it was unpacked under the limit")
	}
}
