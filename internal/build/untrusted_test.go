package build

import (
	"bytes"
	"context"
	"errors"
	"os"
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

func TestBuildUntrustedFailsClosed(t *testing.T) {
	cfg := BuildConfig{App: "a", Version: "v", Mode: ModeDockerfile, BuildDir: "/deployments/a/build"}

	mock := ssh.NewMockExecutor("h", ssh.MockCommand{Match: "docker buildx version", Err: errors.New("unknown command")})
	if _, err := NewBuilder(mock, &bytes.Buffer{}).BuildUntrusted(context.Background(), cfg); err == nil || !strings.Contains(err.Error(), "nothing was built") {
		t.Errorf("no buildx: got %v", err)
	}

	// The rules cannot be installed: no builder is started.
	mock = ssh.NewMockExecutor("h",
		ssh.MockCommand{Match: "docker buildx version", Output: "v"},
		ssh.MockCommand{Match: "docker network ls", Output: "teploy-preview-build\n"},
		ssh.MockCommand{Match: "docker network inspect", Output: `{"Driver":"bridge","IPAM":{"Config":[{"Subnet":"172.20.0.0/16","IPRange":"172.20.0.0/17"}]},"Options":{"com.docker.network.bridge.name":"teploy-pb0"}}`},
		ssh.MockCommand{Match: "if [ \"$(id -u)\" = 0 ]", Err: errors.New("sudo: a password is required")})
	if _, err := NewBuilder(mock, &bytes.Buffer{}).BuildUntrusted(context.Background(), cfg); err == nil || !strings.Contains(err.Error(), "nothing was built") {
		t.Errorf("no rules: got %v", err)
	}
	for _, c := range mock.Calls {
		if strings.Contains(c, "docker run") || strings.Contains(c, "buildx build") {
			t.Errorf("ran %q without rules", c)
		}
	}

	cfg.Mode = ModeNixpacks
	mock = ssh.NewMockExecutor("h")
	if _, err := NewBuilder(mock, &bytes.Buffer{}).BuildUntrusted(context.Background(), cfg); err == nil || len(mock.Calls) != 0 {
		t.Errorf("nixpacks: got %v after %v", err, mock.Calls)
	}
}

func TestBuildUntrustedUsesTheIsolatedBuilder(t *testing.T) {
	mock := ssh.NewMockExecutor("h",
		ssh.MockCommand{Match: "docker buildx", Output: "v"},
		ssh.MockCommand{Match: "docker network ls", Output: "teploy-preview-build\n"},
		ssh.MockCommand{Match: "docker network inspect", Output: `{"Driver":"bridge","IPAM":{"Config":[{"Subnet":"172.20.0.0/16","IPRange":"172.20.0.0/17"}]},"Options":{"com.docker.network.bridge.name":"teploy-pb0"}}`},
		ssh.MockCommand{Match: "if [ \"$(id -u)\" = 0 ]"},
		ssh.MockCommand{Match: "have=$(docker inspect"})
	tag, err := NewBuilder(mock, &bytes.Buffer{}).BuildUntrusted(context.Background(),
		BuildConfig{App: "a", Version: "v", Mode: ModeDockerfile, BuildDir: "/b", Platform: "linux/amd64"})
	if err != nil || tag != "a-build-v" {
		t.Fatalf("got %q, %v", tag, err)
	}
	want := "docker buildx build --builder teploy-preview-builder --load --pull --provenance=false -t 'a-build-v' --platform 'linux/amd64' /b"
	if last := mock.Calls[len(mock.Calls)-1]; last != want {
		t.Errorf("ran %q\nwant %q", last, want)
	}
	for _, c := range mock.Calls {
		if strings.Contains(c, "docker run") && (!strings.Contains(c, "--network teploy-preview-build ") || !strings.Contains(c, "--restart no ") || !strings.Contains(c, "@sha256:")) {
			t.Errorf("builder started wrongly: %s", c)
		}
	}
}
