package cli

import (
	"os"
	"strings"
	"testing"

	"github.com/useteploy/teploy/internal/config"
)

// What `--untrusted` cannot isolate is refused before anything connects.
func TestBuildUntrustedRefusals(t *testing.T) {
	const base = "app: api\ndomain: teploy-fixture.dev\nserver: 127.0.0.1\n"
	for _, c := range []struct{ name, config, dockerfile, want string }{
		{"build_local", base + "build_local: true\n", "FROM scratch\n", "refuses build_local"},
		{"nixpacks", base, "", "needs a Dockerfile"},
		{"linked Dockerfile", base, "link", "Dockerfile is a symlink"},
	} {
		t.Run(c.name, func(t *testing.T) {
			chdirTemp(t, c.config)
			switch c.dockerfile {
			case "":
			case "link":
				if err := os.Symlink("teploy.yml", "Dockerfile"); err != nil {
					t.Fatal(err)
				}
			default:
				if err := os.WriteFile("Dockerfile", []byte(c.dockerfile), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			err := runBuildWith(&Flags{JSON: true}, "v1", "", true)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("got %v, want %q", err, c.want)
			}
		})
	}
}

// teploy.yml comes from the branch being previewed, so it can narrow a
// preview's reach but never open it; the flag wins over it either way.
func TestPreviewEgressComesFromTheOperator(t *testing.T) {
	chdirTemp(t, "app: api\ndomain: teploy-fixture.dev\npreview:\n  egress: open\n")
	if _, err := config.LoadApp("."); err == nil || !strings.Contains(err.Error(), "--egress open") {
		t.Errorf("a config file opened a preview's egress: %v", err)
	}
	for _, c := range []struct{ file, flag, want string }{
		{"", "", "public"}, {"none", "", "none"}, {"none", "public", "public"}, {"public", "open", "open"},
	} {
		cfg := &config.AppConfig{Preview: &config.PreviewConfig{Egress: c.file}}
		if got, err := previewEgress(previewDeployOpts{egress: c.flag}, cfg); err != nil || string(got) != c.want {
			t.Errorf("file %q, flag %q: got %q (%v), want %q", c.file, c.flag, got, err, c.want)
		}
	}
	called := false
	cmd := newPreviewDeployCmdWith(func(string, previewDeployOpts) error { called = true; return nil })
	cmd.SetArgs([]string{"b", "--egress", "everything"})
	cmd.SilenceErrors, cmd.SilenceUsage = true, true
	if err := cmd.Execute(); err == nil || called {
		t.Error("an unknown --egress value reached the deploy")
	}
}
