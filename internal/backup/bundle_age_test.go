package backup

import (
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/useteploy/teploy/internal/ssh"
)

type bundleKeyExecutor struct {
	ssh.Executor
	keyDir string
}

func (e bundleKeyExecutor) RunStream(ctx context.Context, command string, stdout, stderr io.Writer) error {
	return e.Executor.RunStream(ctx, strings.ReplaceAll(command, "/etc/teploy", e.keyDir), stdout, stderr)
}

func TestWrapBundleAgeKeysChecksHybridPresence(t *testing.T) {
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("bash is required")
	}
	dir := t.TempDir()
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	// The integration gate exercises real age. This stand-in detects whether
	// the wrapper attempted to pass any identities to the encryption command.
	if err := os.WriteFile(filepath.Join(dir, "age"), []byte("#!/bin/sh\ncat > \"$4\"\necho warning >&2\n"), 0700); err != nil {
		t.Fatal(err)
	}
	classical := filepath.Join(dir, "age-key")
	if err := os.WriteFile(classical, []byte("classical fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	host := bundleKeyExecutor{Executor: ssh.NewLocalExecutor(), keyDir: dir}
	for _, tc := range []struct {
		name, recipient, wantMode string
		hybrid, active            bool
	}{
		{"classical", "age1fixture", "classical", false, false},
		{"dormant hybrid refusal", "age1fixture", "", true, false},
		{"active hybrid refusal", "age1fixture", "", true, true},
		{"hybrid recovery", "age1pq1fixture", "hybrid", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for name, present := range map[string]bool{"age-pq-key": tc.hybrid, "age-write-pq": tc.active} {
				if present {
					path := filepath.Join(dir, name)
					if err := os.WriteFile(path, []byte("hybrid fixture"), 0600); err != nil {
						t.Fatal(err)
					}
					t.Cleanup(func() { os.Remove(path) })
				}
			}
			wrapped := filepath.Join(t.TempDir(), "wrapped")
			mode, err := wrapBundleAgeKeys(context.Background(), host, classical, tc.recipient, wrapped)
			if tc.wantMode == "" {
				if err == nil || !strings.Contains(err.Error(), "refusing to wrap a hybrid age private key under a classical recovery recipient") {
					t.Fatalf("expected explicit refusal, got %v", err)
				}
				if _, err := os.Stat(wrapped); !os.IsNotExist(err) {
					t.Fatalf("wrapper attempted encryption: %v", err)
				}
				return
			}
			if err != nil || mode != tc.wantMode {
				t.Fatalf("wrap = %q, %v", mode, err)
			}
			want := "classical fixture"
			if tc.hybrid {
				want += "hybrid fixture"
			}
			got, err := os.ReadFile(wrapped)
			if err != nil || string(got) != want {
				t.Fatalf("wrong identities sent to encryption: %v", err)
			}
		})
	}
}
