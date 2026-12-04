//go:build linux

package secret

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/useteploy/teploy/internal/ssh"
)

type secretDirectoryExecutor struct {
	ssh.Executor
	root string
}

func (e secretDirectoryExecutor) Run(ctx context.Context, cmd string) (string, error) {
	return e.Executor.Run(ctx, strings.ReplaceAll(cmd, deploymentsDir, e.root))
}

func TestRemoveWaitsForRekeyPublication(t *testing.T) {
	flock, err := exec.LookPath("flock")
	if err != nil {
		t.Skip("flock is required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	root := t.TempDir()
	host := ssh.NewLocalExecutor()
	dir := filepath.Join(root, "app", "secrets")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "KEY.age")
	if err := os.WriteFile(path, []byte("original"), 0600); err != nil {
		t.Fatal(err)
	}
	ready, release, blocked := filepath.Join(root, "ready"), filepath.Join(root, "release"), filepath.Join(root, "blocked")
	// Model the rekey critical section between reading and publishing. Use
	// the production lock preamble and hold it across the replacement rename.
	holder := make(chan error, 1)
	publish := strings.ReplaceAll(secretFileLock, "flock -x 9", shell(flock)+" -x 9") + `
cat "$p" > /dev/null
touch "$2"
until [ -e "$3" ]; do sleep .01; done
printf replacement > "$p.new"
mv "$p.new" "$p"`
	go func() {
		_, err := host.Run(ctx, "sh -c "+shell(publish)+" sh "+shell(path)+" "+shell(ready)+" "+shell(release))
		holder <- err
	}()
	wait := func(path string) {
		t.Helper()
		if _, err := host.Run(ctx, "until [ -e "+shell(path)+" ]; do sleep .01; done"); err != nil {
			t.Fatalf("waiting for %s: %v", filepath.Base(path), err)
		}
	}
	wait(ready)
	probe := "#!/bin/sh\nif " + shell(flock) + " -nx 9; then exit 0; fi\ntouch " + shell(blocked) + "\nexec " + shell(flock) + " \"$@\"\n"
	if err := os.WriteFile(filepath.Join(root, "flock"), []byte(probe), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", root+":"+os.Getenv("PATH"))
	mgr := NewManager(secretDirectoryExecutor{Executor: host, root: root})
	type result struct {
		removed bool
		err     error
	}
	deletion := make(chan result, 1)
	go func() {
		removed, err := mgr.Remove(ctx, "app", "KEY")
		deletion <- result{removed, err}
	}()
	wait(blocked)
	if err := os.WriteFile(release, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := <-holder; err != nil {
		t.Fatal(err)
	}
	if got := <-deletion; got.err != nil || !got.removed {
		t.Fatalf("Remove = %t, %v", got.removed, got.err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("secret survived removal: %v", err)
	}
}
