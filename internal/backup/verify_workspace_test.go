package backup

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/useteploy/teploy/internal/ssh"
)

// needShell skips the real-shell tests where the tools they drive are missing.
func needShell(t *testing.T, tools ...string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("POSIX shell test")
	}
	for _, tool := range append([]string{"sh", "ps", "awk"}, tools...) {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s not available", tool)
		}
	}
}

// verifyWorkspaceDir makes a private verify tmp dir and a workspace in it.
func verifyWorkspaceDir(t *testing.T) (base, ws string) {
	t.Helper()
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("TEPLOY_VERIFY_TMPDIR", base)
	ws = base + "/teploy-verify.abc123XY"
	if err := os.Mkdir(ws, 0o700); err != nil {
		t.Fatal(err)
	}
	return base, ws
}

// tarGz builds a .tar.gz holding n regular files.
func tarGz(t *testing.T, n int) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for i := 0; i < n; i++ {
		body := []byte(strings.Repeat("secret-plaintext ", 100))
		if err := tw.WriteHeader(&tar.Header{Name: "data/f" + string(rune('a'+i)), Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		tw.Write(body)
	}
	tw.Close()
	gz.Close()
	return buf.Bytes()
}

// fakeAWS puts an `aws` on PATH that serves obj from a bucket listing it once,
// recording sum as the stored checksum.
func fakeVerifyAWS(t *testing.T, obj []byte, sum string) {
	fakeVerifyAWSNamed(t, obj, sum, "20260710-040000.tar.gz")
}

func fakeVerifyAWSNamed(t *testing.T, obj []byte, sum, name string) {
	t.Helper()
	dir := t.TempDir()
	objPath := filepath.Join(dir, "object")
	if err := os.WriteFile(objPath, obj, 0o600); err != nil {
		t.Fatal(err)
	}
	script := "#!/bin/sh\ncase \"$1 $2\" in\n" +
		"'s3 ls') echo '2026-07-10 04:00:01 4096 " + name + "';;\n" +
		"'s3 cp') cat '" + objPath + "';;\n" +
		"'s3api head-object') printf '{\"ContentLength\":%d,\"Metadata\":{\"sha256\":\"" + sum + "\"}}' " + "4096;;\n" +
		"*) exit 2;;\nesac\n"
	if err := os.WriteFile(filepath.Join(dir, "aws"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
}

func sha256Hex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// noPlaintext fails when anything but the workspace's bookkeeping files is in ws.
func noPlaintext(t *testing.T, ws string) {
	t.Helper()
	entries, _ := os.ReadDir(ws)
	for _, e := range entries {
		n := e.Name()
		if strings.HasPrefix(n, "rc.") || n == "sum" || n == "sum.fifo" {
			continue
		}
		t.Errorf("verification wrote %s to disk", n)
	}
	filepath.Walk(ws, func(p string, info os.FileInfo, err error) error {
		if err == nil && info.Mode().IsRegular() {
			if b, _ := os.ReadFile(p); bytes.Contains(b, []byte("secret-plaintext")) {
				t.Errorf("plaintext on disk in %s", p)
			}
		}
		return nil
	})
}

// Bug: a volume verify extracted the whole archive (25 GB of plaintext for
// observe-minio) into /var/tmp. It now streams: download | gunzip | tar -t,
// with the checksum computed on the way through, and nothing lands on disk.
func TestStreamVerifyVolume_RealShell_NoPlaintextOnDisk(t *testing.T) {
	needShell(t, "tar", "gzip", "mkfifo", "sha256sum", "tee")
	_, ws := verifyWorkspaceDir(t)
	obj := tarGz(t, 5)
	fakeVerifyAWS(t, obj, sha256Hex(obj))

	res := &VerifyResult{Date: "20260710-040000", series: "myapp/accessories/thing/"}
	c := NewClient(ssh.NewLocalExecutor(), io.Discard)
	if err := c.verifyVolume(context.Background(), res, S3Config{Bucket: "b", Region: "us-east-1"}, ws); err != nil {
		t.Fatalf("verifyVolume: %v", err)
	}
	if res.Metric != "files=5" {
		t.Fatalf("metric = %q, want files=5", res.Metric)
	}
	noPlaintext(t, ws)
}

func TestStreamVerifyVolume_RealShell_CorruptAndChecksum(t *testing.T) {
	needShell(t, "tar", "gzip", "mkfifo", "sha256sum", "tee")
	obj := tarGz(t, 3)
	c := NewClient(ssh.NewLocalExecutor(), io.Discard)

	t.Run("truncated", func(t *testing.T) {
		_, ws := verifyWorkspaceDir(t)
		cut := obj[:len(obj)/2]
		fakeVerifyAWS(t, cut, sha256Hex(cut))
		res := &VerifyResult{Date: "20260710-040000", series: "myapp/accessories/thing/"}
		if err := c.verifyVolume(context.Background(), res, S3Config{Bucket: "b", Region: "us-east-1"}, ws); err == nil {
			t.Fatal("a truncated archive verified")
		}
	})
	t.Run("checksum mismatch", func(t *testing.T) {
		_, ws := verifyWorkspaceDir(t)
		fakeVerifyAWS(t, obj, strings.Repeat("0", 64))
		res := &VerifyResult{Date: "20260710-040000", series: "myapp/accessories/thing/"}
		err := c.verifyVolume(context.Background(), res, S3Config{Bucket: "b", Region: "us-east-1"}, ws)
		if err == nil || !strings.Contains(err.Error(), "checksum") {
			t.Fatalf("checksum mismatch not caught: %v", err)
		}
	})
}

// The cleanup kills server processes still working in the workspace (a
// cancelled SSH session leaves its tar running) and removes it, and never
// kills itself (its own command line does not name the path).
func TestVerifyCleanup_RealShell_KillsWorkersAndRemoves(t *testing.T) {
	needShell(t, "sleep")
	_, ws := verifyWorkspaceDir(t)
	os.WriteFile(ws+"/backup.pgdump", []byte("secret-plaintext"), 0o600)
	worker := exec.Command("sh", "-c", "sleep 300; cat "+ws+"/backup.pgdump")
	if err := worker.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- worker.Wait() }()
	defer worker.Process.Kill()

	wsShell, err := verifyWorkspaceShell(ws)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(wsShell, ws) {
		t.Fatalf("the quoted workspace must not contain the literal path: %s", wsShell)
	}
	c := NewClient(ssh.NewLocalExecutor(), io.Discard)
	if _, err := c.exec.Run(context.Background(), verifyCleanupScript(wsShell, "teploy-backup-verify-x", "owner", true)); err != nil {
		t.Fatalf("cleanup: %v", err)
	}
	if _, err := os.Stat(ws); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("workspace survived cleanup: %v", err)
	}
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("a process working in the workspace survived cleanup")
	}
}

// The workspace is 0700, carries its expiry, and has a detached reaper that
// removes it even when the CLI is killed outright (SIGKILL runs no defer).
func TestVerifyPrepare_RealShell_ReaperRemovesWorkspace(t *testing.T) {
	needShell(t, "sleep")
	_, ws := verifyWorkspaceDir(t)
	os.Chmod(ws, 0o755)
	wsShell, _ := verifyWorkspaceShell(ws)
	c := NewClient(ssh.NewLocalExecutor(), io.Discard)
	// deadline -verifyReaperGrace+1s: the reaper fires after about a second.
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := c.exec.Run(ctx, prepareVerifyWorkspaceScript(wsShell, "teploy-backup-verify-x", "owner", -verifyReaperGrace+time.Second)); err != nil {
		t.Fatalf("prepare: %v", err)
	}
	info, err := os.Stat(ws)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o700 {
		t.Fatalf("workspace mode %v, want 0700", info.Mode().Perm())
	}
	for _, f := range []string{workspaceExpiry, verifyReaperFile} {
		if _, err := os.Stat(ws + "/" + f); err != nil {
			t.Fatalf("missing %s: %v", f, err)
		}
	}
	os.WriteFile(ws+"/backup.pgdump", []byte("secret-plaintext"), 0o600)
	for i := 0; i < 50; i++ {
		if _, err := os.Stat(ws); errors.Is(err, os.ErrNotExist) {
			return
		}
		time.Sleep(200 * time.Millisecond)
	}
	t.Fatal("the reaper never removed the workspace")
}

// The startup sweep removes expired or old workspaces nobody uses, and keeps
// live ones and ones a process is still working in.
func TestSweepStaleVerifyWorkspaces_RealShell(t *testing.T) {
	needShell(t, "sleep", "find", "touch")
	base, _ := verifyWorkspaceDir(t)
	mk := func(name, expires string) string {
		d := base + "/teploy-verify." + name
		os.MkdirAll(d, 0o700)
		os.WriteFile(d+"/backup.tar.gz", []byte("secret-plaintext"), 0o600)
		if expires != "" {
			os.WriteFile(d+"/"+workspaceExpiry, []byte(expires+"\n"), 0o600)
		}
		return d
	}
	past := "1"
	future := "9999999999"
	expired := mk("expired1", past)
	live := mk("live0001", future)
	busy := mk("busy0001", past)
	oldNoMarker := mk("oldnomk1", "")
	freshNoMarker := mk("freshnm1", "")
	old := time.Now().Add(-7 * time.Hour)
	os.Chtimes(oldNoMarker, old, old)

	worker := exec.Command("sh", "-c", "sleep 300; cat "+busy+"/backup.tar.gz")
	if err := worker.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { worker.Process.Kill(); worker.Wait() }()
	time.Sleep(100 * time.Millisecond)

	c := NewClient(ssh.NewLocalExecutor(), io.Discard)
	removed := c.SweepStaleVerifyWorkspaces(context.Background())
	gone := func(d string) bool { _, err := os.Stat(d); return errors.Is(err, os.ErrNotExist) }
	if !gone(expired) || !gone(oldNoMarker) {
		t.Errorf("stale workspaces kept (removed %v)", removed)
	}
	if gone(live) || gone(busy) || gone(freshNoMarker) {
		t.Errorf("a live or in-use workspace was removed (removed %v)", removed)
	}
}

// Bug: a cancelled verification (SIGTERM/SIGINT cancel ctx, or the deadline)
// must still remove its workspace and scratch.
func TestVerifyBackup_CancelledStillCleansUp(t *testing.T) {
	mock := newStoreMock("1.2.3.4",
		ssh.MockCommand{Match: "aws s3 ls", Output: "2026-07-10 04:00:01 4096 20260710-040000.tar.gz\n"},
		ssh.MockCommand{Match: "umask 077; mktemp -d", Output: "/var/tmp/teploy-verify.test\n"},
		ssh.MockCommand{Match: "which aws", Output: "/usr/bin/aws\n"},
		ssh.MockCommand{Match: "docker inspect -f '{{.Config.Image}}'", Output: "some/custom-thing:1\n"},
		ssh.MockCommand{Match: "docker inspect -f '{{range .Config.Env}}", Output: "\n"},
	)
	ctx, cancel := context.WithCancel(context.Background())
	exec := cancelOnStream{mock, cancel}
	res, err := NewClient(exec, io.Discard).VerifyBackup(ctx, "myapp", "thing", "20260710-040000", S3Config{Bucket: "b", Region: "us-east-1"})
	if err != nil {
		t.Fatalf("VerifyBackup: %v", err)
	}
	if res.OK {
		t.Fatal("a cancelled verification passed")
	}
	var cleaned bool
	for _, call := range mock.Calls {
		if strings.HasPrefix(call, ": teploy-verify-cleanup") && strings.Contains(call, `rm -rf -- "$ws"`) && strings.Contains(call, "'/var/tmp/teploy-verify.''test'") {
			cleaned = true
		}
	}
	if !cleaned {
		t.Fatalf("no cleanup after cancellation: %v", mock.Calls)
	}
}

// cancelOnStream cancels the verification's context while the archive is
// being read, as a SIGTERM would, and fails that command.
type cancelOnStream struct {
	*ssh.MockExecutor
	cancel context.CancelFunc
}

func (e cancelOnStream) Run(ctx context.Context, cmd string) (string, error) {
	if strings.HasPrefix(cmd, ": teploy-verify-stream") {
		e.MockExecutor.Calls = append(e.MockExecutor.Calls, cmd)
		e.cancel()
		return "", context.Canceled
	}
	if err := ctx.Err(); err != nil && !strings.HasPrefix(cmd, ": teploy-verify-cleanup") {
		return "", err
	}
	return e.MockExecutor.Run(ctx, cmd)
}

// Bug: omni_postgres's omni_v2_citest (an empty CI database with its own
// series) reported "restored database has zero tables" as a failed backup.
// An empty dump is a warning on a passing result; a dump that defines tables
// the restore lost still fails.
func TestVerifyBackup_EmptyPostgresDumpIsWarning(t *testing.T) {
	for _, tc := range []struct {
		name   string
		toc    string
		wantOK bool
	}{
		{"empty dump", ";\n; Archive created\n; dbname: omni_v2_citest\n3; 2615 2200 SCHEMA - public pg_database_owner\n", true},
		{"dump with tables", "; dbname: omni_v2\n215; 1259 16390 TABLE public users postgres\n3001; 0 16390 TABLE DATA public users postgres\n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mock := newStoreMock("1.2.3.4",
				ssh.MockCommand{Match: "umask 077; mktemp -d", Output: "/var/tmp/teploy-verify.test\n"},
				ssh.MockCommand{Match: "which aws", Output: "/usr/bin/aws\n"},
				ssh.MockCommand{Match: "docker inspect -f '{{.Config.Image}}'", Output: "timescale/timescaledb:2.17.2-pg17\n"},
				ssh.MockCommand{Match: "docker inspect -f '{{range .Config.Env}}", Output: "PG_MAJOR=17\nPOSTGRES_PASSWORD=pw\nPOSTGRES_DB=omni_v2\nPOSTGRES_USER=postgres\n"},
				ssh.MockCommand{Match: "aws s3 ls", Output: "2026-12-06 02:40:49  13910 20261206-024049-05b9536506b101e4.pgdump.age\n"},
				ssh.MockCommand{Match: "aws s3 cp", Output: "done\n"},
				ssh.MockCommand{Match: "umask 077; age -d", Output: ""},
				ssh.MockCommand{Match: "rm -f", Output: ""},
				ssh.MockCommand{Match: "docker run -d", Output: ""},
				ssh.MockCommand{Match: "for i in $(seq", Output: ""},
				ssh.MockCommand{Match: "docker exec -i 'teploy-backup-verify-", Output: "; dbname: x\n"},
				ssh.MockCommand{Match: "docker exec", Output: "170004\n"},
			)
			client := NewClient(emptyPGExec{mock, tc.toc}, io.Discard)
			res, err := client.VerifyBackupDatabase(context.Background(), AdoptedApp, "omni_postgres", "", "omni_v2_citest", S3Config{Bucket: "b", Region: "us-east-1"})
			if err != nil {
				t.Fatalf("VerifyBackupDatabase: %v", err)
			}
			if res.OK != tc.wantOK {
				t.Fatalf("ok=%v want %v (detail %q)", res.OK, tc.wantOK, res.Detail)
			}
			if tc.wantOK {
				if res.Warning == "" || !strings.Contains(res.Warning, "omni_v2_citest is empty") || res.Metric != "tables=0 (empty dump)" {
					t.Fatalf("an empty dump must pass with a clear warning: %+v", res)
				}
			} else if !strings.Contains(res.Detail, "dump defines 1") {
				t.Fatalf("detail %q", res.Detail)
			}
		})
	}
}

// emptyPGExec answers a scratch restore that left zero tables, and the dump's
// table of contents.
type emptyPGExec struct {
	*ssh.MockExecutor
	toc string
}

func (e emptyPGExec) Run(ctx context.Context, cmd string) (string, error) {
	switch {
	case strings.Contains(cmd, "current_setting('\"'\"'server_version_num"):
		e.MockExecutor.Calls = append(e.MockExecutor.Calls, cmd)
		return "170004|t|t\n", nil
	case strings.Contains(cmd, "information_schema.tables"):
		e.MockExecutor.Calls = append(e.MockExecutor.Calls, cmd)
		return "0\n", nil
	case strings.HasSuffix(strings.SplitN(cmd, " < ", 2)[0], "pg_restore -l"):
		e.MockExecutor.Calls = append(e.MockExecutor.Calls, cmd)
		return e.toc, nil
	}
	return e.MockExecutor.Run(ctx, cmd)
}

// An encrypted volume archive is decrypted in the stream too: neither the
// ciphertext nor the plaintext is written to disk.
func TestStreamVerifyVolume_RealShell_Encrypted(t *testing.T) {
	needShell(t, "tar", "gzip", "mkfifo", "sha256sum", "tee", "age", "age-keygen")
	_, ws := verifyWorkspaceDir(t)
	keyDir := t.TempDir()
	key := filepath.Join(keyDir, "key")
	if out, err := exec.Command("age-keygen", "-o", key).CombinedOutput(); err != nil {
		t.Fatalf("age-keygen: %v %s", err, out)
	}
	recip, err := exec.Command("age-keygen", "-y", key).Output()
	if err != nil {
		t.Fatal(err)
	}
	enc := exec.Command("age", "-r", strings.TrimSpace(string(recip)))
	enc.Stdin = bytes.NewReader(tarGz(t, 4))
	obj, err := enc.Output()
	if err != nil {
		t.Fatal(err)
	}
	fakeVerifyAWSNamed(t, obj, sha256Hex(obj), "20260710-040000.tar.gz.age")
	res := &VerifyResult{Date: "20260710-040000", series: "myapp/accessories/thing/"}
	c := NewClient(ssh.NewLocalExecutor(), io.Discard)
	vals, err := c.streamVerifyObject(context.Background(), res, S3Config{Bucket: "b", Region: "us-east-1", ExtraIdentity: key}, ws,
		`{ tar -tvf -; echo $? > "$ws/rc.use"; cat >/dev/null; } | awk '/^-/ {n++} END {print "files=" n+0}'`, ".tar.gz")
	if err != nil {
		t.Fatalf("stream: %v", err)
	}
	if vals["files"] != "4" || !res.Encrypted {
		t.Fatalf("files=%s encrypted=%v", vals["files"], res.Encrypted)
	}
	noPlaintext(t, ws)
}
