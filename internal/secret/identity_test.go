package secret

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/useteploy/teploy/internal/ssh"
)

func TestLocateIdentityStates(t *testing.T) {
	const probe = "if [ -r '/etc/teploy/age-key' ]"
	cases := []struct {
		out  string
		want string
	}{
		{"new", identityNew},
		{"legacy", identityLegacy},
		{"moved", identityMoved},
		{"absent", identityAbsent},
	}
	for _, tc := range cases {
		mock := ssh.NewMockExecutor("h", ssh.MockCommand{Match: probe, Output: tc.out})
		got, err := locateIdentity(context.Background(), mock)
		if err != nil || got != tc.want {
			t.Errorf("probe %q: got %q (%v), want %q", tc.out, got, err, tc.want)
		}
	}
	mock := ssh.NewMockExecutor("h", ssh.MockCommand{Match: probe, Output: "garbage"})
	if _, err := locateIdentity(context.Background(), mock); err == nil {
		t.Error("unrecognized framing must be an error, never an absence signal")
	}
}

func TestResolveIdentity(t *testing.T) {
	const probe = "if [ -r '/etc/teploy/age-key' ]"
	for _, tc := range []struct{ out, want string }{
		{"new", IdentityPath},
		{"legacy", LegacyIdentityPath},
		{"moved", ""},
		{"absent", ""},
	} {
		mock := ssh.NewMockExecutor("h", ssh.MockCommand{Match: probe, Output: tc.out})
		got, err := ResolveIdentity(context.Background(), mock)
		if err != nil || got != tc.want {
			t.Errorf("probe %q: got %q (%v), want %q", tc.out, got, err, tc.want)
		}
	}
}

// TestHasLegacyIdentity pins the setup probe: only a file still holding
// a private key counts; the public-key marker a migration leaves behind
// must read as "nothing to do".
func TestHasLegacyIdentity(t *testing.T) {
	const probe = "if [ -r '/deployments/.age-key' ]"
	for _, tc := range []struct {
		out  string
		want bool
	}{
		{"yes", true},
		{"no", false},
	} {
		mock := ssh.NewMockExecutor("h", ssh.MockCommand{Match: probe, Output: tc.out})
		got, err := HasLegacyIdentity(context.Background(), mock)
		if err != nil || got != tc.want {
			t.Errorf("probe %q: got %v (%v), want %v", tc.out, got, err, tc.want)
		}
	}
}

// shellSandbox runs one of the generated scripts under a real /bin/sh
// with the fixed identity paths redirected into dir, so shell syntax and
// control flow are exercised exactly as a server would run them.
type shellSandbox struct {
	dir     string
	newDir  string
	legacy  string
	deploys string
}

func newShellSandbox(t *testing.T) *shellSandbox {
	t.Helper()
	for _, bin := range []string{"age", "age-keygen"} {
		if _, err := exec.LookPath(bin); err != nil {
			t.Skip(bin + " not installed")
		}
	}
	s := &shellSandbox{dir: t.TempDir()}
	s.newDir = filepath.Join(s.dir, "etc", "teploy")
	s.deploys = filepath.Join(s.dir, "deployments")
	s.legacy = filepath.Join(s.deploys, ".age-key")
	if err := os.MkdirAll(s.deploys, 0o755); err != nil {
		t.Fatal(err)
	}
	return s
}

func (s *shellSandbox) rewrite(script string) string {
	r := strings.ReplaceAll(script, deploymentsDir, s.deploys)
	r = strings.ReplaceAll(r, IdentityDir, s.newDir)
	if runtime.GOOS != "linux" {
		// The scripts target Linux servers (GNU mv -fT, ln -T, flock);
		// keep them unmodified on Linux and adapt only for macOS sandboxes.
		r = strings.ReplaceAll(r, "mv -fT -- ", "mv -f ")
		r = strings.ReplaceAll(r, "ln -T -- ", "ln -- ")
		r = strings.ReplaceAll(r, "flock -x 9", ":")
	}
	return r
}

func (s *shellSandbox) run(t *testing.T, script string) string {
	t.Helper()
	out, err := exec.Command("/bin/sh", "-c", s.rewrite(script)).CombinedOutput()
	if err != nil {
		t.Fatalf("script failed: %v: %s", err, out)
	}
	return strings.TrimSpace(string(out))
}

func (s *shellSandbox) tryRun(script string) (string, error) {
	out, err := exec.Command("/bin/sh", "-c", s.rewrite(script)).CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

func (s *shellSandbox) keygen(t *testing.T, path string) {
	t.Helper()
	help, _ := exec.Command("age-keygen", "-help").CombinedOutput()
	args := []string{"-o", path}
	if strings.Contains(string(help), "-pq=false") {
		args = []string{"-pq=false", "-o", path}
	}
	if out, err := exec.Command("age-keygen", args...).CombinedOutput(); err != nil {
		t.Fatalf("age-keygen %s: %v: %s", path, err, out)
	}
}

func TestGenerateIdentityScriptPrefersNewLocation(t *testing.T) {
	s := newShellSandbox(t)
	got := s.run(t, generateIdentityScript)
	want := filepath.Join(s.newDir, "age-key")
	if got != want {
		t.Fatalf("generated at %q, want %q", got, want)
	}
	if fi, err := os.Stat(want); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("key mode: %v (%v)", fi, err)
	}
	if fi, err := os.Stat(s.newDir); err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatalf("dir mode: %v (%v)", fi, err)
	}
	if loc := s.run(t, locateIdentityScript); loc != identityNew {
		t.Fatalf("locate after generate = %q", loc)
	}
}

func TestGenerateIdentityScriptFallsBackToLegacy(t *testing.T) {
	s := newShellSandbox(t)
	// /etc is not writable for the sandbox: point the new dir at a file's
	// path so mkdir fails and the legacy branch runs.
	script := strings.ReplaceAll(s.rewrite(generateIdentityScript), s.newDir, s.legacy+".blocked-file")
	if err := os.WriteFile(s.legacy+".blocked-file", []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command("/bin/sh", "-c", script).CombinedOutput()
	if err != nil {
		t.Fatalf("generate fallback: %v: %s", err, out)
	}
	if strings.TrimSpace(string(out)) != s.legacy {
		t.Fatalf("generated at %q, want legacy %q", out, s.legacy)
	}
	if _, err := os.Stat(s.legacy); err != nil {
		t.Fatal(err)
	}
}

func TestMigrateIdentityScriptMovesAndMarks(t *testing.T) {
	s := newShellSandbox(t)
	s.keygen(t, s.legacy)
	oldKey, _ := os.ReadFile(s.legacy)

	if out := s.run(t, fmt.Sprintf(migrateScript, "", "")); out != "migrated" {
		t.Fatalf("migrate said %q", out)
	}
	newKey, err := os.ReadFile(filepath.Join(s.newDir, "age-key"))
	if err != nil {
		t.Fatal(err)
	}
	if string(newKey) != string(oldKey) {
		t.Fatal("the migrated key differs from the legacy key")
	}
	if fi, err := os.Stat(filepath.Join(s.newDir, "age-key")); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("key mode: %v (%v)", fi, err)
	}
	// The migrate script leaves the legacy file untouched; writeMarker
	// replaces it. Simulate the full MigrateIdentity flow's second half.
	if out, err := exec.Command("/bin/sh", "-c", fmt.Sprintf(s.rewrite(writeMarkerScript), "")).CombinedOutput(); err != nil {
		t.Fatalf("marker: %v: %s", err, out)
	}
	marker, _ := os.ReadFile(s.legacy)
	if strings.Contains(string(marker), "AGE-SECRET-KEY-") {
		t.Fatal("the marker must not hold the private key")
	}
	if !strings.Contains(string(marker), strings.TrimSpace(recipientOf(t, string(newKey)))) {
		t.Fatalf("the marker must carry the public key for older CLIs:\n%s", marker)
	}
	if loc := s.run(t, locateIdentityScript); loc != identityNew {
		t.Fatalf("locate after migrate = %q", loc)
	}
	// With the new key unreadable (chmod 000 + non-root semantics cannot
	// be simulated as root), at least the framing stays valid.
	_ = os.Chmod(filepath.Join(s.newDir, "age-key"), 0o600)
}

func recipientOf(t *testing.T, key string) string {
	t.Helper()
	out, err := exec.Command("age-keygen", "-y").Output()
	if err == nil && strings.TrimSpace(string(out)) != "" {
		return strings.TrimSpace(string(out))
	}
	cmd := exec.Command("age-keygen", "-y", "-")
	cmd.Stdin = strings.NewReader(key)
	out, err = cmd.CombinedOutput()
	if err != nil {
		t.Skipf("age-keygen -y failed: %v: %s", err, out)
	}
	return strings.TrimSpace(string(out))
}

func TestMigrateIdentityScriptRefusesNonIdentity(t *testing.T) {
	s := newShellSandbox(t)
	if err := os.WriteFile(s.legacy, []byte("not a key\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := s.tryRun(fmt.Sprintf(migrateScript, "", ""))
	if err != nil {
		t.Fatalf("migrate: %v: %s", err, out)
	}
	if out != "not-an-identity" {
		t.Fatalf("migrate said %q, want not-an-identity", out)
	}
	if _, err := os.Stat(filepath.Join(s.newDir, "age-key")); !os.IsNotExist(err) {
		t.Fatal("nothing may be migrated from a non-identity file")
	}
}

func TestInstallBundledKeyScript(t *testing.T) {
	s := newShellSandbox(t)
	src := filepath.Join(s.dir, "bundled-key")
	s.keygen(t, src)
	script := fmt.Sprintf(s.rewrite(installBundledKeyScript), quote(src), "classical")
	out, err := exec.Command("/bin/sh", "-c", script).CombinedOutput()
	if err != nil {
		t.Fatalf("install: %v: %s", err, out)
	}
	if strings.TrimSpace(string(out)) != filepath.Join(s.newDir, "age-key") {
		t.Fatalf("installed at %q", out)
	}
	installed, err := os.ReadFile(filepath.Join(s.newDir, "age-key"))
	if err != nil {
		t.Fatal(err)
	}
	srcBytes, _ := os.ReadFile(src)
	if recipientOf(t, string(installed)) != recipientOf(t, string(srcBytes)) {
		t.Fatal("installed key does not match bundled source key")
	}
	// A second install must fail (ln -T refuses to replace), never swap keys.
	other := filepath.Join(s.dir, "other-key")
	s.keygen(t, other)
	script2 := fmt.Sprintf(s.rewrite(installBundledKeyScript), quote(other), "classical")
	if out, err := exec.Command("/bin/sh", "-c", script2).CombinedOutput(); err == nil {
		t.Fatalf("a key already exists; install must fail, got %q", out)
	}
	cur, _ := os.ReadFile(filepath.Join(s.newDir, "age-key"))
	if string(cur) != string(installed) {
		t.Fatal("an existing key was replaced")
	}
}

func TestMigrateIdentityScriptRefusesToOverwriteExisting(t *testing.T) {
	s := newShellSandbox(t)
	if err := os.MkdirAll(s.newDir, 0o700); err != nil {
		t.Fatal(err)
	}
	existingPath := filepath.Join(s.newDir, "age-key")
	s.keygen(t, existingPath)
	existingBytes, _ := os.ReadFile(existingPath)
	s.keygen(t, s.legacy)

	out, err := s.tryRun(fmt.Sprintf(migrateScript, "", ""))
	if err != nil {
		t.Fatalf("migrate with different existing key: %v: %s", err, out)
	}
	if out != "different-keys" {
		t.Fatalf("migrate said %q, want different-keys", out)
	}
	after, _ := os.ReadFile(existingPath)
	if string(after) != string(existingBytes) {
		t.Fatal("existing destination key was overwritten")
	}

	// Same key at both paths reports same-key without replacing the destination.
	if err := os.WriteFile(s.legacy, existingBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	out, err = s.tryRun(fmt.Sprintf(migrateScript, "", ""))
	if err != nil {
		t.Fatalf("migrate with same existing key: %v: %s", err, out)
	}
	if out != "same-key" {
		t.Fatalf("migrate said %q, want same-key", out)
	}
	if out := s.run(t, bothKeysScript); out != "same-key" {
		t.Fatalf("bothKeysScript said %q, want same-key", out)
	}

	// Forged public-key comment on a different private key must report different-keys.
	otherPath := filepath.Join(s.dir, "other")
	s.keygen(t, otherPath)
	otherBytes, _ := os.ReadFile(otherPath)
	forged := strings.Replace(string(otherBytes), recipientOf(t, string(otherBytes)), recipientOf(t, string(existingBytes)), 1)
	if err := os.WriteFile(s.legacy, []byte(forged), 0o600); err != nil {
		t.Fatal(err)
	}
	if out := s.run(t, bothKeysScript); out != "different-keys" {
		t.Fatalf("bothKeysScript trusted forged comment: got %q, want different-keys", out)
	}

	// Symlink destination pointing to legacy key must be rejected by bothKeysScript,
	// migrateScript, and writeMarkerScript so the only private key is never discarded.
	if err := os.WriteFile(s.legacy, existingBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(existingPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(s.legacy, existingPath); err != nil {
		t.Fatal(err)
	}
	if out := s.run(t, bothKeysScript); out != "different-keys" {
		t.Fatalf("bothKeysScript followed symlink: got %q, want different-keys", out)
	}
	if out := s.run(t, fmt.Sprintf(migrateScript, "", "")); out != "different-keys" {
		t.Fatalf("migrateScript followed symlink: got %q, want different-keys", out)
	}
	if _, err := s.tryRun(fmt.Sprintf(writeMarkerScript, "")); err == nil {
		t.Fatal("writeMarkerScript must fail when destination is a symlink to legacy")
	}

	// Hardlink destination sharing the legacy inode must also be rejected.
	if err := os.Remove(existingPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(s.legacy, existingPath); err != nil {
		t.Fatal(err)
	}
	if out := s.run(t, bothKeysScript); out != "different-keys" {
		t.Fatalf("bothKeysScript accepted hardlink: got %q, want different-keys", out)
	}
	if out := s.run(t, fmt.Sprintf(migrateScript, "", "")); out != "different-keys" {
		t.Fatalf("migrateScript accepted hardlink: got %q, want different-keys", out)
	}
	if _, err := s.tryRun(fmt.Sprintf(writeMarkerScript, "")); err == nil {
		t.Fatal("writeMarkerScript must fail when destination and legacy share an inode")
	}

	// Directory at destination must report different-keys and never link inside it.
	if err := os.Remove(existingPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(existingPath, 0o700); err != nil {
		t.Fatal(err)
	}
	if out := s.run(t, fmt.Sprintf(migrateScript, "", "")); out != "different-keys" {
		t.Fatalf("migrateScript with directory destination said %q, want different-keys", out)
	}
	if entries, err := os.ReadDir(existingPath); err != nil || len(entries) != 0 {
		t.Fatalf("migrateScript wrote inside destination directory: entries=%v err=%v", entries, err)
	}
}

func TestResumeBundledKeyScript(t *testing.T) {
	s := newShellSandbox(t)
	if err := os.MkdirAll(s.newDir, 0o700); err != nil {
		t.Fatal(err)
	}
	pqOut, err := exec.Command("age-keygen", "-pq").Output()
	if err != nil {
		t.Skipf("age-keygen -pq unavailable: %v", err)
	}
	classicalPath := filepath.Join(s.dir, "classical")
	s.keygen(t, classicalPath)
	classicalBytes, _ := os.ReadFile(classicalPath)
	if !strings.Contains(string(classicalBytes), "AGE-SECRET-KEY-1") {
		t.Fatalf("expected classical key, got %s", classicalBytes)
	}
	if !strings.Contains(string(pqOut), "AGE-SECRET-KEY-PQ-1") {
		t.Fatalf("expected hybrid key, got %s", pqOut)
	}
	bundle := filepath.Join(s.dir, "bundle")
	if err := os.WriteFile(bundle, append(classicalBytes, pqOut...), 0o600); err != nil {
		t.Fatal(err)
	}

	// Simulate interruption after publishing age-key only (before age-pq-key and age-write-pq).
	if err := os.WriteFile(filepath.Join(s.newDir, "age-key"), classicalBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	script := fmt.Sprintf(s.rewrite(resumeBundledKeyScript), quote(bundle), "hybrid")
	out, err := exec.Command("/bin/sh", "-c", script).CombinedOutput()
	if err != nil {
		t.Fatalf("resume after partial install: %v: %s", err, out)
	}
	if _, err := os.Stat(filepath.Join(s.newDir, "age-pq-key")); err != nil {
		t.Fatalf("expected missing age-pq-key to be published on resume: %v", err)
	}
	if _, err := os.Stat(filepath.Join(s.newDir, "age-write-pq")); err != nil {
		t.Fatalf("expected age-write-pq marker to be created on resume: %v", err)
	}

	// Simulate interruption immediately before creating age-write-pq (both keys present).
	if err := os.Remove(filepath.Join(s.newDir, "age-write-pq")); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("/bin/sh", "-c", script).CombinedOutput(); err != nil {
		t.Fatalf("resume before marker: %v: %s", err, out)
	}
	if _, err := os.Stat(filepath.Join(s.newDir, "age-write-pq")); err != nil {
		t.Fatalf("expected age-write-pq marker to be recreated: %v", err)
	}

	// A symlink at age-write-pq must fail closed without following the symlink target.
	if err := os.Remove(filepath.Join(s.newDir, "age-write-pq")); err != nil {
		t.Fatal(err)
	}
	sentinel := filepath.Join(s.dir, "marker-target")
	if err := os.Symlink(sentinel, filepath.Join(s.newDir, "age-write-pq")); err != nil {
		t.Fatal(err)
	}
	if _, err := exec.Command("/bin/sh", "-c", script).CombinedOutput(); err == nil {
		t.Fatal("resume must refuse to activate when age-write-pq is a symlink")
	}
	if _, err := os.Stat(sentinel); !os.IsNotExist(err) {
		t.Fatal("resume followed symlink at age-write-pq")
	}

	// A host with a different existing key must remain untouched (no pq key, no marker).
	s2 := newShellSandbox(t)
	if err := os.MkdirAll(s2.newDir, 0o700); err != nil {
		t.Fatal(err)
	}
	s2.keygen(t, filepath.Join(s2.newDir, "age-key"))
	orig, _ := os.ReadFile(filepath.Join(s2.newDir, "age-key"))
	scriptOther := fmt.Sprintf(s2.rewrite(resumeBundledKeyScript), quote(bundle), "hybrid")
	if out, err := exec.Command("/bin/sh", "-c", scriptOther).CombinedOutput(); err != nil {
		t.Fatalf("resume on different host: %v: %s", err, out)
	}
	after, _ := os.ReadFile(filepath.Join(s2.newDir, "age-key"))
	if string(after) != string(orig) {
		t.Fatal("existing host key was modified")
	}
	if _, err := os.Stat(filepath.Join(s2.newDir, "age-pq-key")); !os.IsNotExist(err) {
		t.Fatal("bundle PQ key must not be installed onto a host with a different key")
	}
	if _, err := os.Stat(filepath.Join(s2.newDir, "age-write-pq")); !os.IsNotExist(err) {
		t.Fatal("age-write-pq must not be created on a host with a different key")
	}

	// An unclassifiable legacy entry (symlink or unreadable file) vetoes resume.
	s3 := newShellSandbox(t)
	if err := os.MkdirAll(s3.newDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(s3.newDir, "age-key"), classicalBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(s3.dir, "missing"), s3.legacy); err != nil {
		t.Fatal(err)
	}
	scriptLegacy := fmt.Sprintf(s3.rewrite(resumeBundledKeyScript), quote(bundle), "hybrid")
	if out, err := exec.Command("/bin/sh", "-c", scriptLegacy).CombinedOutput(); err != nil {
		t.Fatalf("resume with dangling legacy symlink: %v: %s", err, out)
	}
	if _, err := os.Stat(filepath.Join(s3.newDir, "age-pq-key")); !os.IsNotExist(err) {
		t.Fatal("unclassifiable legacy entry must veto resume of age-pq-key")
	}
	if _, err := os.Stat(filepath.Join(s3.newDir, "age-write-pq")); !os.IsNotExist(err) {
		t.Fatal("unclassifiable legacy entry must veto resume of age-write-pq")
	}

	// A pre-existing key with the expected secret line plus malformed trailing content
	// must fail full age-keygen -y validation and never activate hybrid writes.
	s4 := newShellSandbox(t)
	if err := os.MkdirAll(s4.newDir, 0o700); err != nil {
		t.Fatal(err)
	}
	malformed := append(append([]byte{}, classicalBytes...), []byte("GARBAGE-LINE\n")...)
	if err := os.WriteFile(filepath.Join(s4.newDir, "age-key"), malformed, 0o600); err != nil {
		t.Fatal(err)
	}
	scriptMalformed := fmt.Sprintf(s4.rewrite(resumeBundledKeyScript), quote(bundle), "hybrid")
	if out, err := exec.Command("/bin/sh", "-c", scriptMalformed).CombinedOutput(); err != nil {
		t.Fatalf("resume with malformed on-disk key: %v: %s", err, out)
	}
	if _, err := os.Stat(filepath.Join(s4.newDir, "age-pq-key")); !os.IsNotExist(err) {
		t.Fatal("malformed on-disk key must not permit resume of age-pq-key")
	}
	if _, err := os.Stat(filepath.Join(s4.newDir, "age-write-pq")); !os.IsNotExist(err) {
		t.Fatal("malformed on-disk key must not activate age-write-pq")
	}
}

func quote(s string) string { return "'" + strings.ReplaceAll(s, "'", "'\"'\"'") + "'" }

func TestMigrateIdentityRendersPrivilegePrefixes(t *testing.T) {
	for _, sudo := range []string{"", "sudo "} {
		t.Run(strings.TrimSpace(sudo)+" migration", func(t *testing.T) {
			mock := ssh.NewMockExecutor("host",
				ssh.MockCommand{Match: locateIdentityScript, Output: identityLegacy},
				ssh.MockCommand{Match: "set -e; umask 077; ", Output: "migrated"},
				ssh.MockCommand{Match: "set -eu; umask 077\n[ -d '/etc/teploy' ]", Output: ""},
			)
			if _, err := MigrateIdentity(context.Background(), mock, os.Stderr, sudo); err != nil {
				t.Fatal(err)
			}
			for _, call := range mock.Calls {
				if strings.Contains(call, "%!") {
					t.Fatalf("invalid format expansion: %s", call)
				}
			}
			for _, want := range []string{sudo + "mkdir -p ", sudo + "chown "} {
				if !strings.Contains(mock.Calls[1], want) {
					t.Fatalf("migration is missing %q", want)
				}
			}
			if !strings.Contains(mock.Calls[2], sudo+"chown ") {
				t.Fatalf("marker script is missing %q", sudo+"chown ")
			}
		})
	}
}
