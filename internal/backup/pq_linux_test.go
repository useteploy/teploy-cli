package backup

import (
	"context"
	"io"
	"os"
	"os/exec"
	"strings"
	"testing"

	"filippo.io/age"
	"github.com/useteploy/teploy/internal/gitsource"
	"github.com/useteploy/teploy/internal/secret"
	"github.com/useteploy/teploy/internal/ssh"
	"github.com/useteploy/teploy/internal/state"
)

func TestLinuxAgeMigration(t *testing.T) {
	version := os.Getenv("TEPLOY_TEST_LINUX_AGE")
	if version == "" {
		t.Skip("run scripts/test-pq-age-migration.sh in disposable Linux containers")
	}
	if _, err := os.Stat("/.dockerenv"); err != nil {
		t.Fatal("test requires an isolated Docker filesystem")
	}
	ctx := context.Background()
	host := ssh.NewLocalExecutor()
	client := NewClient(host, io.Discard)
	secrets := secret.NewManager(host)
	work := t.TempDir()
	q := ssh.ShellQuote
	run := func(t *testing.T, shell string) string {
		t.Helper()
		out, err := host.Run(ctx, shell)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	must := func(t *testing.T, err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	write := func(t *testing.T, name, data string, mode os.FileMode) {
		t.Helper()
		must(t, os.WriteFile(name, []byte(data), mode))
	}
	read := func(t *testing.T, name string) string {
		t.Helper()
		body, err := os.ReadFile(name)
		must(t, err)
		return string(body)
	}
	const app = "migration"
	const value = " synthetic fixture \n"
	const old = "/deployments/migration/secrets/OLD.age"
	const mutable = "/deployments/migration/secrets/DB.age"
	const gitToken = "/etc/teploy/apps/migration/token.age"
	run(t, "mkdir -p /deployments/migration/secrets")
	write(t, "/deployments/migration/state.json", `{"schema_version":2}`, 0600)
	classical, err := age.GenerateX25519Identity()
	must(t, err)
	owner, err := age.GenerateHybridIdentity()
	must(t, err)
	t.Run("classical legacy read write and backup", func(t *testing.T) {
		write(t, "/deployments/.age-key", "# public key: "+classical.Recipient().String()+"\n"+classical.String()+"\n", 0600)
		must(t, secrets.Set(ctx, app, "OLD", value))
		got, err := secrets.Get(ctx, app, "OLD")
		must(t, err)
		if got != value {
			t.Fatal("classical bytes differ")
		}
		// Preserve a classical object before switching the owner and server.
		write(t, work+"/legacy", value, 0600)
		_, err = client.encryptLocal(ctx, S3Config{OwnerRecipient: classical.Recipient().String()}, work+"/legacy")
		must(t, err)
		action, err := secret.MigrateIdentity(ctx, host, io.Discard, "")
		must(t, err)
		if !strings.HasPrefix(action, "moved the age identity") {
			t.Fatal(action)
		}
	})
	t.Run("classical identity can be exported to classical recovery", func(t *testing.T) {
		m, err := client.CreateBundle(ctx, BundleOptions{
			App: app, IncludeSecrets: true, IncludeAgeKey: true, OwnerRecipient: classical.Recipient().String(),
		}, DirBundleStore{Root: work + "/classical-bundles"})
		must(t, err)
		if !m.Secrets.AgeKeyWrapped || m.Secrets.AgeWriteMode != "classical" {
			t.Fatal("classical export did not record its key and write mode")
		}
	})
	oldCipher := read(t, old)
	t.Run("mixed or invalid recipient rejected", func(t *testing.T) {
		for _, r := range []string{classical.Recipient().String() + "\n" + owner.Recipient().String(), "age1pq1invalid"} {
			if ValidateRecipient(r) == nil {
				t.Fatal("invalid recipient accepted")
			}
		}
	})
	classicalPolicy := FleetPolicy{V: "1", Recipient: classical.Recipient().String()}
	_, _, err = WriteFleetPolicy(ctx, host, classicalPolicy)
	must(t, err)
	pqPolicy := FleetPolicy{V: "1", Recipient: owner.Recipient().String()}
	config := S3Config{OwnerRecipient: pqPolicy.Recipient, Bucket: "fixture"}
	_, _, err = WriteFleetPolicy(ctx, host, pqPolicy)
	if version == "1.2.1" {
		t.Run("old host rejects PQ policy and backup without changing usable data", func(t *testing.T) {
			if err == nil || client.PrepareEncryption(ctx, config) == nil {
				t.Fatal("old age accepted PQ")
			}
			stored, err := ReadFleetPolicy(ctx, host)
			must(t, err)
			if stored.Recipient != classicalPolicy.Recipient || read(t, old) != oldCipher {
				t.Fatal("existing data changed")
			}
			// Run the production store entry point with a tripwire for AWS.
			write(t, work+"/aws", "#!/bin/sh\ntouch "+q(work+"/uploaded")+"\nexit 1\n", 0700)
			t.Setenv("PATH", work+":"+os.Getenv("PATH"))
			write(t, work+"/refused", value, 0600)
			if _, err := client.put(ctx, config, work+"/refused", "s3://fixture/refused.age"); err == nil {
				t.Fatal("PQ upload unexpectedly succeeded")
			}
			if _, err := os.Stat(work + "/uploaded"); !os.IsNotExist(err) {
				t.Fatal("store invoked AWS after refusing PQ encryption")
			}
		})
		return
	}
	must(t, err)

	t.Run("atomic rekey, retry and hybrid Git round trip", func(t *testing.T) {
		must(t, secrets.Set(ctx, app, "DB", value))
		_, err := gitsource.SetToken(ctx, host, app, "fixture", []byte(value))
		must(t, err)
		before := read(t, mutable)
		must(t, secret.ActivateHybridWrites(ctx, host))
		// Fail after the decrypt and before replacement publication.
		write(t, work+"/age", "#!/bin/sh\n[ \"$1\" != -r ] || exit 99\nexec /usr/local/bin/age \"$@\"\n", 0700)
		originalPath := os.Getenv("PATH")
		t.Setenv("PATH", work+":"+originalPath)
		lock, err := state.AcquireLockFenced(ctx, host, app)
		must(t, err)
		defer state.ReleaseLockFenced(host, lock, app)
		if secrets.Rekey(ctx, app) == nil || read(t, mutable) != before {
			t.Fatal("failed replacement changed existing ciphertext")
		}
		t.Setenv("PATH", originalPath)
		must(t, os.Remove(work+"/age"))
		must(t, secrets.Rekey(ctx, app))
		must(t, gitsource.Rekey(ctx, host, app))
		must(t, secrets.Set(ctx, app, "NEW", value))
		for _, name := range []string{mutable, gitToken, "/deployments/migration/secrets/NEW.age"} {
			if run(t, "age -d -i "+secret.PQIdentityPath+" "+q(name)) != value {
				t.Fatal("hybrid identity could not read mutable data exactly")
			}
		}
		// Keep a legacy ciphertext alongside the new PQ ciphertext for DR.
		write(t, old, oldCipher, 0600)
	})

	t.Run("hybrid backup independently recovered by server and local CLI owner", func(t *testing.T) {
		write(t, work+"/owner", owner.String()+"\n", 0600)
		write(t, work+"/backup", value, 0600)
		encrypted, err := client.encryptLocal(ctx, config, work+"/backup")
		must(t, err)
		if run(t, "age -d -i "+secret.PQIdentityPath+" "+q(encrypted)) != value {
			t.Fatal("server-only recovery differs")
		}
		// The local fetch process gets only the owner key argument and an
		// offline substitute for the AWS file copy.
		write(t, work+"/aws", `#!/bin/sh
set -eu
[ "$1 $2" = "s3 cp" ]
cp "$OBJECT" "$4"
`, 0700)
		t.Setenv("PATH", work+":"+os.Getenv("PATH"))
		t.Setenv("OBJECT", encrypted)
		cmd := exec.Command("/fixture/teploy", "backup", "fetch", "s3://fixture/backup.age",
			"--identity", work+"/owner", "--output", work+"/owner-out")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("local backup fetch: %v %s", err, out)
		}
		if read(t, work+"/owner-out") != value {
			t.Fatal("owner-only recovery differs")
		}
		t.Setenv("OBJECT", work+"/legacy.age")
		must(t, client.fetch(ctx, config, "s3://fixture/legacy.age", work+"/legacy-restored"))
		if read(t, work+"/legacy-restored") != value {
			t.Fatal("classical object restore differs")
		}
	})

	t.Run("dormant hybrid identity requires hybrid recovery", func(t *testing.T) {
		run(t, "rm "+secret.ActivePQPath)
		defer func() { must(t, secret.ActivateHybridWrites(ctx, host)) }()
		store := DirBundleStore{Root: work + "/dormant-bundles"}
		opts := BundleOptions{App: app, IncludeSecrets: true, IncludeAgeKey: true, OwnerRecipient: classicalPolicy.Recipient}
		if _, err := client.CreateBundle(ctx, opts, store); err == nil || !strings.Contains(err.Error(), "refusing to wrap a hybrid age private key under a classical recovery recipient") {
			t.Fatalf("classical recovery with a dormant hybrid identity: %v", err)
		}
		opts.OwnerRecipient = pqPolicy.Recipient
		m, err := client.CreateBundle(ctx, opts, store)
		must(t, err)
		if m.Secrets.AgeWriteMode != "classical" {
			t.Fatal("key presence was mistaken for active hybrid writes")
		}
	})

	t.Run("fresh host DR restores both generations", func(t *testing.T) {
		store := DirBundleStore{Root: work + "/bundles"}
		m, err := client.CreateBundle(ctx, BundleOptions{
			App: app, IncludeSecrets: true, IncludeAgeKey: true, OwnerRecipient: pqPolicy.Recipient,
		}, store)
		must(t, err)
		run(t, "rm -rf /etc/teploy /deployments/.age-key /deployments/"+app)
		opts := BundleRestoreOptions{App: app, ID: m.ID, Identity: work + "/owner"}
		_, err = client.RestoreBundleIsolated(ctx, opts, store)
		must(t, err)
		write(t, work+"/docker", "#!/bin/sh\n[ \"$1\" = ps ]\n", 0700)
		t.Setenv("PATH", work+":"+os.Getenv("PATH"))
		_, err = client.CutoverBundle(ctx, opts)
		must(t, err)
		for _, key := range []string{"OLD", "DB", "NEW"} {
			got, err := secrets.Get(ctx, app, key)
			must(t, err)
			if got != value {
				t.Fatalf("restored secret %s differs", key)
			}
		}
		if m.Secrets.AgeWriteMode != "hybrid" {
			t.Fatal("source hybrid write mode was not recorded")
		}
		must(t, secrets.Set(ctx, app, "AFTER_CUTOVER", value))
		_, err = gitsource.SetToken(ctx, host, app, "fixture", []byte(value))
		must(t, err)
		for _, p := range []string{"/deployments/migration/secrets/AFTER_CUTOVER.age", "/etc/teploy/apps/migration/token.age"} {
			if run(t, "age -d -i "+secret.PQIdentityPath+" "+q(p)) != value {
				t.Fatalf("new ciphertext did not decrypt with the hybrid identity: %s", p)
			}
			run(t, "! age -d -i "+secret.IdentityPath+" "+q(p)+" >/dev/null 2>&1")
		}
		for _, p := range []string{secret.IdentityPath, secret.PQIdentityPath} {
			if strings.TrimSpace(run(t, "stat -c %a "+q(p))) != "600" {
				t.Fatal("restored identity mode differs")
			}
		}
	})

	t.Run("retried DR cutover after interruption before age-write-pq restores hybrid writes", func(t *testing.T) {
		store := DirBundleStore{Root: work + "/retry-bundles"}
		m, err := client.CreateBundle(ctx, BundleOptions{
			App: app, IncludeSecrets: true, IncludeAgeKey: true, OwnerRecipient: pqPolicy.Recipient,
		}, store)
		must(t, err)
		run(t, "rm -rf /etc/teploy /deployments/.age-key /deployments/"+app)
		opts := BundleRestoreOptions{App: app, ID: m.ID, Identity: work + "/owner"}
		rec, err := client.RestoreBundleIsolated(ctx, opts, store)
		must(t, err)
		write(t, work+"/docker", "#!/bin/sh\n[ \"$1\" = ps ]\n", 0700)
		t.Setenv("PATH", work+":"+os.Getenv("PATH"))
		// First install the bundled keys, then simulate an interruption right
		// before /etc/teploy/age-write-pq was created (both keys present, marker absent).
		_, err = secret.InstallBundledKey(ctx, host, rec.StagingPath+"/age-key", true)
		must(t, err)
		run(t, "rm -f "+secret.ActivePQPath)
		if _, err := os.Stat(secret.ActivePQPath); !os.IsNotExist(err) {
			t.Fatalf("expected age-write-pq absent to simulate pre-marker crash, got %v", err)
		}
		// Retry CutoverBundle: must detect matching bundled keys and recreate age-write-pq.
		_, err = client.CutoverBundle(ctx, opts)
		must(t, err)
		if _, err := os.Stat(secret.ActivePQPath); err != nil {
			t.Fatalf("retried DR cutover did not restore age-write-pq marker: %v", err)
		}
		must(t, secrets.Set(ctx, app, "AFTER_RETRY_CUTOVER", value))
		_, err = gitsource.SetToken(ctx, host, app, "fixture", []byte(value))
		must(t, err)
		for _, p := range []string{"/deployments/migration/secrets/AFTER_RETRY_CUTOVER.age", "/etc/teploy/apps/migration/token.age"} {
			if run(t, "age -d -i "+secret.PQIdentityPath+" "+q(p)) != value {
				t.Fatalf("new ciphertext after retried cutover did not decrypt with hybrid identity: %s", p)
			}
			run(t, "! age -d -i "+secret.IdentityPath+" "+q(p)+" >/dev/null 2>&1")
		}
	})

	t.Run("StoredCredsPrefix suppresses non-fatal age v1.4.0 classical warning on empty S3 listTree", func(t *testing.T) {
		targetPath := work + "/classical-target.json"
		creds := "export AWS_ACCESS_KEY_ID=AKIAEXAMPLE AWS_SECRET_ACCESS_KEY=SECRETEXAMPLE\n"
		// Encrypt credentials with the classical server identity so age v1.4.0 emits its PQ warning on stderr.
		run(t, "printf %s "+q(creds)+" | age -a -r \"$(age-keygen -y "+secret.IdentityPath+")\" > "+q(work+"/creds.age"))
		run(t, `python3 -c 'import json,pathlib,sys; pathlib.Path(sys.argv[1]).write_text(json.dumps({"v":"1","bucket":"b","region":"auto","credentials":pathlib.Path(sys.argv[2]).read_text()}))' `+q(targetPath)+" "+q(work+"/creds.age"))
		// Stub aws: exits 1 with empty stdout/stderr for empty s3 ls prefix.
		write(t, work+"/aws", "#!/bin/sh\n[ \"$AWS_ACCESS_KEY_ID\" = AKIAEXAMPLE ] || { echo missing creds >&2; exit 2; }\nexit 1\n", 0700)
		t.Setenv("PATH", work+":"+os.Getenv("PATH"))
		s3 := S3Config{Bucket: "b", Region: "auto", StoredTarget: targetPath}
		keys, err := client.listTree(ctx, s3, "empty-prefix/")
		if err != nil {
			t.Fatalf("listTree on empty prefix with classical creds under age %s failed: %v", version, err)
		}
		if len(keys) != 0 {
			t.Fatalf("expected empty keys, got %v", keys)
		}
		// Corrupt credentials must still fail closed and surface age's stderr.
		badPath := work + "/bad-target.json"
		run(t, `python3 -c 'import json,pathlib,sys; pathlib.Path(sys.argv[1]).write_text(json.dumps({"v":"1","bucket":"b","region":"auto","credentials":"not-an-age-file"}))' `+q(badPath))
		if _, err := client.listTree(ctx, S3Config{Bucket: "b", Region: "auto", StoredTarget: badPath}, "empty-prefix/"); err == nil {
			t.Fatal("expected corrupt credentials to fail closed")
		}
	})
}
