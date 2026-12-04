package secret

import (
	"context"
	"fmt"
	"strings"

	"github.com/useteploy/teploy/internal/ssh"
)

const PQIdentityPath = IdentityDir + "/age-pq-key"
const ActivePQPath = IdentityDir + "/age-write-pq"

// ReadIdentityArgs includes both current identities and resolves the former
// classical location only when the current classical key is absent.
const ReadIdentityArgs = `$(for p in /etc/teploy/age-key /deployments/.age-key; do
if [ -r "$p" ] && grep -q '^AGE-SECRET-KEY-1' "$p"; then printf -- '-i %s ' "$p"; break; fi
if [ -e "$p" ]; then break; fi
done
if [ -r /etc/teploy/age-pq-key ]; then printf -- '-i %s ' /etc/teploy/age-pq-key; fi)`

// CronPath is also used during remote policy validation.
const CronPath = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/snap/bin"

// HybridProbeScript runs with the caller's PATH and publishes no key or nonce.
const HybridProbeScript = `(
set -eu
umask 077
d=$(mktemp -d)
trap 'rm -rf -- "$d"' EXIT
trap 'exit 1' HUP INT TERM
age-keygen -pq=true -o "$d/key" 2>/dev/null
r=$(age-keygen -y "$d/key")
case "$r" in age1pq1*) ;; *) exit 1;; esac
head -c 32 /dev/urandom > "$d/nonce"
age -r "$r" -o "$d/cipher" "$d/nonce"
age -d -i "$d/key" -o "$d/plain" "$d/cipher"
cmp -s "$d/nonce" "$d/plain"
)`

func ProbeHybrid(ctx context.Context, exec ssh.Executor) error {
	for _, prefix := range []string{"", "export PATH=" + CronPath + "; "} {
		if _, err := exec.Run(ctx, prefix+HybridProbeScript+" >/dev/null 2>&1"); err != nil {
			return fmt.Errorf("host cannot round-trip hybrid age encryption in the deployment and cron environments; run teploy server backup-preflight --install-tools: %w", err)
		}
	}
	return nil
}

func EnsureHybridIdentity(ctx context.Context, exec ssh.Executor) error {
	if err := ProbeHybrid(ctx, exec); err != nil {
		return err
	}
	_, err := exec.Run(ctx, `set -eu; umask 077; d=/etc/teploy; p="$d/age-pq-key"
mkdir -p "$d"; [ ! -L "$d" ]; chmod 700 "$d"
exec 9>"$d/.identity.lock"
flock -x 9
if [ ! -e "$p" ] && [ ! -L "$p" ]; then
  t=$(mktemp "$d/.age-pq-key.XXXXXXXX")
  trap 'rm -f -- "$t"' EXIT
  trap 'exit 1' HUP INT TERM
  age-keygen -pq=true > "$t" 2>/dev/null
  ln -T -- "$t" "$p"
  rm -f -- "$t"
  trap - EXIT HUP INT TERM
fi
[ -f "$p" ] && [ ! -L "$p" ]
chmod 600 "$p"
case "$(age-keygen -y "$p")" in age1pq1*) ;; *) exit 1;; esac`)
	if err != nil {
		return fmt.Errorf("preparing the hybrid key in %s: %w", IdentityDir, err)
	}
	return nil
}

// RequireAge checks availability without modifying host software.
func RequireAge(ctx context.Context, exec ssh.Executor) error {
	if _, err := exec.Run(ctx, "which age && command -v age-keygen"); err != nil {
		return fmt.Errorf("age and age-keygen are required; run teploy setup or teploy server backup-preflight --install-tools: %w", err)
	}
	return nil
}

func (m *Manager) EnsureAge(ctx context.Context) error {
	const pinned = `[ "$(age --version)" = v1.4.0 ] && [ "$(age-keygen --version)" = v1.4.0 ]`
	if _, err := m.exec.Run(ctx, pinned); err != nil {
		const install = `set -eu
case "$(uname -sm)" in
  'Linux x86_64') arch=amd64; digest=63d2f666efd5456eff86c956449ecb322f2b6eb6c5a5af4714ebb318650867cd;;
  'Linux aarch64') arch=arm64; digest=2d6f8a8c3eb30f365103993601a71fce71e57eeccf6a4c43c42192f899eab436;;
  *) echo "unsupported age install platform" >&2; exit 1;;
esac
d=$(mktemp -d)
trap 'rm -rf -- "$d"' EXIT
trap 'exit 1' HUP INT TERM
curl -fsSL "https://github.com/FiloSottile/age/releases/download/v1.4.0/age-v1.4.0-linux-$arch.tar.gz" -o "$d/age.tar.gz"
printf '%s  %s\n' "$digest" "$d/age.tar.gz" | sha256sum -c -
tar -xzf "$d/age.tar.gz" -C "$d" age/age age/age-keygen
install -d /usr/local/bin
for bin in age age-keygen; do
  t=$(mktemp "/usr/local/bin/.$bin.XXXXXXXX")
  install -m 755 "$d/age/$bin" "$t" && mv -fT "$t" "/usr/local/bin/$bin" || { rm -f "$t"; exit 1; }
done`
		prefix := "sudo "
		if id, err := m.exec.Run(ctx, "id -u"); err == nil && strings.TrimSpace(id) == "0" {
			prefix = ""
		}
		if _, err := m.exec.Run(ctx, prefix+"sh -c "+shell(install)); err != nil {
			return fmt.Errorf("installing pinned age v1.4.0: %w", err)
		}
	}
	return ProbeHybrid(ctx, m.exec)
}

// ActivateHybridWrites selects the verified hybrid identity for mutable writes.
func ActivateHybridWrites(ctx context.Context, exec ssh.Executor) error {
	if err := EnsureHybridIdentity(ctx, exec); err != nil {
		return err
	}
	_, err := exec.Run(ctx, `set -eu; umask 077; d=/etc/teploy; p="$d/age-pq-key"; m="$d/age-write-pq"
[ -d "$d" ] && [ ! -L "$d" ]
exec 9>"$d/.identity.lock"
flock -x 9
[ -f "$p" ] && [ ! -L "$p" ]
case "$(age-keygen -y "$p")" in age1pq1*) ;; *) exit 1;; esac
if [ -f "$m" ] && [ ! -L "$m" ]; then
  exit 0
fi
[ ! -e "$m" ] && [ ! -L "$m" ]
t=$(mktemp "$d/.age-write-pq.XXXXXXXX")
trap 'rm -f -- "$t"' EXIT
trap 'exit 1' HUP INT TERM
ln -T -- "$t" "$m"
rm -f -- "$t"
trap - EXIT HUP INT TERM`)
	return err
}

// secretFileLock is shared by rekey and removal. Keep the lock file in
// place so concurrent callers always lock the same inode.
const secretFileLock = `set -eu; umask 077
p=$1
exec 9>"$p.lock"
flock -x 9
`

// Rekey rewrites each app secret atomically after checking an exact decryption.
func (m *Manager) Rekey(ctx context.Context, app string) error {
	keys, err := m.List(ctx, app)
	if err != nil {
		return err
	}
	for _, key := range keys {
		const script = secretFileLock + `[ -e "$p" ] || exit 0
d=$(mktemp -d "${p%/*}/.teploy-rekey.XXXXXXXX")
trap 'rm -rf -- "$d"' EXIT
trap 'exit 1' HUP INT TERM
python3 - "$p" "$d/cipher" ` + ReadIdentityArgs + ` <<'PYTHON'
import subprocess
import sys

path, output, *identities = sys.argv[1:]
hybrid = "/etc/teploy/age-pq-key"
recipient = subprocess.check_output(["age-keygen", "-y", hybrid], text=True).strip()
if not recipient.startswith("age1pq1"):
    sys.exit("hybrid identity returned a different recipient type")
original = subprocess.check_output(["age", "-d", *identities, path])
subprocess.run(["age", "-r", recipient, "-o", output], input=original, check=True)
proof = subprocess.check_output(["age", "-d", "-i", hybrid, output])
if proof != original:
    sys.exit("replacement ciphertext did not verify")
PYTHON
mv -fT -- "$d/cipher" "$p"`
		if _, err := m.exec.Run(ctx, "sh -c "+shell(script)+" sh "+shell(secretPath(app, key))); err != nil {
			return fmt.Errorf("re-encrypting secret %s: %w", key, err)
		}
	}
	return nil
}
