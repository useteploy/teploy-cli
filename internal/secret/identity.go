package secret

// identity.go — where the server's age identity lives (server-authority
// plan D2, security item). The identity used to sit at
// /deployments/.age-key, a tree the Caddy container mounts read-only, so
// a Caddy compromise could read every secret. It now lives at
// /etc/teploy/age-key (directory 0700, key 0600). Every reader and writer
// of the identity resolves the location through this file: new path
// first, legacy path second, so an install can migrate with no
// coordinated outage.

import (
	"context"
	"fmt"
	"io"
	"strings"

	"github.com/useteploy/teploy/internal/ssh"
)

const (
	// IdentityDir holds the age identity and nothing else.
	IdentityDir = "/etc/teploy"
	// IdentityPath is the age identity's home (D2).
	IdentityPath = IdentityDir + "/age-key"
	// LegacyIdentityPath is the pre-D2 location, still read as a fallback
	// on unmigrated setups.
	LegacyIdentityPath = deploymentsDir + "/.age-key"
)

// locateIdentity outcomes.
const (
	identityNew    = "new"    // readable at IdentityPath
	identityLegacy = "legacy" // a private key at LegacyIdentityPath
	identityMoved  = "moved"  // legacy file is the move marker: the identity is at IdentityPath but unreadable by this user
	identityAbsent = "absent" // no identity anywhere
)

// locateIdentityScript frames its answer as one word. The legacy file is
// only "legacy" while it still holds a private key; after migration it is
// a public-key marker (see MigrateIdentity), which must read as "moved"
// so a user who cannot traverse IdentityDir gets an explicit error
// instead of a silent attempt to generate a brand-new key.
var locateIdentityScript = `if [ -r ` + shell(IdentityPath) + ` ]; then printf 'new\n'; elif [ ! -e ` + shell(IdentityPath) + ` ] && grep -q '^AGE-SECRET-KEY-' ` + shell(LegacyIdentityPath) + ` 2>/dev/null; then printf 'legacy\n'; elif [ -e ` + shell(IdentityPath) + ` ] || [ -e ` + shell(LegacyIdentityPath) + ` ]; then printf 'moved\n'; else printf 'absent\n'; fi`

// markerNote is the body (besides the public key) MigrateIdentity leaves
// at the legacy path.
const markerNote = "# teploy: the age identity moved to " + IdentityPath + "; this file is not an identity"

func locateIdentity(ctx context.Context, exec ssh.Executor) (string, error) {
	out, err := exec.Run(ctx, locateIdentityScript)
	if err != nil {
		return "", fmt.Errorf("locating the age identity: %w", err)
	}
	switch strings.TrimSpace(out) {
	case identityNew, identityLegacy, identityMoved, identityAbsent:
		return strings.TrimSpace(out), nil
	}
	return "", fmt.Errorf("locating the age identity: unrecognized output framing")
}

// HasLegacyIdentity reports whether a private key still lives at the
// legacy path. Setup uses this probe to decide whether to install age before
// migrating the identity.
func HasLegacyIdentity(ctx context.Context, exec ssh.Executor) (bool, error) {
	out, err := exec.Run(ctx, `if [ -r `+shell(LegacyIdentityPath)+` ] && grep -q '^AGE-SECRET-KEY-' `+shell(LegacyIdentityPath)+` 2>/dev/null; then printf 'yes\n'; else printf 'no\n'; fi`)
	if err != nil {
		return false, fmt.Errorf("checking the age identity location: %w", err)
	}
	switch strings.TrimSpace(out) {
	case "yes":
		return true, nil
	case "no":
		return false, nil
	}
	return false, fmt.Errorf("checking the age identity location: unrecognized output framing")
}

// ResolveIdentity returns the readable identity path on the target, ""
// when none exists. It is the one helper every reader outside this
// package (DR bundles) uses, so the location never forks.
func ResolveIdentity(ctx context.Context, exec ssh.Executor) (string, error) {
	loc, err := locateIdentity(ctx, exec)
	if err != nil {
		return "", err
	}
	switch loc {
	case identityNew:
		return IdentityPath, nil
	case identityLegacy:
		return LegacyIdentityPath, nil
	}
	return "", nil
}

// identityUnavailableError explains the one state a reader cannot recover
// from alone: the identity exists at IdentityPath but this user cannot
// read it.
func identityUnavailableError() error {
	return fmt.Errorf("the age identity has moved to %s, which this user cannot read — have an administrator run `teploy setup` on the server (or make %s readable by the deploy user)", IdentityPath, IdentityDir)
}

// generateIdentityScript publishes a classical key with create-only semantics.
const generateIdentityScript = `set -eu; umask 077; d=/etc/teploy; p="$d/age-key"
mkdir -p "$d"; chmod 700 "$d"
exec 9>"$d/.identity.lock"
flock -x 9
if [ ! -e "$p" ] && [ ! -L "$p" ]; then
  t=$(mktemp "$d/.age-key.XXXXXXXX")
  trap 'rm -f -- "$t"' EXIT
  trap 'exit 1' HUP INT TERM
  case "$(age-keygen -help 2>&1 || true)" in
    *-pq=false*) age-keygen -pq=false > "$t" 2>/dev/null;;
    *) age-keygen > "$t" 2>/dev/null;;
  esac
  grep -q '^AGE-SECRET-KEY-1' "$t"
  ln -T -- "$t" "$p"
  rm -f -- "$t"
  trap - EXIT HUP INT TERM
fi
[ -f "$p" ] && [ ! -L "$p" ] && [ -r "$p" ] && grep -q '^AGE-SECRET-KEY-1' "$p"
printf '%s\n' "$p"`

// CreateClassicalIdentity creates the classical key with create-only publication.
func CreateClassicalIdentity(ctx context.Context, exec ssh.Executor) (string, error) {
	out, err := exec.Run(ctx, generateIdentityScript)
	if err != nil || strings.TrimSpace(out) != IdentityPath {
		return "", fmt.Errorf("could not create a classical age identity in %s", IdentityDir)
	}
	return IdentityPath, nil
}

// ensureIdentity returns the path of an existing identity, generating one
// when none exists anywhere.
func ensureIdentity(ctx context.Context, exec ssh.Executor) (string, error) {
	loc, err := locateIdentity(ctx, exec)
	if err != nil {
		return "", err
	}
	switch loc {
	case identityNew:
		return IdentityPath, nil
	case identityLegacy:
		return LegacyIdentityPath, nil
	case identityMoved:
		return "", identityUnavailableError()
	}
	return CreateClassicalIdentity(ctx, exec)
}

// anyIdentity reports whether an identity file exists at either location,
// readable or not — the "never replace an existing key" check.
var anyIdentityScript = `[ -e ` + shell(IdentityPath) + ` ] || [ -L ` + shell(IdentityPath) + ` ] || [ -e ` + shell(LegacyIdentityPath) + ` ] || [ -L ` + shell(LegacyIdentityPath) + ` ] || [ -e ` + shell(PQIdentityPath) + ` ] || [ -L ` + shell(PQIdentityPath) + ` ]`

func anyIdentity(ctx context.Context, exec ssh.Executor) (bool, error) {
	out, err := exec.Run(ctx, anyIdentityScript+` && printf 'yes\n' || printf 'no\n'`)
	if err != nil {
		return false, fmt.Errorf("checking for an existing age identity: %w", err)
	}
	switch strings.TrimSpace(out) {
	case "yes":
		return true, nil
	case "no":
		return false, nil
	}
	return false, fmt.Errorf("checking for an existing age identity: unrecognized output framing")
}

// InstallBundledKey installs a bundled age key (DR restore) as the
// target's own identity when no identity exists at either location,
// preferring /etc/teploy. If an earlier cutover attempt was interrupted
// after publishing one or both matching keys into /etc/teploy, it resumes
// publication of any remaining bundled key and the hybrid write marker
// without modifying hosts that already carry a different identity.
// Returns the path(s) written, "" when nothing was installed. The install
// uses ln (create-only) against the final path so a concurrent publisher
// can never overwrite an existing key.
func InstallBundledKey(ctx context.Context, exec ssh.Executor, src string, hybridWrites bool) (string, error) {
	exists, err := anyIdentity(ctx, exec)
	if err != nil {
		return "", err
	}
	mode := "classical"
	if hybridWrites {
		mode = "hybrid"
	}
	script := installBundledKeyScript
	if exists {
		script = resumeBundledKeyScript
	}
	cmd := fmt.Sprintf(script, shell(src), mode)
	out, err := exec.Run(ctx, cmd)
	if err != nil {
		return "", fmt.Errorf("installing the bundled age key: %w", err)
	}
	return strings.TrimSpace(out), nil
}

// The member can contain a classical key, a hybrid key, or one of each.
// Derive recipients before publishing either split file.
const installBundledKeyScript = `set -eu; umask 077; d=/etc/teploy
mkdir -p "$d"; [ ! -L "$d" ]; chmod 700 "$d"
exec 9>"$d/.identity.lock"
flock -x 9
t=$(mktemp -d "$d/.age-restore.XXXXXXXX")
trap 'rm -rf -- "$t"' EXIT
trap 'exit 1' HUP INT TERM
src=%s
mode=%s
age-keygen -y "$src" > "$t/recipients"
for n in age-key age-pq-key; do
  case "$n" in age-key) pattern=AGE-SECRET-KEY-1;; *) pattern=AGE-SECRET-KEY-PQ-1;; esac
  grep "^$pattern" "$src" > "$t/raw" || :
  [ -s "$t/raw" ] || continue
  [ "$(wc -l < "$t/raw")" -eq 1 ] || { echo "bundle carries duplicate identity types" >&2; exit 1; }
  r=$(age-keygen -y "$t/raw")
  printf '# public key: %%s\n' "$r" > "$t/$n"
  cat "$t/raw" >> "$t/$n"
done
if [ "$mode" = hybrid ]; then
  [ -s "$t/age-pq-key" ] || { echo "bundle selects hybrid writes but carries no hybrid key" >&2; exit 1; }
fi
for n in age-key age-pq-key; do
  [ -s "$t/$n" ] || continue
  [ ! -e "$d/$n" ] && [ ! -L "$d/$n" ] || exit 1
done
for n in age-key age-pq-key; do
  [ -s "$t/$n" ] || continue
  ln -T -- "$t/$n" "$d/$n"
  printf '%%s\n' "$d/$n"
done
for n in age-key age-pq-key; do
  [ -s "$t/$n" ] || continue
  [ -f "$d/$n" ] && [ ! -L "$d/$n" ] || exit 1
  have_sec=$(grep '^AGE-SECRET-KEY-' "$d/$n") || exit 1
  want_sec=$(grep '^AGE-SECRET-KEY-' "$t/$n") || exit 1
  [ -n "$have_sec" ] && [ "$have_sec" = "$want_sec" ] || exit 1
  have_pub=$(age-keygen -y "$d/$n") || exit 1
  want_pub=$(age-keygen -y "$t/$n") || exit 1
  [ -n "$have_pub" ] && [ "$have_pub" = "$want_pub" ] || exit 1
done
if [ "$mode" = hybrid ]; then
  [ ! -e "$d/age-write-pq" ] && [ ! -L "$d/age-write-pq" ] || exit 1
  : > "$t/age-write-pq"
  ln -T -- "$t/age-write-pq" "$d/age-write-pq"
fi`

// resumeBundledKeyScript finishes an interrupted DR key install when
// /etc/teploy already holds one or both keys from the SAME bundle, while
// leaving hosts with a different identity or an active/unclassifiable
// legacy entry untouched.
const resumeBundledKeyScript = `set -eu; umask 077; d=/etc/teploy
[ -d "$d" ] && [ ! -L "$d" ] && [ -w "$d" ] || exit 0
exec 9>"$d/.identity.lock"
flock -x 9
if [ -e /deployments/.age-key ] || [ -L /deployments/.age-key ]; then
  if [ ! -f /deployments/.age-key ] || [ -L /deployments/.age-key ] || [ ! -r /deployments/.age-key ]; then
    exit 0
  fi
  rc=0
  grep -q '^AGE-SECRET-KEY-' /deployments/.age-key 2>/dev/null || rc=$?
  [ "$rc" -eq 1 ] || exit 0
fi
t=$(mktemp -d "$d/.age-restore.XXXXXXXX")
trap 'rm -rf -- "$t"' EXIT
trap 'exit 1' HUP INT TERM
src=%s
mode=%s
age-keygen -y "$src" > "$t/recipients"
for n in age-key age-pq-key; do
  case "$n" in age-key) pattern=AGE-SECRET-KEY-1;; *) pattern=AGE-SECRET-KEY-PQ-1;; esac
  grep "^$pattern" "$src" > "$t/raw" || :
  [ -s "$t/raw" ] || continue
  [ "$(wc -l < "$t/raw")" -eq 1 ] || { echo "bundle carries duplicate identity types" >&2; exit 1; }
  r=$(age-keygen -y "$t/raw")
  printf '# public key: %%s\n' "$r" > "$t/$n"
  cat "$t/raw" >> "$t/$n"
done
if [ "$mode" = hybrid ]; then
  [ -s "$t/age-pq-key" ] || { echo "bundle selects hybrid writes but carries no hybrid key" >&2; exit 1; }
fi
matched=0
for n in age-key age-pq-key; do
  if [ ! -e "$d/$n" ] && [ ! -L "$d/$n" ]; then continue; fi
  [ -f "$d/$n" ] && [ ! -L "$d/$n" ] || exit 0
  [ -s "$t/$n" ] || exit 0
  have_sec=$(grep '^AGE-SECRET-KEY-' "$d/$n" 2>/dev/null) || exit 0
  want_sec=$(grep '^AGE-SECRET-KEY-' "$t/$n" 2>/dev/null) || exit 0
  have_pub=$(age-keygen -y "$d/$n" 2>/dev/null) || exit 0
  want_pub=$(age-keygen -y "$t/$n" 2>/dev/null) || exit 0
  [ -n "$have_sec" ] && [ "$have_sec" = "$want_sec" ] || exit 0
  [ -n "$have_pub" ] && [ "$have_pub" = "$want_pub" ] || exit 0
  matched=1
done
[ "$matched" -eq 1 ] || exit 0
for n in age-key age-pq-key; do
  [ -s "$t/$n" ] || continue
  if [ -e "$d/$n" ] || [ -L "$d/$n" ]; then continue; fi
  ln -T -- "$t/$n" "$d/$n"
  printf '%%s\n' "$d/$n"
done
for n in age-key age-pq-key; do
  [ -s "$t/$n" ] || continue
  [ -f "$d/$n" ] && [ ! -L "$d/$n" ] || exit 1
  have_sec=$(grep '^AGE-SECRET-KEY-' "$d/$n") || exit 1
  want_sec=$(grep '^AGE-SECRET-KEY-' "$t/$n") || exit 1
  [ -n "$have_sec" ] && [ "$have_sec" = "$want_sec" ] || exit 1
  have_pub=$(age-keygen -y "$d/$n") || exit 1
  want_pub=$(age-keygen -y "$t/$n") || exit 1
  [ -n "$have_pub" ] && [ "$have_pub" = "$want_pub" ] || exit 1
done
if [ "$mode" = hybrid ]; then
  if [ -f "$d/age-write-pq" ] && [ ! -L "$d/age-write-pq" ]; then
    exit 0
  fi
  [ ! -e "$d/age-write-pq" ] && [ ! -L "$d/age-write-pq" ] || exit 1
  : > "$t/age-write-pq"
  ln -T -- "$t/age-write-pq" "$d/age-write-pq"
fi`

// MigrateIdentity moves a legacy identity to /etc/teploy/age-key (D2).
// sudo prefixes privileged commands for non-root setup runs. The move is
// verified before anything is removed: the copy must parse as an age
// identity, derive the same public key, and decrypt one existing secret
// when any exist. The legacy file is then REPLACED BY A PUBLIC-KEY
// MARKER rather than deleted: an older teploy still on some machine
// reads the marker's "# public key:" line and keeps encrypting to the
// same identity — deleting the file outright would make it silently
// generate a new key and fork the store. Returns a human-readable action
// line.
func MigrateIdentity(ctx context.Context, exec ssh.Executor, w io.Writer, sudo string) (string, error) {
	loc, err := locateIdentity(ctx, exec)
	if err != nil {
		return "", err
	}
	switch loc {
	case identityNew, identityMoved, identityAbsent:
		if loc == identityNew {
			// Present at both? Verify they name the same key and drop the
			// legacy copy down to the marker.
			out, err := exec.Run(ctx, bothKeysScript)
			if err != nil {
				return "", fmt.Errorf("comparing age identities: %w", err)
			}
			switch strings.TrimSpace(out) {
			case "legacy-marker", "legacy-absent":
				return "age identity already at " + IdentityPath, nil
			case "same-key":
				if err := writeMarker(ctx, exec, sudo); err != nil {
					return "", err
				}
				return "duplicate legacy age key replaced with a public-key marker", nil
			case "different-keys":
				fmt.Fprintf(w, "  Warning: %s and %s hold DIFFERENT keys — nothing was changed; resolve which one is real (the store's secrets decrypt with it) and re-run setup\n", IdentityPath, LegacyIdentityPath)
				return "left alone: two different age keys exist", nil
			}
			return "", fmt.Errorf("comparing age identities: unrecognized output framing")
		}
		if loc == identityAbsent || loc == identityMoved {
			if _, err := exec.Run(ctx, fmt.Sprintf(identityDirScript, sudo, sudo)+
				" [ -d "+shell(IdentityDir)+" ] && [ -O "+shell(IdentityDir)+" ] && chmod 700 "+shell(IdentityDir)); err != nil {
				return "", fmt.Errorf("preparing %s for the deployment user: %w", IdentityDir, err)
			}
		}
		if loc == identityAbsent {
			return "no age identity on this server yet (created on first use)", nil
		}
		return "age identity already at " + IdentityPath, nil
	}

	// Legacy key present: try the move.
	res, err := exec.Run(ctx, fmt.Sprintf(migrateScript, sudo, sudo))
	if err != nil {
		return "", fmt.Errorf("moving the age identity to %s: %w", IdentityPath, err)
	}
	switch strings.TrimSpace(res) {
	case "migrated":
		if err := writeMarker(ctx, exec, sudo); err != nil {
			return "", err
		}
		return "moved the age identity from " + LegacyIdentityPath + " to " + IdentityPath + " (decrypt verified; a public-key marker remains at the old path)", nil
	case "same-key":
		if err := writeMarker(ctx, exec, sudo); err != nil {
			return "", err
		}
		return "duplicate legacy age key replaced with a public-key marker", nil
	case "different-keys":
		fmt.Fprintf(w, "  Warning: %s and %s hold DIFFERENT keys — nothing was changed; resolve which one is real (the store's secrets decrypt with it) and re-run setup\n", IdentityPath, LegacyIdentityPath)
		return "left alone: two different age keys exist", nil
	case "not-writable":
		fmt.Fprintf(w, "  Warning: %s is not writable by this user — the age identity stays at %s, which the Caddy container mounts read-only; re-run setup with privileges that can create %s\n", IdentityDir, LegacyIdentityPath, IdentityDir)
		return "kept the legacy age identity (cannot write " + IdentityDir + ")", nil
	case "not-an-identity", "key-mismatch", "decrypt-failed":
		fmt.Fprintf(w, "  Warning: the legacy age key did not verify (%s) — nothing was changed\n", strings.TrimSpace(res))
		return "kept the legacy age identity (verification failed: " + strings.TrimSpace(res) + ")", nil
	}
	return "", fmt.Errorf("moving the age identity: unrecognized output framing")
}

// bothKeysScript compares the two locations when both hold content.
// Outputs legacy-marker | legacy-absent | same-key | different-keys.
// Only independent non-symlink regular files whose complete age-keygen -y
// derivations succeed and match qualify as same-key.
var bothKeysScript = `src=` + shell(LegacyIdentityPath) + `; dst=` + shell(IdentityPath) + `; if [ ! -e "$src" ] && [ ! -L "$src" ]; then printf 'legacy-absent\n'; elif [ -f "$src" ] && [ ! -L "$src" ] && [ -r "$src" ] && ! grep -q '^AGE-SECRET-KEY-' "$src" 2>/dev/null; then printf 'legacy-marker\n'; elif [ -f "$dst" ] && [ ! -L "$dst" ] && [ -f "$src" ] && [ ! -L "$src" ] && [ ! "$dst" -ef "$src" ] && a=$(age-keygen -y "$src" 2>/dev/null) && b=$(age-keygen -y "$dst" 2>/dev/null) && [ -n "$a" ] && [ "$a" = "$b" ]; then printf 'same-key\n'; else printf 'different-keys\n'; fi`

// migrateScript does the verified move of the legacy key into
// /etc/teploy/age-key. %s is the (possibly empty) sudo prefix. Every
// failure path leaves both files exactly as they were; only a fully
// verified copy reaches the final create-only ln -T. With sudo, the
// directory is created and handed to the deploying user (setup runs as
// the deploy user); without privileges the script reports not-writable
// and the legacy key keeps serving reads.
var identityDirScript = `set -e; umask 077; %smkdir -p ` + shell(IdentityDir) + ` 2>/dev/null || true; if [ -d ` + shell(IdentityDir) + ` ] && [ ! -O ` + shell(IdentityDir) + ` ]; then %schown $(id -u):$(id -g) ` + shell(IdentityDir) + ` 2>/dev/null || true; fi;`

var migrateScript = identityDirScript +
	` if [ ! -d ` + shell(IdentityDir) + ` ] || [ -L ` + shell(IdentityDir) + ` ] || [ ! -w ` + shell(IdentityDir) + ` ]; then printf 'not-writable\n'; exit 0; fi; chmod 700 ` + shell(IdentityDir) + `;` +
	` exec 9>` + shell(IdentityDir+"/.identity.lock") + `; flock -x 9;` +
	` if [ -e ` + shell(IdentityPath) + ` ] || [ -L ` + shell(IdentityPath) + ` ]; then if [ -f ` + shell(IdentityPath) + ` ] && [ ! -L ` + shell(IdentityPath) + ` ] && [ -f ` + shell(LegacyIdentityPath) + ` ] && [ ! -L ` + shell(LegacyIdentityPath) + ` ] && [ ! ` + shell(IdentityPath) + ` -ef ` + shell(LegacyIdentityPath) + ` ] && a=$(age-keygen -y ` + shell(LegacyIdentityPath) + ` 2>/dev/null) && e=$(age-keygen -y ` + shell(IdentityPath) + ` 2>/dev/null) && [ -n "$a" ] && [ "$a" = "$e" ]; then printf 'same-key\n'; else printf 'different-keys\n'; fi; exit 0; fi;` +
	` [ -f ` + shell(LegacyIdentityPath) + ` ] && [ ! -L ` + shell(LegacyIdentityPath) + ` ] || { printf 'not-an-identity\n'; exit 0; };` +
	` t=$(mktemp ` + shell(IdentityDir+"/.age-key.XXXXXXXX") + `); trap 'rm -f -- "$t"' EXIT HUP INT TERM; cp -- ` + shell(LegacyIdentityPath) + ` "$t" && chmod 600 "$t"; b=$(age-keygen -y "$t" 2>/dev/null) && [ -n "$b" ] || { printf 'not-an-identity\n'; exit 0; }; a=$(grep 'public key:' ` + shell(LegacyIdentityPath) + ` | awk '{print $NF}' | head -n1); [ -n "$a" ] && [ "$a" = "$b" ] || { printf 'key-mismatch\n'; exit 0; }; c=$(find ` + shell(deploymentsDir) + ` -maxdepth 3 -type f -name '*.age' 2>/dev/null | head -n1); [ -z "$c" ] || age -d -i "$t" -- "$c" >/dev/null 2>&1 || { printf 'decrypt-failed\n'; exit 0; }; ln -T -- "$t" ` + shell(IdentityPath) + ` 2>/dev/null || { printf 'different-keys\n'; exit 0; }; rm -f -- "$t"; trap - EXIT HUP INT TERM; printf 'migrated\n'`

// writeMarkerScript replaces the legacy key file with the public-key
// marker. %s is the (possibly empty) sudo prefix. Under the identity
// lock, it re-verifies that both files are independent regular files
// whose complete age-keygen -y derivations match, and writes the marker
// from that verified recipient.
var writeMarkerScript = `set -eu; umask 077
[ -d ` + shell(IdentityDir) + ` ] && [ ! -L ` + shell(IdentityDir) + ` ] || exit 1
exec 9>` + shell(IdentityDir+"/.identity.lock") + `
flock -x 9
[ -f ` + shell(IdentityPath) + ` ] && [ ! -L ` + shell(IdentityPath) + ` ] || exit 1
[ -f ` + shell(LegacyIdentityPath) + ` ] && [ ! -L ` + shell(LegacyIdentityPath) + ` ] || exit 1
[ ! ` + shell(IdentityPath) + ` -ef ` + shell(LegacyIdentityPath) + ` ] || exit 1
p=$(age-keygen -y ` + shell(IdentityPath) + `) || exit 1
[ -n "$p" ] || exit 1
[ "$(printf '%%s\n' "$p" | wc -l)" -eq 1 ] || exit 1
q=$(age-keygen -y ` + shell(LegacyIdentityPath) + `) || exit 1
[ "$p" = "$q" ] || exit 1
%schown $(id -u):$(id -g) ` + shell(LegacyIdentityPath) + ` 2>/dev/null || true
t=$(mktemp ` + shell(deploymentsDir+"/.age-key.XXXXXXXX") + `) || exit 1
trap 'rm -f -- "$t"' EXIT HUP INT TERM
{ printf '%%s\n' '` + markerNote + `'; printf '# public key: %%s\n' "$p"; } > "$t"
chmod 644 "$t"
mv -fT -- "$t" ` + shell(LegacyIdentityPath)

// writeMarker replaces the legacy key file with the public-key marker.
// The public key is read from the live identity; the marker is world
// readable because it holds public information only.
func writeMarker(ctx context.Context, exec ssh.Executor, sudo string) error {
	if _, err := exec.Run(ctx, fmt.Sprintf(writeMarkerScript, sudo)); err != nil {
		return fmt.Errorf("leaving the public-key marker at %s: %w", LegacyIdentityPath, err)
	}
	return nil
}

func shell(s string) string { return ssh.ShellQuote(s) }
