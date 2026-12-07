package backup

import (
	"context"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/useteploy/teploy/internal/ssh"
)

// A verification workspace (<verifyTmpDir>/teploy-verify.XXXXXXXX) holds
// decrypted backup data. It must not outlive the verification, whatever ends it:
//
//   - success, failure, deadline or cancellation (SIGINT/SIGTERM cancel the
//     command's context): VerifyBackupDatabase's deferred cleanup, which first
//     kills any server process still working in the workspace (cancelling the
//     SSH session does not stop a running tar or age on the server);
//   - the CLI itself killed (teploy-dash SIGKILLs a verify that outlives its
//     timeout): a detached reaper started on the server with the workspace
//     removes it, and the scratch container, once the deadline has passed;
//   - anything else (reboot, an older CLI): the next verification and the
//     daily `backup run --all` sweep workspaces that are past their expiry, or
//     older than verifyStaleMinutes without one, and that no process uses.

// verifyStaleMinutes is the age at which a workspace without an expiry marker
// (an older CLI's) is a leftover.
const verifyStaleMinutes = 360

// verifyReaperGrace is how long after the deadline the reaper fires: the
// in-process cleanup gets the first chance.
const verifyReaperGrace = 10 * time.Minute

// verifyReaperFile names the reaper's pid (and process group) in the workspace.
const verifyReaperFile = ".reaper"

var mktempSuffix = regexp.MustCompile(`^[A-Za-z0-9]+$`)

// verifyWorkspaceShell is the workspace path as shell, quoted in two halves
// ('…/teploy-verify.”Xyz'), so the cleanup's and the reaper's own command lines
// never contain the literal path and the kill-by-path below cannot hit them.
func verifyWorkspaceShell(workspace string) (string, error) {
	dir, base, ok := strings.Cut(workspace, "/teploy-verify.")
	if !ok || base == "" || !mktempSuffix.MatchString(base) {
		return "", fmt.Errorf("invalid verification workspace")
	}
	return ssh.ShellQuote(dir+"/teploy-verify.") + ssh.ShellQuote(base), nil
}

// killWorkspaceProcesses is shell that TERMs every process whose command line
// names a file in the workspace ($ws must be set).
const killWorkspaceProcesses = `TEPLOY_WS="$ws/"; export TEPLOY_WS; ` +
	`for p in $(ps -eo pid=,args= 2>/dev/null | awk 'index($0, ENVIRON["TEPLOY_WS"]) {print $1}'); do kill "$p" 2>/dev/null; done; `

// verifyCleanupScript removes the scratch container (only the one this
// invocation labelled) and the workspace. withReaper also stops the reaper.
func verifyCleanupScript(wsShell, scratch, owner string, withReaper bool) string {
	q := ssh.ShellQuote
	s := ": teploy-verify-cleanup; ws=" + wsShell + "; "
	if withReaper {
		s += `if [ -f "$ws/` + verifyReaperFile + `" ]; then r=$(cat "$ws/` + verifyReaperFile + `" 2>/dev/null); case "$r" in ''|*[!0-9]*) ;; *) kill -TERM -- "-$r" 2>/dev/null || kill -TERM "$r" 2>/dev/null;; esac; fi; `
	}
	s += killWorkspaceProcesses
	s += fmt.Sprintf(`if [ "$(docker inspect -f '{{index .Config.Labels "teploy.verify.owner"}}' %s 2>/dev/null)" = %s ]; then docker rm -fv %s >/dev/null; fi; rm -rf -- "$ws"`,
		q(scratch), q(owner), q(scratch))
	return s
}

// prepareVerifyWorkspaceScript locks the workspace down (0700), records when
// it expires, and starts the detached reaper.
func prepareVerifyWorkspaceScript(wsShell, scratch, owner string, deadline time.Duration) string {
	life := int64((deadline + verifyReaperGrace) / time.Second)
	reaper := fmt.Sprintf("sleep %d; %s", life, verifyCleanupScript(wsShell, scratch, owner, false))
	return ": teploy-verify-prepare; umask 077; ws=" + wsShell + "; " +
		`chmod 700 "$ws" && ` +
		fmt.Sprintf(`printf '%%s\n' "$(( $(date +%%s) + %d ))" > "$ws/%s" && `, life, workspaceExpiry) +
		"R=" + ssh.ShellQuote(reaper) + "; " +
		`( if command -v setsid >/dev/null 2>&1; then exec setsid sh -c "$R"; else exec sh -c "$R"; fi ) </dev/null >/dev/null 2>&1 & ` +
		`printf '%s\n' "$!" > "$ws/` + verifyReaperFile + `"`
}

// staleVerifySweepScript removes verification workspaces past their expiry
// (or, without one, older than verifyStaleMinutes) that no process uses, and
// prints each one removed.
func staleVerifySweepScript(globs string) string {
	return fmt.Sprintf(`: teploy-verify-sweep; for d in %s; do [ -d "$d" ] || continue; `+
		`if [ -f "$d/%s" ]; then [ "$(date +%%s)" -gt "$(cat "$d/%s" 2>/dev/null || echo 0)" ] || continue; `+
		`else [ -n "$(find "$d" -maxdepth 0 -mmin +%d 2>/dev/null)" ] || continue; fi; `+
		`TEPLOY_WS="$d/"; export TEPLOY_WS; `+
		`if ps -eo args= 2>/dev/null | awk 'index($0, ENVIRON["TEPLOY_WS"]) {f=1} END {exit !f}'; then continue; fi; `+
		`rm -rf -- "$d" && printf '%%s\n' "$d"; done; true`,
		globs, workspaceExpiry, workspaceExpiry, verifyStaleMinutes)
}

// SweepStaleVerifyWorkspaces removes killed verifications' workspaces (see
// staleVerifySweepScript) and returns what it removed. Best effort.
func (c *Client) SweepStaleVerifyWorkspaces(ctx context.Context) []string {
	out, err := c.exec.Run(ctx, staleVerifySweepScript(tmpGlobs(verifyTmpDir(), "teploy-verify.*")))
	if err != nil {
		return nil
	}
	return splitLines(out)
}

// streamVerifyObject verifies a backup object without writing its plaintext
// anywhere: download | [decrypt] | gunzip | consumer, all streamed, with the
// stored object's checksum (when one was recorded) computed on the way through.
// consumer reads the archive on stdin and prints key=value lines; they are
// returned. Every stage's exit status is checked (POSIX sh has no pipefail).
func (c *Client) streamVerifyObject(ctx context.Context, res *VerifyResult, s3 S3Config, workspace, consumer string, exts ...string) (map[string]string, error) {
	key, _, loc, err := c.findObject(ctx, s3, res.series, res.Date, exts...)
	if err != nil {
		return nil, err
	}
	res.S3Key, res.loc = key, loc
	res.Encrypted = strings.HasSuffix(key, ageSuffix)
	wsShell, err := verifyWorkspaceShell(workspace)
	if err != nil {
		return nil, err
	}
	h, headErr := c.head(ctx, loc, key)

	q := ssh.ShellQuote
	stages := []string{"get"}
	pipe := `{ ` + loc.AWS("s3 cp "+q(key)+" -") + `; echo $? > "$ws/rc.get"; } | tee "$ws/sum.fifo" | `
	if res.Encrypted {
		ids := ageIdentityArgs
		if s3.ExtraIdentity != "" {
			ids += " -i " + q(s3.ExtraIdentity)
		}
		pipe += `{ age -d ` + ids + `; echo $? > "$ws/rc.dec"; } | `
		stages = append(stages, "dec")
	}
	pipe += `{ gzip -dc; echo $? > "$ws/rc.gz"; } | { ` + consumer + `; }`
	stages = append(stages, "gz", "use")

	script := ": teploy-verify-stream; umask 077; ws=" + wsShell + "; " +
		`rm -f "$ws"/rc.* "$ws/sum" "$ws/sum.fifo"; mkfifo "$ws/sum.fifo" || exit 1; ` +
		`sha256sum < "$ws/sum.fifo" > "$ws/sum" & s=$!; ` +
		pipe + `; wait "$s"; ` +
		`for f in ` + strings.Join(stages, " ") + `; do r=$(cat "$ws/rc.$f" 2>/dev/null || echo missing); ` +
		`[ "$r" = 0 ] || { echo "stage $f failed (exit $r)" >&2; exit 1; }; done; ` +
		`printf 'sha256=%s\n' "$(cut -d' ' -f1 < "$ws/sum")"`

	fmt.Fprintf(c.out, "Streaming %s (nothing is written to disk)...\n", key)
	out, err := c.exec.Run(ctx, script)
	if err != nil {
		if res.Encrypted && strings.Contains(err.Error(), "stage dec failed") {
			return nil, fmt.Errorf("decrypting %s failed: it is corrupt, or encrypted to other recipients than this server's identity (pass --identity <recovery key file>): %w", key, err)
		}
		return nil, fmt.Errorf("archive check failed: %w", err)
	}
	vals := map[string]string{}
	for _, line := range splitLines(out) {
		if k, v, ok := strings.Cut(strings.TrimSpace(line), "="); ok {
			vals[k] = v
		}
	}
	if headErr == nil && h.SHA256 != "" && vals["sha256"] != h.SHA256 {
		return nil, fmt.Errorf("%s is corrupt: its checksum does not match the one recorded when it was stored", key)
	}
	return vals, nil
}

// pgDumpTableCount counts the user tables a postgres dump defines (the TOC of
// a custom-format archive, CREATE TABLE statements of a legacy plain dump),
// with the same exclusions as the restored-table count.
func (c *Client) pgDumpTableCount(ctx context.Context, sup pgTarget, dump, ext string) (int, error) {
	q := ssh.ShellQuote
	if ext == ".sql.gz" {
		out, err := c.exec.Run(ctx, "gunzip -c "+q(dump)+" | grep -E '^CREATE (UNLOGGED |FOREIGN )?TABLE ' | grep -vE 'TABLE (IF NOT EXISTS )?\"?(_timescaledb|timescaledb_|pg_catalog|information_schema)' | wc -l")
		if err != nil {
			return 0, err
		}
		return strconv.Atoi(strings.TrimSpace(out))
	}
	toc, err := c.exec.Run(ctx, sup.tool("pg_restore", true)+" -l < "+q(dump))
	if err != nil {
		return 0, err
	}
	n := 0
	for _, line := range strings.Split(toc, "\n") {
		line = strings.TrimSpace(line)
		m := tocTable.FindStringSubmatch(line)
		if m == nil || tocTableData.MatchString(line) {
			continue
		}
		schema := m[1]
		if schema == "pg_catalog" || schema == "information_schema" || strings.HasPrefix(schema, "_timescaledb") || strings.HasPrefix(schema, "timescaledb_") {
			continue
		}
		n++
	}
	return n, nil
}

// tocTable is a table definition in a pg_restore -l listing
// ("215; 1259 16390 TABLE public foo owner"), not its TABLE DATA entry.
var (
	tocTable     = regexp.MustCompile(`^\d+; \d+ \d+ TABLE (\S+) `)
	tocTableData = regexp.MustCompile(`^\d+; \d+ \d+ TABLE DATA `)
)

// emptyDumpWarning is the verdict on a dump that holds no tables: readable and
// restorable, so not a failure, but worth saying.
func emptyDumpWarning(db string) string {
	return fmt.Sprintf("database %s is empty: the backup holds no tables (it was read and restored without error, so this is not a failure; if %s should have data, check what the application writes to)", db, db)
}
