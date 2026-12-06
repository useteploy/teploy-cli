// `teploy doctor` — the C09 diagnostic slice: diagnose local toolchain,
// SSH, Docker, registry, Caddy, disk, machine-interface compatibility and
// repair debt WITHOUT causing deployment. Every remote command is
// read-only (tests pin the executor's call log against an allowlist); a
// doctor run that fails checks never mutates server state.
//
// Human progress goes to stdout as a table; --json emits the versioned
// machine envelope {machine_interface, checks, summary}. Exit codes are
// stable: 0 when no check fails, 1 when any check fails, and never 2 —
// that code stays `drift --exit-code`'s CI signal (X02 D10).
package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"
	"github.com/useteploy/teploy/internal/backup"
	"github.com/useteploy/teploy/internal/config"
	"github.com/useteploy/teploy/internal/deploy"
	"github.com/useteploy/teploy/internal/secret"
	"github.com/useteploy/teploy/internal/ssh"
)

// Check results — the closed enum carried in both output modes.
const (
	doctorOK   = "ok"
	doctorWarn = "warn"
	doctorFail = "fail"
)

// Disk headroom thresholds for the root filesystem (bytes / used-%).
// Below 2 GiB a deploy fails mid-flight (image layers, backups, attempt
// artifacts all land on /); below 10 GiB or above 85% used the next
// deploy is at risk.
const (
	doctorDiskFailAvailable = 2 << 30
	doctorDiskWarnAvailable = 10 << 30
	doctorDiskWarnUsedPct   = 85
)

// serverTeployBinaryPath is where `teploy autodeploy` installs the
// server-side teploy binary (autodeploy.go's deployment target).
const serverTeployBinaryPath = "/deployments/.bin/teploy"

// doctorCaddyAdminProbe reaches the Caddy admin API inside the caddy
// container over the SSH executor — the same probe machine.go's server
// status uses, so doctor and `server status` observe the same surface.
const doctorCaddyAdminProbe = "docker exec caddy sh -c 'wget -qO- http://localhost:2019/config/apps/http 2>/dev/null || curl -sf http://localhost:2019/config/apps/http'"

// doctorCheck is one diagnostic result. Name is a stable identifier
// automation codes against; Remediation is the operator's next action
// ("" when ok). All four keys are ALWAYS present in --json — a stable
// shape means a consumer never probes for optional keys.
type doctorCheck struct {
	Name        string `json:"name"`
	Result      string `json:"result"` // ok | warn | fail
	Detail      string `json:"detail"`
	Remediation string `json:"remediation"`
}

// doctorSummary counts each result class over the whole report.
type doctorSummary struct {
	OK   int `json:"ok"`
	Warn int `json:"warn"`
	Fail int `json:"fail"`
}

// doctorReport is the `doctor --json` envelope (MI-1 additive surface).
type doctorReport struct {
	MachineInterface int           `json:"machine_interface"`
	Checks           []doctorCheck `json:"checks"`
	Summary          doctorSummary `json:"summary"`
}

// doctorDeps carries the injectable surfaces: the local teploy version
// (compatibility comparison), the SSH connect (the existing connect path,
// whose errors already carry the key/auth/known_hosts diagnostics), and
// the local git probe.
type doctorDeps struct {
	localVersion string
	connect      func(ctx context.Context, host, user, keyPath string) (ssh.Executor, error)
	gitVersion   func(ctx context.Context) (string, error)
}

func defaultDoctorDeps(version string) doctorDeps {
	return doctorDeps{
		localVersion: version,
		connect: func(ctx context.Context, host, user, keyPath string) (ssh.Executor, error) {
			return ssh.Connect(ctx, ssh.ConnectConfig{Host: host, User: user, KeyPath: keyPath})
		},
		gitVersion: doctorGitVersion,
	}
}

func newDoctorCmd(flags *Flags, version string) *cobra.Command {
	var serverName string
	cmd := &cobra.Command{
		Use:   "doctor",
		Short: "Diagnose toolchain, SSH, Docker, registry, Caddy, disk, compatibility and repair debt (read-only)",
		Long: "Runs every diagnostic read-only and never mutates server state — a doctor run\n" +
			"that fails checks deploys nothing.\n\n" +
			"Checks: git, config (teploy.yml or Compose grammar), SSH connectivity to the\n" +
			"app's server (or --server), remote Docker, remote disk headroom, registry\n" +
			"reachability for the configured image (auth failures distinguished from\n" +
			"unreachable), the Caddy admin API (caddy ingress only), teploy version\n" +
			"compatibility with the server's teploy binary if present, outstanding\n" +
			"release-record repair debt, secret-bearing files or world-traversable\n" +
			"build directories older CLIs left under /deployments (listed, never deleted),\n" +
			"and where the server's age identity lives (an age key still under\n" +
			"/deployments is readable through Caddy's read-only mount — teploy setup\n" +
			"moves it; doctor only reports).\n\n" +
			"Exit codes: 0 when no check fails, 1 when any check fails, 2 never (that\n" +
			"code stays drift --exit-code's CI signal).",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return runDoctor(defaultDoctorDeps(version), flags, serverName, cmd.OutOrStdout())
		},
	}
	cmd.Flags().StringVar(&serverName, "server", "", "diagnose this server (name or host) instead of the app's configured one")
	return cmd
}

func runDoctor(deps doctorDeps, flags *Flags, serverName string, out io.Writer) error {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	defer cancel()

	appCfg, cfgErr := config.LoadApp(".")
	report, executor := doctorRun(ctx, deps, flags, serverName, appCfg, cfgErr)
	if executor != nil {
		// Closed before any os.Exit below — defers would be skipped.
		executor.Close()
	}
	if err := writeDoctorReport(out, report, flags.JSON); err != nil {
		return err
	}
	// The report is the successful OUTPUT of this command; the exit code
	// reports the diagnosis, not command failure. 1 (never 2 — drift's).
	if code := doctorExitCode(report); code != 0 {
		os.Exit(code)
	}
	return nil
}

// doctorRun executes every check and returns the report plus the open
// executor (nil when unreachable) — the caller owns closing it. Skips are
// honest about their class: a check skipped because its subject is not in
// play (host/external ingress, build-from-source image, optional server
// binary, no app identity) is ok; a check skipped because its input is
// unavailable (SSH down, config unreadable) is fail.
func doctorRun(ctx context.Context, deps doctorDeps, flags *Flags, serverName string, appCfg *config.AppConfig, cfgErr error) (doctorReport, ssh.Executor) {
	report := doctorReport{MachineInterface: MachineInterface, Checks: []doctorCheck{}}
	report.Checks = append(report.Checks, doctorGitCheck(ctx, deps))
	report.Checks = append(report.Checks, doctorConfigCheck(".", appCfg, cfgErr))

	var executor ssh.Executor
	host, user, key, hasTarget, err := doctorResolveTarget(flags, serverName, appCfg)
	switch {
	case err != nil:
		report.Checks = append(report.Checks, doctorCheck{
			Name: "ssh", Result: doctorFail,
			Detail: err.Error(), Remediation: "fix the server reference (see detail)",
		})
	case !hasTarget:
		report.Checks = append(report.Checks, doctorCheck{
			Name: "ssh", Result: doctorFail, Detail: "no server to diagnose",
			Remediation: "set 'server' in teploy.yml, or pass --server or --host",
		})
	default:
		ex, connectErr := deps.connect(ctx, host, user, key)
		if connectErr != nil {
			report.Checks = append(report.Checks, doctorCheck{
				Name: "ssh", Result: doctorFail,
				// The connect path's error already carries the key/auth
				// diagnostics, including the known_hosts algorithm naming.
				Detail: connectErr.Error(), Remediation: doctorSSHRemediation(connectErr),
			})
		} else {
			executor = ex
			report.Checks = append(report.Checks, doctorCheck{
				Name: "ssh", Result: doctorOK,
				Detail: fmt.Sprintf("connected to %s@%s", user, host),
			})
		}
	}

	skipFail := func(name, what, remediation string) {
		report.Checks = append(report.Checks, doctorCheck{
			Name: name, Result: doctorFail,
			Detail:      "skipped — " + what,
			Remediation: remediation,
		})
	}

	if executor == nil {
		const sshDown = "restore SSH connectivity (see the ssh check above), then re-run teploy doctor"
		for _, name := range []string{"docker", "disk", "registry", "caddy", "compatibility", "repair-debt", "secret-exposure", "server-tools", "config-home", "backup-cron", "age-identity", "git-trigger", "scheduler", "restore-leftovers", "backup-coverage", "backup-policy"} {
			skipFail(name, "SSH unreachable", sshDown)
		}
	} else {
		report.Checks = append(report.Checks, doctorDockerCheck(ctx, executor))
		report.Checks = append(report.Checks, doctorDiskCheck(ctx, executor))
		if appCfg == nil {
			const cfgBroken = "fix the config (see the config check above), then re-run teploy doctor"
			skipFail("registry", "config unreadable — no image ref", cfgBroken)
			skipFail("caddy", "config unreadable — ingress unknown", cfgBroken)
		} else {
			report.Checks = append(report.Checks, doctorRegistryCheck(ctx, executor, appCfg))
			report.Checks = append(report.Checks, doctorCaddyCheck(ctx, executor, appCfg))
		}
		report.Checks = append(report.Checks, doctorCompatCheck(ctx, deps, executor))
		report.Checks = append(report.Checks, doctorRepairDebtCheck(ctx, executor, appCfg))
		report.Checks = append(report.Checks, doctorSecretExposureCheck(ctx, executor))
		report.Checks = append(report.Checks, doctorServerToolsCheck(ctx, executor))
		report.Checks = append(report.Checks, doctorConfigHomeCheck(ctx, executor))
		report.Checks = append(report.Checks, doctorBackupCronCheck(ctx, executor))
		report.Checks = append(report.Checks, doctorAgeIdentityCheck(ctx, executor))
		report.Checks = append(report.Checks, doctorGitTriggerCheck(ctx, executor, deps))
		report.Checks = append(report.Checks, doctorSchedulerCheck(ctx, executor))
		pgReports, pgErr := backup.NewClient(executor, io.Discard).AccessoryReports(ctx)
		report.Checks = append(report.Checks, doctorRestoreLeftoversCheck(ctx, executor, pgReports))
		report.Checks = append(report.Checks, doctorBackupCoverageCheck(pgReports, pgErr))
		report.Checks = append(report.Checks, doctorBackupPolicyCheck(ctx, executor, time.Now().UTC()))
	}

	report.summarize()
	return report, executor
}

// doctorExitCode pins the documented semantics: 0 with no failing check
// (warnings included), 1 with any fail — and never 2, which stays
// `drift --exit-code`'s CI signal.
func doctorExitCode(report doctorReport) int {
	if report.Summary.Fail > 0 {
		return 1
	}
	return 0
}

func (r *doctorReport) summarize() {
	r.Summary = doctorSummary{}
	for _, c := range r.Checks {
		switch c.Result {
		case doctorOK:
			r.Summary.OK++
		case doctorWarn:
			r.Summary.Warn++
		case doctorFail:
			r.Summary.Fail++
		}
	}
}

func writeDoctorReport(out io.Writer, report doctorReport, jsonOutput bool) error {
	if jsonOutput {
		return json.NewEncoder(out).Encode(report)
	}
	for _, c := range report.Checks {
		fmt.Fprintf(out, "%-15s %-5s %s\n", c.Name, c.Result, c.Detail)
		if c.Remediation != "" {
			fmt.Fprintf(out, "%-15s %-5s fix:  %s\n", "", "", c.Remediation)
		}
	}
	fmt.Fprintf(out, "\nSummary: %d ok, %d warn, %d fail\n", report.Summary.OK, report.Summary.Warn, report.Summary.Fail)
	return nil
}

// doctorResolveTarget picks the diagnosis target: --server wins, then the
// app's configured server, then --host. ok=false means no target could be
// determined (the ssh check reports it); err is a failed resolution.
func doctorResolveTarget(flags *Flags, serverName string, appCfg *config.AppConfig) (host, user, key string, ok bool, err error) {
	switch {
	case serverName != "":
		host, user, key, err = config.ResolveServer(serverName, flags.Host, flags.User, flags.Key)
	case appCfg != nil:
		name := appCfg.Server
		if name == "" && len(appCfg.Servers) > 0 {
			name = appCfg.Servers[0]
		}
		if name == "" {
			return "", "", "", false, nil
		}
		host, user, key, err = config.ResolveServer(name, flags.Host, flags.User, flags.Key)
		if err == nil {
			// Honor teploy.yml's user: the same way validate and deploy
			// connect, so doctor diagnoses as the deploying account.
			user = config.EffectiveUser(user, flags.User, appCfg.User)
		}
	case flags.Host != "":
		host, user, key, err = config.ResolveServer(flags.Host, flags.Host, flags.User, flags.Key)
	}
	if err != nil || host == "" {
		return "", "", "", false, err
	}
	return host, user, key, true, nil
}

func doctorGitCheck(ctx context.Context, deps doctorDeps) doctorCheck {
	version, err := deps.gitVersion(ctx)
	if err != nil {
		// Warn, not fail: git-less boxes deploy prebuilt images fine.
		return doctorCheck{
			Name: "git", Result: doctorWarn, Detail: err.Error(),
			Remediation: "install git — provenance records, git template installs, and autodeploy checkouts need it",
		}
	}
	return doctorCheck{Name: "git", Result: doctorOK, Detail: version}
}

// doctorGitVersion probes the local toolchain. exec.LookPath first so a
// missing git is a clean "not found" rather than a shell error.
func doctorGitVersion(ctx context.Context) (string, error) {
	if _, err := exec.LookPath("git"); err != nil {
		return "", errors.New("git not found on PATH")
	}
	out, err := exec.CommandContext(ctx, "git", "--version").Output()
	if err != nil {
		return "", fmt.Errorf("running git --version: %w", err)
	}
	return strings.TrimSpace(string(out)), nil
}

// doctorConfigCheck surfaces the config grammar through the same loader
// deploy uses — the "new grammar errors" (Compose field contracts, health
// modes, publish specs, overlay rules) arrive verbatim in Detail.
func doctorConfigCheck(dir string, appCfg *config.AppConfig, cfgErr error) doctorCheck {
	if cfgErr != nil {
		remediation := "fix the configuration error above — the message names the file and the grammar problem"
		if errors.Is(cfgErr, config.ErrNoConfig) {
			remediation = "create a teploy.yml (teploy init) or a docker-compose file in this directory"
		}
		return doctorCheck{Name: "config", Result: doctorFail, Detail: cfgErr.Error(), Remediation: remediation}
	}
	return doctorCheck{Name: "config", Result: doctorOK, Detail: doctorConfigSource(dir) + " parsed and validated"}
}

// doctorConfigSource names the file LoadApp would load from dir, for the
// config check's detail line.
func doctorConfigSource(dir string) string {
	for _, name := range []string{"teploy.yml", "teploy.yaml", "teploy.toml"} {
		if _, err := os.Stat(dir + string(os.PathSeparator) + name); err == nil {
			return name
		}
	}
	for _, name := range []string{"docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml"} {
		if _, err := os.Stat(dir + string(os.PathSeparator) + name); err == nil {
			return name + " (imported)"
		}
	}
	return "config"
}

// doctorSSHRemediation maps the connect path's self-describing failures
// to the next action. Display-only classification; verification always
// stays with the failing connection itself.
func doctorSSHRemediation(err error) string {
	msg := err.Error()
	switch {
	case strings.Contains(msg, "authentication failed"), strings.Contains(msg, "unable to authenticate"):
		return "fix SSH authentication: --user (root SSH is disabled on most distros), --key for a specific identity, or --password"
	case strings.Contains(msg, "host key mismatch"):
		return "scan every host-key algorithm (ssh-keyscan without -t), or — only after verifying the host legitimately changed — re-enroll it"
	case strings.Contains(msg, "no SSH keys found"):
		return "provide --key, set TEPLOY_SSH_KEY, or place a key at ~/.ssh/id_ed25519"
	default:
		return "resolve the SSH failure above — the message names the specific key, auth, or host-key problem — then re-run teploy doctor"
	}
}

// doctorDockerCheck proves the DAEMON answers (server version via the
// docker CLI on the target), not just that the binary exists.
func doctorDockerCheck(ctx context.Context, exec ssh.Executor) doctorCheck {
	out, err := exec.Run(ctx, "docker version --format '{{.Server.Version}}'")
	if err != nil {
		return doctorCheck{
			Name: "docker", Result: doctorFail, Detail: err.Error(),
			Remediation: "install Docker on the server (teploy setup provisions it) and check docker.sock permissions for the SSH user",
		}
	}
	version := strings.TrimSpace(out)
	if version == "" {
		return doctorCheck{
			Name: "docker", Result: doctorFail,
			Detail:      "docker answered but reported no server version",
			Remediation: "check the docker service on the server (systemctl status docker)",
		}
	}
	return doctorCheck{Name: "docker", Result: doctorOK, Detail: fmt.Sprintf("Docker server %s reachable", version)}
}

// doctorServerToolsCheck verifies the server-side tools teploy shells out
// to. python3 is required (fenced state writes, volume ownership, trigger
// receipts), so its absence fails; git is a warning until a feature on the
// box needs it, as is cron (backup and autodeploy schedules). `teploy
// setup` installs all three.
func doctorServerToolsCheck(ctx context.Context, exec ssh.Executor) doctorCheck {
	out, err := exec.Run(ctx, serverToolsProbe)
	if err != nil {
		return doctorCheck{
			Name: "server-tools", Result: doctorFail, Detail: err.Error(),
			Remediation: "check the shell on the server — the tool probe failed outright",
		}
	}
	missing := strings.Fields(out)
	switch {
	case len(missing) == 0:
		return doctorCheck{Name: "server-tools", Result: doctorOK, Detail: strings.Join(serverTools, ", ") + " present"}
	case slices.Contains(missing, "python3"):
		return doctorCheck{
			Name: "server-tools", Result: doctorFail, Detail: "missing on the server: " + strings.Join(missing, ", "),
			Remediation: "run `teploy setup` against the server (or apt-get install " + strings.Join(missing, " ") + ") — state writes need python3",
		}
	}
	return doctorCheck{
		Name: "server-tools", Result: doctorWarn, Detail: "missing on the server: " + strings.Join(missing, ", "),
		Remediation: "run `teploy setup` against the server (or apt-get install " + strings.Join(missing, " ") + ")",
	}
}

// doctorDiskCheck reports root-filesystem headroom via df over the
// executor — read-only, POSIX -P framing, bytes (-B1) so thresholds are
// exact.
func doctorDiskCheck(ctx context.Context, exec ssh.Executor) doctorCheck {
	out, err := exec.Run(ctx, "df -B1 -P /")
	if err != nil {
		return doctorCheck{
			Name: "disk", Result: doctorFail, Detail: err.Error(),
			Remediation: "check the df output on the server — it failed outright",
		}
	}
	avail, pct, parsed := parseDoctorDisk(out)
	if !parsed {
		return doctorCheck{
			Name: "disk", Result: doctorFail,
			Detail:      fmt.Sprintf("could not parse df output: %q", strings.TrimSpace(out)),
			Remediation: "inspect `df -B1 -P /` on the server",
		}
	}
	detail := fmt.Sprintf("%.1f GiB available on / (%d%% used)", float64(avail)/(1<<30), pct)
	switch {
	case avail < doctorDiskFailAvailable:
		return doctorCheck{
			Name: "disk", Result: doctorFail, Detail: detail,
			Remediation: "free disk space on / — deploys fail mid-flight below 2 GiB. `teploy server audit <server>` names what takes the space and what removes it",
		}
	case avail < doctorDiskWarnAvailable || pct >= doctorDiskWarnUsedPct:
		return doctorCheck{
			Name: "disk", Result: doctorWarn, Detail: detail,
			Remediation: "free disk space on / before the next deploy. `teploy server audit <server>` names what takes the space and what removes it",
		}
	}
	return doctorCheck{Name: "disk", Result: doctorOK, Detail: detail}
}

// parseDoctorDisk reads `df -B1 -P` output: the LAST line's fields are
// fs, 1-blocks, used, available, capacity%, mounted-on (spaces in the
// mount point stay right of the numerics).
func parseDoctorDisk(raw string) (avail uint64, usedPercent int, ok bool) {
	lines := strings.Split(strings.TrimSpace(raw), "\n")
	if len(lines) < 2 {
		return 0, 0, false
	}
	fields := strings.Fields(lines[len(lines)-1])
	if len(fields) < 6 {
		return 0, 0, false
	}
	avail, err := strconv.ParseUint(fields[3], 10, 64)
	if err != nil {
		return 0, 0, false
	}
	usedPercent, err = strconv.Atoi(strings.TrimSuffix(fields[4], "%"))
	if err != nil {
		return 0, 0, false
	}
	return avail, usedPercent, true
}

// doctorRegistryCheck asks the SERVER's docker to resolve the configured
// image ref's manifest — a pure registry query (docker manifest inspect
// touches no local image state, unlike a pull). Auth failures are
// distinguished from unreachable registries so the remediation names the
// actual fix.
func doctorRegistryCheck(ctx context.Context, exec ssh.Executor, appCfg *config.AppConfig) doctorCheck {
	if appCfg.Image == "" {
		return doctorCheck{
			Name: "registry", Result: doctorOK,
			Detail: "no registry image ref — the image is built from source at deploy time",
		}
	}
	res := ssh.RunDetailed(ctx, exec, "docker manifest inspect "+ssh.ShellQuote(appCfg.Image))
	if res.Failed() {
		switch classifyRegistryFailure(res) {
		case "auth":
			return doctorCheck{
				Name: "registry", Result: doctorFail,
				Detail:      registryFailureDetail(res),
				Remediation: "store credentials on the server: teploy registry login <registry> — deploys pull as the server's docker",
			}
		case "missing":
			return doctorCheck{
				Name: "registry", Result: doctorFail,
				Detail:      registryFailureDetail(res),
				Remediation: "push the image to the registry, or correct the image ref in teploy.yml",
			}
		default:
			return doctorCheck{
				Name: "registry", Result: doctorFail,
				Detail:      registryFailureDetail(res),
				Remediation: "check the network path from the server to the registry (DNS, firewall, proxy)",
			}
		}
	}
	return doctorCheck{Name: "registry", Result: doctorOK, Detail: fmt.Sprintf("registry reachable for %s", appCfg.Image)}
}

// registryFailureDetail renders the structured failure for display: the
// command's own stderr when it produced some, the transport error
// otherwise.
func registryFailureDetail(res ssh.Result) string {
	if d := res.ExitErrorText(); d != "" {
		return d
	}
	return fmt.Sprintf("manifest inspect failed (exit status %d)", res.ExitCode)
}

// classifyRegistryFailure buckets a manifest-inspect failure into auth /
// missing / unreachable. Docker's CLI exits 1 for every failure class,
// so the exit code cannot distinguish them — classification reads the
// tool's own stderr (via the structured Result, NOT the folded
// executor error text, which mixes in teploy's own wrapper words).
// Display classification only; the detail always carries the underlying
// output verbatim.
func classifyRegistryFailure(res ssh.Result) string {
	msg := strings.ToLower(res.ExitErrorText())
	switch {
	case strings.Contains(msg, "unauthorized"), strings.Contains(msg, "authentication required"), strings.Contains(msg, "denied"):
		return "auth"
	case strings.Contains(msg, "no such manifest"), strings.Contains(msg, "manifest unknown"), strings.Contains(msg, "not found"):
		return "missing"
	default:
		return "unreachable"
	}
}

// doctorCaddyCheck probes the admin API inside the caddy container —
// only when teploy manages ingress. host/external ingress never routes
// through teploy's Caddy, so those are ok-skips, not failures.
func doctorCaddyCheck(ctx context.Context, exec ssh.Executor, appCfg *config.AppConfig) doctorCheck {
	switch appCfg.Ingress {
	case config.IngressExternal:
		return doctorCheck{
			Name: "caddy", Result: doctorOK,
			Detail: "ingress external — Caddy is not in the request path",
		}
	case config.IngressHost:
		return doctorCheck{
			Name: "caddy", Result: doctorOK,
			Detail: "ingress host — the app publishes directly on its bind port",
		}
	}
	if _, err := exec.Run(ctx, doctorCaddyAdminProbe); err != nil {
		return doctorCheck{
			Name: "caddy", Result: doctorFail, Detail: err.Error(),
			Remediation: "check the caddy container on the server (docker ps --filter name=^caddy$) — teploy setup provisions and self-heals it",
		}
	}
	return doctorCheck{Name: "caddy", Result: doctorOK, Detail: "Caddy admin API responding (ingress caddy)"}
}

// doctorCompatCheck compares this binary's version against the server's
// teploy binary when one is installed (autodeploy's /deployments/.bin).
// Absence is ok — the server binary is optional infrastructure; skew is
// a warning because scheduled redeploys and webhook builds run on it.
func doctorCompatCheck(ctx context.Context, deps doctorDeps, exec ssh.Executor) doctorCheck {
	res := ssh.RunDetailed(ctx, exec, ssh.ShellQuote(serverTeployBinaryPath)+" version")
	if res.ExitCode != 0 || res.Err != nil {
		// Exit code 127 is the remote shell's definitive "command not
		// found" — absence of the optional server binary. Structured
		// status, not a guess from the failure text (which breaks the
		// moment a wrapper message contains "not found" for another
		// reason, or localizes).
		if res.ExitCode == 127 {
			return doctorCheck{
				Name: "compatibility", Result: doctorOK,
				Detail: fmt.Sprintf("no server-side teploy binary (optional — autodeploy installs one at %s)", serverTeployBinaryPath),
			}
		}
		detail := res.ExitErrorText()
		if detail == "" {
			detail = fmt.Sprintf("exit status %d", res.ExitCode)
		}
		return doctorCheck{
			Name: "compatibility", Result: doctorWarn, Detail: detail,
			Remediation: fmt.Sprintf("inspect %s on the server — it exists but would not run", serverTeployBinaryPath),
		}
	}
	serverVersion := doctorServerTeployVersion(res.TrimmedStdout())
	if serverVersion == "" {
		return doctorCheck{
			Name: "compatibility", Result: doctorWarn,
			Detail:      "server teploy present but reported no version",
			Remediation: "re-run teploy autodeploy install to refresh the server binary",
		}
	}
	if serverVersion == deps.localVersion {
		return doctorCheck{
			Name: "compatibility", Result: doctorOK,
			Detail: fmt.Sprintf("local teploy %s matches the server binary", deps.localVersion),
		}
	}
	return doctorCheck{
		Name: "compatibility", Result: doctorWarn,
		Detail:      fmt.Sprintf("local teploy %s, server teploy %s", deps.localVersion, serverVersion),
		Remediation: "re-run teploy autodeploy install (or teploy autodeploy schedule) to refresh the server binary",
	}
}

// doctorServerTeployVersion reads the server binary's `version` output
// ("teploy v0.1.37" in the human format every release speaks).
func doctorServerTeployVersion(out string) string {
	fields := strings.Fields(strings.TrimSpace(out))
	if len(fields) == 0 {
		return ""
	}
	return fields[len(fields)-1]
}

// doctorRepairDebtCheck reports the C01-6 marker: outstanding
// release-record debt from a deploy whose record write failed after the
// live commit. A warn, not a fail — the next deploy repairs it before its
// own work; an UNREADABLE marker is visible too (unhealable debt must not
// be invisible debt).
func doctorRepairDebtCheck(ctx context.Context, exec ssh.Executor, appCfg *config.AppConfig) doctorCheck {
	if appCfg == nil {
		return doctorCheck{
			Name: "repair-debt", Result: doctorOK,
			Detail: "no app identity (config unreadable) — nothing to inspect",
		}
	}
	debt, err := deploy.ReadRepairDebt(ctx, exec, appCfg.App)
	if err != nil {
		return doctorCheck{
			Name: "repair-debt", Result: doctorWarn, Detail: err.Error(),
			Remediation: fmt.Sprintf("inspect or remove /deployments/%s/repair-debt.json on the server — the debt cannot be read", appCfg.App),
		}
	}
	if debt == nil {
		return doctorCheck{Name: "repair-debt", Result: doctorOK, Detail: "no outstanding release-record repair debt"}
	}
	return doctorCheck{
		Name: "repair-debt", Result: doctorWarn,
		Detail: fmt.Sprintf("release record for %s@%s missing after %d failed write/repair attempt(s): %s — the next deploy rebuilds it",
			debt.App, debt.Release, debt.Attempts, debt.Reason),
		Remediation: "re-run teploy deploy (the reconciler repairs the record before its own work); teploy status shows the same debt",
	}
}

// doctorSecretFilesProbe lists secret-bearing files where teploy uploads
// operator source: build contexts (every path with a /build/ segment —
// attempt contexts, the legacy shared dir, copies of either) and static
// releases, which Caddy serves to the public. The names are the protected
// upload set (build.DefaultIgnore) minus conventional templates; base
// teploy.yml is left out because autodeploy checkouts legitimately hold
// it. Directories the SSH user cannot read are pruned: build contexts are
// always the deploy user's own, and database data or backup dirs owned by
// another uid made the scan fail outright for a non-root user.
// Read-only: find -print (the probe caps the output with head).
const doctorSecretFilesFind = "find /deployments \\( -name .git -o -name node_modules -o -type d ! -readable \\) -prune -o -type f " +
	"\\( -path '*/build/*' -o -path '/deployments/*/releases/*' \\) " +
	"\\( -name 'teploy.*.yml' -o -name 'teploy.*.yaml' -o -name 'teploy.*.toml' -o -name .env -o -name '.env.*' " +
	"-o -name .secrets -o -name secrets.yml -o -name secrets.yaml -o -name secrets.json -o -name secrets.toml " +
	"-o -name secrets.env -o -name '*.secrets.env' \\) " +
	"! -name 'teploy.example.*' ! -name '*.example' ! -name '*.sample' ! -name '*.template' " +
	"-print"

const doctorSecretFilesProbe = "scan=$(" + doctorSecretFilesFind + `) || exit $?; printf '%s\n' "$scan" | head -n 201`

// doctorOpenBuildDirsProbe preserves find's status while bounding output.
const doctorOpenBuildDirsProbe = `scan=$(find /deployments -mindepth 2 -maxdepth 3 \( -type d ! -readable -prune \) -o -type d \( -path '*/build' -o -path '*/meta/att' \) -perm -001 -print) || exit $?; printf '%s\n' "$scan" | head -n 201`

// doctorSecretExposureCheck finds what teploy CLIs before L14 left behind:
// they uploaded the whole source tree, gitignored files included, so
// teploy.<dest>.yml overlays and env files (live: an admin password) sat
// in build directories other host users could read. A secret-bearing file
// is a fail — it stays on disk until someone deletes it, and whatever it
// held must be rotated; an open directory alone is a warn. Nothing is
// deleted or chmodded here: the remediation names the commands.
func doctorSecretExposureCheck(ctx context.Context, exec ssh.Executor) doctorCheck {
	files, err := exec.Run(ctx, doctorSecretFilesProbe)
	if err != nil {
		return doctorCheck{
			Name: "secret-exposure", Result: doctorWarn, Detail: "could not scan /deployments: " + err.Error(),
			Remediation: "check that the SSH user can read /deployments, then re-run teploy doctor",
		}
	}
	dirs, err := exec.Run(ctx, doctorOpenBuildDirsProbe)
	if err != nil {
		return doctorCheck{
			Name: "secret-exposure", Result: doctorWarn, Detail: "could not scan /deployments: " + err.Error(),
			Remediation: "check that the SSH user can read /deployments, then re-run teploy doctor",
		}
	}
	secretPaths, openDirs := doctorLines(files), doctorLines(dirs)
	if len(secretPaths) > 0 {
		return doctorCheck{
			Name: "secret-exposure", Result: doctorFail,
			Detail: fmt.Sprintf("%s secret-bearing file(s) in uploaded build contexts or static releases (teploy before L14 uploaded gitignored files): %s",
				doctorCount(secretPaths), doctorSample(secretPaths)),
			Remediation: "on the server, list every file with `" + doctorSecretFilesFind + "`, review, delete each with rm, " +
				"and rotate every credential they held — current teploy never uploads them. Tighten open build dirs with chmod 700 on the directory only " +
				"(never chmod -R a build context: Docker COPY carries its file modes into images)",
		}
	}
	if len(openDirs) > 0 {
		return doctorCheck{
			Name: "secret-exposure", Result: doctorWarn,
			Detail: fmt.Sprintf("no secret-bearing files found, but %s build director(ies) are traversable by other host users: %s",
				doctorCount(openDirs), doctorSample(openDirs)),
			Remediation: "chmod 700 each listed directory (the directory only — never chmod -R a build context: Docker COPY carries its file modes into images); deploys from current teploy create them 0700",
		}
	}
	return doctorCheck{Name: "secret-exposure", Result: doctorOK, Detail: "no secret-bearing files in build contexts or static releases; build directories are private"}
}

func doctorLines(out string) []string {
	var lines []string
	for _, l := range strings.Split(out, "\n") {
		if l = strings.TrimSpace(l); l != "" {
			lines = append(lines, l)
		}
	}
	return lines
}

// doctorCount renders a probe's hit count; the probes stop at 201 lines,
// so 201 means "more than 200".
func doctorCount(lines []string) string {
	if len(lines) > 200 {
		return "200+"
	}
	return strconv.Itoa(len(lines))
}

func doctorSample(lines []string) string {
	const shown = 5
	if len(lines) <= shown {
		return strings.Join(lines, ", ")
	}
	return strings.Join(lines[:shown], ", ") + fmt.Sprintf(" (+%d more)", len(lines)-shown)
}

// doctorConfigHomeScript prints "<app> <state schema|none> <config.git 0|1>"
// for every app with state or a server config repository.
const doctorConfigHomeScript = `for f in /deployments/*/state.json; do [ -e "$f" ] || continue; a=$(basename "$(dirname "$f")"); v=$(grep -o '"schema_version": *[0-9]*' "$f" | grep -o '[0-9]*$'); r=0; [ -e "/deployments/.teploy/apps/$a/config.git/HEAD" ] && r=1; echo "$a ${v:-0} $r"; done; for h in /deployments/.teploy/apps/*/config.git/HEAD; do [ -e "$h" ] || continue; a=$(basename "$(dirname "$(dirname "$h")")"); [ -e "/deployments/$a/state.json" ] || echo "$a none 1"; done`

// doctorConfigHomeCheck reports which apps are edited in Teploy (older
// CLIs are refused on them, by design), and the gate states the next
// command repairs or refuses (spec §2.2).
func doctorConfigHomeCheck(ctx context.Context, exec ssh.Executor) doctorCheck {
	out, err := exec.Run(ctx, doctorConfigHomeScript)
	if err != nil {
		return doctorCheck{Name: "config-home", Result: doctorWarn, Detail: "could not read config homes: " + err.Error()}
	}
	var teploy, repair, orphaned []string
	for _, line := range doctorLines(out) {
		f := strings.Fields(line)
		if len(f) != 3 {
			continue
		}
		app, schema, repo := f[0], f[1], f[2] == "1"
		switch {
		case repo && schema == "3":
			teploy = append(teploy, app)
		case repo:
			repair = append(repair, app)
		case schema == "3":
			orphaned = append(orphaned, app)
		}
	}
	switch {
	case len(orphaned) > 0:
		return doctorCheck{Name: "config-home", Result: doctorFail,
			Detail:      fmt.Sprintf("orphaned (marked as edited in Teploy, config repository missing): %s", strings.Join(orphaned, ", ")),
			Remediation: "run `teploy config home folder --app <app>` to edit it from a folder again, or restore /deployments/.teploy/apps/<app> from a backup"}
	case len(repair) > 0:
		return doctorCheck{Name: "config-home", Result: doctorWarn,
			Detail:      fmt.Sprintf("changed by an older teploy CLI (deployed from a folder or removed): %s", strings.Join(repair, ", ")),
			Remediation: "upgrade every machine and CI image that runs teploy; the next deploy or config command repairs the marker and warns — review with `teploy config diff --applied`"}
	case len(teploy) > 0:
		return doctorCheck{Name: "config-home", Result: doctorOK,
			Detail: fmt.Sprintf("%d app(s) edited in Teploy: %s — teploy CLIs older than v0.1.43 refuse to deploy them", len(teploy), strings.Join(teploy, ", "))}
	}
	return doctorCheck{Name: "config-home", Result: doctorOK, Detail: "every app is edited in its folder"}
}

// doctorBackupCronCheck flags backup cron lines that embed credentials or
// bucket flags (D3). Raw line text is NEVER placed in the report — a
// legacy line can carry plaintext S3 keys, so the check reports markers
// and counts only.
func doctorBackupCronCheck(ctx context.Context, exec ssh.Executor) doctorCheck {
	lines, err := backup.ReadCrontab(ctx, exec)
	if err != nil {
		return doctorCheck{Name: "backup-cron", Result: doctorWarn, Detail: "could not read the crontab: " + err.Error()}
	}
	var credLines, legacyLines int
	var custom, runForm int
	for _, line := range lines {
		hasCreds := strings.Contains(line, "TEPLOY_S3_SECRET_KEY=") ||
			strings.Contains(line, "TEPLOY_S3_ACCESS_KEY=") ||
			strings.Contains(line, "AWS_SECRET_ACCESS_KEY=") ||
			strings.Contains(line, "AWS_ACCESS_KEY_ID=")
		m := backup.FindCronMarker(line)
		if hasCreds {
			credLines++
			continue
		}
		if m == nil {
			continue
		}
		switch m.Form {
		case backup.CronFormRun:
			runForm++
		case backup.CronFormLegacy:
			legacyLines++
		case backup.CronFormCustom:
			custom++
		}
	}
	switch {
	case credLines > 0:
		return doctorCheck{
			Name:        "backup-cron",
			Result:      doctorFail,
			Detail:      fmt.Sprintf("%d cron line(s) embed S3 credentials in plain text", credLines),
			Remediation: "run `teploy server backup-target set` to store the target on the server, which rewrites teploy-managed backup lines to `teploy backup run`; hand-written lines must be fixed by hand",
		}
	case legacyLines > 0:
		return doctorCheck{
			Name:        "backup-cron",
			Result:      doctorWarn,
			Detail:      fmt.Sprintf("%d teploy-managed backup line(s) still embed the bucket (and possibly credentials)", legacyLines),
			Remediation: "run `teploy server backup-target set` to store the target and rewrite them to `teploy backup run`",
		}
	case custom > 0:
		return doctorCheck{Name: "backup-cron", Result: doctorOK,
			Detail: fmt.Sprintf("%d scheduled line(s) use `backup run`; %d hand-written line(s) carry a teploy marker and were left alone", runForm, custom)}
	default:
		return doctorCheck{Name: "backup-cron", Result: doctorOK,
			Detail: fmt.Sprintf("%d scheduled line(s) use `backup run`; no embedded credentials or buckets", runForm)}
	}
}

// doctorSchedulerCheck fails when jobs are scheduled that nothing will
// run: crontab entries or /etc/cron.d files on a server with no
// cron daemon (deploy-ovh ran none of its backup jobs for 6.5 months
// because cron was never installed). File names and counts only — a cron
// line can carry credentials.
func doctorSchedulerCheck(ctx context.Context, exec ssh.Executor) doctorCheck {
	st, err := backup.ProbeScheduler(ctx, exec)
	if err != nil {
		return doctorCheck{Name: "scheduler", Result: doctorWarn, Detail: err.Error(),
			Remediation: "check the shell on the server — the scheduler probe failed"}
	}
	var jobs, teployJobs []string
	if st.TeployEntries > 0 {
		teployJobs = append(teployJobs, fmt.Sprintf("%d teploy crontab line(s)", st.TeployEntries))
	}
	if other := st.CrontabEntries - st.TeployEntries; other > 0 {
		jobs = append(jobs, fmt.Sprintf("%d other crontab line(s)", other))
	}
	for _, f := range st.CronDTeploy {
		teployJobs = append(teployJobs, "/etc/cron.d/"+f)
	}
	for _, f := range st.CronDOther {
		jobs = append(jobs, "/etc/cron.d/"+f)
	}
	all := append(append([]string{}, teployJobs...), jobs...)
	switch {
	case !st.Daemon && st.HasTeployJobs():
		return doctorCheck{Name: "scheduler", Result: doctorFail,
			Detail:      "no cron daemon is running, so none of these scheduled jobs run: " + strings.Join(all, ", "),
			Remediation: backup.SchedulerRemedy()}
	case !st.Daemon && st.HasJobs():
		return doctorCheck{Name: "scheduler", Result: doctorWarn,
			Detail:      "no cron daemon is running; these non-teploy jobs never run: " + strings.Join(all, ", "),
			Remediation: backup.SchedulerRemedy()}
	case !st.Daemon:
		return doctorCheck{Name: "scheduler", Result: doctorWarn,
			Detail:      "no cron daemon is running (nothing is scheduled yet; `backup schedule` will refuse until one is)",
			Remediation: backup.SchedulerRemedy()}
	case st.Enabled == "disabled" || st.Enabled == "masked":
		return doctorCheck{Name: "scheduler", Result: doctorWarn,
			Detail:      "the cron daemon is running but its unit is " + st.Enabled + " — scheduled jobs stop after the next reboot",
			Remediation: "on the server: systemctl enable cron (or crond)"}
	}
	detail := "cron daemon running"
	if len(all) > 0 {
		detail += "; scheduled: " + strings.Join(all, ", ")
	}
	return doctorCheck{Name: "scheduler", Result: doctorOK, Detail: detail}
}

// restoreLeftoversProbe lists pre-restore safety copies: any whose restore
// never recorded finishing (it may be the only copy of the data, and could
// also be a restore running now), and finished ones older than a day (a
// restore normally removes its copy once the app is healthy).
const restoreLeftoversProbe = `for d in /var/tmp/teploy-pre-restore.*; do [ -d "$d" ] || continue; if [ -e "$d/restore-completed" ]; then [ -n "$(find "$d" -maxdepth 0 -mmin +1440 2>/dev/null)" ] && printf 'done %s\n' "$d"; else printf 'open %s\n' "$d"; fi; done; true`

// doctorRestoreLeftoversCheck reports what restores left behind: safety copies
// in /var/tmp, and databases inside accessories (a previous postgres database
// kept by a restore, a partial replacement or dry run from a killed one). A
// copy that may be the only copy of the data is said to be, so `--release`
// is never suggested as a routine cleanup of it.
func doctorRestoreLeftoversCheck(ctx context.Context, exec ssh.Executor, reports []backup.AccessoryReport) doctorCheck {
	out, err := exec.Run(ctx, restoreLeftoversProbe)
	if err != nil {
		return doctorCheck{Name: "restore-leftovers", Result: doctorWarn, Detail: "could not list /var/tmp: " + err.Error()}
	}
	var items []string
	unconfirmed := false
	for _, line := range strings.Split(out, "\n") {
		state, path, ok := strings.Cut(strings.TrimSpace(line), " ")
		if !ok {
			continue
		}
		if state == "open" {
			unconfirmed = true
			items = append(items, path+" (its restore never recorded finishing: this may be the only copy of the data, or a restore running now)")
		} else {
			items = append(items, path)
		}
	}
	for _, r := range reports {
		for _, db := range r.Leftovers {
			items = append(items, fmt.Sprintf("%s/%s: database %s", r.App, r.Accessory, db))
		}
	}
	if len(items) == 0 {
		return doctorCheck{Name: "restore-leftovers", Result: doctorOK, Detail: "no pre-restore copies or kept databases"}
	}
	remedy := "check the restored data first. teploy backup restore --accessory <name> --rollback swaps a kept previous postgres database back; --release discards kept copies once the restored data is confirmed good, and refuses while one may be the only copy"
	if unconfirmed {
		remedy = "do NOT discard a copy whose restore never finished before checking the live database: it may hold the only copy of the data. Load it with the engine's client if the live database is empty or partial. " + remedy
	}
	return doctorCheck{Name: "restore-leftovers", Result: doctorWarn,
		Detail:      fmt.Sprintf("%d restore leftover(s): %s", len(items), strings.Join(items, "; ")),
		Remediation: remedy}
}

// doctorBackupCoverageCheck warns when a database server holds databases its
// accessory's backups do not contain.
func doctorBackupCoverageCheck(pg []backup.AccessoryReport, err error) doctorCheck {
	if err != nil {
		return doctorCheck{Name: "backup-coverage", Result: doctorWarn, Detail: "could not list the database accessories: " + err.Error()}
	}
	var gaps []string
	for _, r := range pg {
		if r.Err != nil {
			gaps = append(gaps, fmt.Sprintf("%s/%s: could not list databases (%v)", r.App, r.Accessory, r.Err))
		} else if len(r.Uncovered) > 0 {
			gaps = append(gaps, fmt.Sprintf("%s/%s: %s", r.App, r.Accessory, strings.Join(r.Uncovered, ", ")))
		}
	}
	if len(gaps) > 0 {
		return doctorCheck{Name: "backup-coverage", Result: doctorWarn,
			Detail:      "databases not covered by the accessory's backups: " + strings.Join(gaps, "; "),
			Remediation: "postgres: list them in the accessory's backup_databases: in teploy.yml (\"all\" for every one) and recreate the accessory. mysql/mariadb: the same list, or \"all\". A server backup policy (teploy server backup-policy set) covers every database on its own"}
	}
	return doctorCheck{Name: "backup-coverage", Result: doctorOK, Detail: fmt.Sprintf("%d database accessory(ies): every database is covered", len(pg))}
}

// doctorBackupPolicyCheck reports what would make a server's backups fail or go
// quiet: a policy with no target or no running job, no recovery key, stale runs,
// no aws CLI (three production servers had none), no age, a killed run's
// leftovers, and databases nothing backs up. It reads the same facts Dash does.
func doctorBackupPolicyCheck(ctx context.Context, exec ssh.Executor, now time.Time) doctorCheck {
	sctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	st, err := backup.ReadFleetStatus(sctx, exec, now)
	if errors.Is(err, backup.ErrPolicyHidden) {
		return doctorCheck{Name: "backup-policy", Result: doctorFail, Detail: err.Error(), Remediation: "connect as root, give this user passwordless sudo, or set this user's own policy (teploy server backup-policy set). Until then every backup through this user is refused rather than risk plaintext"}
	}
	if err != nil {
		return doctorCheck{Name: "backup-policy", Result: doctorWarn, Detail: "could not read the backup status: " + err.Error()}
	}
	cronBased := st.Policy.Configured
	for _, e := range st.Entries {
		cronBased = cronBased || e.Schedule == "own"
	}
	var fails, warns, remedies []string
	if (cronBased || st.Target.Configured) && !st.AWSCLI {
		fails = append(fails, "the aws CLI is missing, so every backup here fails")
		remedies = append(remedies, backup.AWSCLIRemedy)
	}
	if (cronBased || st.Target.Configured) && st.AWSCLIProblem != "" {
		fails = append(fails, st.AWSCLIProblem+", so every backup here fails")
		remedies = append(remedies, backup.AWSCLIRemedy)
	}
	if st.Policy.Configured {
		if !st.Target.Configured {
			fails = append(fails, "the backup policy has no target, so every run fails")
			remedies = append(remedies, "teploy server backup-target set --host <server> --bucket <bucket> --prefix <server>")
		}
		if st.Policy.Interval != "" && !st.Policy.CronInstalled {
			fails = append(fails, "the backup policy's cron line is not installed, so no run happens")
			remedies = append(remedies, "teploy server backup-policy set --host <server> --interval "+st.Policy.Interval)
		}
		if st.Policy.Recipient == "" {
			warns = append(warns, "no recovery key is set, so backups are stored unencrypted and app .env files are left out of them")
			remedies = append(remedies, "teploy backup keygen, then teploy server backup-policy set --host <server> --recipient <age1...>")
		} else if !st.AgeCLI {
			fails = append(fails, "the policy encrypts backups but age is not installed, so every backup is refused")
			remedies = append(remedies, "teploy setup, or on the server: apt-get install age")
		}
		if w := backup.ClassicalRecipientWarning(st.Policy.Recipient); w != "" {
			warns = append(warns, "the recovery recipient is classical-only (X25519): backups are not post-quantum")
			remedies = append(remedies, backup.ClassicalRecipientRemedy)
		}
		switch {
		case st.Policy.Interval == "":
		case st.LastRun == nil:
			warns = append(warns, "the policy has never run")
			remedies = append(remedies, "wait for its cron line, or run teploy backup run --all on the server")
		case st.LastRun.Stale:
			fails = append(fails, fmt.Sprintf("the last backup run was at %s, past twice the %s interval: cron is not running it", st.LastRun.At.Format(time.RFC3339), st.Policy.Interval))
			remedies = append(remedies, "check the cron daemon and run teploy backup run --all on the server")
		case st.LastRun.Status != backup.RunOK:
			warns = append(warns, fmt.Sprintf("the last backup run ended %s (%d failed)", st.LastRun.Status, st.LastRun.TargetsFailed))
			remedies = append(remedies, "teploy backup status --host <server> shows which target and why")
		}
		if st.Policy.HeartbeatCount == 0 {
			warns = append(warns, "no heartbeat URL is set, so a job that stops running raises no alert")
			remedies = append(remedies, "printf '<url>\\n' | teploy server backup-policy set --host <server> --heartbeat-stdin")
		}
	}
	if len(st.Target.OtherServers) > 0 {
		warns = append(warns, fmt.Sprintf("this policy runs with no prefix in a bucket other servers also write to (%s): same-named apps share a namespace, and that server's backups cannot be told from this one's until it has upgraded", strings.Join(st.Target.OtherServers, ", ")))
		remedies = append(remedies, "give each server its own prefix: teploy server backup-target set --host <server> --bucket <bucket> --prefix <server>")
	}
	if st.LastRun != nil && len(st.LastRun.Warnings) > 0 {
		warns = append(warns, "the last backup run warned: "+strings.Join(st.LastRun.Warnings, "; "))
		remedies = append(remedies, "a refused prune means retention has stopped and storage keeps growing: `teploy server backup-target owners` for a stale marker")
	}
	for _, w := range st.Warnings {
		if strings.Contains(w, "pre-D3") {
			warns = append(warns, w)
		}
	}
	if st.Target.Configured && st.AWSCLI && !st.Target.Reachable {
		fails = append(fails, "the backup target did not answer: "+st.Target.Error)
		remedies = append(remedies, "check the bucket, endpoint and credentials (teploy server backup-target set)")
	}
	incoming := ".incoming/"
	if st.Target.Prefix != "" {
		incoming = st.Target.Prefix + "/.incoming/"
	}
	switch st.Target.IncomingLifecycle {
	case backup.LifecycleAbsent:
		warns = append(warns, "no lifecycle rule expires "+incoming+": on a store that keeps versions (B2 only hides on delete) every pending upload stays billed, about one extra copy of every backup")
		remedies = append(remedies, "add a rule expiring "+incoming+" after 1 day, old versions included (README, backup target)")
	case backup.LifecycleUnknown:
		warns = append(warns, "could not read the bucket's lifecycle rules, so whether "+incoming+" expires is unknown")
		remedies = append(remedies, "give the key s3:GetLifecycleConfiguration, or check by hand that a rule expires "+incoming+" after 1 day, old versions included (README, backup target)")
	}
	if len(st.LeftoverWorkspaces) > 0 {
		warns = append(warns, "killed or kept backup operations left "+strings.Join(st.LeftoverWorkspaces, ", ")+" (dumps and possibly a credential file)")
		remedies = append(remedies, "the next teploy backup run --all removes workspaces and identities; check a kept restore's files before removing them by hand, and docker rm -fv a verify scratch")
	}
	if len(st.LeftoverUploads) > 0 {
		warns = append(warns, fmt.Sprintf("%d upload(s) a killed run never published are still in the bucket", len(st.LeftoverUploads)))
		remedies = append(remedies, "the next teploy backup run --all removes them")
	}
	if st.Policy.Configured && len(st.UncoveredDatabases) > 0 {
		warns = append(warns, "not backed up: "+strings.Join(st.UncoveredDatabases, ", "))
		remedies = append(remedies, "teploy server backup-policy set --host <server> --adopt <container>[:<engine>[:all]], or --exclude it")
	}
	switch {
	case len(fails) > 0:
		return doctorCheck{Name: "backup-policy", Result: doctorFail, Detail: strings.Join(append(fails, warns...), "; "), Remediation: strings.Join(remedies, "; ")}
	case len(warns) > 0:
		return doctorCheck{Name: "backup-policy", Result: doctorWarn, Detail: strings.Join(warns, "; "), Remediation: strings.Join(remedies, "; ")}
	case !st.Policy.Configured:
		return doctorCheck{Name: "backup-policy", Result: doctorOK, Detail: "no backup policy on this server (teploy server backup-policy set covers every database with one cron line)"}
	}
	return doctorCheck{Name: "backup-policy", Result: doctorOK, Detail: fmt.Sprintf("%d target(s), %s, encrypted", len(st.Entries), st.LastRun.Status)}
}

// doctorAgeIdentityScript prints three facts about the age identity's
// location: the new path (present | denied | absent), the legacy path
// (real | marker | denied | absent) and whether this user could move it
// (writable /etc/teploy, or a writable /etc to create it). Read-only.
const doctorAgeIdentityScript = `if [ -r /etc/teploy/age-key ]; then printf 'present '; elif [ -e /etc/teploy/age-key ]; then printf 'denied '; else printf 'absent '; fi; if [ -r /deployments/.age-key ]; then grep -q '^AGE-SECRET-KEY-' /deployments/.age-key 2>/dev/null && printf 'real ' || printf 'marker '; elif [ -e /deployments/.age-key ]; then printf 'ldenied '; else printf 'labsent '; fi; if [ -w /etc/teploy ] || { [ ! -e /etc/teploy ] && [ -w /etc ]; }; then printf 'movable\n'; else printf 'immovable\n'; fi`

// doctorAgeIdentityCheck reports where the server's age identity lives
// (plan D2): /deployments/.age-key is readable through the Caddy
// container's read-only mount of /deployments, so a real key still there
// is a warn with the setup migration as the remediation. Read-only: the
// check never moves, creates or removes anything.
func doctorAgeIdentityCheck(ctx context.Context, exec ssh.Executor) doctorCheck {
	out, err := exec.Run(ctx, doctorAgeIdentityScript)
	if err != nil {
		return doctorCheck{Name: "age-identity", Result: doctorWarn, Detail: "could not locate the age identity: " + err.Error()}
	}
	f := strings.Fields(out)
	if len(f) != 3 {
		return doctorCheck{Name: "age-identity", Result: doctorWarn, Detail: "could not locate the age identity: unrecognized output framing"}
	}
	nw, legacy, movable := f[0], f[1], f[2] == "movable"
	const moveHint = "run teploy setup on the server — it verifies the copy decrypts, moves the key to /etc/teploy/age-key and leaves a public-key marker at the old path"
	switch {
	case nw == "present" && (legacy == "marker" || legacy == "labsent"):
		return doctorCheck{Name: "age-identity", Result: doctorOK, Detail: "age identity at /etc/teploy/age-key (outside /deployments)"}
	case nw == "present" && legacy == "real":
		return doctorCheck{Name: "age-identity", Result: doctorWarn,
			Detail:      "an age key is still present at /deployments/.age-key as well as /etc/teploy/age-key — the old location is readable through Caddy's read-only mount of /deployments",
			Remediation: moveHint}
	case nw == "present" && legacy == "ldenied":
		return doctorCheck{Name: "age-identity", Result: doctorWarn,
			Detail:      "an unreadable /deployments/.age-key remains beside the identity at /etc/teploy/age-key",
			Remediation: "inspect it on the server; if it still holds a key, " + moveHint}
	case nw == "denied" || legacy == "marker" && nw == "absent":
		return doctorCheck{Name: "age-identity", Result: doctorFail,
			Detail:      "the age identity is at /etc/teploy/age-key, which this user cannot read — secrets cannot be decrypted",
			Remediation: fmt.Sprintf("have an administrator make %s readable by the deploy user (teploy setup does this)", secret.IdentityPath)}
	case nw == "absent" && legacy == "real":
		detail := "the age identity still lives at /deployments/.age-key, which the Caddy container mounts read-only — a Caddy compromise can read every secret"
		if movable {
			return doctorCheck{Name: "age-identity", Result: doctorWarn, Detail: detail, Remediation: moveHint}
		}
		return doctorCheck{Name: "age-identity", Result: doctorWarn, Detail: detail,
			Remediation: moveHint + " (this user cannot write /etc/teploy — run setup with privileges that can)"}
	case nw == "absent" && legacy == "labsent":
		return doctorCheck{Name: "age-identity", Result: doctorOK, Detail: "no age identity yet (one is generated on first `teploy secret set`)"}
	case nw == "absent" && legacy == "ldenied":
		return doctorCheck{Name: "age-identity", Result: doctorWarn,
			Detail:      "an unreadable file sits at /deployments/.age-key and no identity is at /etc/teploy/age-key",
			Remediation: "inspect /deployments/.age-key on the server"}
	}
	return doctorCheck{Name: "age-identity", Result: doctorWarn, Detail: "unrecognized age identity state: " + strings.Join(f, " ")}
}

// doctorGitTriggerCheck verifies the git-source trigger (D4): when any
// app on the server builds from git:, the minutely poll timer must be
// installed and its resident teploy binary must support `trigger poll`.
func doctorGitTriggerCheck(ctx context.Context, exec ssh.Executor, deps doctorDeps) doctorCheck {
	apps, err := listGitApps(ctx, exec)
	if err != nil {
		return doctorCheck{Name: "git-trigger", Result: doctorWarn, Detail: err.Error(),
			Remediation: "inspect /deployments/.teploy/apps on the server"}
	}
	if len(apps) == 0 {
		return doctorCheck{Name: "git-trigger", Result: doctorOK, Detail: "no git-source apps"}
	}
	names := make([]string, len(apps))
	for i, a := range apps {
		names[i] = a.Name
	}
	if _, err := exec.Run(ctx, "systemctl is-enabled "+ssh.ShellQuote(triggerPollTimer)+" >/dev/null 2>&1"); err != nil {
		return doctorCheck{Name: "git-trigger", Result: doctorWarn,
			Detail:      fmt.Sprintf("git-source apps (%s) but no %s — nothing polls them", strings.Join(names, ", "), triggerPollTimer),
			Remediation: "run `teploy trigger install-timer --host <server>` (webhook wakes still work; the timer catches missed ones)"}
	}
	if _, err := exec.Run(ctx, ssh.ShellQuote(serverTeployBinaryPath)+" trigger poll --help >/dev/null 2>&1"); err != nil {
		return doctorCheck{Name: "git-trigger", Result: doctorWarn,
			Detail:      fmt.Sprintf("the timer's teploy binary (%s) does not support `trigger poll`", serverTeployBinaryPath),
			Remediation: "run `teploy trigger install-timer --host <server>` to refresh the server binary"}
	}
	return doctorCheck{Name: "git-trigger", Result: doctorOK,
		Detail: fmt.Sprintf("%s installed; %d git-source app(s): %s", triggerPollTimer, len(apps), strings.Join(names, ", "))}
}
