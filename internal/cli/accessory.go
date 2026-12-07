package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"
	"github.com/useteploy/teploy/internal/accessories"
	"github.com/useteploy/teploy/internal/backup"
	"github.com/useteploy/teploy/internal/config"
	"github.com/useteploy/teploy/internal/docker"
	"github.com/useteploy/teploy/internal/events"
	"github.com/useteploy/teploy/internal/ssh"
)

// destination holds the -d / --destination flag value, set as a persistent
// flag on the accessory parent command so every subcommand can layer a
// destination overlay (teploy.<dest>.yml) on top of teploy.yml. Without
// this, accessory commands couldn't read overlay-supplied env values such
// as accessory POSTGRES_PASSWORD.
var accessoryDestination string

// loadAppCfgForAccessory loads teploy.yml and merges teploy.<dest>.yml on
// top when -d is supplied. Falls back to plain LoadApp otherwise.
func loadAppCfgForAccessory() (*config.AppConfig, error) {
	if accessoryDestination != "" {
		return config.LoadAppWithDestination(".", accessoryDestination, config.OverlayOptions{})
	}
	return config.LoadApp(".")
}

// resolveAppForAccessory resolves the app config + an SSH connection for an
// accessory subcommand. With --app it reads server-side state (no teploy.yml
// needed — the path teploy-dash uses); without, it loads teploy.yml honoring
// the -d destination overlay. Only stop/start/logs use this: they address
// {app}-{accessory} containers by name. upgrade/backup/restore need accessory
// image config from teploy.yml and stay cwd-bound.
func resolveAppForAccessory(ctx context.Context, flags *Flags, appName string) (*config.AppConfig, ssh.Executor, error) {
	if appName != "" {
		return resolveApp(ctx, flags, appName)
	}
	appCfg, err := loadAppCfgForAccessory()
	if err != nil {
		return nil, nil, err
	}
	ex, err := connectForApp(ctx, flags, appCfg)
	if err != nil {
		return nil, nil, err
	}
	return appCfg, ex, nil
}

func newAccessoryCmd(flags *Flags) *cobra.Command {
	cmd := &cobra.Command{
		Use:     "accessory",
		Aliases: []string{"acc"},
		Short:   "Manage accessories (databases, caches)",
	}

	cmd.PersistentFlags().StringVarP(&accessoryDestination, "destination", "d", "", "destination overlay (e.g. prod merges teploy.prod.yml)")

	cmd.AddCommand(newAccessoryListCmd(flags))
	cmd.AddCommand(newAccessoryExecCmd(flags))
	cmd.AddCommand(newAccessoryStopCmd(flags))
	cmd.AddCommand(newAccessoryStartCmd(flags))
	cmd.AddCommand(newAccessoryLogsCmd(flags))
	cmd.AddCommand(newAccessoryUpgradeCmd(flags))
	cmd.AddCommand(newAccessoryBackupCmd(flags))
	cmd.AddCommand(newAccessoryRestoreCmd(flags))
	cmd.AddCommand(newAccessoryVerifyBackupCmd(flags))

	return cmd
}

func newAccessoryExecCmd(flags *Flags) *cobra.Command {
	var appName string
	cmd := &cobra.Command{
		Use:   "exec <name> [command...]",
		Short: "Run a command in an accessory container",
		Long: "Run a one-off command in an accessory's running container — e.g. a query\n" +
			"against a database accessory. The command runs via the container's shell, and a\n" +
			"non-zero exit reports failure.\n\n" +
			"Examples:\n" +
			"  teploy accessory exec db -- psql -U postgres -c 'SELECT 1'\n" +
			"  teploy accessory exec cache -- redis-cli INFO",
		Args: cobra.MinimumNArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runAccessoryExec(flags, appName, args[0], args[1:])
		},
	}
	cmd.Flags().StringVar(&appName, "app", "", "app name — act on server state instead of teploy.yml (requires --host)")
	return cmd
}

func runAccessoryExec(flags *Flags, appName, name string, args []string) error {
	if err := config.ValidateIdentifier("accessory", name); err != nil {
		return err
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	defer cancel()

	appCfg, executor, err := resolveAppForAccessory(ctx, flags, appName)
	if err != nil {
		return err
	}
	defer executor.Close()

	dk := docker.NewClient(executor)
	container := accessories.ContainerName(appCfg.App, name)
	command := quoteExecArgs(args)
	if err := dk.ExecStream(ctx, container, command, os.Stdout, os.Stderr); err != nil {
		return fmt.Errorf("command failed in %s: %w", container, err)
	}
	return nil
}

// quoteExecArgs rebuilds a shell command line from cobra-parsed args,
// preserving the argument boundaries cobra already resolved. A bare
// strings.Join(args, " ") loses those boundaries (e.g. "-c" "SELECT 1" as
// two argv entries collapse into one ambiguous string), so when the joined
// string later gets re-split by the remote `sh -c` in
// docker.Client.ExecStream, "SELECT 1" silently becomes two words
// ("SELECT" and "1") instead of staying one argument. Found live running
// exactly the example in this command's own --help text
// (`psql -c 'SELECT 1'`) — psql reported "extra command-line argument
// \"1\" ignored". Trades away shell-operator passthrough (pipes,
// redirects) for correctness on quoted multi-word arguments — the right
// tradeoff here since this command's own documented use case is
// single-command invocations with flag values like -c, not pipelines
// (unlike `teploy app exec`, which explicitly promises pipe/redirect
// support and is intentionally NOT quoted this way).
func quoteExecArgs(args []string) string {
	quoted := make([]string, len(args))
	for i, a := range args {
		quoted[i] = ssh.ShellQuote(a)
	}
	return strings.Join(quoted, " ")
}

func newAccessoryListCmd(flags *Flags) *cobra.Command {
	var appName string
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List accessory containers",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return runAccessoryList(flags, appName, cmd.OutOrStdout())
		},
	}
	// `list` only needs the app name (read-only container listing), so it
	// supports --app for use outside an app directory (e.g. teploy-dash).
	// The other accessory subcommands need accessory config from teploy.yml
	// and remain cwd-bound.
	cmd.Flags().StringVar(&appName, "app", "", "app name — act on server state instead of teploy.yml (requires --host)")
	return cmd
}

func runAccessoryList(flags *Flags, appName string, out io.Writer) error {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	defer cancel()

	appCfg, executor, err := resolveApp(ctx, flags, appName)
	if err != nil {
		return err
	}
	defer executor.Close()

	mgr := accessories.NewManager(executor, out)
	containers, err := mgr.List(ctx, appCfg.App)
	if err != nil {
		return err
	}
	return writeAccessoryList(out, containers, flags.JSON)
}

type accessoryContainer struct {
	ID        string            `json:"id"`
	Name      string            `json:"name"`
	Image     string            `json:"image"`
	State     string            `json:"state"`
	Status    string            `json:"status"`
	CreatedAt string            `json:"created_at"`
	Labels    map[string]string `json:"labels,omitempty"`
}

func writeAccessoryList(out io.Writer, containers []docker.Container, jsonOutput bool) error {
	if jsonOutput {
		result := make([]accessoryContainer, len(containers))
		for i, container := range containers {
			result[i] = accessoryContainer{
				ID:        container.ID,
				Name:      container.Name,
				Image:     container.Image,
				State:     container.State,
				Status:    container.Status,
				CreatedAt: container.CreatedAt,
				Labels:    container.Labels,
			}
		}
		return json.NewEncoder(out).Encode(result)
	}

	if len(containers) == 0 {
		fmt.Fprintln(out, "No accessories running")
		return nil
	}

	for _, c := range containers {
		fmt.Fprintf(out, "%-30s %-20s %-10s %s\n", c.Name, c.Image, c.State, c.Status)
	}
	return nil
}

func newAccessoryStopCmd(flags *Flags) *cobra.Command {
	var appName string
	cmd := &cobra.Command{
		Use:   "stop <name>",
		Short: "Stop an accessory container",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runAccessoryStop(flags, appName, args[0])
		},
	}
	cmd.Flags().StringVar(&appName, "app", "", "app name — act on server state instead of teploy.yml (requires --host)")
	return cmd
}

func runAccessoryStop(flags *Flags, appName, name string) error {
	if err := config.ValidateIdentifier("accessory", name); err != nil {
		return err
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	defer cancel()

	appCfg, executor, err := resolveAppForAccessory(ctx, flags, appName)
	if err != nil {
		return err
	}
	defer executor.Close()

	mgr := accessories.NewManager(executor, os.Stdout)
	fmt.Printf("Stopping %s...\n", accessories.ContainerName(appCfg.App, name))
	if err := mgr.Stop(ctx, appCfg.App, name); err != nil {
		return err
	}
	fmt.Println("Stopped")
	return nil
}

func newAccessoryStartCmd(flags *Flags) *cobra.Command {
	var appName string
	cmd := &cobra.Command{
		Use:   "start <name>",
		Short: "Start a stopped accessory container",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runAccessoryStart(flags, appName, args[0])
		},
	}
	cmd.Flags().StringVar(&appName, "app", "", "app name — act on server state instead of teploy.yml (requires --host)")
	return cmd
}

func runAccessoryStart(flags *Flags, appName, name string) error {
	if err := config.ValidateIdentifier("accessory", name); err != nil {
		return err
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	defer cancel()

	appCfg, executor, err := resolveAppForAccessory(ctx, flags, appName)
	if err != nil {
		return err
	}
	defer executor.Close()

	mgr := accessories.NewManager(executor, os.Stdout)
	fmt.Printf("Starting %s...\n", accessories.ContainerName(appCfg.App, name))
	if err := mgr.Start(ctx, appCfg.App, name); err != nil {
		return err
	}
	fmt.Println("Started")
	return nil
}

func newAccessoryLogsCmd(flags *Flags) *cobra.Command {
	var lines int
	var appName string

	cmd := &cobra.Command{
		Use:   "logs <name>",
		Short: "Show accessory container logs",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runAccessoryLogs(flags, appName, args[0], lines)
		},
	}

	cmd.Flags().IntVar(&lines, "lines", 50, "number of log lines to show (--tail is an alias)")
	cmd.Flags().StringVar(&appName, "app", "", "app name — act on server state instead of teploy.yml (requires --host)")
	cmd.Flags().SetNormalizeFunc(tailToLines)

	return cmd
}

func runAccessoryLogs(flags *Flags, appName, name string, lines int) error {
	if err := config.ValidateIdentifier("accessory", name); err != nil {
		return err
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	defer cancel()

	appCfg, executor, err := resolveAppForAccessory(ctx, flags, appName)
	if err != nil {
		return err
	}
	defer executor.Close()

	mgr := accessories.NewManager(executor, os.Stdout)
	return mgr.Logs(ctx, appCfg.App, name, lines)
}

func newAccessoryUpgradeCmd(flags *Flags) *cobra.Command {
	var noBackup bool
	cmd := &cobra.Command{
		Use:   "upgrade <name> <new_image>",
		Short: "Upgrade an accessory to a new image",
		Long: "Recreates the accessory on a new image. A new major version can rewrite its\n" +
			"data in place with no way down, so a fresh backup is taken first; if that\n" +
			"fails the upgrade is refused, unless --no-backup.",
		Args: cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runAccessoryUpgrade(flags, args[0], args[1], noBackup)
		},
	}
	cmd.Flags().BoolVar(&noBackup, "no-backup", false, "skip the automatic backup taken before the upgrade")
	return cmd
}

func runAccessoryUpgrade(flags *Flags, name, newImage string, noBackup bool) error {
	appCfg, err := loadAppCfgForAccessory()
	if err != nil {
		return err
	}

	accCfg, ok := appCfg.Accessories[name]
	if !ok {
		return fmt.Errorf("accessory %q not found in teploy.yml", name)
	}

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	defer cancel()

	executor, err := connectForApp(ctx, flags, appCfg)
	if err != nil {
		return err
	}
	defer executor.Close()

	if !noBackup {
		cfg, err := resolvePreBackupTarget(ctx, executor, "accessory upgrade")
		if err != nil {
			return err
		}
		id, err := preOperationBackup(ctx, backup.NewClient(executor, os.Stdout), executor, appCfg.App, name, cfg, "this upgrade", preBackupScope{All: true})
		if err != nil {
			return err
		}
		if id != "" {
			fmt.Printf("Backed up the current data first: %s\n", id)
		}
	}

	mgr := accessories.NewManager(executor, os.Stdout)
	return mgr.Upgrade(ctx, appCfg.App, name, newImage, accCfg)
}

// serverTeployPath is where the CLI installs itself on a server for scheduled
// jobs, and therefore the path any generated cron line must invoke. cron's
// default PATH is /usr/bin:/bin, which does not include /usr/local/bin.
const serverTeployPath = "/usr/local/bin/teploy"

func newAccessoryBackupCmd(flags *Flags) *cobra.Command {
	var (
		bucket     string
		region     string
		endpoint   string
		prefix     string
		schedule   string
		appName    string
		local      bool
		keepLast   int
		maxAgeDays int
	)

	cmd := &cobra.Command{
		Use:   "backup <name>",
		Short: "Back up an accessory (database-aware dump)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runAccessoryBackup(flags, appName, args[0], bucket, region, endpoint, prefix, schedule, local, keepLast, maxAgeDays)
		},
	}

	cmd.Flags().StringVar(&bucket, "bucket", "", "S3 bucket name (default: the server's stored backup target)")
	cmd.Flags().StringVar(&region, "region", "", "AWS region (default: the stored target's region, else us-east-1)")
	cmd.Flags().StringVar(&endpoint, "endpoint", "", "S3-compatible endpoint URL (MinIO/B2/R2); creds from TEPLOY_S3_ACCESS_KEY/SECRET_KEY or AWS_* env")
	cmd.Flags().StringVar(&prefix, "prefix", "", "key prefix under the bucket (default: the stored target's prefix)")
	cmd.Flags().StringVar(&schedule, "schedule", "", "cron schedule for automated backups")
	cmd.Flags().StringVar(&appName, "app", "", "app name — read accessory image/env from server state instead of teploy.yml")
	cmd.Flags().BoolVar(&local, "local", false, "run against the local docker host (the mode scheduled cron jobs use; requires --app)")
	cmd.Flags().IntVar(&keepLast, "keep-last", 0, "with --schedule: keep only the N most recent backups (stored, applied at run time)")
	cmd.Flags().IntVar(&maxAgeDays, "max-age-days", 0, "with --schedule: delete backups older than N days (stored, applied at run time)")

	return cmd
}

func runAccessoryBackup(flags *Flags, appName, name, bucket, region, endpoint, prefix, schedule string, local bool, keepLast, maxAgeDays int) error {
	if local && appName == "" {
		return fmt.Errorf("--local requires --app (no teploy.yml exists on the server)")
	}
	if err := backup.ValidateBucket(name); err != nil {
		return fmt.Errorf("invalid accessory name %q: %w", name, err)
	}

	var app string
	var accImage string
	var accEnv map[string]string
	if !local {
		appCfg, err := loadAppCfgForAccessory()
		if err != nil {
			return err
		}
		accCfg, ok := appCfg.Accessories[name]
		if !ok {
			return fmt.Errorf("accessory %q not found in teploy.yml", name)
		}
		app = appCfg.App
		accImage = accCfg.Image
		accEnv = accCfg.Env
	} else {
		app = appName
	}

	if schedule != "" {
		if err := backup.ValidateSchedule(schedule); err != nil {
			return err
		}
	}
	if keepLast < 0 || maxAgeDays < 0 {
		return fmt.Errorf("--keep-last and --max-age-days must be >= 0")
	}

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	defer cancel()

	// --local runs on the server itself (the mode scheduled cron jobs use):
	// docker + aws execute directly, no SSH hop, no teploy.yml — the
	// accessory's image and env are read from the running container.
	var executor ssh.Executor
	if local {
		executor = ssh.NewLocalExecutor()
	} else {
		appCfg, err := loadAppCfgForAccessory()
		if err != nil {
			return err
		}
		executor, err = connectForApp(ctx, flags, appCfg)
		if err != nil {
			return err
		}
	}
	defer executor.Close()

	// Target resolution (D3): legacy flags win, else the server's stored
	// target. Scheduling additionally bootstraps a stored target from the
	// legacy flags when none exists, so the cron line never carries one.
	tf := backupTargetFlags{bucket: bucket, region: region, endpoint: endpoint, prefix: prefix}
	var target backup.Target
	if schedule != "" {
		if err := backup.RequireScheduler(ctx, executor); err != nil {
			return err
		}
		var err error
		target, err = resolveScheduleTarget(ctx, executor, &tf)
		if err != nil {
			return err
		}
	}
	s3Cfg, err := resolveBackupS3(ctx, executor, &tf)
	if err != nil {
		return err
	}

	client := backup.NewClient(executor, os.Stdout)

	// BOTH the manual and the --local (scheduled) path authenticate with the
	// accessory's REAL credentials. teploy.yml's accessory env can carry
	// unresolved `auto` and `secret:KEY` references — the resolved values
	// only exist in the running container — so inspect it; fall back to the
	// config only when the container is absent AND the config carries no
	// unresolved references (audit F68).
	if image, env, inspErr := client.InspectAccessory(ctx, app, name); inspErr == nil {
		accImage, accEnv = image, env
	} else if !local {
		if err := requireResolvedAccessoryEnv(name, accEnv); err != nil {
			return fmt.Errorf("accessory %s is not inspectable (%v) and its teploy.yml env cannot be used directly: %w", name, inspErr, err)
		}
		fmt.Fprintf(os.Stdout, "  Note: %s is not running; using teploy.yml image/env (no auto/secret references present)\n", app+"-"+name)
	}

	if schedule != "" {
		// The scheduled job runs ON the server as
		// `teploy backup run --app A --accessory N`: self-contained, no
		// teploy.yml, no bucket, no credentials in the crontab (D3).
		binPath, err := ensureScheduledBackupBinary(ctx, executor)
		if err != nil {
			return err
		}
		policy, err := backup.ReadPolicy(ctx, executor, app)
		if err != nil {
			return err
		}
		if policy.Accessories == nil {
			policy.Accessories = map[string]*backup.KindPolicy{}
		}
		policy.Accessories[name] = &backup.KindPolicy{Cron: schedule, KeepLast: keepLast, MaxAgeDays: maxAgeDays}
		if err := backup.WritePolicy(ctx, executor, app, policy); err != nil {
			return err
		}
		if err := client.SetSchedule(ctx, schedule, buildScheduledBackupRunCmd(binPath, app, name), "teploy-accessory-backup:"+app+":"+name); err != nil {
			return err
		}
		fmt.Printf("Scheduled backup: %s\n", schedule)
		fmt.Printf("  Target: s3://%s (read at run time from the server's stored target)\n", backupTargetLabel(target))
		return nil
	}

	res, err := client.AccessoryBackup(ctx, app, name, accImage, accEnv, s3Cfg)
	recordAppEvent(ctx, executor, app, events.KindBackupRun, err, backupRunDetail(res, backup.KindAccessory, name))
	if err != nil {
		return err
	}
	fmt.Printf("Backup %s created (accessory, %d bytes)\n", res.ID, res.SizeBytes)
	return nil
}

// resolveScheduleTarget is the schedule commands' target gate: a stored
// target must exist afterwards (bootstrapping one from legacy flags when
// none is stored), and legacy flags must agree with an existing one.
func resolveScheduleTarget(ctx context.Context, executor ssh.Executor, tf *backupTargetFlags) (backup.Target, error) {
	target, err := backup.ReadTarget(ctx, executor)
	if err != nil {
		return backup.Target{}, err
	}
	if !TargetConfigured(target) {
		if tf.bucket == "" {
			return backup.Target{}, fmt.Errorf("no backup target is configured for this server — set one with `teploy server backup-target set --host S --bucket B` (or pass the legacy --bucket flags to store one now)")
		}
		return storeTargetFromLegacyFlags(ctx, executor, tf)
	}
	if tf.bucket != "" && tf.bucket != target.Bucket {
		return backup.Target{}, fmt.Errorf("a server backup target already exists (s3://%s) — change it with `teploy server backup-target set`, not schedule flags", target.Bucket)
	}
	return target, nil
}

func newAccessoryRestoreCmd(flags *Flags) *cobra.Command {
	var (
		bucket   string
		region   string
		endpoint string
		prefix   string
		yes      bool
		ignore   bool
		noBackup bool
		identity string
		deadline time.Duration
	)

	cmd := &cobra.Command{
		Use:   "restore <name> <date>",
		Short: "Restore an accessory from backup (stops the app while it runs)",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runAccessoryRestore(flags, args[0], args[1], bucket, region, endpoint, prefix, identity, yes, ignore, noBackup, deadline)
		},
	}

	cmd.Flags().StringVar(&bucket, "bucket", "", "S3 bucket name (default: the server's stored backup target)")
	cmd.Flags().StringVar(&region, "region", "", "AWS region (default: the stored target's region, else us-east-1)")
	cmd.Flags().StringVar(&endpoint, "endpoint", "", "S3-compatible endpoint URL (MinIO/B2/R2); creds from TEPLOY_S3_ACCESS_KEY/SECRET_KEY or AWS_* env")
	cmd.Flags().StringVar(&prefix, "prefix", "", "key prefix under the bucket (default: the stored target's prefix)")
	cmd.Flags().BoolVar(&yes, "yes", false, "proceed without interactive confirmation (the app is stopped while the restore runs)")
	cmd.Flags().BoolVar(&ignore, "ignore-space-check", false, "skip the free-space preflight")
	cmd.Flags().BoolVar(&noBackup, "no-backup", false, "skip the automatic backup taken before the restore")
	cmd.Flags().StringVar(&identity, "identity", "", "recovery key file, to decrypt a backup this host's identity cannot")
	cmd.Flags().DurationVar(&deadline, "deadline", 0, "deadline of the backup taken first, and of the restore (default 6h each)")

	return cmd
}

func runAccessoryRestore(flags *Flags, name, date, bucket, region, endpoint, prefix, identity string, yes, ignoreSpace, noBackup bool, deadline time.Duration) error {
	appCfg, err := loadAppCfgForAccessory()
	if err != nil {
		return err
	}
	if _, ok := appCfg.Accessories[name]; !ok {
		return fmt.Errorf("accessory %q not found in teploy.yml", name)
	}
	// One restore path: the quiesced, fenced `backup restore --accessory`
	// flow. An engine restore now drops and recreates the database, so the
	// app must be stopped while it runs (this command used to restore into
	// the live database with the app still writing). Stopping the app is
	// an effect it never had, so it now asks first (--yes skips it, and is
	// required without a terminal) — the same contract as backup restore.
	return runBackupRestoreWith(flags, "", name, false, date, &backupTargetFlags{bucket: bucket, region: region, endpoint: endpoint, prefix: prefix}, yes, backup.RestoreOptions{IgnoreSpaceCheck: ignoreSpace, NoPreBackup: noBackup, IdentityFile: identity, Deadline: deadline})
}

// verifyEventErr is the backup.verify outcome: an operational error, or a
// verification that ran and failed (which VerifyBackup reports as a result).
func verifyEventErr(res *backup.VerifyResult, err error) error {
	if err != nil {
		return err
	}
	if res != nil && !res.OK {
		return fmt.Errorf("%s", res.Detail)
	}
	return nil
}

// verifyEventDetail is the backup.verify event detail.
func verifyEventDetail(name, date string, res *backup.VerifyResult, elapsed time.Duration) map[string]any {
	detail := map[string]any{"accessory": name, "date": date, "ok": false, "duration_ms": elapsed.Milliseconds()}
	if res != nil {
		detail["date"] = res.Date
		detail["ok"] = res.OK
		detail["engine"] = res.Engine
		detail["kind"] = res.Kind
		detail["metric"] = res.Metric
		detail["key"] = res.S3Key
		detail["size_bytes"] = res.SizeBytes
		detail["duration_ms"] = res.DurationMs
		detail["encrypted"] = res.Encrypted
		if res.Warning != "" {
			detail["warning"] = res.Warning
		}
		if res.Database != "" {
			detail["database"] = res.Database
		}
	}
	return detail
}

// requireResolvedAccessoryEnv rejects config env maps that still contain
// `auto` or `secret:KEY` markers: those are resolved at container-creation
// time and only the running container knows the real values.
func requireResolvedAccessoryEnv(name string, env map[string]string) error {
	for k, v := range env {
		if v == "auto" {
			return fmt.Errorf("env %s is %q (a generated credential; start the accessory so the real value can be read)", k, v)
		}
		if strings.HasPrefix(v, "secret:") {
			return fmt.Errorf("env %s is a %q reference (resolved only in the running container)", k, v)
		}
	}
	return nil
}

func newAccessoryVerifyBackupCmd(flags *Flags) *cobra.Command {
	var (
		appName  string
		bucket   string
		region   string
		date     string
		endpoint string
		local    bool
		database string
		adopted  bool
		identity string
		deadline time.Duration
		prefix   string
	)

	cmd := &cobra.Command{
		Use:   "verify-backup <name>",
		Short: "Restore a backup into a scratch container and verify it's usable",
		Long: "Downloads the latest backup (or --date) for an accessory, restores it into a\n" +
			"throwaway scratch container, and verifies the restored copy is actually usable\n" +
			"(tables exist, engine boots, keys load). The running accessory is never touched;\n" +
			"the scratch container is always removed. Proves backups aren't write-only.\n\n" +
			"Reads the accessory's image and env from the running container, so it works from\n" +
			"server state alone: pass --app + --host to run without a teploy.yml (the mode\n" +
			"teploy-dash and cron use).\n\n" +
			"Examples:\n" +
			"  teploy accessory verify-backup postgres --bucket my-backups\n" +
			"  teploy accessory verify-backup db --app myapp --host 1.2.3.4 --bucket b --json\n" +
			"  teploy accessory verify-backup nucleus --local --app ship --bucket b --endpoint http://127.0.0.1:9100\n" +
			"  teploy accessory verify-backup wordpress-shared-mysql --adopted --database wp_blog --host prod --json",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runAccessoryVerifyBackup(flags, appName, args[0], bucket, region, date, endpoint, prefix, database, identity, local, adopted, deadline)
		},
	}
	cmd.Flags().StringVar(&database, "database", "", "verify this database's own backups instead of the primary")
	cmd.Flags().BoolVar(&adopted, "adopted", false, "<name> is an adopted container's docker name (see `server backup-policy`)")
	cmd.Flags().StringVar(&identity, "identity", "", "recovery key file, to decrypt a backup this host's identity cannot")
	cmd.Flags().DurationVar(&deadline, "deadline", 0, "deadline of this verification (default 6h)")
	cmd.Flags().StringVar(&appName, "app", "", "app name — act on server state instead of teploy.yml (requires --host)")
	cmd.Flags().StringVar(&bucket, "bucket", "", "S3 bucket name")
	cmd.Flags().StringVar(&region, "region", "us-east-1", "AWS region")
	cmd.Flags().StringVar(&endpoint, "endpoint", "", "S3-compatible endpoint URL (MinIO/B2/R2); creds from TEPLOY_S3_ACCESS_KEY/SECRET_KEY or AWS_* env")
	cmd.Flags().StringVar(&date, "date", "", "backup timestamp to verify (default: latest)")
	cmd.Flags().StringVar(&prefix, "prefix", "", "key prefix under --bucket (default: the stored target's prefix)")
	cmd.Flags().BoolVar(&local, "local", false, "run against the local docker host (the mode scheduled cron jobs use; requires --app)")
	return cmd
}

func runAccessoryVerifyBackup(flags *Flags, appName, name, bucket, region, date, endpoint, prefix, database, identity string, local, adopted bool, deadline time.Duration) error {
	if date != "" {
		if err := backup.ValidateDate(date); err != nil {
			return err
		}
	}

	// SIGTERM too (a supervisor or teploy-dash stopping it): cancelling ctx
	// is what lets the verification remove its decrypted workspace.
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	// --local runs on the server itself, exactly as `accessory backup --local`
	// does. Without it this command was unreachable in the deployment that
	// needs it most: the backups are taken by a local cron job, and the bucket
	// they go to is a MinIO bound to 127.0.0.1 — so there is no host for the
	// SSH path to connect to, and the correctness gate this command exists to
	// be could not be run against the backups it was meant to check.
	var appCfg *config.AppConfig
	var executor ssh.Executor
	var err error
	switch {
	case local && adopted:
		appCfg = &config.AppConfig{App: backup.AdoptedApp}
		executor = ssh.NewLocalExecutor()
	case local:
		if appName == "" {
			return fmt.Errorf("--local requires --app (no teploy.yml exists on the server)")
		}
		appCfg = &config.AppConfig{App: appName}
		executor = ssh.NewLocalExecutor()
	case adopted:
		appCfg, executor, err = resolveBackupApp(ctx, flags, appName, true)
		if err != nil {
			return err
		}
	default:
		appCfg, executor, err = resolveAppForAccessory(ctx, flags, appName)
		if err != nil {
			return err
		}
	}
	defer executor.Close()

	s3Cfg, err := resolveBackupS3(ctx, executor, &backupTargetFlags{bucket: bucket, region: region, endpoint: endpoint, prefix: prefix})
	if err != nil {
		return err
	}
	identityPath, cleanupIdentity, err := placeIdentity(ctx, executor, identity)
	if err != nil {
		return err
	}
	defer cleanupIdentity()
	s3Cfg.ExtraIdentity = identityPath

	out := io.Writer(os.Stdout)
	if flags.JSON {
		// Keep stdout clean for the JSON result; progress goes to stderr.
		out = os.Stderr
	}
	if err := backup.ValidateDeadline(deadline); err != nil {
		return err
	}
	client := backup.NewClient(executor, out)
	client.SetDeadline(deadline)
	if err := applyAdoptedEngine(ctx, client, executor, appCfg.App, name); err != nil {
		return err
	}
	start := time.Now()
	res, err := client.VerifyBackupDatabase(ctx, appCfg.App, name, date, database, s3Cfg)
	recordAppEvent(ctx, executor, appCfg.App, events.KindBackupVerify, verifyEventErr(res, err), verifyEventDetail(name, date, res, time.Since(start)))
	if err != nil {
		return err
	}

	if flags.JSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(res); err != nil {
			return err
		}
	} else if res.OK {
		fmt.Printf("OK: %s/%s backup %s verified (%s, %s in %.1fs)\n",
			appCfg.App, name, res.Date, res.Kind, res.Metric, float64(res.DurationMs)/1000)
		if res.Warning != "" {
			fmt.Printf("WARNING: %s\n", res.Warning)
		}
	} else {
		fmt.Printf("FAILED: %s/%s backup %s did not verify: %s\n", appCfg.App, name, res.Date, res.Detail)
	}
	if !res.OK {
		return fmt.Errorf("backup verification failed")
	}
	return nil
}
