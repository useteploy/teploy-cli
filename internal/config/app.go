package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/BurntSushi/toml"
	"gopkg.in/yaml.v3"
)

// validName matches lowercase alphanumeric names with hyphens (no leading/trailing hyphen).
var validName = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*[a-z0-9]$|^[a-z0-9]$`)

// validDomain matches valid domain names and IP-based domains (e.g. 192.168.1.1.nip.io).
var validDomain = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9.-]+[a-zA-Z0-9]$`)

// validPlatform matches Docker platform strings like linux/amd64, linux/arm64, linux/arm/v7.
var validPlatform = regexp.MustCompile(`^[a-z]+/[a-z0-9]+(/v[0-9]+)?$`)

// validateSecurityOpt admits the --security-opt forms a deploy config may set
// and refuses the ones that remove a protection rather than shape it.
func validateSecurityOpt(o string) error {
	k, v, _ := strings.Cut(strings.TrimSpace(o), "=")
	if k == "" {
		return fmt.Errorf("'security_opt' entry is empty")
	}
	switch k {
	case "seccomp", "apparmor":
		if v == "" || strings.EqualFold(v, "unconfined") {
			return fmt.Errorf("'security_opt' %q must name a profile, not disable it", o)
		}
	case "no-new-privileges":
		if v != "" && v != "true" {
			return fmt.Errorf("'security_opt' %q may only turn no-new-privileges on", o)
		}
	case "label":
		if strings.EqualFold(v, "disable") {
			return fmt.Errorf("'security_opt' %q disables labelling", o)
		}
	default:
		return fmt.Errorf("'security_opt' %q: only seccomp, apparmor, label and no-new-privileges are supported", o)
	}
	return nil
}

// validRuntime matches a Docker runtime name as registered on the server
// (runc, runsc, kata-*, …): letters, digits, dot, dash, underscore.
var validRuntime = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]*$`)

// validMemory matches Docker's memory-limit syntax: a positive number with an
// optional b/k/m/g suffix ("512m", "8g", "1.5g", "536870912"). Docker rejects
// anything else, and it does so when the container starts — i.e. mid-deploy,
// after the old one is gone. Catching it at parse time keeps a typo like "8gb"
// from becoming an outage.
var validMemory = regexp.MustCompile(`(?i)^\d+(\.\d+)?[bkmg]?$`)

// validCPU matches a --cpus value: a positive decimal core count ("0.5", "2").
var validCPU = regexp.MustCompile(`^\d+(\.\d+)?$`)

// validSecretKeyShape matches the age-store key grammar (mirrors
// secret.ValidateKey, kept local so config does not import the store).
var validSecretKeyShape = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._-]*$`)

// validateGitSource checks the `git:` block and `build_secrets:`. The
// home rule (git: only in Teploy home) lives in the folder loader, not
// here — LoadAppBytes is shared by both homes.
func (c *AppConfig) validateGitSource() error {
	if c.Git == nil {
		if len(c.BuildSecrets) > 0 {
			return fmt.Errorf("'build_secrets:' needs 'git:' — build secrets are passed to the repository build")
		}
		return nil
	}
	g := c.Git
	if c.Image != "" {
		return fmt.Errorf("'image:' cannot be set with 'git:' — remove one (git: builds from the repository, image: deploys a pre-built image)")
	}
	if g.Repository == "" {
		return fmt.Errorf("git.repository: is required (e.g. git@github.com:org/repo or https://github.com/org/repo.git)")
	}
	if err := ValidateGitRepository(g.Repository); err != nil {
		return fmt.Errorf("git.repository: %w", err)
	}
	if g.Branch == "" {
		return fmt.Errorf("git.branch: is required (the branch the server polls and builds)")
	}
	if err := ValidateGitBranch(g.Branch); err != nil {
		return fmt.Errorf("git.branch: %w", err)
	}
	for _, p := range g.Paths {
		if err := validateGitPath(p); err != nil {
			return fmt.Errorf("git.paths: %w", err)
		}
	}
	switch g.Poll {
	case "", "off":
	default:
		if _, err := ParseGitPoll(g.Poll); err != nil {
			return err
		}
	}
	if g.Submodules {
		return fmt.Errorf("git.submodules: submodule fetching is not implemented yet — flatten the repository or keep this app in folder home")
	}
	if c.Context != "" {
		if err := validateGitPath(c.Context); err != nil {
			return fmt.Errorf("context: %w (with git: it is relative to the repository root)", err)
		}
	}
	if c.Dockerfile != "" {
		if err := validateGitPath(c.Dockerfile); err != nil {
			return fmt.Errorf("dockerfile: %w (with git: it is relative to the build context)", err)
		}
	}
	for _, k := range c.BuildSecrets {
		if !validSecretKeyShape.MatchString(k) {
			return fmt.Errorf("build_secrets: invalid key %q — letters, digits, underscore, hyphen and dot only; must not start with a dash or dot", k)
		}
	}
	return nil
}

// validateGitPath accepts a relative path without traversal.
func validateGitPath(p string) error {
	if p == "" || p == "." {
		return fmt.Errorf("must not be empty")
	}
	if strings.HasPrefix(p, "/") || strings.HasPrefix(p, "\\") || filepath.IsAbs(p) {
		return fmt.Errorf("%q must be relative to the repository root", p)
	}
	if p != filepath.Clean(p) || strings.Contains(p, "..") {
		return fmt.Errorf("%q must be a clean relative path without ..", p)
	}
	if strings.ContainsAny(p, "\x00\n\r") {
		return fmt.Errorf("%q must not contain control characters", p)
	}
	return nil
}

// ValidateGitRepository checks a git remote locator a Teploy-home `git:`
// block may name: ssh://, scp-like user@host:path, https:// or file://
// (a same-server repository; changing to or from file:// is a privileged
// config change). http://, git:// and other transports are refused — the
// first leaks the token, the second is unauthenticated, and arbitrary
// transports (ext::) would run commands. A URL may never embed a
// password: it would live in the config, the mirror and the logs.
func ValidateGitRepository(repo string) error {
	if repo == "" {
		return fmt.Errorf("is empty")
	}
	if strings.HasPrefix(repo, "-") || strings.ContainsAny(repo, " \x00\n\r\t") {
		return fmt.Errorf("%q is not a repository URL", repo)
	}
	lower := strings.ToLower(repo)
	switch {
	case strings.HasPrefix(lower, "ssh://"), strings.HasPrefix(lower, "file://"):
		if u, err := url.Parse(repo); err != nil || u.Path == "" {
			return fmt.Errorf("%q is not a valid ssh:///file:// repository URL", repo)
		}
	case strings.HasPrefix(lower, "https://"):
		u, err := url.Parse(repo)
		if err != nil || u.Host == "" {
			return fmt.Errorf("%q is not a valid https repository URL", repo)
		}
		if u.User != nil {
			if _, exists := u.User.Password(); exists {
				return fmt.Errorf("%q embeds a password — pass a token with `teploy config source key --type token` instead", repo)
			}
		}
	case strings.HasPrefix(lower, "http://"), strings.HasPrefix(lower, "git://"):
		return fmt.Errorf("%q uses an unencrypted transport — use ssh:// or https://", repo)
	default:
		// scp-like: user@host:path (colon before any slash, no scheme).
		head, _, _ := strings.Cut(repo, "/")
		if !strings.Contains(head, ":") || strings.HasPrefix(repo, "/") {
			return fmt.Errorf("%q is not a repository URL (ssh://, user@host:path, https:// or file://)", repo)
		}
		host, _, ok := strings.Cut(head, ":")
		if !ok || host == "" {
			return fmt.Errorf("%q is not a valid scp-style repository (want user@host:path)", repo)
		}
		if at := strings.LastIndex(host, "@"); at >= 0 {
			host = host[at+1:]
		}
		if host == "" || strings.ContainsAny(host, "()[]{}|;`$&<>\"'") {
			return fmt.Errorf("%q is not a valid scp-style repository (want user@host:path)", repo)
		}
	}
	return nil
}

// GitRepositoryIsLocal reports whether the repository is a file:// path on
// the app's own server (a privileged locator: it reads server-local files).
func GitRepositoryIsLocal(repo string) bool {
	return strings.HasPrefix(strings.ToLower(repo), "file://")
}

// ValidateGitBranch enforces one branch-name component (no slashes, no
// ref-syntax metacharacters) — the admitter maps it onto refs/heads/<name>.
func ValidateGitBranch(branch string) error {
	if branch == "" {
		return fmt.Errorf("is empty")
	}
	if strings.HasPrefix(branch, "-") || strings.HasPrefix(branch, ".") || strings.HasSuffix(branch, ".") ||
		strings.HasSuffix(branch, ".lock") || strings.HasSuffix(branch, "/") || strings.Contains(branch, "//") ||
		strings.Contains(branch, "..") || strings.ContainsAny(branch, " ~^:?*[\\/\x00\n\r\t") || strings.Contains(branch, "@{") {
		return fmt.Errorf("%q is not a valid branch name", branch)
	}
	if len(branch) > 200 {
		return fmt.Errorf("is too long (max 200 chars)")
	}
	return nil
}

// ParseGitPoll parses a git.poll interval (minimum one minute; the server
// timer wakes every minute and each app honors its own interval).
func ParseGitPoll(v string) (time.Duration, error) {
	d, err := time.ParseDuration(v)
	if err != nil {
		return 0, fmt.Errorf("git.poll: %q is neither \"off\" nor a duration like 5m", v)
	}
	if d < time.Minute {
		return 0, fmt.Errorf("git.poll: %s is below the one-minute minimum", v)
	}
	if d > 24*time.Hour {
		return 0, fmt.Errorf("git.poll: %s is above the 24h maximum", v)
	}
	return d, nil
}

// validateResources checks a memory/CPU pair from either an app or an accessory.
// which names the offending block for the error message.
func validateResources(which, memory, cpu string) error {
	if memory != "" && !validMemory.MatchString(memory) {
		return fmt.Errorf("%s'memory' must be a size like 512m, 2g, or a plain byte count (got %q)", which, memory)
	}
	if cpu != "" && !validCPU.MatchString(cpu) {
		return fmt.Errorf("%s'cpu' must be a number of cores like 0.5 or 2 (got %q)", which, cpu)
	}
	return nil
}

// HooksConfig holds pre/post deploy hook commands.
type HooksConfig struct {
	PreDeploy  string `yaml:"pre_deploy,omitempty" toml:"pre_deploy"`
	PostDeploy string `yaml:"post_deploy,omitempty" toml:"post_deploy"`
}

// RolloutConfig controls staged multi-server deploys (the `rollout:` block).
//
// Canary is the size of the first wave — an integer count ("2") or a percent
// of the fleet ("10%"), minimum 1, deployed serially. Any canary failure
// halts the rollout and rolls the canary back: the rest of the fleet is
// never touched.
//
// MaxFailures is the failure tolerance for the main wave AFTER the canary
// passes. 0 (default): any failure halts and rolls the whole fleet back to
// the old version (no mixed-version fleet). N>0: every server is attempted;
// up to N failures are tolerated — succeeded servers KEEP the new version,
// the load balancer serves only them, and the command exits non-zero with an
// explicit per-server report so stragglers are converged deliberately, never
// silently.
type RolloutConfig struct {
	Canary      string `yaml:"canary,omitempty" toml:"canary"`
	MaxFailures int    `yaml:"max_failures,omitempty" toml:"max_failures"`
}

// AutodeployConfig configures the webhook auto-deploy listener (the
// `autodeploy:` block). Paths, when non-empty, restrict which pushes trigger
// a deploy: a push redeploys only if it touched a file matching one of the
// patterns — the monorepo case where one repo holds several apps. Declarative
// on purpose (a checked-in record, diffable, not inferred at deploy time).
// Patterns support a trailing `/**` (everything under a directory) and
// path.Match globs (`*` within a path segment, `?`, exact paths).
type AutodeployConfig struct {
	Paths []string `yaml:"paths,omitempty" toml:"paths"`
}

// GitSource names the git repository a Teploy-home app builds from (the
// `git:` block). The server fetches the branch into a per-app mirror with
// the app's stored credential and builds the admitted commit; `context:`
// and `dockerfile:` are interpreted relative to the repository root.
// Valid only in Teploy home (folder apps build from their folder) — the
// folder loader refuses it. `poll` is the server poll interval ("5m",
// minimum 1m) or "off" (webhook wakes only).
type GitSource struct {
	Repository string `yaml:"repository,omitempty" toml:"repository"`
	Branch     string `yaml:"branch,omitempty" toml:"branch"`
	// Paths restricts which changes trigger a deploy (monorepo filter);
	// empty plus a custom `context:` defaults to that context's directory.
	Paths []string `yaml:"paths,omitempty" toml:"paths"`
	Poll  string   `yaml:"poll,omitempty" toml:"poll"`
	// Submodules is accepted for forward-compatibility; true is refused
	// until submodule fetching is implemented.
	Submodules bool `yaml:"submodules,omitempty" toml:"submodules"`
}

// CanaryCount resolves the canary spec against the fleet size: integer count
// or "N%" (rounded up, so a nonzero percent of a small fleet is never zero),
// clamped to [1, total-1] — a canary that is the whole fleet is not a canary.
func (r *RolloutConfig) CanaryCount(total int) (int, error) {
	spec := strings.TrimSpace(r.Canary)
	if spec == "" {
		spec = "1"
	}
	var n int
	if pct, ok := strings.CutSuffix(spec, "%"); ok {
		p, err := strconv.Atoi(strings.TrimSpace(pct))
		if err != nil || p <= 0 || p > 100 {
			return 0, fmt.Errorf("rollout.canary: invalid percent %q", r.Canary)
		}
		n = (total*p + 99) / 100
	} else {
		c, err := strconv.Atoi(spec)
		if err != nil || c <= 0 {
			return 0, fmt.Errorf("rollout.canary: invalid count %q", r.Canary)
		}
		n = c
	}
	if n < 1 {
		n = 1
	}
	if n >= total {
		n = total - 1
	}
	if n < 1 {
		n = 1
	}
	return n, nil
}

// AccessoryConfig represents a stateful service container (database, cache, etc.).
type AccessoryConfig struct {
	Image           string                     `yaml:"image" toml:"image"`
	Port            int                        `yaml:"port,omitempty" toml:"port"`
	Env             map[string]string          `yaml:"env,omitempty" toml:"env"`
	EnvLiteral      map[string]string          `yaml:"env_literal,omitempty" toml:"env_literal"`
	Volumes         map[string]string          `yaml:"volumes,omitempty" toml:"volumes"`
	VolumeOwnership map[string]VolumeOwnership `yaml:"volume_ownership,omitempty" toml:"volume_ownership"`
	// Command overrides the image's default command (docker run trailing
	// args) — required by images whose entrypoint needs an explicit verb,
	// e.g. MinIO (`server /data --console-address :9001`) or ntfy (`serve`).
	// A whitespace-split command line: an argument with quoted spaces could
	// never survive it. Use CommandArgs for arguments containing spaces,
	// quotes, or literal dollar signs (audit F72); supplying both is an
	// error.
	Command string `yaml:"command,omitempty" toml:"command"`
	// CommandArgs is the argv form of Command — each element reaches docker
	// exactly as written, no word-splitting.
	CommandArgs []string `yaml:"command_args,omitempty" toml:"command_args"`
	// Publish adds docker -p mappings (e.g. "127.0.0.1:9100:9000") for the
	// rare accessory that must be reachable from the HOST, not just the
	// teploy network — e.g. a MinIO backup target, since `teploy backup`
	// runs the aws CLI on the host where container DNS doesn't resolve.
	// Prefer loopback binds; a bare port exposes the accessory publicly.
	Publish []string `yaml:"publish,omitempty" toml:"publish"`
	// Memory caps the accessory's RAM ("512m", "8g"); CPU caps its cores
	// ("0.5", "2"). Empty (default) means unlimited.
	//
	// Worth setting on any database or engine that keeps a working set in
	// memory. A storage engine's own budget knob is advisory — it is the
	// engine's accounting of its own allocations, so an engine that
	// under-counts (or a leak in a path it does not account for) grows past
	// it unchecked. Only the cgroup limit is enforced by the kernel, and
	// without one the OOM killer picks a victim host-wide: an accessory that
	// runs away can take down unrelated containers on the same box before
	// anything kills the accessory itself.
	Memory string `yaml:"memory,omitempty" toml:"memory"`
	CPU    string `yaml:"cpu,omitempty" toml:"cpu"`
	// Engine overrides backup engine detection (postgres, mysql, mariadb,
	// redis, valkey, dragonfly, mongo, nucleus; generic or none for plain
	// files). Set on the container as the teploy.engine label, so it takes
	// effect when the accessory is (re)created. Needed for an image the
	// detectors misread: a sidecar built FROM postgres that is not a
	// server, or a database image that dropped the upstream env markers.
	Engine string `yaml:"engine,omitempty" toml:"engine"`
	// BackupDatabases names the other databases of a postgres cluster that
	// its backups also dump, one object each ("all" means every one). Others
	// are not backed up, and each backup warns about them. Set on the
	// container as the teploy.backup-databases label, so it takes effect when
	// the accessory is (re)created.
	BackupDatabases []string `yaml:"backup_databases,omitempty" toml:"backup_databases"`
}

var validBackupDatabase = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]*$`)

// AccessoryEngines are the accepted values of an accessory's engine:.
var AccessoryEngines = []string{"postgres", "mysql", "mariadb", "redis", "valkey", "dragonfly", "mongo", "nucleus", "generic", "none"}

// TLSConfig declares a custom certificate for terminating TLS on the app's
// Caddy site block, instead of Caddy's automatic HTTPS (ACME). Use this when
// the public hostname is proxied so ACME challenges can't reach the origin —
// e.g. Cloudflare proxied DNS or a Cloudflare Tunnel, where you terminate
// with a Cloudflare Origin Certificate.
//
// Cert and Key are LOCAL file paths (on the machine running teploy). On deploy
// they are uploaded to the server and referenced from the generated Caddy
// block, so the cert survives every deploy (unlike a hand-edited Caddyfile,
// which the authoritative model overwrites).
type TLSConfig struct {
	Cert string `yaml:"cert,omitempty" toml:"cert"` // local path to PEM certificate (chain)
	Key  string `yaml:"key,omitempty" toml:"key"`   // local path to PEM private key
	// Internal requests Caddy's own local CA (self-signed, `tls internal`)
	// instead of a custom cert or automatic HTTPS. Mutually exclusive with
	// Cert/Key. Meaningful mainly for non-public domains (bare IPs, LAN
	// hostnames) where automatic HTTPS can't complete an ACME challenge —
	// see caddy.isPubliclyRoutable. Not needed for a real public domain,
	// which should just use automatic HTTPS (the default, empty tls:).
	Internal bool `yaml:"internal,omitempty" toml:"internal"`
	// HTTPOnly serves the site block on plain HTTP: an explicit http://
	// scheme on every host and no tls directive, so Caddy neither attempts
	// ACME nor redirects to HTTPS. For origins fronted by a proxy that
	// terminates TLS itself and reaches Caddy over plain HTTP — a Cloudflare
	// Tunnel pointed at Caddy is the canonical case: automatic HTTPS would
	// answer every request with a redirect to the same https URL, an
	// instant loop. Takes precedence over Cert/Key/Internal.
	HTTPOnly bool `yaml:"http_only,omitempty" toml:"http_only"`
}

// ProcessHealth overrides the container HEALTHCHECK behavior for a single
// process. Keyed by process name (matching a key in Processes) in the
// AppConfig.Healthcheck map.
//
// Used when a process shouldn't be probed by the image's built-in HEALTHCHECK
// directive — e.g. a worker container that shares its runner image with a web
// container and inherits the web's HTTP healthcheck, which then fails forever
// for the worker because the worker has no HTTP listener.
type ProcessHealth struct {
	// Disable, when true, passes --no-healthcheck to docker run so the
	// container ignores the image HEALTHCHECK directive.
	Disable bool `yaml:"disable,omitempty" toml:"disable"`
}

// AppHealthConfig configures the teploy-level deploy readiness gate.
// Distinct from the container HEALTHCHECK directive (which is per-process,
// in the Healthcheck map).
type AppHealthConfig struct {
	// Mode selects the readiness probe:
	//
	//   http — status-based only: HTTP GET path, 200 = ready. A 404/3xx
	//          FAILS the gate (no fallback).
	//   tcp  — a TCP dial against the published port, held ~1s; nothing
	//          is fetched. An immediate close (docker-proxy with a dead
	//          backend) is not ready.
	//          Setting path alongside is rejected (nothing would fetch it).
	//   auto — compatibility (the default when unset): HTTP GET first, a
	//          404/3xx falls back to the TCP dial — the exact behavior
	//          every deploy used before modes existed (F47/TCL-17/A22).
	Mode string `yaml:"mode,omitempty" toml:"mode"`
	// Path is the URL path polled for a 200 response in http/auto mode.
	// Default: "/health". Not valid with mode: tcp.
	Path string `yaml:"path,omitempty" toml:"path"`
	// TimeoutSeconds is the total time to wait for a healthy response before
	// the deploy fails and rolls back. Default: 30. Raise this for
	// slow-starting apps (JVM boot, migrations that run before the app
	// binds its port) instead of them always failing health and rolling back.
	TimeoutSeconds int `yaml:"timeout_seconds,omitempty" toml:"timeout_seconds"`
	// IntervalSeconds is the time between health check polls. Default: 1.
	IntervalSeconds int `yaml:"interval_seconds,omitempty" toml:"interval_seconds"`
}

// NotificationChannelConfig represents a single notification channel.
type NotificationChannelConfig struct {
	Type   string   `yaml:"type,omitempty" toml:"type"`
	URL    string   `yaml:"url,omitempty" toml:"url"`
	To     string   `yaml:"to,omitempty" toml:"to"`
	Events []string `yaml:"events,omitempty" toml:"events"`
	// Secret signs deliveries so the receiver can verify they came from this
	// install rather than anyone who learned the URL. Applies to type
	// "webhook" only. Falls back to Notifications.Secret when unset, so an
	// install with one receiver configures the secret once.
	Secret string `yaml:"secret,omitempty" toml:"secret"`
}

// NotificationsConfig holds notification settings.
// Supports both simple (single webhook) and multi-channel formats.
type NotificationsConfig struct {
	Webhook string `yaml:"webhook,omitempty" toml:"webhook"`
	// Secret is the default signing secret for webhook channels, and the
	// secret for the simple single-webhook form above. Prefer leaving it unset
	// and exporting WebhookSecretEnv — see SigningSecret.
	Secret   string                      `yaml:"secret,omitempty" toml:"secret"`
	Channels []NotificationChannelConfig `yaml:"channels,omitempty" toml:"channels"`
}

// WebhookSecretEnv is the environment variable consulted when no signing secret
// is set in config. Credentials in this CLI come from the environment rather
// than the config file (the same choice as TEPLOY_AGE_IDENTITY /
// SOPS_AGE_KEY_FILE), because teploy.yml is committed and a signing secret in
// version control is not a secret.
const WebhookSecretEnv = "TEPLOY_WEBHOOK_SECRET"

// SigningSecret resolves the secret used to sign webhook deliveries: the
// configured value if present, otherwise WebhookSecretEnv. Returns "" when
// neither is set, which sends unsigned — the behavior of every install that
// has not opted in.
func (n NotificationsConfig) SigningSecret() string {
	if n.Secret != "" {
		return n.Secret
	}
	return os.Getenv(WebhookSecretEnv)
}

// ChannelSigningSecret resolves the secret for one channel: its own value, else
// whatever SigningSecret resolves to. One receiver therefore needs the secret
// configured once, not repeated per channel.
func (n NotificationsConfig) ChannelSigningSecret(ch NotificationChannelConfig) string {
	if ch.Secret != "" {
		return ch.Secret
	}
	return n.SigningSecret()
}

// AssetsConfig holds asset bridging settings for zero-downtime static asset serving.
type AssetsConfig struct {
	Path     string `yaml:"path,omitempty" toml:"path"`           // container path, e.g. /app/public/assets
	KeepDays int    `yaml:"keep_days,omitempty" toml:"keep_days"` // cleanup after N days (default 7)
}

// NetworkConfig holds cross-server VPN mesh configuration.
type NetworkConfig struct {
	Provider string `yaml:"provider,omitempty" toml:"provider"`
	AuthKey  string `yaml:"auth_key,omitempty" toml:"auth_key"`
	Server   string `yaml:"server,omitempty" toml:"server"`
	SetupKey string `yaml:"setup_key,omitempty" toml:"setup_key"`
}

// Deploy types. Empty string and "container" both mean container; "static"
// switches to the file-based deploy path (no docker, just rsync + Caddy).
const (
	TypeContainer = "container"
	TypeStatic    = "static"
)

// Health readiness-gate modes (the `health.mode` grammar). Empty and "auto"
// both mean the compatibility default: HTTP GET first, a 404/3xx answer
// falls back to a TCP dial — the behavior every deploy used before modes
// existed. "http" is status-based only (200 = ready, no fallback); "tcp"
// dials the published port and never speaks HTTP. The deploy-side probe
// dispatch mirrors these in internal/deploy/health.go (deploy cannot share
// these constants: it imports this package).
const (
	HealthModeHTTP = "http"
	HealthModeTCP  = "tcp"
	HealthModeAuto = "auto"
)

// Ingress modes. Empty string and "caddy" both mean Teploy manages the
// Caddyfile and reloads Caddy on every deploy / rollback / maintenance
// toggle (current behavior). "external" means the user is fronting the
// container with their own ingress (Cloudflare Tunnel, Tailscale Funnel,
// nginx, HAProxy, an AWS ALB, …) and Teploy must not touch Caddy for
// this app. With "external", Teploy still publishes the container port
// on 127.0.0.1 for local health checks and joins the container to the
// teploy network so the external thing can reach it by its app-name
// alias.
//
// "host" publishes the app directly on a fixed host port at the `bind`
// address (default 0.0.0.0), with no Caddy and no proxy in front — handy
// for a private/tailnet box where you reach the app at IP:port. A fixed
// host port can't be blue/green (two containers can't bind it), so host
// ingress deploys by recreate (stop old, start new): a few seconds of
// downtime per deploy in exchange for a stable, directly-reachable port.
const (
	IngressCaddy    = "caddy"
	IngressExternal = "external"
	IngressHost     = "host"
)

// PreviewConfig is the `preview:` block.
type PreviewConfig struct {
	// Egress is what a preview container may reach: "public" (default, the
	// public internet only) or "none". "open" is refused here: this file
	// comes from the branch being previewed, and a branch does not get to
	// widen its own reach. `preview deploy --egress open` grants it.
	Egress string `yaml:"egress,omitempty" toml:"egress"`
}

func (p *PreviewConfig) validate() error {
	if p == nil {
		return nil
	}
	switch p.Egress {
	case "", "public", "none":
		return nil
	case "open":
		return fmt.Errorf("'preview.egress: open' is not accepted from a config file (it comes from the branch being previewed); pass --egress open to `teploy preview deploy`")
	}
	return fmt.Errorf("'preview.egress' must be public or none, got %q", p.Egress)
}

// AppConfig represents the teploy configuration (yml, yaml, or toml).
type AppConfig struct {
	// composeImport marks a config read from a Compose file, which has no domain.
	composeImport bool

	App    string `yaml:"app" toml:"app"`
	Domain string `yaml:"domain" toml:"domain"`
	Type   string `yaml:"type,omitempty" toml:"type"`
	// Ingress selects the routing layer. Empty / "caddy" (default) means
	// Teploy manages the Caddyfile. "external" means the user fronts the
	// container with their own ingress (Cloudflare Tunnel, nginx, …) and
	// Teploy must not touch Caddy for this app. See the Ingress* consts.
	Ingress string `yaml:"ingress,omitempty" toml:"ingress"`
	// Bind is the host IP that `ingress: host` publishes the fixed port on
	// (default 0.0.0.0 — all interfaces). Only valid with ingress: host.
	Bind    string   `yaml:"bind,omitempty" toml:"bind"`
	Server  string   `yaml:"server,omitempty" toml:"server"`
	User    string   `yaml:"user,omitempty" toml:"user"`
	Servers []string `yaml:"servers,omitempty" toml:"servers"`
	Image   string   `yaml:"image,omitempty" toml:"image"`
	Port    int      `yaml:"port,omitempty" toml:"port"`
	// Publish adds extra docker -p mappings (e.g. "0.0.0.0:3001:3001") beyond
	// the single `port` above, for an app that serves more than one listener
	// and needs them reachable on different host ports. The motivating case is
	// an app that splits a public surface from a private one — e.g. Observe's
	// ingest-only listener, which is published while its dashboard port stays
	// bound to loopback/tailnet. Prefer an explicit bind address; a bare
	// "3001:3001" publishes on 0.0.0.0, and Docker's port mappings bypass UFW.
	// Single-replica only (see Validate) — a fixed host port can't be shared.
	Publish  []string `yaml:"publish,omitempty" toml:"publish"`
	Platform string   `yaml:"platform,omitempty" toml:"platform"`
	// Runtime names a Docker runtime registered on the server (e.g. "runsc",
	// gVisor) that this app's containers run under. The motivating case is a
	// container that drives a browser at hostile pages: Chromium's own sandbox
	// is the first wall, the runtime is the kernel boundary behind it. An
	// unknown name surfaces Docker's own error at container start, and drift
	// detects the flag like any other run argument.
	Runtime string `yaml:"runtime,omitempty" toml:"runtime"`
	// SecurityOpt passes docker run --security-opt values, e.g.
	// "seccomp=/etc/docker/seccomp-chrome.json" for a container that runs
	// Chromium's sandbox as an unprivileged user (Docker's default profile
	// refuses the user namespace it needs). Values that disable a protection
	// outright (seccomp=unconfined, apparmor=unconfined, label=disable) are
	// refused: a config that wants none should say why somewhere else.
	SecurityOpt []string `yaml:"security_opt,omitempty" toml:"security_opt"`
	BuildLocal  bool     `yaml:"build_local,omitempty" toml:"build_local"`
	// Dockerfile names the Dockerfile to build from, resolved relative to
	// Context (default "Dockerfile"). Set it when a monorepo's Dockerfile
	// lives in a subdirectory — e.g. dockerfile: server/monolith/Dockerfile
	// with context: . so the Dockerfile's COPY paths resolve against the
	// repo root. Ignored when Image is set (a pre-built image is pulled,
	// not built) and not valid for type:static.
	Dockerfile string `yaml:"dockerfile,omitempty" toml:"dockerfile"`
	// Context is the Docker build context directory, relative to the
	// teploy.yml location (default "."). Dockerfile is resolved relative to
	// it. Use it to build a subdirectory of a monorepo, or to hand a
	// subdir Dockerfile a wider context (the repo root).
	Context string `yaml:"context,omitempty" toml:"context"`
	// Memory caps the app container's RAM, in Docker's own units ("512m",
	// "2g"). Empty (default) means unlimited — a container that leaks takes
	// the whole host down with it, including every unrelated app on the box.
	// An engine's own advisory budget is not a substitute: a process that
	// mis-accounts its usage sails past a self-imposed cap, and only the
	// cgroup limit is enforced by the kernel.
	Memory string `yaml:"memory,omitempty" toml:"memory"`
	// CPU caps the app container's CPU, in cores ("0.5", "2"). Empty means
	// unlimited.
	CPU         string `yaml:"cpu,omitempty" toml:"cpu"`
	StopTimeout int    `yaml:"stop_timeout,omitempty" toml:"stop_timeout"`
	// DrainSeconds is how long the PREDECESSOR workload keeps running
	// after the traffic switch and before it is stopped (C03 request
	// drain): the route no longer sends new requests to it, but in-flight
	// requests (downloads, SSE, streaming uploads) finish on their
	// existing connections inside the window. Zero (default) keeps the
	// historical behavior — stop immediately after the switch. The full
	// graceful budget is drain_seconds + stop_timeout (the SIGTERM→SIGKILL
	// ladder). Caddy's config-level routing cannot count in-flight
	// requests per upstream, so the window is the promised mechanism —
	// size it to your longest normal request.
	DrainSeconds int `yaml:"drain_seconds,omitempty" toml:"drain_seconds"`
	Parallel     int `yaml:"parallel,omitempty" toml:"parallel"`
	Replicas     int `yaml:"replicas,omitempty" toml:"replicas"`
	// Rollout gates multi-server deploys: a canary wave that must succeed
	// before the rest of the fleet deploys, and a bounded failure tolerance
	// for the main wave. Absent (nil) = existing behavior (parallel batches,
	// fail-fast + full-fleet rollback on any failure).
	Rollout *RolloutConfig `yaml:"rollout,omitempty" toml:"rollout"`
	// Autodeploy configures the webhook listener. Currently only `paths`
	// (monorepo change filtering); absent (nil) = every push on the watched
	// branch deploys, the historical behavior.
	Autodeploy *AutodeployConfig `yaml:"autodeploy,omitempty" toml:"autodeploy"`
	// Preview configures `teploy preview deploy`.
	Preview *PreviewConfig `yaml:"preview,omitempty" toml:"preview"`
	// Git is the `git:` block: the repository this app builds from
	// (Teploy home only). With it set, `image:` must be empty — the
	// app builds from source.
	Git *GitSource `yaml:"git,omitempty" toml:"git"`
	// BuildSecrets names age-store keys passed to the build as
	// `docker build --secret id=<KEY>` (values never enter the config,
	// image layers or logs). Requires `git:`.
	BuildSecrets []string `yaml:"build_secrets,omitempty" toml:"build_secrets"`
	// Scan runs a Trivy vulnerability scan on the image server-side before
	// containers start: HIGH+CRITICAL findings are reported, and fixable
	// CRITICALs block the deploy.
	Scan bool `yaml:"scan,omitempty" toml:"scan"`
	// EnvFiles are local dotenv/YAML files merged into the container env at
	// deploy, resolved relative to teploy.yml. Encrypted files are decrypted
	// on the operator's machine: *.age via the age identity, *.sops.*/*.enc.*
	// via `sops -d` — the GitOps pattern (secrets encrypted in the repo,
	// never plaintext on disk). Later files and explicit env: keys win.
	EnvFiles []string `yaml:"env_files,omitempty" toml:"env_files"`
	// KeepVersions caps the number of past app versions retained after a
	// successful deploy (containers + images). Unset means DefaultKeepVersions,
	// and automatic pruning under that default starts only after a notice
	// period; 0 keeps everything; `teploy init` writes 3. Pinned, current and
	// previous versions are never pruned. Container-deploy only; static deploy
	// uses KeepReleases instead.
	KeepVersions *int        `yaml:"keep_versions,omitempty" toml:"keep_versions,omitempty"`
	Hooks        HooksConfig `yaml:"hooks,omitempty" toml:"hooks"`
	// BackupBeforeHooks backs every database accessory up before a deploy whose
	// pre_deploy hook is about to run (migrations rewrite data with no way down).
	// A failed backup aborts the deploy; `--no-backup` overrides. Default off.
	BackupBeforeHooks bool                       `yaml:"backup_before_hooks,omitempty" toml:"backup_before_hooks"`
	Volumes           map[string]string          `yaml:"volumes,omitempty" toml:"volumes"`
	VolumeOwnership   map[string]VolumeOwnership `yaml:"volume_ownership,omitempty" toml:"volume_ownership"`
	Processes         map[string]string          `yaml:"processes,omitempty" toml:"processes"`
	// Env are plain environment variables passed to the app container. Values
	// may reference ${VAR} from the local environment (expanded at deploy
	// time). Secrets set via `teploy secret` override these key-for-key.
	Env        map[string]string `yaml:"env,omitempty" toml:"env"`
	EnvLiteral map[string]string `yaml:"env_literal,omitempty" toml:"env_literal"`
	// Health configures the teploy-level deploy health check (the HTTP poll
	// that gates traffic switch after a deploy, separate from the container
	// HEALTHCHECK). Path defaults to "/health" when unset.
	Health AppHealthConfig `yaml:"health,omitempty" toml:"health"`
	// Healthcheck holds per-process overrides for the container HEALTHCHECK,
	// keyed by process name. Keys must match a key in Processes. Additive to
	// the scalar `processes:` schema — does not replace it.
	Healthcheck map[string]ProcessHealth   `yaml:"healthcheck,omitempty" toml:"healthcheck"`
	Accessories map[string]AccessoryConfig `yaml:"accessories,omitempty" toml:"accessories"`
	Assets      AssetsConfig               `yaml:"assets,omitempty" toml:"assets"`
	// TLS terminates the app's HTTPS with a custom cert instead of ACME.
	// Required behind Cloudflare proxy / Tunnel (origin cert). Nil = ACME.
	TLS           *TLSConfig          `yaml:"tls,omitempty" toml:"tls"`
	Notifications NotificationsConfig `yaml:"notifications,omitempty" toml:"notifications"`
	Network       NetworkConfig       `yaml:"network,omitempty" toml:"network"`

	// Static deploy fields. Only used when Type == "static".
	Source       string            `yaml:"source,omitempty" toml:"source"`               // local path to built files
	Build        []string          `yaml:"build,omitempty" toml:"build"`                 // pre-rsync shell commands (run locally by default)
	BuildRemote  bool              `yaml:"build_remote,omitempty" toml:"build_remote"`   // run Build commands on the target server instead of locally
	SPA          bool              `yaml:"spa,omitempty" toml:"spa"`                     // enable SPA fallback (try_files)
	SPAFallback  string            `yaml:"spa_fallback,omitempty" toml:"spa_fallback"`   // fallback path (default /index.html)
	Cache        map[string]string `yaml:"cache,omitempty" toml:"cache"`                 // path glob → Cache-Control value
	Headers      map[string]string `yaml:"headers,omitempty" toml:"headers"`             // arbitrary response headers
	KeepReleases int               `yaml:"keep_releases,omitempty" toml:"keep_releases"` // retention count (default 5)
	CaddyExtra   string            `yaml:"caddy_extra,omitempty" toml:"caddy_extra"`     // raw Caddy directives appended into the site block
	Firewall     FirewallConfig    `yaml:"firewall,omitempty" toml:"firewall"`           // edge hardening: IP allow/deny, UA block, body-size cap
	Audit        AuditConfig       `yaml:"audit,omitempty" toml:"audit"`                 // emit deploy/rollback events to teploy-observe
	Access       AccessConfig      `yaml:"access,omitempty" toml:"access"`               // inbound access gate: basic auth / forward auth
	Secret       SecretConfig      `yaml:"secret,omitempty" toml:"secret"`               // managed secrets provider (e.g. openbao)

	// SourceRevision is runtime release metadata populated by deploy entry
	// points when a full git revision is provable. It is never parsed from or
	// emitted into the user manifest.
	SourceRevision string `yaml:"-" toml:"-"`

	// ConfigHome is runtime: "teploy" when this config was read from the
	// app's server config repository (then ConfigCommit is the commit it
	// was read at), empty for a folder or ad-hoc config.
	ConfigHome   string `yaml:"-" toml:"-"`
	ConfigCommit string `yaml:"-" toml:"-"`
	// SourceYAML is the folder teploy.yml this deploy loaded, with detected
	// secret values masked, stored beside the release record (runtime only).
	SourceYAML []byte `yaml:"-" toml:"-"`

	// EnvSources maps each resolved env key to where its value came from
	// (set by the CLI's env resolution, never loaded from a file). Release
	// metadata persists only values whose source is plain configuration.
	EnvSources map[string]string `yaml:"-" toml:"-" json:"-"`
}

// SecretConfig configures the managed secrets provider for an app (the same
// `teploy secret` concept, provider-abstracted — mirrors network's provider
// model). Env values of the form `secret:<name>#<key>` are resolved from the
// provider at deploy time. When Provider is empty, only the built-in local
// (age) store is used and this block is inert.
type SecretConfig struct {
	// Provider selects the managed backend: "openbao" (or empty for local-only).
	Provider string `yaml:"provider,omitempty" toml:"provider"`
	// Accessory is the provider's accessory/container name (default "openbao").
	Accessory string `yaml:"accessory,omitempty" toml:"accessory"`
	// Agent enables the provider's Agent sidecar: dynamic secrets are rendered
	// to a shared volume mounted at /vault/secrets in the app, and auto-rotated.
	Agent bool `yaml:"agent,omitempty" toml:"agent"`
}

// AccessConfig is the per-app inbound access gate (the self-hostable half of
// "deployment protection"): put the app behind HTTP basic auth and/or delegate
// authn to an external identity proxy. Caddy ingress + reverse-proxy only.
type AccessConfig struct {
	// BasicAuth maps username -> bcrypt hash (Caddy requires bcrypt hashes).
	BasicAuth map[string]string `yaml:"basic_auth,omitempty" toml:"basic_auth"`
	// ForwardAuth delegates authn to an external proxy (Authelia, oauth2-proxy,
	// an OIDC gateway).
	ForwardAuth *ForwardAuthConfig `yaml:"forward_auth,omitempty" toml:"forward_auth"`
}

// ForwardAuthConfig configures Caddy forward_auth to an external authn proxy.
type ForwardAuthConfig struct {
	URL         string   `yaml:"url" toml:"url"`                             // upstream, e.g. authelia:9091
	URI         string   `yaml:"uri,omitempty" toml:"uri"`                   // verify path, e.g. /api/authz/forward-auth
	CopyHeaders []string `yaml:"copy_headers,omitempty" toml:"copy_headers"` // identity headers to copy upstream
}

// IsZero reports whether no access gate is configured.
func (a AccessConfig) IsZero() bool {
	return len(a.BasicAuth) == 0 && (a.ForwardAuth == nil || a.ForwardAuth.URL == "")
}

var bcryptHash = regexp.MustCompile(`^\$2[aby]\$\d{2}\$[./A-Za-z0-9]{53}$`)

// httpToken matches a single HTTP header-name token (RFC 7230 token).
var httpToken = regexp.MustCompile("^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")

func (a AccessConfig) validate() error {
	for user, hash := range a.BasicAuth {
		if user == "" || strings.ContainsAny(user, " \t\r\n{}\":") {
			return fmt.Errorf("access.basic_auth: username %q is empty or contains characters not allowed in a Caddyfile", user)
		}
		// Complete structural bcrypt validation (T53): the old
		// prefix-only check accepted any "$2a$10$" followed by garbage,
		// which broke the reload at runtime instead of the config load.
		if !bcryptHash.MatchString(hash) {
			return fmt.Errorf("access.basic_auth[%s]: value must be a complete bcrypt hash ($2a$/$2b$/$2y$ + cost + 53-character base64 salt+digest); Caddy does not accept plaintext", user)
		}
	}
	if a.ForwardAuth != nil && a.ForwardAuth.URL != "" {
		if strings.ContainsAny(a.ForwardAuth.URL, " \t\r\n{}\"") || strings.ContainsFunc(a.ForwardAuth.URL, func(r rune) bool { return r < 0x20 }) {
			return fmt.Errorf("access.forward_auth.url %q contains characters not allowed in a Caddyfile", a.ForwardAuth.URL)
		}
		// The verify URI is rendered as the uri sub-directive: when
		// configured it must be a request-path-shaped URI (T53).
		if uri := a.ForwardAuth.URI; uri != "" {
			if !strings.HasPrefix(uri, "/") || strings.HasPrefix(uri, "//") ||
				strings.ContainsAny(uri, " \t\r\n\x00{}#\"\\") {
				return fmt.Errorf("access.forward_auth.uri %q must be a request path like /api/verify", uri)
			}
			if _, err := url.ParseRequestURI(uri); err != nil {
				return fmt.Errorf("access.forward_auth.uri %q is not a valid request URI", uri)
			}
		}
		for _, h := range a.ForwardAuth.CopyHeaders {
			if !httpToken.MatchString(h) {
				return fmt.Errorf("access.forward_auth.copy_headers: %q is not a valid HTTP header name", h)
			}
		}
	}
	return nil
}

// AuditConfig points the CLI at a teploy-observe instance so deploy/rollback/
// scale actions are recorded in the compliance/audit trail. Blank endpoint =
// disabled. The token is an observe editor+ credential.
type AuditConfig struct {
	Endpoint string `yaml:"endpoint,omitempty" toml:"endpoint"`
	Token    string `yaml:"token,omitempty" toml:"token"`
	Site     string `yaml:"site,omitempty" toml:"site"`
}

// FirewallConfig is the per-app Caddy edge hardening (reverse-proxy / load-
// balanced apps only). It is the lightweight, Caddy-native slice: IP allow/deny,
// user-agent blocking, and a request-body size cap — not rate limiting (needs a
// custom Caddy build) or a full WAF (that's Cloudflare's job).
type FirewallConfig struct {
	AllowIPs        []string `yaml:"allow_ips,omitempty" toml:"allow_ips"`                 // if set, ONLY these IPs/CIDRs may connect
	DenyIPs         []string `yaml:"deny_ips,omitempty" toml:"deny_ips"`                   // these IPs/CIDRs are blocked
	BlockUserAgents []string `yaml:"block_user_agents,omitempty" toml:"block_user_agents"` // block requests whose User-Agent contains any of these (case-insensitive)
	MaxBodySize     string   `yaml:"max_body_size,omitempty" toml:"max_body_size"`         // request body cap, e.g. "10MB"
}

// IsZero reports whether no firewall rules are configured.
func (f FirewallConfig) IsZero() bool {
	return len(f.AllowIPs) == 0 && len(f.DenyIPs) == 0 &&
		len(f.BlockUserAgents) == 0 && f.MaxBodySize == ""
}

var validBodySize = regexp.MustCompile(`(?i)^\d+(\.\d+)?\s*(b|kb|mb|gb|tb)?$`)

// validate checks the firewall rules are well-formed and safe to render into a
// Caddyfile. IPs must be a bare address or CIDR; user-agent tokens must not
// contain characters that could break out of the site block.
func (f FirewallConfig) validate() error {
	checkIPs := func(field string, ips []string) error {
		for _, ip := range ips {
			if strings.Contains(ip, "/") {
				if _, _, err := net.ParseCIDR(ip); err != nil {
					return fmt.Errorf("firewall.%s: %q is not a valid CIDR", field, ip)
				}
			} else if net.ParseIP(ip) == nil {
				return fmt.Errorf("firewall.%s: %q is not a valid IP address or CIDR", field, ip)
			}
		}
		return nil
	}
	if err := checkIPs("allow_ips", f.AllowIPs); err != nil {
		return err
	}
	if err := checkIPs("deny_ips", f.DenyIPs); err != nil {
		return err
	}
	for _, ua := range f.BlockUserAgents {
		if ua == "" {
			return fmt.Errorf("firewall.block_user_agents: entries must be non-empty")
		}
		// These would break out of the single-line matcher / site block.
		if strings.ContainsAny(ua, "\r\n{}\"\\") {
			return fmt.Errorf("firewall.block_user_agents: %q contains characters not allowed in a matcher", ua)
		}
	}
	if f.MaxBodySize != "" && !validBodySize.MatchString(strings.TrimSpace(f.MaxBodySize)) {
		return fmt.Errorf("firewall.max_body_size: %q is not a valid size (e.g. 10MB, 1GB, 500KB)", f.MaxBodySize)
	}
	return nil
}

// IsStatic reports whether this app deploys as static files (no container).
func (c *AppConfig) IsStatic() bool {
	return c.Type == TypeStatic
}

// UsesCaddy reports whether Teploy should manage Caddy for this app.
// Default (empty Ingress) is true; only explicit "external" turns it off.
func (c *AppConfig) UsesCaddy() bool {
	return c.Ingress == "" || c.Ingress == IngressCaddy
}

// ValidateName checks that an app name is safe to use as a container name,
// a state-directory path segment, and to interpolate into remote shell
// commands (every such call site quotes the value too — this is defense in
// depth, not the only protection). Exported so callers that build an
// AppConfig directly instead of loading teploy.yml — the ad-hoc `--app`
// deploy path (internal/cli/deploy.go's runAdHocDeploy), and the `--app`
// flag shared by resolveApp (internal/cli/connect.go) — can validate
// before the name reaches the network, since those paths never call
// validate() below.
func ValidateName(name string) error {
	return ValidateIdentifier("app", name)
}

// ValidateIdentifier is the generic form of ValidateName for any other
// value that ends up in the same places an app name does — most notably
// accessory names, which validate() below already constrains to this same
// pattern when they come from teploy.yml's `accessories:` block, but which
// arrive unvalidated as a raw CLI positional arg for `teploy accessory
// stop/start/logs/exec <name>` (internal/cli/accessory.go). label is used
// only to produce an accurate error message (e.g. "accessory name ..." vs
// "'app' ...").
func ValidateIdentifier(label, name string) error {
	if name == "" {
		return fmt.Errorf("'%s' is required", label)
	}
	if !validName.MatchString(name) {
		return fmt.Errorf("'%s' must be lowercase alphanumeric with hyphens (got %q)", label, name)
	}
	if len(name) > 63 {
		return fmt.Errorf("'%s' name too long (max 63 chars, got %d)", label, len(name))
	}
	return nil
}

// isSafeSubPath reports whether p is a relative path that stays inside its
// base — no absolute paths, and no ".." segment that escapes. Used for the
// build 'context'/'dockerfile' fields, which are joined onto a synced
// remote directory and must not reach outside it.
func isSafeSubPath(p string) bool {
	if p == "" || filepath.IsAbs(p) {
		return false
	}
	// filepath.Clean collapses "a/../b" etc.; a leading ".." after cleaning
	// means the path escapes its base.
	clean := filepath.Clean(p)
	if clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) {
		return false
	}
	return true
}

// ValidateDomain checks a (possibly comma-separated multi-host) domain
// value. allowEmpty should be true only for ingress: host, which publishes
// a raw port directly and needs no hostname. Exported for the same reason
// as ValidateName.
// PublishSpec is one parsed docker -p publish entry. HostPort 0 means
// "let docker allocate" (valid only for the explicit empty host-port forms).
type PublishSpec struct {
	Bind          string // host IP ("" = all interfaces); bracketed IPv6 accepted
	HostPort      int    // 0 = ephemeral
	ContainerPort int
	Proto         string // "tcp" (default), "udp", "sctp"
}

// ParsePublishSpec validates one publish entry against the SUPPORTED
// grammar and returns its parsed form (audit T23). The supported grammar is
// deliberately narrow and documented: "container[/proto]",
// "host:container[/proto]", or "[ip]:host:container[/proto]" with single
// numeric ports (no ranges, no ip-less 3-segment form). Anything docker
// accepts beyond this fails the config load rather than partially working
// mid-deploy; widen deliberately, never silently.
func ParsePublishSpec(spec string) (PublishSpec, error) {
	s := strings.TrimSpace(spec)
	invalid := func(reason string) (PublishSpec, error) {
		return PublishSpec{}, fmt.Errorf("'publish' entry %q is invalid (%s); supported: [ip:]host:container[/proto] with single numeric ports, e.g. \"127.0.0.1:3001:3001\"", spec, reason)
	}
	if s == "" {
		return invalid("empty")
	}
	proto := ""
	if i := strings.LastIndex(s, "/"); i >= 0 {
		proto = s[i+1:]
		switch proto {
		case "tcp", "udp", "sctp":
		default:
			return invalid("protocol " + strconv.Quote(proto))
		}
		s = s[:i]
	}
	// Split into 1-3 segments, tolerating ONE bracketed IPv6 first segment.
	var segs []string
	if strings.HasPrefix(s, "[") {
		end := strings.Index(s, "]")
		if end < 0 {
			return invalid("unterminated IPv6 bracket")
		}
		segs = append(segs, s[:end+1])
		rest := s[end+1:]
		if !strings.HasPrefix(rest, ":") {
			return invalid("garbage after the bracketed address")
		}
		segs = append(segs, strings.Split(strings.TrimPrefix(rest, ":"), ":")...)
	} else {
		segs = strings.Split(s, ":")
	}
	if len(segs) < 1 || len(segs) > 3 {
		return invalid("too many colon-separated segments")
	}
	port := func(field string, allowZero bool) (int, error) {
		if field == "" {
			if allowZero {
				return 0, nil
			}
			return 0, fmt.Errorf("empty port")
		}
		n, err := strconv.Atoi(field)
		if err != nil || n < 1 || n > 65535 {
			return 0, fmt.Errorf("port %q must be a number in 1..65535", field)
		}
		return n, nil
	}
	out := PublishSpec{Proto: proto}
	switch len(segs) {
	case 1:
		cp, err := port(segs[0], false)
		if err != nil {
			return invalid(err.Error())
		}
		out.ContainerPort, out.HostPort = cp, 0
	case 2:
		hp, err := port(segs[0], false)
		if err != nil {
			return invalid(err.Error())
		}
		cp, err := port(segs[1], false)
		if err != nil {
			return invalid(err.Error())
		}
		out.HostPort, out.ContainerPort = hp, cp
	default:
		bind := strings.TrimSuffix(strings.TrimPrefix(segs[0], "["), "]")
		if net.ParseIP(bind) == nil {
			return invalid("bind address must be an IP literal")
		}
		hp, err := port(segs[1], true)
		if err != nil {
			return invalid(err.Error())
		}
		cp, err := port(segs[2], false)
		if err != nil {
			return invalid(err.Error())
		}
		out.Bind, out.HostPort, out.ContainerPort = bind, hp, cp
	}
	return out, nil
}

// ValidatePublishEntries parses every publish entry and rejects duplicate
// fixed host bindings — the same host port bound again (on any address,
// because a wildcard bind covers every specific one) is a guaranteed
// "port is already allocated" at container start (audit T23).
func ValidatePublishEntries(entries []string) error {
	type bindSet struct {
		binds    map[string]bool
		wildcard bool
	}
	seen := map[string]*bindSet{}
	for _, e := range entries {
		spec, err := ParsePublishSpec(e)
		if err != nil {
			return err
		}
		if spec.HostPort == 0 {
			continue // ephemeral ports cannot collide with each other by name
		}
		proto := spec.Proto
		if proto == "" {
			proto = "tcp"
		}
		key := fmt.Sprintf("%d/%s", spec.HostPort, proto)
		set, ok := seen[key]
		if !ok {
			set = &bindSet{binds: map[string]bool{}}
			seen[key] = set
		}
		bind := spec.Bind
		if bind == "" || bind == "0.0.0.0" || bind == "::" {
			if set.wildcard || len(set.binds) > 0 {
				return fmt.Errorf("'publish' binds host port %d more than once — a wildcard bind covers every address, so a host port can only be published once", spec.HostPort)
			}
			set.wildcard = true
			continue
		}
		if set.wildcard || set.binds[bind] {
			return fmt.Errorf("'publish' binds host port %d more than once — a host port can only be published once", spec.HostPort)
		}
		set.binds[bind] = true
	}
	return nil
}

func ValidateDomain(domain string, allowEmpty bool) error {
	if domain == "" {
		if allowEmpty {
			return nil
		}
		return fmt.Errorf("'domain' is required")
	}
	// A single comma-separated list is supported so one app can serve
	// multiple hosts (e.g. "example.com, www.example.com"). Each entry is
	// validated independently against the single-host regex.
	for _, host := range strings.Split(domain, ",") {
		host = strings.TrimSpace(host)
		if host == "" {
			return fmt.Errorf("'domain' contains an empty entry (got %q)", domain)
		}
		if !validDomain.MatchString(host) {
			return fmt.Errorf("'domain' contains invalid characters (got %q)", domain)
		}
	}
	return nil
}

// IsHostBindVolume reports whether a volume key declares a HOST BIND: an
// absolute path the operator owns and teploy mounts exactly as given. Named
// volumes (the validName grammar) are teploy-managed under
// /deployments/<app>/volumes/<name>; a bind is how a process receives
// something that already lives at a specific host path — a worker's trusted
// checkout and its deploy credentials, most famously — and teploy must not
// create, move, or back it up as if it were app data.
func IsHostBindVolume(name string) bool {
	return strings.HasPrefix(name, "/")
}

// validVolumeDestination checks the container side of a volume mapping: an
// absolute path, optionally carrying a docker mount-mode suffix (:ro/:rw).
// Relative destinations are refused — a typo'd "data" would silently create
// a path inside whatever cwd docker resolves, which is never what anyone
// wrote.
func validVolumeDestination(dest string) error {
	mount := dest
	if strings.HasSuffix(mount, ":ro") || strings.HasSuffix(mount, ":rw") {
		mount = mount[:strings.LastIndex(mount, ":")]
	}
	if !strings.HasPrefix(mount, "/") || strings.ContainsAny(mount, "\r\n\x00") {
		return fmt.Errorf("container destination must be an absolute path (a :ro/:rw mode suffix is allowed), got %q", dest)
	}
	return nil
}

// ReservedDomainHosts lists the hosts of a domain field that can never get a public
// certificate because RFC 2606 / RFC 6761 reserve them: example.com/.net/.org
// and their subdomains, *.example, .test, .invalid, .localhost and localhost.
func ReservedDomainHosts(domain string) []string {
	var out []string
	for _, h := range strings.Split(domain, ",") {
		if h = strings.TrimSpace(h); h != "" && IsReservedDomain(h) {
			out = append(out, h)
		}
	}
	return out
}

// IsReservedDomain reports whether one host name is reserved (see
// ReservedDomainHosts). Matching is case-insensitive and ignores a trailing
// dot and a leading wildcard label.
func IsReservedDomain(host string) bool {
	h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	h = strings.TrimPrefix(h, "*.")
	for _, name := range []string{"example.com", "example.net", "example.org", "example", "test", "invalid", "localhost"} {
		if h == name || strings.HasSuffix(h, "."+name) {
			return true
		}
	}
	return false
}

// IsLocalhostName reports localhost and *.localhost, which Caddy serves from its
// local CA without any public certificate.
func IsLocalhostName(host string) bool {
	h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	return h == "localhost" || strings.HasSuffix(h, ".localhost")
}

// ValidateRoutableDomain refuses a reserved name on a Caddy-routed app when the
// certificate would have to be a public one: Caddy would retry ACME for a name
// no CA will issue, burning rate limits for as long as the block lives. A local
// CA, plain HTTP or the operator's own certificate never go to ACME, and neither
// does a localhost name.
func ValidateRoutableDomain(domain string, tls *TLSConfig) error {
	if tls != nil && (tls.Internal || tls.HTTPOnly || tls.Cert != "") {
		return nil
	}
	var refused []string
	for _, h := range ReservedDomainHosts(domain) {
		if !IsLocalhostName(h) {
			refused = append(refused, h)
		}
	}
	if len(refused) > 0 {
		return fmt.Errorf("'domain' %s is reserved (RFC 2606/6761) and can never get a public certificate — use a real domain, or set 'tls: {internal: true}', 'tls: {http_only: true}' or your own 'tls: {cert, key}' for a private name", strings.Join(refused, ", "))
	}
	return nil
}

// ValidateDeployDomain is deploy admission's domain rule, for the config after
// every overlay has merged. It is deliberately not part of validate(): a base
// file whose placeholder an overlay replaces is correct, and rollback, logs and
// the rest of the read and recovery commands load the same file mid-incident and
// must never refuse over a domain.
func ValidateDeployDomain(c *AppConfig) error {
	if !c.UsesCaddy() {
		return nil
	}
	if c.Domain == "" {
		return fmt.Errorf("'domain' is required to deploy with Caddy ingress: Compose files carry no domain — run `teploy init` to generate a teploy.yml with one, or add a teploy.yml with `domain:` (or `ingress: host` and `port:` to publish a raw port)")
	}
	return ValidateRoutableDomain(c.Domain, c.TLS)
}

// ReservedDomainLabelWarnings words the same names as a warning for ingress
// modes where teploy serves no route: the domain is only a label there.
func ReservedDomainLabelWarnings(domain, ingress string) []string {
	var warns []string
	for _, h := range ReservedDomainHosts(domain) {
		warns = append(warns, fmt.Sprintf("domain %q is a reserved name and is only a label under 'ingress: %s': nothing routes it, and it will never resolve publicly", h, ingress))
	}
	return warns
}

func (c *AppConfig) validate() error {
	if err := ValidateName(c.App); err != nil {
		return err
	}
	if err := c.Preview.validate(); err != nil {
		return err
	}
	// Host ingress publishes a raw port and needs no domain; every other mode
	// routes by hostname and requires one. A Compose import has none to give:
	// it loads for read and recovery commands, and deploy admission asks for it
	// (ValidateDeployDomain).
	if err := ValidateDomain(c.Domain, c.Ingress == IngressHost || c.composeImport); err != nil {
		return err
	}
	if c.Platform != "" && !validPlatform.MatchString(c.Platform) {
		return fmt.Errorf("'platform' must be os/arch (e.g. linux/amd64, linux/arm64), got %q", c.Platform)
	}
	for _, o := range c.SecurityOpt {
		if err := validateSecurityOpt(o); err != nil {
			return err
		}
	}
	if c.Runtime != "" && !validRuntime.MatchString(c.Runtime) {
		return fmt.Errorf("'runtime' must be a runtime name (e.g. runsc), got %q", c.Runtime)
	}
	// 0 means "default" (80); anything else must be a real port. Direct
	// construction of the deploy Config bypasses config-file parsing, so
	// the shared execution validator can't be the only place this is
	// checked (TCL-18).
	if c.Port < 0 || c.Port > 65535 {
		return fmt.Errorf("'port' must be in 1..65535 (got %d)", c.Port)
	}
	if err := validateResources("", c.Memory, c.CPU); err != nil {
		return err
	}
	// Sorted so a config with two bad accessories always reports the same one.
	for _, name := range slices.Sorted(maps.Keys(c.Accessories)) {
		acc := c.Accessories[name]
		if err := validateResources(fmt.Sprintf("accessory %q: ", name), acc.Memory, acc.CPU); err != nil {
			return err
		}
	}
	// Validate ingress. Empty defaults to "caddy" at consumption time.
	switch c.Ingress {
	case "", IngressCaddy, IngressExternal, IngressHost:
	default:
		return fmt.Errorf("'ingress' must be one of: caddy, external, host (got %q)", c.Ingress)
	}
	// 'bind' is meaningful only for ingress: host.
	if c.Bind != "" {
		if c.Ingress != IngressHost {
			return fmt.Errorf("'bind' only applies to 'ingress: host'")
		}
		if net.ParseIP(c.Bind) == nil {
			return fmt.Errorf("'bind' must be a valid IP address (e.g. 0.0.0.0 or 127.0.0.1), got %q", c.Bind)
		}
	}
	// ingress: host publishes on a fixed host port via recreate.
	if c.Ingress == IngressHost {
		if c.Type == TypeStatic {
			return fmt.Errorf("'ingress: host' is not supported for type:static (static deploys require Caddy)")
		}
		if c.Port <= 0 {
			return fmt.Errorf("'ingress: host' requires 'port' (the fixed host port to publish on)")
		}
		if c.Replicas > 1 {
			return fmt.Errorf("'ingress: host' supports a single replica (a fixed host port can't be load-balanced across containers)")
		}
		if c.TLS != nil {
			return fmt.Errorf("'tls' has no effect with 'ingress: host' — terminate TLS in front of the published port")
		}
	}
	// Extra published ports. Fixed host ports can't be load-balanced, so they
	// collide the moment a second replica starts — reject it up front rather
	// than failing partway through a rollout.
	if len(c.Publish) > 0 {
		if c.Replicas > 1 {
			return fmt.Errorf("'publish' supports a single replica (a fixed host port can't be shared across containers)")
		}
		if err := ValidatePublishEntries(c.Publish); err != nil {
			return err
		}
		// Under host ingress the primary port is the FIXED container port;
		// a publish entry binding the same host port collides with it at
		// container start, mid-deploy. Checked here (not in the shared
		// grammar validator) because only the config layer knows the port
		// semantics.
		if c.Ingress == IngressHost {
			for _, p := range c.Publish {
				if spec, err := ParsePublishSpec(p); err == nil && spec.HostPort != 0 && spec.HostPort == c.Port {
					return fmt.Errorf("'publish' entry %q binds host port %d, which is already the app's fixed ingress: host port — remove the duplicate binding", p, c.Port)
				}
			}
		}
	}
	// Validate deploy type and its required fields. Empty type means container.
	switch c.Type {
	case "", TypeContainer:
		// container path uses Image / BuildLocal / Port / etc. — nothing extra to enforce here
	case TypeStatic:
		if c.Source == "" {
			return fmt.Errorf("'source' is required when type is 'static'")
		}
		if c.Image != "" {
			return fmt.Errorf("'image' cannot be set when type is 'static'")
		}
		// Static deploys ARE Caddy-served by definition (rsync + Caddy
		// file_server). External ingress wouldn't have anything to serve.
		if c.Ingress == IngressExternal {
			return fmt.Errorf("'ingress: external' is not supported for type:static (static deploys require Caddy)")
		}
		if c.BuildLocal {
			return fmt.Errorf("'build_local' is for container builds; use 'build_remote' for static deploys")
		}
		if c.Replicas > 0 {
			return fmt.Errorf("'replicas' is not supported for type:static (no processes to replicate)")
		}
		if c.SPAFallback != "" && !strings.HasPrefix(c.SPAFallback, "/") {
			return fmt.Errorf("'spa_fallback' must start with / (got %q)", c.SPAFallback)
		}
		if c.KeepReleases < 0 {
			return fmt.Errorf("'keep_releases' must be >= 0 (got %d)", c.KeepReleases)
		}
		if c.TLS != nil {
			// Static deploys generate a different Caddy block (file_server);
			// custom-cert support there is a separate change. Reject for now
			// rather than silently ignore.
			return fmt.Errorf("'tls' is not yet supported for type:static")
		}
		if c.KeepVersions != nil && *c.KeepVersions != 0 {
			return fmt.Errorf("'keep_versions' is container-deploy only; static deploys use 'keep_releases'")
		}
	default:
		return fmt.Errorf("'type' must be 'container' or 'static' (got %q)", c.Type)
	}
	if err := c.validateGitSource(); err != nil {
		return err
	}
	if c.TLS != nil {
		if c.TLS.HTTPOnly {
			// Plain HTTP by name: nothing to validate, and it excludes the
			// others by construction below.
			if c.TLS.Internal || c.TLS.Cert != "" || c.TLS.Key != "" {
				return fmt.Errorf("'tls.http_only' cannot be combined with 'cert'/'key' or 'internal' — plain HTTP needs none of them")
			}
		} else if c.TLS.Internal {
			if c.TLS.Cert != "" || c.TLS.Key != "" {
				return fmt.Errorf("'tls.internal' cannot be combined with 'cert'/'key' — pick one")
			}
		} else if c.TLS.Cert == "" || c.TLS.Key == "" {
			return fmt.Errorf("'tls' requires both 'cert' and 'key' paths (or 'internal: true' for a self-signed cert, or 'http_only: true' for plain HTTP behind a proxy that terminates TLS)")
		}
		// TLS only takes effect via the Caddy site block. With ingress:external
		// the user's external ingress (Cloudflare Tunnel, nginx, ALB, …)
		// handles TLS termination, so the cert/key would be uploaded but never
		// wired up — silent no-op that wastes bytes and confuses operators.
		if c.Ingress == IngressExternal {
			return fmt.Errorf("'tls' has no effect with 'ingress: external' — your external ingress should handle TLS termination")
		}
	}
	for _, ch := range c.Notifications.Channels {
		switch ch.Type {
		case "", "webhook", "slack", "ntfy", "email":
		default:
			return fmt.Errorf("'notifications.channels[].type' must be one of: webhook, slack, ntfy, email (got %q) — an unrecognized type silently never fires", ch.Type)
		}
	}
	if c.Health.TimeoutSeconds < 0 {
		return fmt.Errorf("'health.timeout_seconds' must be >= 0 (got %d)", c.Health.TimeoutSeconds)
	}
	if c.Health.IntervalSeconds < 0 {
		return fmt.Errorf("'health.interval_seconds' must be >= 0 (got %d)", c.Health.IntervalSeconds)
	}
	// Empty mode means auto (the documented compat default, applied at
	// deploy time), so the enum accepts it here.
	switch c.Health.Mode {
	case "", HealthModeHTTP, HealthModeTCP, HealthModeAuto:
	default:
		return fmt.Errorf("'health.mode' must be one of: http, tcp, auto (got %q)", c.Health.Mode)
	}
	// A path under tcp mode is a field nothing fetches — reject the lying
	// config at load instead of deploying a gate that ignores it silently.
	if c.Health.Mode == HealthModeTCP && c.Health.Path != "" {
		return fmt.Errorf("'health.path' has no effect with 'health.mode: tcp' (TCP readiness dials the port; nothing is fetched) — remove the path or use mode http/auto")
	}
	if c.IsStatic() && len(c.VolumeOwnership) > 0 {
		return fmt.Errorf("volume_ownership requires a container app")
	}
	if err := ValidateVolumeOwnership(c.Volumes, c.VolumeOwnership); err != nil {
		return err
	}
	for name, dest := range c.Volumes {
		if !validName.MatchString(name) && !IsHostBindVolume(name) {
			return fmt.Errorf("volume name %q must be lowercase alphanumeric with hyphens, or an absolute host path for a bind mount", name)
		}
		if err := validVolumeDestination(dest); err != nil {
			return fmt.Errorf("volume %q: %w", name, err)
		}
	}
	for name, acc := range c.Accessories {
		if err := ValidateVolumeOwnership(acc.Volumes, acc.VolumeOwnership); err != nil {
			return fmt.Errorf("accessory %s: %w", name, err)
		}
		if !validName.MatchString(name) {
			return fmt.Errorf("accessory name %q must be lowercase alphanumeric with hyphens", name)
		}
		if acc.Command != "" && len(acc.CommandArgs) > 0 {
			return fmt.Errorf("accessory %s: set either 'command' or 'command_args', not both", name)
		}
		if acc.Engine != "" && !slices.Contains(AccessoryEngines, acc.Engine) {
			return fmt.Errorf("accessory %s: engine %q is not one of %s", name, acc.Engine, strings.Join(AccessoryEngines, ", "))
		}
		for _, db := range acc.BackupDatabases {
			if !validBackupDatabase.MatchString(db) {
				return fmt.Errorf("accessory %s: backup_databases entry %q must be alphanumeric with _ . - (or \"all\")", name, db)
			}
		}
		// Accessory volume keys become path segments under the accessory's
		// data directory (and reach mkdir/chown sites); the same grammar as
		// top-level volume names applies, and container destinations must
		// be absolute paths — a '..' key or relative destination can escape
		// the accessory directory (TCL-35).
		for vol, dest := range acc.Volumes {
			if !validName.MatchString(vol) {
				return fmt.Errorf("accessory %s volume %q must be lowercase alphanumeric with hyphens", name, vol)
			}
			if !strings.HasPrefix(dest, "/") || strings.ContainsAny(dest, "\r\n\x00") {
				return fmt.Errorf("accessory %s volume %q: container destination must be an absolute path", name, vol)
			}
		}
		for k, v := range acc.Env {
			if strings.HasPrefix(v, "secret:") && strings.TrimSpace(strings.TrimPrefix(v, "secret:")) == "" {
				return fmt.Errorf("accessory %s env %s: empty secret reference (expected secret:KEY)", name, k)
			}
		}
	}
	for name := range c.Processes {
		if !validName.MatchString(name) {
			return fmt.Errorf("process name %q must be lowercase alphanumeric with hyphens", name)
		}
	}
	for name := range c.Healthcheck {
		if !validName.MatchString(name) {
			return fmt.Errorf("healthcheck key %q must be lowercase alphanumeric with hyphens", name)
		}
		if _, ok := c.Processes[name]; !ok {
			return fmt.Errorf("healthcheck refers to unknown process %q (must match a key in processes)", name)
		}
	}
	if c.KeepVersions != nil && *c.KeepVersions < 0 {
		return fmt.Errorf("'keep_versions' must be >= 0 (got %d)", *c.KeepVersions)
	}
	if c.DrainSeconds < 0 || c.DrainSeconds > 600 {
		return fmt.Errorf("'drain_seconds' must be in 0..600 (got %d)", c.DrainSeconds)
	}
	// Build-context fields only apply when teploy builds the image itself.
	if c.Dockerfile != "" || c.Context != "" {
		if c.Image != "" {
			return fmt.Errorf("'dockerfile'/'context' apply only when teploy builds the image; a pre-built 'image' is pulled, not built — remove one")
		}
		if c.Type == TypeStatic {
			return fmt.Errorf("'dockerfile'/'context' are container-build fields with no effect on type:static")
		}
		if c.Context != "" && !isSafeSubPath(c.Context) {
			return fmt.Errorf("'context' must be a relative path inside the project (no absolute paths, no '..' escaping), got %q", c.Context)
		}
		if c.Dockerfile != "" && !isSafeSubPath(c.Dockerfile) {
			return fmt.Errorf("'dockerfile' must be a relative path inside the context (no absolute paths, no '..' escaping), got %q", c.Dockerfile)
		}
	}
	// Firewall renders into the Caddy site block, so it needs Caddy ingress and
	// a routed (non-static) app. Reject misuse loudly rather than silently drop.
	if !c.Firewall.IsZero() {
		if err := c.Firewall.validate(); err != nil {
			return err
		}
		if c.Type == TypeStatic {
			return fmt.Errorf("'firewall' is not supported for type:static (v1 covers reverse-proxied apps)")
		}
		if c.Ingress == IngressExternal || c.Ingress == IngressHost {
			return fmt.Errorf("'firewall' requires Caddy ingress — it has no effect with 'ingress: %s' (apply the rules in your fronting proxy/CDN instead)", c.Ingress)
		}
	}
	// Access gate renders into the Caddy site block — same constraints.
	if !c.Access.IsZero() {
		if err := c.Access.validate(); err != nil {
			return err
		}
		if c.Type == TypeStatic {
			return fmt.Errorf("'access' is not supported for type:static (v1 covers reverse-proxied apps)")
		}
		if c.Ingress == IngressExternal || c.Ingress == IngressHost {
			return fmt.Errorf("'access' requires Caddy ingress — it has no effect with 'ingress: %s' (gate access in your fronting proxy instead)", c.Ingress)
		}
	}
	return nil
}

// unmarshalAppYAML strictly decodes a teploy.yml/teploy.<dest>.yml document.
// KnownFields(true) rejects unrecognized top-level (and nested struct) keys
// instead of silently dropping them. teploy.yml is its own schema, and
// copy-pasted Kamal fields (service, proxy, builder,
// registry, services, ...) are a common source of configs that parse clean
// but produce an empty/wrong AppConfig otherwise. On any decode error —
// unknown field or type mismatch alike — append a pointer at the schema
// divergence so the fix is discoverable without cross-referencing source.
// unmarshalAppTOML strictly decodes a teploy.toml document: unknown keys
// are rejected exactly like YAML KnownFields — the previous Unmarshal call
// silently ignored them, so a typo errored in one format and not the other
// (audit F58).
func unmarshalAppTOML(data []byte, out *AppConfig) error {
	md, err := toml.Decode(string(data), out)
	if err != nil {
		return err
	}
	if undecoded := md.Undecoded(); len(undecoded) > 0 {
		keys := make([]string, 0, len(undecoded))
		for _, k := range undecoded {
			keys = append(keys, k.String())
		}
		return fmt.Errorf("unknown config key(s): %s", strings.Join(keys, ", "))
	}
	return nil
}

func unmarshalAppYAML(data []byte, out *AppConfig) error {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(out); err != nil {
		if errors.Is(err, io.EOF) {
			return nil // empty document — same as yaml.Unmarshal's no-op
		}
		return fmt.Errorf("%w\nnote: teploy.yml is its own schema (not Kamal's deploy.yml) — see https://teploy.com/docs/reference/config. Common mismatches: 'app' not 'service'; 'build' is a list of shell commands, not a {command, output} map; no 'proxy'/'builder'/'services' blocks", err)
	}
	// Exactly one document: a second YAML document in the file used to be
	// silently ignored (audit F58).
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil {
			return errors.New("only one YAML document is supported (found a second '---' document)")
		}
		return err
	}
	return nil
}

// LoadApp reads and parses teploy config (yml, yaml, or toml) from the given directory.
// ErrNoConfig is returned by LoadApp when the directory has no teploy or
// docker-compose config at all (as opposed to a present-but-invalid file).
// Callers match it with errors.Is to offer interactive first-run setup.
var ErrNoConfig = errors.New("no teploy.yml, teploy.toml, or docker-compose file found")

// ErrInvalidConfig is the machine-facing sentinel for every failure to
// load, merge, or validate a teploy.yml/TOML/destination/Compose
// configuration (X02 §2.3's config-invalid error class). Failures wrap it
// WITHOUT altering their message text or unwrap chain:
// errors.Is(err, ErrInvalidConfig) is the classification contract used by
// the CLI's machine error envelope.
var ErrInvalidConfig = errors.New("invalid config")

type invalidConfigError struct{ err error }

func (e *invalidConfigError) Error() string { return e.err.Error() }
func (e *invalidConfigError) Unwrap() error { return e.err }
func (e *invalidConfigError) Is(target error) bool {
	return target == ErrInvalidConfig
}

// invalidConfig marks err as a config failure, preserving its text and
// chain verbatim.
func invalidConfig(err error) error {
	if err == nil {
		return nil
	}
	return &invalidConfigError{err: err}
}

func LoadApp(dir string) (*AppConfig, error) {
	for _, name := range []string{"teploy.yml", "teploy.yaml", "teploy.toml"} {
		path := filepath.Join(dir, name)
		data, err := os.ReadFile(path)
		// Only a genuinely MISSING candidate moves on to the next filename —
		// an unreadable one (permissions, I/O) used to fall through and could
		// silently load a different file than the operator wrote (F58).
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return nil, invalidConfig(fmt.Errorf("reading %s: %w", path, err))
		}

		var cfg AppConfig
		if strings.HasSuffix(name, ".toml") {
			if err := unmarshalAppTOML(data, &cfg); err != nil {
				return nil, invalidConfig(fmt.Errorf("parsing %s: %w", name, err))
			}
		} else {
			if err := unmarshalAppYAML(data, &cfg); err != nil {
				return nil, invalidConfig(fmt.Errorf("parsing %s: %w", name, err))
			}
		}
		if err := cfg.validate(); err != nil {
			return nil, invalidConfig(fmt.Errorf("invalid %s: %w", name, err))
		}
		if cfg.Git != nil {
			return nil, invalidConfig(fmt.Errorf("invalid %s: git: is a Teploy-home key — a folder app builds from its folder; move the app with `teploy config home teploy` to build from a repository", name))
		}
		return &cfg, nil
	}

	// No teploy config — try docker-compose auto-detection.
	composeCfg, err := LoadCompose(dir)
	if err != nil {
		return nil, invalidConfig(err)
	}
	if composeCfg != nil {
		composeCfg.composeImport = true
		if err := composeCfg.validate(); err != nil {
			return nil, fmt.Errorf("invalid Compose config: %w", err)
		}
		return composeCfg, nil
	}

	return nil, fmt.Errorf("%w in %s", ErrNoConfig, dir)
}

// LoadAppBytes parses one teploy.yml document with LoadApp's schema and
// validation (YAML only). Used for configs that live in a server config
// repository rather than a folder.
func LoadAppBytes(data []byte) (*AppConfig, error) {
	var cfg AppConfig
	if err := unmarshalAppYAML(data, &cfg); err != nil {
		return nil, invalidConfig(fmt.Errorf("parsing teploy.yml: %w", err))
	}
	if err := cfg.validate(); err != nil {
		return nil, invalidConfig(fmt.Errorf("invalid teploy.yml: %w", err))
	}
	return &cfg, nil
}

// OverlayOptions configures destination-overlay semantics (audit F57's
// opt-in strict mode).
type OverlayOptions struct {
	// Strict enables presence-aware overlay semantics: a key PRESENT in
	// the overlay file with an empty value (`env:` null, `env: {}`,
	// `publish: []`) explicitly CLEARS the base's map/list instead of
	// being ignored — the one thing the historical non-zero overlay merge
	// could not express. Non-empty values merge exactly as before. The
	// default (false) preserves the historical behavior: absent and empty
	// are indistinguishable, nothing is ever cleared.
	Strict bool
}

// LoadAppWithDestination loads the base config and merges a destination overlay on top.
// For example, -d staging loads teploy.yml then merges teploy.staging.yml over it.
func LoadAppWithDestination(dir, dest string, opts OverlayOptions) (*AppConfig, error) {
	base, err := LoadApp(dir)
	if err != nil {
		return nil, err
	}

	// Try destination overlay files in order: yml, yaml, toml. As in
	// LoadApp, only a confirmed-missing candidate falls through (F58).
	for _, ext := range []string{".yml", ".yaml", ".toml"} {
		name := "teploy." + dest + ext
		path := filepath.Join(dir, name)
		data, err := os.ReadFile(path)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return nil, invalidConfig(fmt.Errorf("reading %s: %w", path, err))
		}

		var overlay AppConfig
		var present map[string]any
		if ext == ".toml" {
			if err := unmarshalAppTOML(data, &overlay); err != nil {
				return nil, invalidConfig(fmt.Errorf("parsing %s: %w", name, err))
			}
			present = tomlTopLevelKeys(data)
		} else {
			if err := unmarshalAppYAML(data, &overlay); err != nil {
				return nil, invalidConfig(fmt.Errorf("parsing %s: %w", name, err))
			}
			present = yamlTopLevelKeys(data)
		}

		if opts.Strict {
			clearExplicitEmpties(base, &overlay, present)
		}
		mergeConfigs(base, &overlay)
		if err := base.validate(); err != nil {
			return nil, invalidConfig(fmt.Errorf("invalid config after merging %s: %w", name, err))
		}
		if base.Git != nil {
			return nil, invalidConfig(fmt.Errorf("invalid config after merging %s: git: is a Teploy-home key — a folder app builds from its folder", name))
		}
		return base, nil
	}

	return nil, invalidConfig(fmt.Errorf("destination %q not found — expected teploy.%s.yml or teploy.%s.toml", dest, dest, dest))
}

// clearExplicitEmpties implements the strict-mode half of presence-aware
// overlay semantics (F57): for every map/list field the overlay file names
// explicitly with an empty value, reset the base's field so the subsequent
// merge starts from nothing — writing `env: {}` in teploy.prod.yml then
// MEANS "no env", instead of "keep base's env". Scalar fields are not
// clearable (an empty scalar already has no effect under the merge, and a
// zero-value int like port: 0 is more likely a mistake than a reset).
func clearExplicitEmpties(base, overlay *AppConfig, present map[string]any) {
	if present == nil {
		return
	}
	if _, ok := present["servers"]; ok && len(overlay.Servers) == 0 {
		base.Servers = nil
	}
	if _, ok := present["env_files"]; ok && len(overlay.EnvFiles) == 0 {
		base.EnvFiles = nil
	}
	if _, ok := present["publish"]; ok && len(overlay.Publish) == 0 {
		base.Publish = nil
	}
	if _, ok := present["volume_ownership"]; ok && len(overlay.VolumeOwnership) == 0 {
		base.VolumeOwnership = nil
	}
	if _, ok := present["volumes"]; ok && len(overlay.Volumes) == 0 {
		base.Volumes = nil
	}
	if _, ok := present["processes"]; ok && len(overlay.Processes) == 0 {
		base.Processes = nil
	}
	if _, ok := present["env"]; ok && len(overlay.Env) == 0 {
		base.Env = nil
	}
	if _, ok := present["healthcheck"]; ok && len(overlay.Healthcheck) == 0 {
		base.Healthcheck = nil
	}
	if _, ok := present["accessories"]; ok && len(overlay.Accessories) == 0 {
		base.Accessories = nil
	}
	if _, ok := present["cache"]; ok && len(overlay.Cache) == 0 {
		base.Cache = nil
	}
	if _, ok := present["headers"]; ok && len(overlay.Headers) == 0 {
		base.Headers = nil
	}
	if _, ok := present["build"]; ok && len(overlay.Build) == 0 {
		base.Build = nil
	}
}

// yamlTopLevelKeys decodes just the top-level mapping keys of a YAML
// document (nil for an empty document or a non-mapping one).
func yamlTopLevelKeys(data []byte) map[string]any {
	var doc map[string]any
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil
	}
	return doc
}

// tomlTopLevelKeys decodes just the top-level table keys of a TOML
// document.
func tomlTopLevelKeys(data []byte) map[string]any {
	var doc map[string]any
	if err := toml.Unmarshal(data, &doc); err != nil {
		return nil
	}
	return doc
}

// mergeConfigs applies non-zero values from overlay onto base (mutates base).
func mergeConfigs(base, overlay *AppConfig) {
	if overlay.App != "" {
		base.App = overlay.App
	}
	if overlay.Domain != "" {
		base.Domain = overlay.Domain
	}
	if overlay.Server != "" {
		base.Server = overlay.Server
	}
	if overlay.User != "" {
		base.User = overlay.User
	}
	if len(overlay.Servers) > 0 {
		base.Servers = overlay.Servers
	}
	if overlay.Image != "" {
		base.Image = overlay.Image
	}
	if overlay.Ingress != "" {
		base.Ingress = overlay.Ingress
	}
	if overlay.Bind != "" {
		base.Bind = overlay.Bind
	}
	if overlay.Port != 0 {
		base.Port = overlay.Port
	}
	if overlay.Platform != "" {
		base.Platform = overlay.Platform
	}
	if overlay.Runtime != "" {
		base.Runtime = overlay.Runtime
	}
	if len(overlay.SecurityOpt) > 0 {
		base.SecurityOpt = append([]string(nil), overlay.SecurityOpt...)
	}
	if overlay.BuildLocal {
		base.BuildLocal = overlay.BuildLocal
	}
	if overlay.Memory != "" {
		base.Memory = overlay.Memory
	}
	if overlay.CPU != "" {
		base.CPU = overlay.CPU
	}
	if overlay.StopTimeout != 0 {
		base.StopTimeout = overlay.StopTimeout
	}
	if overlay.DrainSeconds != 0 {
		base.DrainSeconds = overlay.DrainSeconds
	}
	if overlay.Parallel != 0 {
		base.Parallel = overlay.Parallel
	}
	if overlay.Preview != nil {
		base.Preview = overlay.Preview
	}
	if overlay.Autodeploy != nil {
		base.Autodeploy = overlay.Autodeploy
	}
	if overlay.Rollout != nil {
		base.Rollout = overlay.Rollout
	}
	if len(overlay.EnvFiles) > 0 {
		base.EnvFiles = append(base.EnvFiles, overlay.EnvFiles...)
	}
	if overlay.Scan {
		base.Scan = true
	}
	if overlay.KeepVersions != nil {
		base.KeepVersions = overlay.KeepVersions
	}
	if overlay.Replicas != 0 {
		base.Replicas = overlay.Replicas
	}
	if len(overlay.Publish) > 0 {
		base.Publish = overlay.Publish
	}
	if overlay.BackupBeforeHooks {
		base.BackupBeforeHooks = true
	}
	if overlay.Hooks.PreDeploy != "" {
		base.Hooks.PreDeploy = overlay.Hooks.PreDeploy
	}
	if overlay.Hooks.PostDeploy != "" {
		base.Hooks.PostDeploy = overlay.Hooks.PostDeploy
	}
	// Merge maps: overlay keys override base keys.
	if len(overlay.VolumeOwnership) > 0 {
		if base.VolumeOwnership == nil {
			base.VolumeOwnership = map[string]VolumeOwnership{}
		}
		for k, v := range overlay.VolumeOwnership {
			base.VolumeOwnership[k] = v
		}
	}
	if len(overlay.Volumes) > 0 {
		if base.Volumes == nil {
			base.Volumes = map[string]string{}
		}
		for k, v := range overlay.Volumes {
			base.Volumes[k] = v
		}
	}
	if len(overlay.Processes) > 0 {
		if base.Processes == nil {
			base.Processes = map[string]string{}
		}
		for k, v := range overlay.Processes {
			base.Processes[k] = v
		}
	}
	if len(overlay.Env) > 0 {
		if base.Env == nil {
			base.Env = map[string]string{}
		}
		for k, v := range overlay.Env {
			base.Env[k] = v
		}
	}
	// F57: the whole health object, not just Path, and the security/policy
	// blocks a production-only overlay previously set to silently nothing.
	if overlay.Health.Path != "" || overlay.Health.Mode != "" || overlay.Health.TimeoutSeconds != 0 || overlay.Health.IntervalSeconds != 0 {
		base.Health = overlay.Health
	}
	if !overlay.Access.IsZero() {
		base.Access = overlay.Access
	}
	if !overlay.Firewall.IsZero() {
		base.Firewall = overlay.Firewall
	}
	if overlay.Secret.Provider != "" {
		base.Secret = overlay.Secret
	}
	if overlay.Audit.Endpoint != "" {
		base.Audit = overlay.Audit
	}
	if overlay.Context != "" {
		base.Context = overlay.Context
	}
	if overlay.Dockerfile != "" {
		base.Dockerfile = overlay.Dockerfile
	}
	if len(overlay.Healthcheck) > 0 {
		if base.Healthcheck == nil {
			base.Healthcheck = map[string]ProcessHealth{}
		}
		for k, v := range overlay.Healthcheck {
			base.Healthcheck[k] = v
		}
	}
	if len(overlay.Accessories) > 0 {
		if base.Accessories == nil {
			base.Accessories = map[string]AccessoryConfig{}
		}
		for k, v := range overlay.Accessories {
			base.Accessories[k] = mergeAccessory(base.Accessories[k], v)
		}
	}
	if overlay.Assets.Path != "" {
		base.Assets = overlay.Assets
	}
	if overlay.TLS != nil {
		base.TLS = overlay.TLS
	}
	if overlay.Notifications.Webhook != "" {
		base.Notifications.Webhook = overlay.Notifications.Webhook
	}
	if overlay.Notifications.Secret != "" {
		base.Notifications.Secret = overlay.Notifications.Secret
	}
	if len(overlay.Notifications.Channels) > 0 {
		base.Notifications.Channels = overlay.Notifications.Channels
	}
	if overlay.Network.Provider != "" {
		base.Network = overlay.Network
	}
	// Static-deploy fields.
	if overlay.Type != "" {
		base.Type = overlay.Type
	}
	if overlay.Source != "" {
		base.Source = overlay.Source
	}
	if len(overlay.Build) > 0 {
		base.Build = overlay.Build
	}
	if overlay.BuildRemote {
		base.BuildRemote = overlay.BuildRemote
	}
	if overlay.SPA {
		base.SPA = overlay.SPA
	}
	if overlay.SPAFallback != "" {
		base.SPAFallback = overlay.SPAFallback
	}
	if len(overlay.Cache) > 0 {
		if base.Cache == nil {
			base.Cache = map[string]string{}
		}
		for k, v := range overlay.Cache {
			base.Cache[k] = v
		}
	}
	if len(overlay.Headers) > 0 {
		if base.Headers == nil {
			base.Headers = map[string]string{}
		}
		for k, v := range overlay.Headers {
			base.Headers[k] = v
		}
	}
	if len(overlay.EnvLiteral) > 0 {
		if base.EnvLiteral == nil {
			base.EnvLiteral = map[string]string{}
		}
		for k, v := range overlay.EnvLiteral {
			base.EnvLiteral[k] = v
		}
	}
	if overlay.KeepReleases > 0 {
		base.KeepReleases = overlay.KeepReleases
	}
	if overlay.CaddyExtra != "" {
		base.CaddyExtra = overlay.CaddyExtra
	}
	if len(overlay.Accessories) > 0 {
		if base.Accessories == nil {
			base.Accessories = map[string]AccessoryConfig{}
		}
		for k, v := range overlay.Accessories {
			base.Accessories[k] = mergeAccessory(base.Accessories[k], v)
		}
	}
}

// mergeAccessory deep-merges overlay fields onto base. Image / Port use
// the overlay value when non-zero; Env and Volumes are key-wise merged
// so an overlay can add just POSTGRES_PASSWORD without dropping the
// base's POSTGRES_USER / POSTGRES_DB. Previously the entire
// AccessoryConfig was replaced by the overlay value, which broke any
// partial overlay (e.g. a gitignored teploy.prod.yml that only carried
// the password while teploy.yml carried image / port / volumes).
func mergeAccessory(base, overlay AccessoryConfig) AccessoryConfig {
	out := base
	if overlay.Image != "" {
		out.Image = overlay.Image
	}
	if overlay.Port != 0 {
		out.Port = overlay.Port
	}
	if overlay.Command != "" {
		out.Command = overlay.Command
		out.CommandArgs = nil
	}
	if len(overlay.CommandArgs) > 0 {
		out.CommandArgs = append([]string(nil), overlay.CommandArgs...)
		out.Command = ""
	}
	if len(overlay.Publish) > 0 {
		out.Publish = overlay.Publish
	}
	// Per-destination resource limits are the common case: the same accessory
	// wants a different cap on a 4 GB test box than on a 32 GB production host.
	if overlay.Memory != "" {
		out.Memory = overlay.Memory
	}
	if overlay.CPU != "" {
		out.CPU = overlay.CPU
	}
	if overlay.Engine != "" {
		out.Engine = overlay.Engine
	}
	if len(overlay.BackupDatabases) > 0 {
		out.BackupDatabases = overlay.BackupDatabases
	}
	if len(overlay.Env) > 0 {
		if out.Env == nil {
			out.Env = map[string]string{}
		}
		for k, v := range overlay.Env {
			out.Env[k] = v
		}
	}
	if len(overlay.VolumeOwnership) > 0 {
		if out.VolumeOwnership == nil {
			out.VolumeOwnership = map[string]VolumeOwnership{}
		}
		for k, v := range overlay.VolumeOwnership {
			out.VolumeOwnership[k] = v
		}
	}
	if len(overlay.Volumes) > 0 {
		if out.Volumes == nil {
			out.Volumes = map[string]string{}
		}
		for k, v := range overlay.Volumes {
			out.Volumes[k] = v
		}
	}
	if len(overlay.EnvLiteral) > 0 {
		if out.EnvLiteral == nil {
			out.EnvLiteral = map[string]string{}
		}
		for k, v := range overlay.EnvLiteral {
			out.EnvLiteral[k] = v
		}
	}
	return out
}

// ParseAppBytes parses raw YAML bytes as an AppConfig.
// Used by template deploy to parse fetched template content.
func ParseAppBytes(data []byte) (*AppConfig, error) {
	var cfg AppConfig
	if err := unmarshalAppYAML(data, &cfg); err != nil {
		return nil, fmt.Errorf("parsing config: %w", err)
	}
	if err := cfg.validate(); err != nil {
		return nil, fmt.Errorf("invalid config: %w", err)
	}
	return &cfg, nil
}
