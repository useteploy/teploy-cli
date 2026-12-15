package openbao

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/useteploy/teploy/internal/accessories"
	"github.com/useteploy/teploy/internal/config"
	"github.com/useteploy/teploy/internal/docker"
	"github.com/useteploy/teploy/internal/secret"
	"github.com/useteploy/teploy/internal/ssh"
	"github.com/useteploy/teploy/internal/state"
)

// Age-store keys for the material Teploy manages on behalf of OpenBao.
const (
	secretSealKey    = "VAULT_SEAL_KEY"    // base64 32-byte static-seal key
	secretSealKeyID  = "VAULT_SEAL_KEY_ID" // stable UUID for the seal key
	secretRootToken  = "VAULT_ROOT_TOKEN"  // root token from operator init
	secretRecovery   = "VAULT_RECOVERY_KEYS"
	defaultAccessory = "openbao"
	defaultImage     = "openbao/openbao:latest"
	kvMount          = "secret"
)

// Client drives the OpenBao lifecycle on a server via SSH.
type Client struct {
	exec    ssh.Executor
	docker  *docker.Client
	secrets *secret.Manager
	out     io.Writer
}

// NewClient builds a vault client bound to a server executor.
func NewClient(exec ssh.Executor, out io.Writer) *Client {
	return &Client{
		exec:    exec,
		docker:  docker.NewClient(exec),
		secrets: secret.NewManager(exec),
		out:     out,
	}
}

// SetupOptions configures a `vault setup`.
type SetupOptions struct {
	App       string
	Accessory string // default "openbao"
	Image     string // default openbao/openbao:latest
	// Seal selects the unseal mechanism. A zero-value (empty Type) means the
	// static-env-key default (Teploy generates + manages the key). For awskms/
	// transit, the caller fills the seal params + SealEnv credentials.
	Seal SealSpec
	// SealEnv is extra container env for the seal backend — never written to
	// disk in the config (AWS creds, transit token, …). Passed via the 0600
	// env-file like the static key.
	SealEnv map[string]string
	// Replicas > 1 provisions a Raft HA quorum of that many OpenBao nodes
	// instead of a single file-storage node. Use an odd number (3 or 5).
	Replicas int
}

func (o *SetupOptions) defaults() {
	if o.Accessory == "" {
		o.Accessory = defaultAccessory
	}
	if o.Image == "" {
		o.Image = defaultImage
	}
}

// Status is the parsed `bao status` output.
type Status struct {
	Initialized bool   `json:"initialized"`
	Sealed      bool   `json:"sealed"`
	SealType    string `json:"type"`
	Version     string `json:"version"`
}

// Setup provisions OpenBao and brings it to a ready (initialized + unsealed)
// state, idempotently: it can be re-run safely. Steps: ensure the age-stored
// seal key, write config, run the container, wait for the API, then (only if
// uninitialized) init + persist root/recovery + enable KV + enable audit.
func (c *Client) Setup(ctx context.Context, opts SetupOptions) error {
	opts.defaults()
	if err := config.ValidateName(opts.App); err != nil {
		return err
	}
	if err := config.ValidateIdentifier("accessory", opts.Accessory); err != nil {
		return err
	}
	if _, err := c.exec.Run(ctx, "mkdir -p -- "+ssh.ShellQuote("/deployments/"+opts.App)); err != nil {
		return fmt.Errorf("creating deployment directory: %w", err)
	}
	// Serialize provisioning so two Setup runs cannot mint different CAs or
	// publish files for the same container at the same time.
	lock, err := state.AcquireLockFenced(ctx, c.exec, opts.App)
	if err != nil {
		return err
	}
	defer state.ReleaseLockFenced(c.exec, lock, opts.App)
	lock.StartRenewal(c.exec)

	container := accessories.ContainerName(opts.App, opts.Accessory)
	dir := accessoryDir(opts.App, opts.Accessory)
	mode, err := c.listenerMode(ctx, dir)
	if err != nil {
		return err
	}
	if mode == listenerAbsent {
		filters := " --filter " + ssh.ShellQuote("label=teploy.app="+opts.App) + " --filter " + ssh.ShellQuote("label=teploy.accessory="+opts.Accessory)
		existing, err := c.exec.Run(ctx, "docker container ls --all --quiet"+filters)
		if err != nil {
			return fmt.Errorf("checking for an existing OpenBao container: %w", err)
		}
		if existing != "" {
			return fmt.Errorf("OpenBao containers for %s exist but the primary config is missing; restore the config before running Setup", container)
		}
	}
	var ca *CA
	if mode == listenerHTTP {
		fmt.Fprintln(c.out, TLSMigrationHint)
	} else {
		ca, err = c.ensureCA(ctx, opts, dir, mode)
		if err != nil {
			return err
		}
	}

	// All HA nodes share the same seal and CA.
	seal, sealEnv, err := c.resolveSeal(ctx, opts)
	if err != nil {
		return err
	}

	if opts.Replicas > 1 {
		if err := c.provisionHANodes(ctx, opts, seal, sealEnv, ca); err != nil {
			return err
		}
	} else {
		conf := ServerConfig{
			StoragePath:   "/openbao/data",
			ListenAddr:    "0.0.0.0:8200",
			TLSDisable:    true,
			APIAddr:       "http://0.0.0.0:8200",
			Seal:          seal,
			AuditFilePath: "/openbao/data/audit.log",
		}
		if ca != nil {
			conf.enableTLS("https://" + container + ":8200")
		}
		if err := c.provisionNode(ctx, opts, container, dir+"/config.hcl", conf, sealEnv, ca); err != nil {
			return err
		}
	}

	// 4. Wait for the API to answer.
	st, err := c.waitReady(ctx, container, 30*time.Second)
	if err != nil {
		return err
	}
	fmt.Fprintf(c.out, "OpenBao %s running (seal: %s)\n", st.Version, st.SealType)

	// 5. Initialize once. With auto-unseal, init yields recovery keys + a root
	// token and OpenBao unseals itself immediately.
	if !st.Initialized {
		fmt.Fprintln(c.out, "Initializing OpenBao...")
		root, err := c.initialize(ctx, opts.App, container)
		if err != nil {
			return err
		}
		if err := c.enableKV(ctx, container, root); err != nil {
			return err
		}
		fmt.Fprintln(c.out, "OpenBao initialized; KV enabled. Root token + recovery keys stored in the app secret store.")
		// HA: the followers auto-join the leader via retry_join once it's
		// initialized. Wait for the quorum to form.
		if opts.Replicas > 1 {
			if err := c.waitForPeers(ctx, container, root, opts.Replicas, 60*time.Second); err != nil {
				return err
			}
		}
	} else if st.Sealed {
		return fmt.Errorf("openbao is initialized but sealed — the seal key may have changed; check %s", secretSealKey)
	} else {
		// Initialized fast path. If the root token never made it into the
		// store (e.g. an interrupted first Setup), say so loudly: teploy
		// cannot manage KV mounts without it, and blindly re-initializing
		// is impossible (the vault is already initialized).
		if _, err := c.secrets.Get(ctx, opts.App, secretRootToken); err != nil {
			return fmt.Errorf("openbao is initialized but the stored %s is unavailable — KV mount management is disabled until it is restored (vault recovery procedure; store failure: %w)", secretRootToken, err)
		}
		fmt.Fprintln(c.out, "OpenBao already initialized and unsealed.")
	}
	return nil
}

// Status returns the live seal/init state.
func (c *Client) Status(ctx context.Context, app, accessory string) (*Status, error) {
	if accessory == "" {
		accessory = defaultAccessory
	}
	return c.status(ctx, accessories.ContainerName(app, accessory))
}

// --- internals ---------------------------------------------------------------

// ensureSecret returns the age-stored value for key, generating + storing it
// via gen if — and only if — the key is CONFIRMED ABSENT from the store
// (secret.ErrNotFound). Any other read failure (transport, permission,
// decrypt) propagates: the old behavior regenerated after any error, which
// could silently replace vault seal material or a database password because
// of a transient SSH blip.
func (c *Client) ensureSecret(ctx context.Context, app, key string, gen func() (string, error)) (string, error) {
	v, err := c.secrets.Get(ctx, app, key)
	if err == nil && v != "" {
		return v, nil
	}
	if !errors.Is(err, secret.ErrNotFound) {
		return "", fmt.Errorf("reading %s (refusing to regenerate over a possibly-present value): %w", key, err)
	}
	v, err = gen()
	if err != nil {
		return "", err
	}
	if err := c.secrets.Set(ctx, app, key, v); err != nil {
		return "", fmt.Errorf("storing %s: %w", key, err)
	}
	return v, nil
}

func (c *Client) provisionNode(ctx context.Context, opts SetupOptions, container, confPath string, conf ServerConfig, sealEnv map[string]string, ca *CA) error {
	dir := accessoryDir(opts.App, opts.Accessory)
	var tlsMounts string
	if ca != nil {
		tlsDir := dir + "/tls-" + container
		if err := c.ensureNodeCertificate(ctx, opts.Image, tlsDir, container, *ca); err != nil {
			return fmt.Errorf("preparing TLS for %s: %w", container, err)
		}
		tlsMounts = " --env TEPLOY_OPENBAO_TLS=1 -v " + ssh.ShellQuote(tlsDir) + ":" + listenerTLSDir + ":ro" +
			" -v " + ssh.ShellQuote(dir+"/"+caFileName) + ":" + listenerCAFile + ":ro"
	}
	if err := c.exec.Upload(ctx, strings.NewReader(RenderServerConfig(conf)), confPath, "0644"); err != nil {
		return fmt.Errorf("uploading openbao config: %w", err)
	}
	return c.ensureContainer(ctx, opts, container, confPath, sealEnv, tlsMounts)
}

func (c *Client) ensureContainer(ctx context.Context, opts SetupOptions, container, confPath string, sealEnv map[string]string, tlsMounts string) error {
	if out, err := c.exec.Run(ctx, fmt.Sprintf("docker inspect -f '{{.State.Status}}' %s 2>/dev/null", ssh.ShellQuote(container))); err == nil && strings.TrimSpace(out) == "running" {
		if tlsMounts != "" {
			// Reload even on a retry after a certificate was published but the
			// previous Setup stopped before signaling the server.
			if _, err := c.exec.Run(ctx, "docker kill --signal HUP "+ssh.ShellQuote(container)); err != nil {
				return fmt.Errorf("reloading openbao TLS certificate: %w", err)
			}
		}
		return nil
	}
	if _, err := c.exec.Run(ctx, "docker network inspect teploy >/dev/null 2>&1 || docker network create teploy"); err != nil {
		return fmt.Errorf("ensuring teploy network: %w", err)
	}
	// Remove any stopped remnant so the run doesn't name-collide.
	c.exec.Run(ctx, "docker rm -f "+ssh.ShellQuote(container)+" >/dev/null 2>&1 || true")

	// The seal credentials ride in an env-file (mode 0600) rather than argv so
	// they aren't exposed in the process list during `docker run`, and never in
	// the (world-readable) config.hcl.
	var envBuf strings.Builder
	for k, v := range sealEnv {
		fmt.Fprintf(&envBuf, "%s=%s\n", k, v)
	}
	envFile := accessoryDir(opts.App, opts.Accessory) + "/.seal-env"
	if err := c.exec.Upload(ctx, strings.NewReader(envBuf.String()), envFile, "0600"); err != nil {
		return fmt.Errorf("writing seal env: %w", err)
	}

	// OpenBao runs as uid 100 (openbao); a fresh named volume is root-owned, so
	// pre-chown it via a one-shot root container. This keeps OpenBao non-root
	// (no --user 0) without needing host-side sudo/chown.
	dataVol := container + "-data"
	if _, err := c.exec.Run(ctx, "docker volume create "+ssh.ShellQuote(dataVol)+" >/dev/null"); err != nil {
		return fmt.Errorf("creating data volume: %w", err)
	}
	chown := "docker run --rm --user 0:0 --entrypoint chown -v " + ssh.ShellQuote(dataVol) + ":/openbao/data " + ssh.ShellQuote(opts.Image) + " -R 100:1000 /openbao/data"
	if _, err := c.exec.Run(ctx, chown); err != nil {
		return fmt.Errorf("preparing data volume ownership: %w", err)
	}

	run := strings.Join([]string{
		"docker run --detach",
		"--restart always",
		"--name " + ssh.ShellQuote(container),
		"--network teploy",
		"--network-alias " + ssh.ShellQuote(container),
		"--label teploy.app=" + ssh.ShellQuote(opts.App),
		"--label teploy.role=accessory",
		"--label teploy.accessory=" + ssh.ShellQuote(opts.Accessory),
		"--cap-add IPC_LOCK",
		"--env-file " + ssh.ShellQuote(envFile),
		"-v " + ssh.ShellQuote(confPath) + ":/openbao/config.hcl:ro" + tlsMounts,
		"-v " + ssh.ShellQuote(dataVol) + ":/openbao/data",
		"--log-opt max-size=10m",
		ssh.ShellQuote(opts.Image),
		"server -config=/openbao/config.hcl",
	}, " ")
	if _, err := c.exec.Run(ctx, run); err != nil {
		return fmt.Errorf("starting openbao container: %w", err)
	}
	return nil
}

// bao runs a bao CLI invocation inside the container. The auth token
// rides the session's stdin, never the docker exec argv: the old form
// embedded `BAO_TOKEN=<token>` in the `sh -c` string, which is the
// docker exec process's command line on the HOST — the root token sat
// in the server's process list for every vault operation (C08). The
// inner shell reads one line from stdin into the env, then execs bao.
// On failure the returned string carries the command's stderr (the text
// callers scan for idempotency markers like "already in use"), matching
// the previous error-text contract.
func (c *Client) bao(ctx context.Context, container, token, args string) (string, error) {
	return c.baoInput(ctx, container, token, args, "")
}

// baoInput streams the token on the first line and the command's own stdin
// payload after it, keeping both out of argv.
func (c *Client) baoInput(ctx context.Context, container, token, args, payload string) (string, error) {
	inner := baoClientEnv + `IFS= read -r teploy_tok`
	if token != "" {
		inner += `; export BAO_TOKEN="$teploy_tok"`
	}
	inner += `; exec bao ` + args
	out, err := c.docker.ExecInput(ctx, container, inner, strings.NewReader(token+"\n"+payload))
	if err != nil && out == "" {
		out = err.Error()
	}
	return out, err
}

func (c *Client) status(ctx context.Context, container string) (*Status, error) {
	// `bao status` exits non-zero when sealed/uninitialized but still prints the
	// JSON — append `|| true` so the exec succeeds and we keep stdout. A real
	// failure (container down, API not yet listening) yields no JSON and the
	// parse below fails, which waitReady treats as "not ready yet".
	out, err := c.docker.Exec(ctx, container, baoClientEnv+"bao status -format=json || true")
	if err != nil {
		return nil, err
	}
	out = extractJSON(out)
	var st Status
	if err := json.Unmarshal([]byte(out), &st); err != nil {
		return nil, fmt.Errorf("parsing bao status (%q): %w", truncate(out, 120), err)
	}
	return &st, nil
}

func (c *Client) waitReady(ctx context.Context, container string, timeout time.Duration) (*Status, error) {
	deadline := time.Now().Add(timeout)
	for {
		if st, err := c.status(ctx, container); err == nil {
			return st, nil
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("openbao did not become ready within %s", timeout)
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(time.Second):
		}
	}
}

// initialize runs `bao operator init` and persists ALL bootstrap material.
// Every store write is mandatory: the vault is already initialized by the
// time these run, so a failed persist cannot be recovered by re-running
// init (a retry sees an initialized vault and skips this whole path). The
// old code ignored the recovery-keys save error, which could leave a vault
// running with NO recoverable unseal/recovery material anywhere while Setup
// reported success.
func (c *Client) initialize(ctx context.Context, app, container string) (rootToken string, err error) {
	out, err := c.bao(ctx, container, "", "operator init -format=json")
	if err != nil {
		return "", fmt.Errorf("operator init: %w", err)
	}
	var res struct {
		RootToken       string   `json:"root_token"`
		RecoveryKeysB64 []string `json:"recovery_keys_b64"`
		UnsealKeysB64   []string `json:"unseal_keys_b64"`
	}
	if err := json.Unmarshal([]byte(extractJSON(out)), &res); err != nil {
		return "", fmt.Errorf("parsing init output: %w", err)
	}
	if res.RootToken == "" {
		return "", fmt.Errorf("init did not return a root token")
	}
	// Persist the init output before anything else can fail. This is the
	// only copy of the recovery material that ever exists outside the vault
	// process; treat a persistence failure as fatal, not optional.
	keys := res.RecoveryKeysB64
	if len(keys) == 0 {
		keys = res.UnsealKeysB64
	}
	if err := c.secrets.Set(ctx, app, secretRecovery, strings.Join(keys, ",")); err != nil {
		return "", fmt.Errorf("vault initialized but recovery keys were NOT persisted — do not lose this material; resolve the store failure (%w) and see the vault's documented recovery procedure before restarting anything", err)
	}
	if err := c.secrets.Set(ctx, app, secretRootToken, res.RootToken); err != nil {
		return "", fmt.Errorf("vault initialized but the root token was NOT persisted — recovery keys were stored; resolve the store failure: %w", err)
	}
	return res.RootToken, nil
}

func (c *Client) enableKV(ctx context.Context, container, root string) error {
	// Idempotent: ignore "path is already in use".
	out, err := c.bao(ctx, container, root, "secrets enable -path="+kvMount+" kv-v2")
	if err != nil && !strings.Contains(out, "already in use") {
		return fmt.Errorf("enabling kv: %w (%s)", err, truncate(out, 120))
	}
	return nil
}

// extractJSON returns the JSON object embedded in output that may have leading
// log lines — from the first "{" to the last "}" (bao -format=json is
// pretty-printed across multiple lines).
func extractJSON(s string) string {
	i := strings.Index(s, "{")
	j := strings.LastIndex(s, "}")
	if i < 0 || j < 0 || j < i {
		return strings.TrimSpace(s)
	}
	return s[i : j+1]
}

func truncate(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
}
