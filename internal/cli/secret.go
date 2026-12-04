package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/useteploy/teploy/internal/events"
	"io"
	"os"
	"os/signal"
	"sort"
	"strings"

	"github.com/spf13/cobra"
	"github.com/useteploy/teploy/internal/config"
	"github.com/useteploy/teploy/internal/confighome"
	"github.com/useteploy/teploy/internal/gitsource"
	"github.com/useteploy/teploy/internal/openbao"
	"github.com/useteploy/teploy/internal/secret"
	"github.com/useteploy/teploy/internal/ssh"
	"github.com/useteploy/teploy/internal/state"
)

// Secret providers. "local" is the built-in age-encrypted store; "openbao" is
// the managed OpenBao provider (mirrors network's provider model).
const (
	providerLocal   = "local"
	providerOpenbao = "openbao"
)

func newSecretCmd(flags *Flags) *cobra.Command {
	var provider string
	var appName string
	cmd := &cobra.Command{
		Use:   "secret",
		Short: "Manage secrets (local age store or a managed provider like OpenBao)",
		Long: `Manage application secrets. By default secrets are stored in the built-in
age-encrypted store (--provider local). Set --provider openbao (or
secret.provider: openbao in teploy.yml) to use a managed OpenBao secrets
manager — provisioned, auto-unsealed, with dynamic credentials and a
tamper-evident audit trail.

Every subcommand also works without a folder: pass --app X --host S and the
app is resolved from the server (the provider then comes from the app's
Teploy config when it has one).`,
	}
	cmd.PersistentFlags().StringVar(&provider, "provider", "", "secrets provider: local (default) or openbao")
	cmd.PersistentFlags().StringVar(&appName, "app", "", "app name — act on the server instead of teploy.yml (requires --host)")

	cmd.AddCommand(newSecretSetCmd(flags, &provider, &appName))
	cmd.AddCommand(newSecretGetCmd(flags, &provider, &appName))
	cmd.AddCommand(newSecretListCmd(flags, &provider, &appName))
	cmd.AddCommand(newSecretRmCmd(flags, &provider, &appName))
	cmd.AddCommand(newSecretRotateCmd(flags, &appName))
	cmd.AddCommand(&cobra.Command{
		Use:   "rekey-pq",
		Short: "Select hybrid writes on the host and re-encrypt this app's secrets and Git credentials",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			ctx := cmd.Context()
			app, exec, err := openSecretTarget(ctx, flags, "", appName)
			if err != nil {
				return err
			}
			defer exec.Close()
			lock, err := state.AcquireLockFenced(ctx, exec, app.App)
			if err != nil {
				return err
			}
			defer state.ReleaseLockFenced(exec, lock, app.App)
			lock.StartRenewal(exec)
			if err := secret.ActivateHybridWrites(ctx, exec); err != nil {
				return err
			}
			if err := secret.NewManager(exec).Rekey(ctx, app.App); err != nil {
				return err
			}
			return gitsource.Rekey(ctx, exec, app.App)
		},
	})
	// Managed-provider (OpenBao) operations live under `secret` too.
	addOpenbaoSecretCommands(cmd, flags, &provider)
	return cmd
}

// resolveProvider picks the effective provider: the --provider flag wins, then
// teploy.yml secret.provider, else local.
func resolveProvider(providerFlag string, appCfg *config.AppConfig) string {
	if providerFlag != "" {
		return providerFlag
	}
	if appCfg.Secret.Provider != "" {
		return appCfg.Secret.Provider
	}
	return providerLocal
}

// openSecretTarget resolves the app for a secret subcommand and connects.
// Without --app this is the normal folder path (config.LoadApp +
// connectForApp). With --app X --host S no config is reconstructed: the
// returned AppConfig carries only the app name plus, when the app has a
// Teploy config, the secret: block read straight from it — the only
// server fact this command family needs. The caller owns the executor.
func openSecretTarget(ctx context.Context, flags *Flags, providerFlag, appName string) (*config.AppConfig, ssh.Executor, error) {
	if appName == "" {
		appCfg, err := config.LoadApp(".")
		if err != nil {
			return nil, nil, err
		}
		executor, err := connectForApp(ctx, flags, appCfg)
		if err != nil {
			return nil, nil, err
		}
		return appCfg, executor, nil
	}
	if flags.Host == "" {
		return nil, nil, fmt.Errorf("--host is required when using --app")
	}
	if err := config.ValidateName(appName); err != nil {
		return nil, nil, err
	}
	host, user, key, err := config.ResolveServer(flags.Host, flags.Host, flags.User, flags.Key)
	if err != nil {
		return nil, nil, err
	}
	if !flags.JSON {
		fmt.Printf("Connecting to %s@%s...\n", user, host)
	}
	executor, err := ssh.Connect(ctx, ssh.ConnectConfig{Host: host, User: user, KeyPath: key})
	if err != nil {
		return nil, nil, err
	}
	appCfg := &config.AppConfig{App: appName, Server: flags.Host}
	sc, ok, err := serverSecretConfig(ctx, executor, appName)
	if err != nil {
		executor.Close()
		return nil, nil, err
	}
	if ok {
		appCfg.Secret = sc
	}
	if providerFlag == "" && appCfg.Secret.Provider == "" {
		// Fall back to the folder config in the cwd when it is this app's.
		if cfg, err := config.LoadApp("."); err == nil && cfg.App == appName && cfg.Secret.Provider != "" {
			appCfg.Secret = cfg.Secret
		}
	}
	return appCfg, executor, nil
}

// serverSecretConfig reads the secret: block straight from the app's
// Teploy config (the only server fact the secret commands need). ok is
// false when the app has no Teploy config (folder home).
func serverSecretConfig(ctx context.Context, executor ssh.Executor, appName string) (config.SecretConfig, bool, error) {
	exists, head, err := confighome.Head(ctx, executor, appName)
	if err != nil {
		return config.SecretConfig{}, false, fmt.Errorf("checking %s's Teploy config: %w", appName, err)
	}
	if !exists || head == "" {
		return config.SecretConfig{}, false, nil
	}
	raw, _, err := confighome.Read(ctx, executor, appName, head)
	if err != nil {
		return config.SecretConfig{}, false, fmt.Errorf("reading %s's Teploy config: %w", appName, err)
	}
	// Lenient schema parse: this reads the provider fact, it does not
	// write a config, so confighome.Load's store rules do not apply.
	cfg, err := config.LoadAppBytes(raw)
	if err != nil {
		return config.SecretConfig{}, false, fmt.Errorf("%s's Teploy config is unreadable: %w", appName, err)
	}
	return cfg.Secret, true, nil
}

func newSecretSetCmd(flags *Flags, provider, appName *string) *cobra.Command {
	var valueStdin bool
	f := &cobra.Command{
		Use:   "set KEY=value [KEY=value...] | KEY --stdin",
		Short: "Set one or more secrets",
		Long: `Set one or more secrets.

With --stdin, pass the KEY alone as the argument and pipe the value in;
stdin is taken verbatim (no trailing-newline trim), which keeps secret
values out of the process list, where argv is visible to every local
process. Only one KEY can be set per --stdin invocation.`,
		Args: cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			pairs, err := parseEnvSetArgs(cmd.InOrStdin(), args, valueStdin)
			if err != nil {
				return err
			}
			warnSecretTerminators(pairs, os.Stderr)
			return runSecretSet(flags, *provider, *appName, pairs)
		},
	}
	f.Flags().BoolVar(&valueStdin, "stdin", false, "read the value from stdin instead of argv (pass the KEY alone as the argument; stdin is verbatim — use for secret values)")
	return f
}

// warnSecretTerminators notes values that end in a line terminator. They are
// stored exactly as given (secret get stays exact for every consumer), but
// docker's --env-file cannot carry the terminator, so deploys will drop one
// and warn. The shell's $(...) already strips trailing newlines; this only
// fires for a deliberate or pasted terminator (e.g. KEY=$'abc\n').
func warnSecretTerminators(pairs map[string]string, w io.Writer) {
	var keys []string
	for k, v := range pairs {
		if strings.HasSuffix(v, "\n") {
			keys = append(keys, k)
		}
	}
	if len(keys) == 0 {
		return
	}
	sort.Strings(keys)
	fmt.Fprintf(w, "Warning: value(s) for %s end with a newline and are stored verbatim; "+
		"deploys drop one trailing newline when writing the container env file. Re-run without it if it was not intended.\n",
		strings.Join(keys, ", "))
}

func runSecretSet(flags *Flags, providerFlag, appName string, pairs map[string]string) (retErr error) {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	defer cancel()
	appCfg, executor, err := openSecretTarget(ctx, flags, providerFlag, appName)
	if err != nil {
		return err
	}
	defer executor.Close()
	defer func() {
		recordAppEvent(ctx, executor, appCfg.App, events.KindSecretSet, retErr, map[string]any{"keys": sortedKeys(pairs)})
	}()

	if resolveProvider(providerFlag, appCfg) == providerOpenbao {
		client := openbao.NewClient(executor, os.Stdout)
		for k, v := range pairs {
			// Flat KEY=value maps to secret/<app>/<KEY> with a single "value"
			// field — identical UX to the local store.
			if err := client.Put(ctx, appCfg.App, appCfg.Secret.Accessory, k, []string{"value=" + v}); err != nil {
				return err
			}
			fmt.Printf("  Set secret %s (openbao)\n", k)
		}
		return nil
	}

	mgr := secret.NewManager(executor)
	for k, v := range pairs {
		if err := mgr.Set(ctx, appCfg.App, k, v); err != nil {
			return err
		}
		fmt.Printf("  Set secret %s\n", k)
	}
	return nil
}

func newSecretGetCmd(flags *Flags, provider, appName *string) *cobra.Command {
	return &cobra.Command{
		Use:   "get KEY",
		Short: "Decrypt and display a secret",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runSecretGet(flags, *provider, *appName, args[0])
		},
	}
}

func runSecretGet(flags *Flags, providerFlag, appName, key string) error {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	defer cancel()
	appCfg, executor, err := openSecretTarget(ctx, flags, providerFlag, appName)
	if err != nil {
		return err
	}
	defer executor.Close()

	if resolveProvider(providerFlag, appCfg) == providerOpenbao {
		data, err := openbao.NewClient(executor, os.Stdout).Get(ctx, appCfg.App, appCfg.Secret.Accessory, key)
		if err != nil {
			return err
		}
		// Print the sole "value" field flat when that's all there is; otherwise
		// print all fields (multi-field secrets created via `secret put`).
		if v, ok := data["value"]; ok && len(data) == 1 {
			fmt.Println(v)
			return nil
		}
		for k, v := range data {
			fmt.Printf("%s=%v\n", k, v)
		}
		return nil
	}

	val, err := secret.NewManager(executor).Get(ctx, appCfg.App, key)
	if err != nil {
		return err
	}
	fmt.Println(val)
	return nil
}

func newSecretListCmd(flags *Flags, provider, appName *string) *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: "List secret keys (values masked)",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			return runSecretList(flags, *provider, *appName)
		},
	}
}

func runSecretList(flags *Flags, providerFlag, appName string) error {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	defer cancel()
	appCfg, executor, err := openSecretTarget(ctx, flags, providerFlag, appName)
	if err != nil {
		return err
	}
	defer executor.Close()

	var keys []string
	if resolveProvider(providerFlag, appCfg) == providerOpenbao {
		keys, err = openbao.NewClient(executor, os.Stdout).List(ctx, appCfg.App, appCfg.Secret.Accessory)
	} else {
		keys, err = secret.NewManager(executor).List(ctx, appCfg.App)
	}
	if err != nil {
		return err
	}
	if flags.JSON {
		type secretDTO struct {
			Key      string `json:"key"`
			Value    string `json:"value"`
			Provider string `json:"provider"`
		}
		providerName := resolveProvider(providerFlag, appCfg)
		result := make([]secretDTO, 0, len(keys))
		for _, key := range keys {
			result = append(result, secretDTO{Key: key, Value: "***", Provider: providerName})
		}
		return json.NewEncoder(os.Stdout).Encode(result)
	}
	if len(keys) == 0 {
		fmt.Println("No secrets set")
		return nil
	}
	for _, k := range keys {
		fmt.Printf("%s=***\n", k)
	}
	return nil
}

func newSecretRmCmd(flags *Flags, provider, appName *string) *cobra.Command {
	return &cobra.Command{
		Use:   "rm KEY [KEY...]",
		Short: "Delete one or more secrets",
		Long: `Delete secrets from the local age-encrypted store. Until this existed a key
that had to go away — a revoked vendor credential, a retired integration — could
only be overwritten with a dummy value, leaving it still injected into every
container.

A key that is not set is reported as such and is not an error, so re-running the
removal of an already-revoked credential is safe. Containers keep the old value
in their environment until the app is redeployed with teploy deploy.`,
		Args: cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runSecretRm(flags, *provider, *appName, args)
		},
	}
}

func runSecretRm(flags *Flags, providerFlag, appName string, keys []string) (retErr error) {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	defer cancel()
	appCfg, executor, err := openSecretTarget(ctx, flags, providerFlag, appName)
	if err != nil {
		return err
	}
	defer executor.Close()

	// OpenBao deletion is a versioned-KV operation with its own destroy/undelete
	// semantics and needs the accessory's root token; it isn't the local store's
	// unlink. Refuse it outright rather than silently removing nothing.
	if resolveProvider(providerFlag, appCfg) == providerOpenbao {
		return fmt.Errorf("secret rm is not supported for provider openbao — delete the path with the bao CLI against the %s accessory", resolveVaultAccessory(appCfg.Secret.Accessory))
	}

	defer func() {
		recordAppEvent(ctx, executor, appCfg.App, events.KindSecretUnset, retErr, map[string]any{"keys": keys})
	}()
	mgr := secret.NewManager(executor)
	removed := 0
	for _, key := range keys {
		ok, err := mgr.Remove(ctx, appCfg.App, key)
		if err != nil {
			return err
		}
		if ok {
			removed++
			fmt.Printf("  Removed secret %s\n", key)
			continue
		}
		fmt.Printf("  No secret %s set — nothing to remove\n", key)
	}
	if removed > 0 {
		fmt.Println("  (Redeploy the app to drop the value from their environment)")
	}
	return nil
}

func newSecretRotateCmd(flags *Flags, appName *string) *cobra.Command {
	return &cobra.Command{
		Use:   "rotate KEY",
		Short: "Generate a new random value for a local secret",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runSecretRotate(flags, *appName, args[0])
		},
	}
}

func runSecretRotate(flags *Flags, appName, key string) error {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	defer cancel()
	appCfg, executor, err := openSecretTarget(ctx, flags, "", appName)
	if err != nil {
		return err
	}
	defer executor.Close()

	mgr := secret.NewManager(executor)
	newVal, err := mgr.Rotate(ctx, appCfg.App, key)
	recordAppEvent(ctx, executor, appCfg.App, events.KindSecretSet, err, map[string]any{"keys": []string{key}})
	if err != nil {
		return err
	}
	fmt.Printf("  Rotated %s\n", key)
	fmt.Printf("  New value: %s\n", newVal)
	fmt.Println("  (Redeploy the app to apply)")
	return nil
}
