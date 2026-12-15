package openbao

import (
	"context"
	"fmt"
	"strings"
	"time"
)

// SecretRefPrefix marks a teploy.yml env value that should be resolved from the
// managed secrets provider at deploy time, e.g. env: { DB_PASS: "secret:db#password" }
// fetches field `password` from secret/<app>/db. The "#field" is optional and
// defaults to "value" — so a flat secret set via `teploy secret set DB_PASS=…`
// (stored as a single "value" field) is referenced simply as "secret:DB_PASS".
const SecretRefPrefix = "secret:"

// defaultSecretField is the field a flat `secret set KEY=value` stores under.
const defaultSecretField = "value"

// ParseRef splits a "secret:<name>[#<field>]" reference into (name, field). A
// missing "#field" defaults to "value" (the flat-secret field). Returns
// ok=false for non-references or an empty name.
func ParseRef(value string) (name, key string, ok bool) {
	if !strings.HasPrefix(value, SecretRefPrefix) {
		return "", "", false
	}
	rest := strings.TrimPrefix(value, SecretRefPrefix)
	name, key, found := strings.Cut(rest, "#")
	if name == "" {
		return "", "", false
	}
	if !found || key == "" {
		key = defaultSecretField
	}
	return name, key, true
}

// CollectRefs returns the env keys whose values are vault references, mapped to
// their parsed (name, key). Non-references are ignored.
func CollectRefs(env map[string]string) map[string][2]string {
	refs := make(map[string][2]string)
	for envKey, val := range env {
		if name, key, ok := ParseRef(val); ok {
			refs[envKey] = [2]string{name, key}
		}
	}
	return refs
}

// ResolveEnvRefs fetches every vault:<name>#<key> reference in env from OpenBao
// and returns a map of envKey -> secret value. Returns an empty map (and no
// error) when there are no references, so callers can invoke it unconditionally.
// Secrets are fetched via the app's stored access (root token) and grouped by
// secret name so each secret is read once.
func (c *Client) ResolveEnvRefs(ctx context.Context, app, accessory string, env map[string]string) (map[string]string, error) {
	refs := CollectRefs(env)
	if len(refs) == 0 {
		return map[string]string{}, nil
	}
	if accessory == "" {
		accessory = defaultAccessory
	}

	// Group by secret name to read each secret once.
	byName := make(map[string][]string) // name -> envKeys
	for envKey, nk := range refs {
		byName[nk[0]] = append(byName[nk[0]], envKey)
	}

	out := make(map[string]string, len(refs))
	cache := make(map[string]map[string]any)
	for name := range byName {
		data, err := c.Get(ctx, app, accessory, name)
		if err != nil {
			return nil, fmt.Errorf("resolving vault secret %q: %w", name, err)
		}
		cache[name] = data
	}
	for envKey, nk := range refs {
		name, key := nk[0], nk[1]
		v, ok := cache[name][key]
		if !ok {
			return nil, fmt.Errorf("vault secret %q has no key %q (referenced by env %s)", name, key, envKey)
		}
		out[envKey] = fmt.Sprint(v)
	}
	return out, nil
}

// InjectTLS gives the workload a verified OpenBao endpoint and the public CA
// via a read-only bind mount. Legacy HTTP deployments have no TLS settings.
func (c *Client) InjectTLS(ctx context.Context, app, accessory string, volumes map[string]string) (map[string]string, map[string]string, error) {
	address, caPath, err := c.listenerAddress(ctx, app, accessory)
	if err != nil {
		return nil, nil, err
	}
	if caPath == "" {
		return nil, volumes, nil
	}
	if accessory == "" {
		accessory = defaultAccessory
	}
	for _, w := range c.leafExpiryWarnings(ctx, accessoryDir(app, accessory), time.Now()) {
		fmt.Fprintf(c.out, "Warning: %s\n", w)
	}
	const caMountPath = "/vault/" + caFileName
	if volumes == nil {
		volumes = make(map[string]string, 1)
	}
	volumes[caPath] = caMountPath + ":ro"
	return map[string]string{"VAULT_ADDR": address, "VAULT_CACERT": caMountPath}, volumes, nil
}
