package openbao

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/useteploy/teploy/internal/ssh"
)

func TestParseRef(t *testing.T) {
	cases := []struct {
		in        string
		name, key string
		ok        bool
	}{
		{"secret:db#password", "db", "password", true},
		{"secret:api/keys#stripe", "api/keys", "stripe", true},
		{"secret:DB_PASS", "DB_PASS", "value", true}, // no #field -> defaults to "value" (flat secret)
		{"secret:db#", "db", "value", true},          // empty field -> "value"
		{"plain-value", "", "", false},
		{"secret:", "", "", false},          // no name
		{"secret:#password", "", "", false}, // no name
	}
	for _, c := range cases {
		name, key, ok := ParseRef(c.in)
		if ok != c.ok || name != c.name || key != c.key {
			t.Errorf("ParseRef(%q) = (%q,%q,%v), want (%q,%q,%v)", c.in, name, key, ok, c.name, c.key, c.ok)
		}
	}
}

func TestCollectRefs(t *testing.T) {
	env := map[string]string{
		"DB_PASS": "secret:db#password",
		"API_KEY": "secret:api#stripe",
		"FLAT":    "secret:MY_KEY", // flat ref -> field "value"
		"PLAIN":   "just-a-value",
	}
	refs := CollectRefs(env)
	if len(refs) != 3 {
		t.Fatalf("expected 3 refs, got %d: %v", len(refs), refs)
	}
	if refs["DB_PASS"] != [2]string{"db", "password"} {
		t.Errorf("DB_PASS ref wrong: %v", refs["DB_PASS"])
	}
	if refs["FLAT"] != [2]string{"MY_KEY", "value"} {
		t.Errorf("FLAT ref should default field to value: %v", refs["FLAT"])
	}
	if _, ok := refs["PLAIN"]; ok {
		t.Error("PLAIN should not be a ref")
	}
}

func TestInjectTLS(t *testing.T) {
	const app = "myapp"
	dir := accessoryDir(app, defaultAccessory)
	ca, err := GenerateCA("app test CA")
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	mock := ssh.NewMockExecutor("h")
	client := NewClient(mock, &strings.Builder{})
	mock.Files[dir+"/config.hcl"] = []byte("listener \"tcp\" {\n  tls_disable = true\n}\n")
	env, volumes, err := client.InjectTLS(ctx, app, "", nil)
	if err != nil || len(env) != 0 || len(volumes) != 0 {
		t.Fatal("legacy HTTP deployment should preserve the workload environment and mounts")
	}
	mock.Files[dir+"/config.hcl"] = []byte("listener \"tcp\" {\n  tls_cert_file = \"/openbao/tls/current/server.crt\"\n}\n")
	if _, _, err := client.InjectTLS(ctx, app, "", nil); err == nil {
		t.Fatal("expected an error when a TLS deployment's CA is unavailable")
	}
	mock.Files[dir+"/"+caFileName] = ca.CertPEM
	env, volumes, err = client.InjectTLS(ctx, app, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if env["VAULT_ADDR"] != "https://myapp-openbao:8200" || env["VAULT_CACERT"] != "/vault/openbao-ca.pem" {
		t.Fatalf("incorrect injected OpenBao environment: %v", env)
	}
	if got := volumes[dir+"/"+caFileName]; got != "/vault/openbao-ca.pem:ro" {
		t.Errorf("CA bind mount = %q", got)
	}
}

func TestLeafExpiryWarnings(t *testing.T) {
	dir := accessoryDir("myapp", defaultAccessory)
	ca, err := GenerateCA("expiry test CA")
	if err != nil {
		t.Fatal(err)
	}
	leaf, _, err := ca.IssueServerCert([]string{"myapp-openbao", "localhost"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	mock := ssh.NewMockExecutor("h", ssh.MockCommand{Match: "find ", Output: dir + "/tls-myapp-openbao\n" + dir + "/tls-myapp-openbao-1\n"})
	mock.Files[dir+"/tls-myapp-openbao/current/server.crt"] = leaf
	client := NewClient(mock, &strings.Builder{})
	ctx := context.Background()

	// Fresh leaf: only the node without a certificate is reported.
	warns := client.leafExpiryWarnings(ctx, dir, time.Now())
	if len(warns) != 1 || !strings.Contains(warns[0], "myapp-openbao-1 has no readable TLS certificate") {
		t.Fatalf("fresh leaf warnings = %q", warns)
	}
	// 25 days before expiry: the leaf is reported too.
	warns = client.leafExpiryWarnings(ctx, dir, time.Now().AddDate(1, 0, -25))
	if len(warns) != 2 || !strings.Contains(warns[0]+warns[1], "myapp-openbao TLS certificate expires") {
		t.Fatalf("near-expiry warnings = %q", warns)
	}
}
