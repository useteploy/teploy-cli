package openbao

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"testing"

	"github.com/useteploy/teploy/internal/secret"
	"github.com/useteploy/teploy/internal/ssh"
)

func TestSetupOpenBaoListener(t *testing.T) {
	const app, accessory = "test-app", "vault"
	dir := accessoryDir(app, accessory)
	ctx := context.Background()
	seal := SealSpec{Type: SealTransit, TransitAddress: "https://upstream:8200", TransitKeyName: "unseal"}
	for _, tc := range []struct {
		name     string
		replicas int
		legacy   bool
	}{
		{name: "new single", replicas: 1},
		{name: "new raft", replicas: 3},
		{name: "existing single", replicas: 1, legacy: true},
		{name: "existing raft", replicas: 3, legacy: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			status := `{"initialized":false,"sealed":true,"version":"2.6.0","type":"transit"}`
			if tc.legacy {
				status = `{"initialized":true,"sealed":false,"version":"2.6.0","type":"transit"}`
			}
			mock := ssh.NewMockExecutor("h",
				ssh.MockCommand{Match: "mkdir -p "},
				ssh.MockCommand{Match: "mkdir /deployments/" + app + "/.lock"},
				ssh.MockCommand{Match: "which age"},
				ssh.MockCommand{Match: "if [ -e " + ssh.ShellQuote(secret.ActivePQPath), Output: "age1pq1test"},
				ssh.MockCommand{Match: "umask 077; set -eu"},
				ssh.MockCommand{Match: "if [ ! -e '/deployments/" + app + "/secrets/" + secretRootToken + ".age'", Output: "present"},
				ssh.MockCommand{Match: "age -d", Output: "fixture-root-token"},
				ssh.MockCommand{Match: "chmod 0755 -- "},
				ssh.MockCommand{Match: "ln -s -- "},
				ssh.MockCommand{Match: "docker inspect -f "},
				ssh.MockCommand{Match: "docker container ls --all --quiet "},
				ssh.MockCommand{Match: "docker network inspect "},
				ssh.MockCommand{Match: "docker rm -f "},
				ssh.MockCommand{Match: "docker volume create "},
				ssh.MockCommand{Match: "docker run --rm "},
				ssh.MockCommand{Match: "docker run --detach "},
				ssh.MockCommand{Match: "docker exec 'test-app-vault' ", Output: status},
				ssh.MockCommand{Match: "docker exec -i 'test-app-vault' ", Once: true, Output: `{"root_token":"fixture-root-token","recovery_keys_b64":["fixture-recovery-key"]}`},
				ssh.MockCommand{Match: "docker exec -i 'test-app-vault' ", Once: true, Output: "{}"},
				ssh.MockCommand{Match: "docker exec -i 'test-app-vault' ", Output: `{"data":{"config":{"servers":[{"node_id":"test-app-vault"},{"node_id":"test-app-vault-1"},{"node_id":"test-app-vault-2"}]}}}`},
			)

			var paths, legacyConfigs []string
			for i := 0; i < tc.replicas; i++ {
				node := haNodeName(app, accessory, i)
				conf := ServerConfig{
					StoragePath:   "/openbao/data",
					ListenAddr:    "0.0.0.0:8200",
					TLSDisable:    true,
					APIAddr:       "http://0.0.0.0:8200",
					Seal:          seal,
					AuditFilePath: "/openbao/data/audit.log",
				}
				path := dir + "/config.hcl"
				if tc.replicas > 1 {
					path = fmt.Sprintf("%s/config-%d.hcl", dir, i)
					conf.NodeID = node
					conf.APIAddr = "http://" + node + ":8200"
					conf.ClusterAddr = "http://" + node + ":8201"
					for j := 0; j < tc.replicas; j++ {
						if i != j {
							conf.RetryJoin = append(conf.RetryJoin, "http://"+haNodeName(app, accessory, j)+":8200")
						}
					}
				}
				paths = append(paths, path)
				legacyConfigs = append(legacyConfigs, RenderServerConfig(conf))
				if tc.legacy {
					mock.Files[path] = []byte(legacyConfigs[i])
				}
			}
			var out strings.Builder
			client := NewClient(mock, &out)
			err := client.Setup(ctx, SetupOptions{App: app, Accessory: accessory, Seal: seal, Replicas: tc.replicas})
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(out.String(), TLSMigrationHint) != tc.legacy {
				t.Fatal("expected the migration hint only for existing HTTP deployments")
			}

			caPEM := mock.Files[dir+"/"+caFileName]
			var stored CA
			caRecords := 0
			for _, input := range mock.Inputs {
				if strings.HasPrefix(input, `{"CertPEM":`) {
					caRecords++
					if err := json.Unmarshal([]byte(input), &stored); err != nil {
						t.Fatal("invalid age input for the CA record")
					}
				}
			}
			if tc.legacy {
				if caRecords != 0 || len(caPEM) != 0 {
					t.Fatal("created a CA for an existing HTTP deployment")
				}
				for i, path := range paths {
					if string(mock.Files[path]) != legacyConfigs[i] {
						t.Errorf("legacy configuration changed at %s", path)
					}
				}
				return
			}
			if caRecords != 1 || len(stored.KeyPEM) == 0 || string(caPEM) != string(stored.CertPEM) {
				t.Fatal("expected a single age-stored CA keypair and its public certificate on the host")
			}
			roots := x509.NewCertPool()
			if !roots.AppendCertsFromPEM(caPEM) {
				t.Fatal("failed to load the deployed CA")
			}
			for i, path := range paths {
				node := haNodeName(app, accessory, i)
				cfg := string(mock.Files[path])
				for _, want := range []string{
					`tls_min_version = "tls13"`,
					`tls_cert_file = "/openbao/tls/current/server.crt"`,
					`tls_key_file  = "/openbao/tls/current/server.key"`,
					`api_addr      = "https://` + node + `:8200"`,
				} {
					if !strings.Contains(cfg, want) {
						t.Errorf("%s missing %q", path, want)
					}
				}
				if strings.Contains(cfg, "tls_disable") {
					t.Errorf("%s disables TLS", path)
				}
				if tc.replicas > 1 {
					if !strings.Contains(cfg, `cluster_addr  = "https://`+node+`:8201"`) {
						t.Errorf("%s missing HTTPS cluster_addr", path)
					}
					for j := 0; j < tc.replicas; j++ {
						if j == i {
							continue
						}
						peer := haNodeName(app, accessory, j)
						join := fmt.Sprintf("leader_api_addr = %q\n    leader_ca_cert_file = %q\n    leader_tls_servername = %q", "https://"+peer+":8200", listenerCAFile, peer)
						if !strings.Contains(cfg, join) {
							t.Errorf("%s missing verified retry_join for %s", path, peer)
						}
					}
				}
				prefix := dir + "/tls-" + node + "/cert-"
				for leafPath, leaf := range mock.Files {
					if !strings.HasPrefix(leafPath, prefix) || !strings.HasSuffix(leafPath, "/server.crt") {
						continue
					}
					keyPath := strings.TrimSuffix(leafPath, ".crt") + ".key"
					pair, err := tls.X509KeyPair(leaf, mock.Files[keyPath])
					if err != nil {
						t.Fatalf("invalid leaf keypair for %s: %v", node, err)
					}
					for _, san := range []string{node, "localhost", "127.0.0.1"} {
						if _, err := pair.Leaf.Verify(x509.VerifyOptions{Roots: roots, DNSName: san}); err != nil {
							t.Errorf("verifying %s certificate for %s: %v", node, san, err)
						}
					}
					assertMockCall(t, mock, "UPLOAD:"+keyPath+" (mode 0600)")
					prefix = ""
					break
				}
				if prefix != "" {
					t.Errorf("missing leaf certificate for %s", node)
				}
				assertMockCall(t, mock, " --env TEPLOY_OPENBAO_TLS=1 -v "+ssh.ShellQuote(dir+"/tls-"+node)+":/openbao/tls:ro")
			}
			assertMockCall(t, mock, " 100:1000 /tls/server.crt /tls/server.key")
			assertMockCall(t, mock, "BAO_ADDR=https://127.0.0.1:8200 BAO_CACERT="+listenerCAFile)
			for path, data := range mock.Files {
				if string(data) == string(stored.KeyPEM) {
					t.Errorf("CA private key uploaded to %s", path)
				}
			}
		})
	}
}

func TestBaoClientEnvironment(t *testing.T) {
	for _, tc := range []struct {
		name   string
		marker string
		want   string
	}{
		{"TLS", "1", "https://127.0.0.1:8200 " + listenerCAFile},
		{"legacy HTTP", "", "http://127.0.0.1:8200 "},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cmd := exec.Command("/bin/sh", "-c", baoClientEnv+`exec /bin/sh -c 'printf "%s %s" "$BAO_ADDR" "${BAO_CACERT:-}"'`)
			cmd.Env = []string{"TEPLOY_OPENBAO_TLS=" + tc.marker}
			out, err := cmd.Output()
			if err != nil || string(out) != tc.want {
				t.Errorf("CLI env = %q, %v, want %q", out, err, tc.want)
			}
		})
	}
}

func TestSetupRefusesMissingConfigForExistingContainer(t *testing.T) {
	mock := ssh.NewMockExecutor("h",
		ssh.MockCommand{Match: "mkdir -p "},
		ssh.MockCommand{Match: "mkdir /deployments/myapp/.lock"},
		ssh.MockCommand{Match: "docker container ls --all --quiet ", Output: "existing"},
	)
	var out strings.Builder
	err := NewClient(mock, &out).Setup(context.Background(), SetupOptions{App: "myapp"})
	if err == nil || !strings.Contains(err.Error(), "primary config is missing") {
		t.Fatalf("Setup missing config error = %v", err)
	}
	if len(mock.Inputs) != 0 {
		t.Fatal("Setup attempted to store new credentials for an existing container")
	}
}

func TestListenerModeReadError(t *testing.T) {
	readErr := errors.New("connection reset")
	dir := accessoryDir("test-app", "vault")
	mock := ssh.NewMockExecutor("h",
		ssh.MockCommand{Match: "if [ ! -e " + ssh.ShellQuote(dir+"/config.hcl"), Err: readErr},
	)
	c := NewClient(mock, &strings.Builder{})
	if _, err := c.listenerMode(context.Background(), dir); !errors.Is(err, readErr) {
		t.Fatalf("listenerMode: expected transport error, got %v", err)
	}
}

func TestEnsureCARetainsStoredCA(t *testing.T) {
	opts := SetupOptions{App: "test-app", Accessory: "vault"}
	dir := accessoryDir(opts.App, opts.Accessory)
	ca, err := GenerateCA("test CA")
	if err != nil {
		t.Fatal(err)
	}
	record, err := json.Marshal(ca)
	if err != nil {
		t.Fatal(err)
	}
	mock := ssh.NewMockExecutor("h",
		ssh.MockCommand{Match: "if [ ! -e '/deployments/test-app/secrets/VAULT_TLS_CA.vault.age'", Output: "present"},
		ssh.MockCommand{Match: "age -d", Output: string(record)},
	)
	c := NewClient(mock, &strings.Builder{})
	got, err := c.ensureCA(context.Background(), opts, dir, listenerHTTPS)
	if err != nil {
		t.Fatal(err)
	}
	if string(got.CertPEM) != string(ca.CertPEM) || string(mock.Files[dir+"/"+caFileName]) != string(ca.CertPEM) || len(mock.Inputs) != 0 {
		t.Fatal("expected the original CA, with only its public file restored")
	}
}

func assertMockCall(t *testing.T, mock *ssh.MockExecutor, want string) {
	t.Helper()
	for _, call := range mock.Calls {
		if strings.Contains(call, want) {
			return
		}
	}
	t.Errorf("no remote call contained %q", want)
}
