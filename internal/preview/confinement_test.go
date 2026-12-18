package preview

// What a preview may reach (preview isolation, 2026-12): the confined
// network, its rules proven in force before anything starts, and no way for
// the previewed branch to widen it.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/useteploy/teploy/internal/ssh"
)

func previewRun(t *testing.T, calls []string) string {
	t.Helper()
	i := indexOf(calls, "docker run --detach")
	if i == -1 {
		t.Fatalf("no container was started: %v", calls)
	}
	return calls[i]
}

func TestDeploy_DefaultIsConfined(t *testing.T) {
	mock := previewMockExecutor("1.2.3.4", previewDeployMocks()...)
	mustDeploy(t, NewManager(mock, &bytes.Buffer{}), deployCfg(loginBranch, "v1"))

	run := previewRun(t, mock.Calls)
	for _, want := range []string{"--network 'teploy-preview' ", "--restart no ", "--dns '1.1.1.1'", "--cap-drop 'NET_RAW'"} {
		if !strings.Contains(run, want) {
			t.Errorf("docker run lacks %q: %s", want, run)
		}
	}
	if strings.Contains(run, "--network teploy ") {
		t.Errorf("a preview joined the shared network: %s", run)
	}
	rules, start := indexOf(mock.Calls, "iptables-restore"), indexOf(mock.Calls, "docker run --detach")
	if rules == -1 || rules > start {
		t.Errorf("the container started before its rules (rules=%d, run=%d)", rules, start)
	}
	var s State
	if err := json.Unmarshal(mock.Files[previewStatePath("myapp", loginBranch)], &s); err != nil || s.Egress != "public" {
		t.Errorf("recorded egress %q (%v), want public", s.Egress, err)
	}
}

func TestDeploy_RefusesWhenRulesCannotBeInstalled(t *testing.T) {
	mocks := append([]ssh.MockCommand{{Match: "if [ \"$(id -u)\" = 0 ]; then sh -c ", Err: errors.New("sudo: a password is required")}}, previewDeployMocks()...)
	mock := previewMockExecutor("1.2.3.4", mocks...)
	err := NewManager(mock, &bytes.Buffer{}).Deploy(context.Background(), deployCfg(loginBranch, "v1"))
	if err == nil || !strings.Contains(err.Error(), "nothing was deployed") || !strings.Contains(err.Error(), "--egress open") {
		t.Fatalf("want a refusal that names the way out, got %v", err)
	}
	for _, effect := range []string{"docker run", "docker rename", "docker exec caddy caddy reload"} {
		if i := indexOf(mock.Calls, effect); i != -1 {
			t.Errorf("a refused deploy still ran %q", mock.Calls[i])
		}
	}
}

// `open` is the old behavior, and is granted for one deploy: the next one is
// confined again unless whoever runs it says so too.
func TestDeploy_OpenIsPerDeploy(t *testing.T) {
	mock := previewMockExecutor("1.2.3.4", previewDeployMocks()...)
	mgr := NewManager(mock, &bytes.Buffer{})
	cfg := deployCfg(loginBranch, "v1")
	cfg.Egress = "open"
	mustDeploy(t, mgr, cfg)
	run := previewRun(t, mock.Calls)
	if !strings.Contains(run, "--network teploy ") || !strings.Contains(run, "--restart unless-stopped ") {
		t.Errorf("open must run exactly as before: %s", run)
	}
	if indexOf(mock.Calls, "iptables") != -1 {
		t.Error("open must not need firewall rules")
	}

	n := len(mock.Calls)
	mustDeploy(t, mgr, deployCfg(loginBranch, "v2"))
	if run := previewRun(t, mock.Calls[n:]); !strings.Contains(run, "--network 'teploy-preview' ") {
		t.Errorf("an update inherited open: %s", run)
	}

	cfg = deployCfg(loginBranch, "v3")
	cfg.Egress = "anything"
	if err := mgr.Deploy(context.Background(), cfg); err == nil {
		t.Error("an unknown egress mode was accepted")
	}
}
