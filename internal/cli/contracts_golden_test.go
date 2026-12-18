package cli

// X02 S2 contracts corpus generator (contracts/ skeleton + first goldens).
// Regenerates contracts/fixtures/ from the REAL encoders and fails on any
// diff against the committed corpus - the TestPreviewIDGolden discipline
// generalized to the machine interface. Set TEPLOY_UPDATE_CONTRACTS=1 to
// rewrite the corpus after a deliberate contract change, then commit the
// diff together with the code that caused it and bump MANIFEST.md.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/useteploy/teploy/internal/backup"
	"github.com/useteploy/teploy/internal/cloud"
	"github.com/useteploy/teploy/internal/config"
	"github.com/useteploy/teploy/internal/confighome"
	"github.com/useteploy/teploy/internal/events"
	"github.com/useteploy/teploy/internal/gitsource"
	"github.com/useteploy/teploy/internal/preview"
	"github.com/useteploy/teploy/internal/releasemeta"
	"github.com/useteploy/teploy/internal/sandbox"
	"github.com/useteploy/teploy/internal/ssh"
)

const contractsDir = "../../contracts"

func writeFixture(t *testing.T, path string, v any) {
	t.Helper()
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		t.Fatalf("encode %s: %v", path, err)
	}
	full := filepath.Join(contractsDir, "fixtures", path)
	if os.Getenv("TEPLOY_UPDATE_CONTRACTS") == "1" {
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", full, err)
		}
		if err := os.WriteFile(full, buf.Bytes(), 0o644); err != nil {
			t.Fatalf("write %s: %v", full, err)
		}
		return
	}
	want, err := os.ReadFile(full)
	if err != nil {
		t.Fatalf("fixture %s missing (run with TEPLOY_UPDATE_CONTRACTS=1 to seed): %v", path, err)
	}
	if !bytes.Equal(bytes.TrimRight(want, "\n"), bytes.TrimRight(buf.Bytes(), "\n")) {
		t.Errorf("fixture %s drifted from the committed corpus - regenerate deliberately (TEPLOY_UPDATE_CONTRACTS=1), commit the diff WITH the code change, and bump contracts/MANIFEST.md", path)
	}
}

// TestContractsVersionHandshakeGolden drives the REAL writeVersion encoder.
func TestContractsVersionHandshakeGolden(t *testing.T) {
	var buf bytes.Buffer
	if err := writeVersion(&buf, "v0.0.0-contracts", true); err != nil {
		t.Fatalf("writeVersion: %v", err)
	}
	var v any
	if err := json.Unmarshal(buf.Bytes(), &v); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	writeFixture(t, "version-handshake/valid/mi2.json", v)
}

// TestContractsServerListEnvelopeGolden drives the REAL writeServerList
// encoder (the same path `server list --json` runs) for the valid fixture,
// and the pre-reshape bare-map encoder for the legacy class. MI 2 minted
// by this reshape: the bare map-of-servers root is gone on the wire.
func TestContractsServerListEnvelopeGolden(t *testing.T) {
	servers := map[string]config.Server{
		"prod": {
			ID:    "srv-0123456789abcdef",
			Host:  "192.0.2.10",
			User:  "deploy",
			Role:  "app",
			Tags:  map[string]string{"region": "us-east"},
			VpnIP: "100.64.0.7",
		},
		"staging": {Host: "192.0.2.20"}, // id-less legacy entry inside the envelope
	}
	var buf bytes.Buffer
	if err := writeServerList(&buf, servers, true, time.Date(2026, 9, 23, 12, 0, 0, 0, time.UTC)); err != nil {
		t.Fatalf("writeServerList: %v", err)
	}
	var v any
	if err := json.Unmarshal(buf.Bytes(), &v); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	writeFixture(t, "server-list-envelope/valid/mi2.json", v)

	// Legacy: the bare map-of-servers root a pre-MI-2 CLI emitted — the
	// S1 exclusion, now a first-class legacy class. Same map encoder that
	// era used (json tags unchanged on config.Server).
	writeFixture(t, "server-list-envelope/legacy/bare-map.json", servers)
}

// TestContractsAppListEnvelopeGolden emits an appListDTO with one
// representative app through the same json tags the command marshals.
// Offline stand-in: the DTO values are constructed, the ENCODER is real.
func TestContractsAppListEnvelopeGolden(t *testing.T) {
	ts := time.Date(2026, 9, 23, 12, 0, 0, 0, time.UTC)
	writeFixture(t, "app-list-envelope/valid/mi2.json", appListDTO{
		MachineInterface: MachineInterface,
		Host:             "srv.example.com",
		Errors:           []machineError{},
		Apps: []appStatusDTO{{
			App: "myapp", Domain: "myapp.example.com", Type: "container",
			Ingress: "caddy", CurrentRelease: releaseStatusDTO{Version: "3", Ports: []int{3000}},
			PreviousRelease: releaseStatusDTO{Version: "2", Ports: []int{3000}},
			Containers:      []containerDTO{{ID: "9f31c02", Name: "myapp-web-3", Image: "nginx:1.27", State: "running", Status: "Up 4 minutes", CreatedAt: "2026-09-23T11:55:00Z", Process: "web", Version: "3"}},
			Processes:       []processDTO{},
			Lock:            nil, ObservedAt: ts, Errors: []machineError{},
		}},
		ObservedAt: ts,
	})

	// Legacy: pre-MI envelope (no machine_interface field) - the shape a
	// v0.1.36-or-older CLI emitted. Consumers must treat missing-MI as
	// legacy, not as MI 0.
	var legacy map[string]any
	raw, err := json.Marshal(appListDTO{
		Host: "srv.example.com", Apps: []appStatusDTO{}, ObservedAt: ts, Errors: []machineError{},
	})
	if err != nil {
		t.Fatalf("marshal legacy: %v", err)
	}
	if err := json.Unmarshal(raw, &legacy); err != nil {
		t.Fatalf("unmarshal legacy: %v", err)
	}
	delete(legacy, "machine_interface")
	writeFixture(t, "app-list-envelope/legacy/pre-mi.json", legacy)
}

// TestContractsServerStatusEnvelopeGolden drives the REAL
// collectServerStatus encoder (the same collection path `server status
// --json` runs) through a mock SSH executor — the DTO values are
// synthetic, the encoder and every parse stage (memory, disks, docker
// inventory, Caddy routes) are the real ones. The wire shape was
// verified against a live `server status --json` capture before this
// fixture was pinned (see MANIFEST rev 5). Two valid classes: a full
// healthy observation, and a partial one with the Caddy probe failing —
// the class a real deployment without a caddy container produces. The
// legacy fixture is the pre-MI shape (machine_interface absent), which a
// 42243e2-era CLI emitted.
func TestContractsServerStatusEnvelopeGolden(t *testing.T) {
	observedAt := time.Date(2026, 9, 23, 12, 0, 0, 0, time.UTC)
	container := `{"ID":"9f31c02","Names":"myapp-web-3","Image":"example/myapp:3","State":"running","Status":"Up 4 minutes","CreatedAt":"2026-09-23 11:55:00 +0000 UTC","Labels":"teploy.app=myapp,teploy.process=web,teploy.version=3"}`
	image := `{"ID":"sha256:1a2b3c4d5e6f","Repository":"example/myapp","Tag":"3","Size":"25MB","CreatedAt":"2026-09-23 11:50:00 +0000 UTC"}`
	caddy := `{"servers":{"srv0":{"routes":[{"@id":"myapp","match":[{"host":["myapp.example.com"]}],"handle":[{"handler":"subroute","routes":[{"handle":[{"handler":"reverse_proxy","upstreams":[{"dial":"myapp-web-3:3000"}]}]}]}]}]}}}`
	full := ssh.NewMockExecutor("192.0.2.10",
		ssh.MockCommand{Match: "cat /proc/uptime", Output: "3600.50 1200.00"},
		ssh.MockCommand{Match: "cat /proc/loadavg", Output: "0.10 0.20 0.30 1/100 1"},
		ssh.MockCommand{Match: "cat /proc/meminfo", Output: "MemTotal: 1000 kB\nMemAvailable: 400 kB\n"},
		ssh.MockCommand{Match: "df -B1 -P", Output: "Filesystem 1-blocks Used Available Capacity Mounted on\n/dev/vda1 1000 250 750 25% /\n/dev/vdb1 2000 500 1500 26% /srv\n"},
		ssh.MockCommand{Match: "docker version", Output: "29.0.0"},
		ssh.MockCommand{Match: "docker ps --all", Output: container},
		ssh.MockCommand{Match: "docker image ls", Output: image},
		ssh.MockCommand{Match: "docker exec caddy", Output: caddy},
	)
	got := collectServerStatus(context.Background(), full, "prod", observedAt)
	if len(got.Errors) != 0 {
		t.Fatalf("full observation reported errors: %#v", got.Errors)
	}
	fullStatus := got
	writeFixture(t, "server-status-envelope/valid/full.json", got)

	partial := ssh.NewMockExecutor("192.0.2.20",
		ssh.MockCommand{Match: "cat /proc/uptime", Output: "86400.00 86400.00"},
		ssh.MockCommand{Match: "cat /proc/loadavg", Output: "0.00 0.01 0.05 1/100 1"},
		ssh.MockCommand{Match: "cat /proc/meminfo", Output: "MemTotal: 500 kB\nMemAvailable: 250 kB\n"},
		ssh.MockCommand{Match: "df -B1 -P", Output: "Filesystem 1-blocks Used Available Capacity Mounted on\n/dev/vda1 500 100 400 20% /\n"},
		ssh.MockCommand{Match: "docker version", Output: "29.0.0"},
		ssh.MockCommand{Match: "docker ps --all", Output: ""},
		ssh.MockCommand{Match: "docker image ls", Output: ""},
		ssh.MockCommand{Match: "docker exec caddy", Err: errors.New("Error response from daemon: No such container: caddy")},
	)
	got = collectServerStatus(context.Background(), partial, "staging", observedAt)
	if len(got.Errors) != 1 || got.Errors[0].Scope != "caddy.routes" {
		t.Fatalf("partial observation missing its caddy error: %#v", got.Errors)
	}
	writeFixture(t, "server-status-envelope/valid/partial-caddy-unavailable.json", got)

	// Legacy: the pre-MI envelope (no machine_interface field) a CLI
	// between 42243e2 and dda4911 emitted. Same delete-from-map approach
	// as the app-list legacy class.
	raw, err := json.Marshal(fullStatus)
	if err != nil {
		t.Fatalf("marshal full status: %v", err)
	}
	var legacy map[string]any
	if err := json.Unmarshal(raw, &legacy); err != nil {
		t.Fatalf("unmarshal legacy: %v", err)
	}
	delete(legacy, "machine_interface")
	writeFixture(t, "server-status-envelope/legacy/pre-mi.json", legacy)
}

// TestContractsErrorEnvelopeGolden pins the two wired error classes.
func TestContractsErrorEnvelopeGolden(t *testing.T) {
	writeFixture(t, "error-envelope/valid/config-invalid.json", machineErrorEnvelope{
		MachineInterface: MachineInterface, Code: "config-invalid",
		Message: "invalid teploy configuration", Detail: "teploy.yml: services.0.name: required",
	})
	writeFixture(t, "error-envelope/valid/internal.json", machineErrorEnvelope{
		MachineInterface: MachineInterface, Code: "internal",
		Message: "command failed", Detail: "dial tcp: connection refused",
	})
	// Invalid: a code outside the taxonomy (schema enum must reject).
	writeFixture(t, "error-envelope/invalid/unknown-code.json", machineErrorEnvelope{
		MachineInterface: MachineInterface, Code: "kaboom", Message: "x",
	})
}

// TestContractsReleaseRecordGolden pins the releasemeta Record shape.
func TestContractsReleaseRecordGolden(t *testing.T) {
	ts := time.Date(2026, 9, 23, 12, 0, 0, 0, time.UTC)
	writeFixture(t, "release-record/valid/container.json", releasemeta.Record{
		SchemaVersion: 1, App: "myapp", Hash: "abc1234.deadb17ecafef00d", CreatedAt: ts,
		DeploymentType: "container", IngressMode: "caddy", Domain: "myapp.example.com",
		ImageRef: "nginx:1.27", ImageDigest: "sha256:0000", ManifestSHA256: "sha256:beef",
	})
}

// TestContractsAttemptNameGolden pins the attempt-name grammar class via
// representative strings (the schema pattern is the contract; these are the
// examples a consumer tests against).
func TestContractsAttemptNameGolden(t *testing.T) {
	writeFixture(t, "attempt-name/valid/examples.json", []string{
		"abc1234.deadb17ecafef00d",
		"9f31c02.0123456789abcdef",
		"ABC1234.deadb17ecafef00d",
		"v1.2.3.deadb17ecafef00d",
		"release_1.deadb17ecafef00d",
	})
	writeFixture(t, "attempt-name/invalid/examples.json", []string{
		"deadb17ecafef00d",         // missing the hash half
		"abc1234.DeadB17eCafef00d", // uppercase hex half
		"abc1234.deadb17ecafef00",  // 15 hex chars
		"../escape.attempt0000000", // path characters
	})
}

// TestContractsPlanRecordGolden pins the C05 plan-record shape through
// the REAL record construction: plan id computed by computePlanID,
// marshaled with the PlanRecord's own tags (the same encoder savePlanFile
// uses). Two representative records: a build plan (image
// unresolved-awaiting-build, bound by build inputs) and a prebuilt
// digest-pinned plan (resolved-by-digest) — the known-vs-unresolved
// classification a consumer reads before trusting an apply.
func TestContractsPlanRecordGolden(t *testing.T) {
	buildPlan := &PlanRecord{
		SchemaVersion: PlanRecordSchemaVersion,
		App:           "myapp",
		Server:        "srv.example.com",
		User:          "root",
		ServerName:    "prod",
		TargetVersion: "abc1234",
		VersionKnown:  true,
		ConfigDigest:  "3f2a9c11d8e4b7065a1c9f0e2b8d7a64c5e3f1b9a0d8c7e6f5a4b3c2d1e0f9a8",
		Image: PlanImageIdentity{
			NeedsBuild:         true,
			Resolution:         imageUnresolvedAwaitingBuild,
			ContextPath:        ".",
			ContextFingerprint: "c0ffee11aa22bb33",
			Dockerfile:         "Dockerfile",
			DockerfileSHA256:   "deadbeef11",
			Platform:           "linux/amd64",
		},
		TargetState: PlanTargetState{Deployed: true, Generation: 4, CurrentHash: "old1234", ManifestSHA256: "aa11bb22"},
		Effects: PlanEffects{
			Containers: []planChange{{Action: "create", Name: "myapp-web-abc1234", Detail: "web container"}},
			Routing:    []planEffect{{Action: "change", Name: "domain", From: "old.example.com", To: "new.example.com", Detail: "routes served by this deployment"}},
		},
		Unresolved: []string{"image unresolved — built at deploy time; the plan binds the build inputs (context . fingerprint c0ffee11aa22bb..., Dockerfile Dockerfile sha deadbeef11...)"},
	}
	buildPlan.PlanID = computePlanID(buildPlan)
	writeFixture(t, "plan-record/valid/build.json", buildPlan)

	digest := "sha256:" + strings.Repeat("ab", 32)
	digestPlan := &PlanRecord{
		SchemaVersion: PlanRecordSchemaVersion,
		App:           "myapp",
		Server:        "srv.example.com",
		ServerName:    "prod",
		TargetVersion: "sha256-aaaaaaaaaaaa",
		VersionKnown:  true,
		ConfigDigest:  "7d1e0f9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e2f1a0b9c8d7e6f5a4b3c2d10",
		Image: PlanImageIdentity{
			Ref:        "registry.example.com/myapp@" + digest,
			Resolution: imageResolvedByDigest,
			Digest:     digest,
		},
		TargetState: PlanTargetState{Deployed: false},
		Effects:     PlanEffects{Containers: []planChange{{Action: "create", Name: "myapp-web-sha256-aaaaaaaaaaaa", Detail: "web container"}}},
	}
	digestPlan.PlanID = computePlanID(digestPlan)
	writeFixture(t, "plan-record/valid/prebuilt-digest.json", digestPlan)

	// Invalid: a record whose plan id does not recompute from its
	// identity — loadPlanFile refuses it (the schema's pattern cannot
	// see inside the hash, so this fixture pins the REFUSAL, not just
	// the shape).
	tampered := *digestPlan
	tampered.ConfigDigest = "0000000000000000000000000000000000000000000000000000000000000000"
	writeFixture(t, "plan-record/invalid/tampered-id.json", tampered)
}

// TestContractsPreviewStateListRowGolden drives the REAL `preview list
// --json` row encoder (previewListRows over preview.State) for a default
// and a tailnet-mode canonical preview (corpus rev 6). The row is wrapped
// with the artifact's era classification keys (era, app) — the wire row
// itself carries neither. The hand-authored identity fixtures (canonical,
// legacy, ambiguous) are unchanged.
func TestContractsPreviewStateListRowGolden(t *testing.T) {
	created := time.Date(2026, 9, 24, 12, 0, 0, 0, time.UTC)
	base := preview.State{
		ID:        preview.PreviewID("myapp", "feature/login"),
		Branch:    "feature/login",
		Repo:      "github.com/example/myapp",
		Route:     "myapp-preview-p-08e81639",
		Port:      49200,
		Container: "myapp-preview-p-08e81639-abc1234",
		Image:     "myapp-build-abc1234",
		CreatedAt: created,
		ExpiresAt: created.Add(72 * time.Hour),
		Egress:    "public",
	}
	def := base
	def.Domain = "preview-feature-login-08e81639.myapp.com"
	tailnet := base
	tailnet.Domain = "preview-feature-login-08e81639.100-64-1-2.sslip.io"
	tailnet.BaseDomain = "100-64-1-2.sslip.io"
	tailnet.HTTPOnly = true
	tailnet.AllowIPs = []string{"100.64.0.0/10"}

	for name, s := range map[string]preview.State{
		"preview-state/valid/canonical-list-row.json":         def,
		"preview-state/valid/canonical-list-row-tailnet.json": tailnet,
	} {
		data, err := json.Marshal(previewListRows([]preview.State{s})[0])
		if err != nil {
			t.Fatalf("marshal %s: %v", name, err)
		}
		var row map[string]any
		if err := json.Unmarshal(data, &row); err != nil {
			t.Fatalf("unmarshal %s: %v", name, err)
		}
		row["era"] = "canonical"
		row["app"] = "myapp"
		writeFixture(t, name, row)
	}
}

func TestRuntimeIdentifierSchemaParity(t *testing.T) {
	for _, hash := range []string{"v1", "v1.2.3", "1750000000", "abcdef12", "release_1", "ABC1234", strings.Repeat("a", 128)} {
		attempt, err := releasemeta.NewAttempt("demo", hash)
		if err != nil {
			t.Fatal(err)
		}
		for _, tt := range []struct {
			schema, value string
			nested        bool
		}{{"attempt-name", attempt.Name(), false}, {"release-record", hash, true}} {
			data, err := os.ReadFile(filepath.Join(contractsDir, "schema", tt.schema+".schema.json"))
			if err != nil {
				t.Fatal(err)
			}
			var schema map[string]any
			if err := json.Unmarshal(data, &schema); err != nil {
				t.Fatal(err)
			}
			pattern, _ := schema["pattern"].(string)
			if tt.nested {
				pattern = schema["properties"].(map[string]any)["hash"].(map[string]any)["pattern"].(string)
			}
			matched, err := regexp.MatchString(pattern, tt.value)
			if err != nil || !matched {
				t.Fatalf("%s rejects runtime %s: %v", tt.schema, tt.value, err)
			}
		}
	}
}

// TestContractsEventsEnvelopeGolden drives the REAL `teploy events --json`
// encoder with one started/terminal deploy pair and a key-names-only env
// event (rev 10).
func TestContractsEventsEnvelopeGolden(t *testing.T) {
	ts := time.Date(2026, 10, 19, 12, 0, 0, 0, time.UTC)
	actor := events.Actor{Client: "dash", Label: "alice", CLIVersion: "v0.0.0-contracts", Op: "op_0123456789abcdef"}
	evs := []events.Event{
		{V: 1, ID: "ev_000000000000000000000001", Seq: 1, TS: ts, App: "blog", Kind: events.KindDeploy, Outcome: events.Started, Release: "abc1234", Actor: actor, Detail: map[string]any{"image": "example/blog:abc1234"}},
		{V: 1, ID: "ev_000000000000000000000002", Seq: 2, TS: ts.Add(40 * time.Second), App: "blog", Kind: events.KindDeploy, Outcome: events.Succeeded, Release: "abc1234", Actor: actor, Detail: map[string]any{"image": "example/blog:abc1234", "duration_ms": 40000}},
		{V: 1, ID: "ev_000000000000000000000003", Seq: 3, TS: ts.Add(time.Minute), App: "blog", Kind: events.KindEnvSet, Outcome: events.Succeeded, Actor: events.Actor{Client: "cli", Label: "tyler@laptop", CLIVersion: "v0.0.0-contracts"}, Detail: map[string]any{"keys": []string{"LOG_LEVEL"}}},
	}
	var buf bytes.Buffer
	if err := writeEventsJSON(&buf, "192.0.2.10", "blog", evs); err != nil {
		t.Fatal(err)
	}
	var v any
	if err := json.Unmarshal(buf.Bytes(), &v); err != nil {
		t.Fatal(err)
	}
	writeFixture(t, "events-envelope/valid/deploy-and-env.json", v)
}

// TestContractsConfigHomeGolden pins the config-home envelopes (rev 11):
// `config get --json` for a Teploy-home app whose config moved since the
// deploy, `config home --json` for a folder app, `config history --json`,
// an app list with an undeployed Teploy-home app, and a release record
// deployed from Teploy config.
func TestContractsConfigHomeGolden(t *testing.T) {
	ts := time.Date(2026, 10, 19, 12, 0, 0, 0, time.UTC)
	head := "8f2c1d0e9b7a6f5e4d3c2b1a0f9e8d7c6b5a4f3e"
	applied := "1a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d"
	writeFixture(t, "config-envelope/valid/teploy-home.json", configDTO{
		MachineInterface: MachineInterface, Host: "192.0.2.10", App: "blog", Home: "teploy",
		Commit: head, AppliedCommit: applied,
		Content: "app: blog\ndomain: blog.example.com\nimage: example/blog:1.4.0\nenv:\n  LOG_LEVEL: info\n  DB_PASSWORD: secret:DB_PASSWORD\n",
	})
	writeFixture(t, "config-envelope/valid/folder-home.json", configDTO{
		MachineInterface: MachineInterface, Host: "192.0.2.10", App: "legacy", Home: "folder",
	})
	writeFixture(t, "config-history-envelope/valid/two-commits.json", configHistoryDTO{
		MachineInterface: MachineInterface, Host: "192.0.2.10", App: "blog", AppliedCommit: applied,
		Commits: []confighome.Commit{
			{OID: head, Author: "dash:alice", Email: "dash@teploy", Date: ts, Message: "config set image"},
			{OID: applied, Author: "cli:tyler@laptop", Email: "cli@teploy", Date: ts.Add(-time.Hour), Message: "config home teploy (from teploy.yml)"},
		},
	})
	writeFixture(t, "app-list-envelope/valid/mi2-undeployed.json", appListDTO{
		MachineInterface: MachineInterface, Host: "srv.example.com", Apps: []appStatusDTO{}, ObservedAt: ts, Errors: []machineError{},
		Undeployed: []undeployedAppDTO{{App: "blog", Domain: "blog.example.com", Generation: 1, UpdatedAt: ts}},
	})
	writeFixture(t, "release-record/valid/container-teploy-home.json", releasemeta.Record{
		SchemaVersion: 1, App: "blog", Hash: "1.4.0", CreatedAt: ts,
		DeploymentType: "container", IngressMode: "caddy", Domain: "blog.example.com",
		ImageRef: "example/blog:1.4.0", ImageDigest: "sha256:0000", ManifestSHA256: "sha256:beef",
		ConfigCommit: head, Actor: "dash:alice",
	})
	writeFixture(t, "release-record/valid/container-folder-source.json", releasemeta.Record{
		SchemaVersion: 1, App: "legacy", Hash: "abc1234", CreatedAt: ts,
		DeploymentType: "container", IngressMode: "caddy", Domain: "legacy.example.com",
		ImageRef: "example/legacy:abc1234", ImageDigest: "sha256:0000", ManifestSHA256: "sha256:beef",
		SourceSHA256: "3f0a4c6e9d1b2a5f7e8c0d4b6a9f1e3c5b7d9a0e2f4c6b8d0a1c3e5f7b9d1a3c", Actor: "cli:tyler@laptop",
	})
}

// TestContractsConfigMergeGolden pins `config merge --json` (rev 13).
func TestContractsConfigMergeGolden(t *testing.T) {
	writeFixture(t, "config-merge-envelope/valid/one-conflict.json", configMergeDTO{
		MachineInterface: MachineInterface, Host: "192.0.2.10", App: "blog",
		Base:    "1a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d",
		Current: "8f2c1d0e9b7a6f5e4d3c2b1a0f9e8d7c6b5a4f3e",
		Merged:  "app: blog\ndomain: blog.example.com\nenv:\n  LOG_LEVEL: debug\nimage: example/blog:1.5.0\n",
		Conflicts: []configConflict{
			{Key: "env.LOG_LEVEL", Mine: "debug", Current: "warn"},
		},
	})
}

// TestContractsBackupTargetGolden pins `server backup-target show --json`
// (rev 14, backup-target-v1). Never secret material: only whether
// credentials are stored.
func TestContractsBackupTargetGolden(t *testing.T) {
	writeFixture(t, "backup-target-envelope/valid/configured.json", backupTargetDTO{
		MachineInterface: MachineInterface, Host: "192.0.2.10",
		Configured:     true,
		Bucket:         "teploy-backups",
		Region:         "us-east-1",
		Endpoint:       "http://127.0.0.1:9100",
		Prefix:         "prod",
		HasCredentials: true,
		Path:           "/etc/teploy/backup-target.json",
	})
	writeFixture(t, "backup-target-envelope/valid/unconfigured.json", backupTargetDTO{
		MachineInterface: MachineInterface, Host: "192.0.2.10",
	})
}

// TestContractsBackupJSONGolden pins the backup-json-v1 envelopes (rev
// 14): `backup list --json` (parsed rows across volumes, accessories and
// teploy data, plus schedules discovered from teploy cron markers),
// `backup create --json` and `backup restore --json` (the quiesced
// restore receipt).
func TestContractsBackupJSONGolden(t *testing.T) {
	createdAt := "2026-10-20T03:17:04Z"
	writeFixture(t, "backup-list-envelope/valid/app.json", backupListDTO{
		MachineInterface: MachineInterface, Host: "192.0.2.10", App: "blog",
		Target: &backupTargetSummary{Bucket: "teploy-backups", Region: "us-east-1", HasCredentials: true},
		Backups: []backup.ListedBackup{
			{ID: "20261020-031704-1f2e3d4c5b6a7988", Kind: "volumes", SizeBytes: 1048576, CreatedAt: createdAt, Key: "s3://teploy-backups/blog/volumes/20261020-031704-1f2e3d4c5b6a7988.tar.gz", Restorable: true},
			{ID: "20261020-031704-1f2e3d4c5b6a7988", Kind: "teploy", SizeBytes: 4096, CreatedAt: createdAt, Key: "s3://teploy-backups/blog/teploy/20261020-031704-1f2e3d4c5b6a7988.tar.gz", Restorable: true},
			{ID: "20261019-030001", Kind: "accessory", Accessory: "db", SizeBytes: 2097152, CreatedAt: "2026-10-19T03:00:01Z", Key: "s3://teploy-backups/blog/accessories/db/20261019-030001.sql.gz", Restorable: true},
		},
		Schedules: []backupScheduleDTO{
			{Kind: "volumes", Cron: "30 3 * * *", KeepLast: 7, Form: "run"},
			{Kind: "accessory", Accessory: "db", Cron: "15 2 * * *", KeepLast: 5, MaxAgeDays: 30, Form: "run"},
		},
	})
	writeFixture(t, "backup-list-envelope/valid/legacy-schedule.json", backupListDTO{
		MachineInterface: MachineInterface, Host: "192.0.2.10", App: "legacy",
		Backups:   []backup.ListedBackup{},
		Schedules: []backupScheduleDTO{{Kind: "volumes", Cron: "0 3 * * *", KeepLast: 7, Form: "legacy"}},
	})
	writeFixture(t, "backup-create-envelope/valid/volumes.json", backupCreateDTO{
		MachineInterface: MachineInterface, Host: "192.0.2.10", App: "blog",
		ID: "20261020-031704-1f2e3d4c5b6a7988", Kind: "volumes", SizeBytes: 1048576, CreatedAt: createdAt,
		Key:       "s3://teploy-backups/blog/volumes/20261020-031704-1f2e3d4c5b6a7988.tar.gz",
		TeployKey: "s3://teploy-backups/blog/teploy/20261020-031704-1f2e3d4c5b6a7988.tar.gz", Pruned: 1,
	})
	writeFixture(t, "backup-create-envelope/valid/accessory.json", backupCreateDTO{
		MachineInterface: MachineInterface, Host: "192.0.2.10", App: "blog",
		ID: "20261020-031704-1f2e3d4c5b6a7988", Kind: "accessory", Accessory: "db", SizeBytes: 2097152, CreatedAt: createdAt,
		Key: "s3://teploy-backups/blog/accessories/db/20261020-031704-1f2e3d4c5b6a7988.sql.gz",
	})
	writeFixture(t, "backup-restore-envelope/valid/ok.json", backupRestoreDTO{
		MachineInterface: MachineInterface, Host: "192.0.2.10", App: "blog",
		ID: "20261019-030001", Kind: "volumes", OK: true,
		Stopped: []string{"blog-web-1f2e3d4", "blog-worker-1f2e3d4"},
		Started: []string{"blog-web-1f2e3d4", "blog-worker-1f2e3d4"},
		Health:  "healthy",
	})
	writeFixture(t, "backup-restore-envelope/valid/unhealthy.json", backupRestoreDTO{
		MachineInterface: MachineInterface, Host: "192.0.2.10", App: "blog",
		ID: "20261019-030001", Kind: "accessory", Accessory: "db", OK: false,
		Stopped:     []string{"blog-web-1f2e3d4"},
		Started:     []string{"blog-web-1f2e3d4"},
		Health:      "unhealthy",
		RecoveryDir: "/deployments/blog/volumes.restore-old.a1b2c3",
		Error:       "health check after restore failed: ... — pre-restore data kept in /deployments/blog/volumes.restore-old.a1b2c3",
	})
}

// TestContractsD2Golden pins the D2 folderless-read envelopes (rev 14):
// `releases --app --host --json` (container app: records + rollback
// availability), `rollback --to X --json` and `redeploy --json` results.
func TestContractsD2Golden(t *testing.T) {
	ts := time.Date(2026, 10, 20, 12, 0, 0, 0, time.UTC)
	writeFixture(t, "releases-envelope/valid/container-app.json", releasesDTO{
		MachineInterface: MachineInterface, Host: "192.0.2.10", App: "blog",
		DeploymentType: "container", Current: "1.4.0",
		Releases: []releaseRowDTO{
			{Release: "1.4.0", DeployedAt: ts, Image: "example/blog:1.4.0", ImageDigest: "sha256:" + strings.Repeat("ab", 32), ConfigCommit: "8f2c1d0e9b7a6f5e4d3c2b1a0f9e8d7c6b5a4f3e", Actor: "dash:alice", Current: true, Reason: "current release"},
			{Release: "1.3.0", DeployedAt: ts.Add(-26 * time.Hour), Image: "example/blog:1.3.0", ImageDigest: "sha256:" + strings.Repeat("cd", 32), Actor: "cli:tyler@laptop", RollbackAvailable: true},
			{Release: "1.2.0", DeployedAt: ts.Add(-72 * time.Hour), Image: "example/blog:1.2.0", ImageDigest: "sha256:" + strings.Repeat("ef", 32), Reason: "no containers retained for this version (keep_versions retention)"},
		},
	})
	writeFixture(t, "releases-envelope/valid/static-app.json", releasesDTO{
		MachineInterface: MachineInterface, Host: "192.0.2.10", App: "site",
		DeploymentType: "static", Current: "abc1234",
		Releases: []releaseRowDTO{
			{Release: "abc1234", Current: true, Reason: "current release"},
			{Release: "9f8e7d6", RollbackAvailable: true},
		},
	})
	writeFixture(t, "rollback-result/valid/success.json", rollbackResult{
		MachineInterface: MachineInterface, App: "blog", Server: "infra-home",
		From: "abc1234", To: "9f8e7d6", OK: true,
	})
	writeFixture(t, "redeploy-result/valid/teploy-home.json", redeployDTO{
		MachineInterface: MachineInterface, App: "blog", Server: "infra-home", Home: "teploy",
		Release: "1.4.0", Image: "example/blog:1.4.0", ConfigCommit: "8f2c1d0e9b7a6f5e4d3c2b1a0f9e8d7c6b5a4f3e", OK: true,
	})
	writeFixture(t, "redeploy-result/valid/folder-home.json", redeployDTO{
		MachineInterface: MachineInterface, App: "legacy", Server: "infra-home", Home: "folder",
		Release: "abc1234", Image: "example/legacy:abc1234", OK: true})
}

func TestContractsGitSourceGolden(t *testing.T) {
	sha := "3d9c1f0b8a7e6d5c4b3a2f1e0d9c8b7a6f5e4d3c"
	writeFixture(t, "source-show-envelope/valid/connected.json", sourceShowDTO{
		MachineInterface: MachineInterface, Host: "192.0.2.10", App: "blog",
		Repository: "git@github.com:useteploy/blog.git", Branch: "main", Poll: "5m",
		Credential: &sourceCredentialDTO{
			Type: "ssh", PublicKey: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPmM9PmN0c9Jl0uR0aX1w2y3z4a5b6c7d8e9f0g1h2 teploy-deploy-blog",
			Fingerprint: "256 SHA256:5kO5b5VqPm0s9R8tT1uV2wX3yZ4a5B6c7D8e9F0g1H2 teploy-deploy-blog (ED25519)",
			KnownHosts:  []string{"256 SHA256:u6nB4D9Jl0uR0aX1w2y3z4a5b6c7d8e9f0g1h2i3J4k5 no comment (ED25519)"},
		},
		Trigger: &sourceTriggerDTO{
			Ref: "refs/heads/main", Watermark: sha, LastHead: sha, LastDeployedRelease: "3d9c1f0e8a7e",
		},
	})
	writeFixture(t, "source-show-envelope/valid/no-source.json", sourceShowDTO{
		MachineInterface: MachineInterface, Host: "192.0.2.10", App: "legacy",
	})
	writeFixture(t, "source-key-envelope/valid/ssh.json", sourceKeyDTO{
		MachineInterface: MachineInterface, Host: "192.0.2.10", App: "blog", Type: "ssh", Created: true,
		PublicKey:   "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPmM9PmN0c9Jl0uR0aX1w2y3z4a5b6c7d8e9f0g1h2 teploy-deploy-blog",
		Fingerprint: "256 SHA256:5kO5b5VqPm0s9R8tT1uV2wX3yZ4a5B6c7D8e9F0g1H2 teploy-deploy-blog (ED25519)",
	})
	writeFixture(t, "source-key-envelope/valid/token.json", sourceKeyDTO{
		MachineInterface: MachineInterface, Host: "192.0.2.10", App: "shop", Type: "token", Username: "x-access-token", Created: true,
	})
	writeFixture(t, "trigger-poll-envelope/valid/deployed.json", gitsource.PollResult{
		MachineInterface: MachineInterface, App: "blog", Host: "192.0.2.10", Ref: "refs/heads/main",
		Head: sha, Admitted: true, Reason: "deployed", Release: "3d9c1f0e8a7e",
	})
	writeFixture(t, "trigger-poll-envelope/valid/force-push-refusal.json", gitsource.PollResult{
		MachineInterface: MachineInterface, App: "blog", Host: "192.0.2.10", Ref: "refs/heads/main",
		Head: "9a8b7c6d5e4f3a2b1c0d9e8f7a6b5c4d3e2f1a0b", Admitted: false, Reason: "force-push",
	})
	writeFixture(t, "trigger-poll-envelope/valid/not-due.json", gitsource.PollResult{
		MachineInterface: MachineInterface, App: "blog", Host: "", Ref: "refs/heads/main", Admitted: false, Reason: "not-due",
	})
}

// TestContractsBackupFleetGolden pins the fleet engine's envelopes (rev 18,
// backup-fleet-v1). Dash's backups page builds on backup-status-envelope.
// TestContractsServerAuditGolden pins `teploy server audit <server> --json`
// (rev 19, server-audit-v1): one server carrying one of each finding class —
// including report-only findings whose remedy argv is null — plus one unknown
// check (an app whose state could not be read), so a consumer can never
// mistake unreadable for clean. Generated from the real `auditServer` over a
// mock executor.
func TestContractsServerAuditGolden(t *testing.T) {
	writeFixture(t, "server-audit-envelope/valid/findings.json", auditKitchenSink().audit(t))
}

// TestContractsSiblingsGolden pins `teploy server siblings <server> --json`
// (rev 20, siblings-v1): one server carrying each detection class — a teploy
// product by its container label (a two-container app), one by its IMAGE's
// label, forgejo by its OCI labels, an unrecognised product passed through
// verbatim — and one with nothing on it. Generated from the real
// `collectServerSiblings` over a mock executor.
func TestContractsSiblingsGolden(t *testing.T) {
	writeFixture(t, "siblings-envelope/valid/mixed.json", siblingsKitchenSink().collect(t))

	none := siblingsFixture{
		containers: strings.Join([]string{
			auditContainer("caddy", "caddy:2", "running", "2026-05-01 00:00:00 +0000 UTC", nil),
			auditContainer("blog-web-v3", "blog:v3", "running", "2026-11-04 10:00:00 +0000 UTC",
				map[string]string{"teploy.app": "blog", "teploy.version": "v3"}),
		}, "\n"),
		inspectPorts: "/blog-web-v3\t{}\n/caddy\t{}",
		inspectImgs:  siblingsImageID("blog") + "\t" + `["blog:v3"]` + "\t" + `{}`,
	}
	writeFixture(t, "siblings-envelope/valid/none.json", none.collect(t))
}

// TestContractsBackupSetupGolden pins what Dash's simple backup setup calls (rev 21,
// backup-setup-v1). Preflight fixtures come from the real collector and actions over a
// mock executor, the detached run's from the real start path, head's from the real DTO.
func TestContractsBackupSetupGolden(t *testing.T) {
	ctx := context.Background()
	const host = "192.0.2.10"

	ready := collectBackupPreflight(ctx, ssh.NewMockExecutor(host, preflightCommands(probeReady, targetStored, policyStored, cronFleet, managedPlain)...), serverTeployPath, "0.1.55", setupNow)
	writeFixture(t, "backup-preflight-envelope/valid/ready.json", ready)

	bare := collectBackupPreflight(ctx, ssh.NewMockExecutor(host, preflightCommands(probeBare, "absent\n", "absent\n", "", "")...), serverTeployPath, "0.1.55", setupNow)
	writeFixture(t, "backup-preflight-envelope/valid/needs-setup.json", bare)

	unknown := collectBackupPreflight(ctx, ssh.NewMockExecutor(host,
		ssh.MockCommand{Match: "sh -c '" + preflightProbeMarker, Output: "binary_broken\t1\naws\tsome wrapper\n"},
		ssh.MockCommand{Match: "for p in /etc/teploy/backup-target.json", Output: "garbage"},
		ssh.MockCommand{Match: "if [ -d /etc/teploy ]", Err: errors.New("exit status 3: cannot tell whether this server's backups must be encrypted")},
	), serverTeployPath, "0.1.55", setupNow)
	writeFixture(t, "backup-preflight-envelope/valid/unknown.json", unknown)

	writeFixture(t, "backup-preflight-envelope/valid/unreachable.json", unreachablePreflight(host, serverTeployPath, "0.1.55", errors.New("dial tcp 192.0.2.10:22: i/o timeout"), setupNow))

	acted, err := backupPreflightOn(ctx, installMock(probeBare, probeReady), preflightOptions{
		InstallTools: true, UpgradeBinary: true, Binary: serverTeployPath, CLIVersion: "0.1.55", Now: setupNow,
		InstallRelease: func(context.Context, ssh.Executor, string, string, ...string) (string, error) { return "0.1.55", nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	writeFixture(t, "backup-preflight-envelope/valid/after-actions.json", acted)

	total := int64(1048576)
	writeFixture(t, "backup-head-envelope/valid/encrypted.json", newBackupHeadDTO(host, 22, backup.ObjectStart{
		Key: "s3://teploy-backups/teploy/srv1/blog/accessories/db/20261104-031704-1f2e3d4c5b6a7988.pgdump.age", Data: []byte("age-encryption.org/v1\n"), TotalSize: &total, Encrypted: true,
	}))

	started, err := startDetachedRun(ctx, detachMock("started 4242 /root/.config/teploy/backup-runs/run.AbCd1234\n"), false, events.Actor{}, setupNow)
	if err != nil {
		t.Fatal(err)
	}
	writeFixture(t, "backup-detach-envelope/valid/started.json", started)

	skipped, _ := json.Marshal(backupRunEnvelope{MachineInterface: MachineInterface, FleetRunResult: backup.FleetRunResult{Status: "skipped", StartedAt: setupNow, Targets: []backup.FleetTargetResult{}, Error: "another run holds the lock"}})
	running, err := startDetachedRun(ctx, detachMock("finished 4243 /root/.config/teploy/backup-runs/run.EfGh5678\n"+detachResultMark+"\n"+string(skipped)+"\n"+detachLogMark+"\n"), false, events.Actor{}, setupNow)
	if err != nil {
		t.Fatal(err)
	}
	writeFixture(t, "backup-detach-envelope/valid/already-running.json", running)

	failedRun, _ := json.Marshal(backupRunEnvelope{MachineInterface: MachineInterface, FleetRunResult: backup.FleetRunResult{Status: backup.RunFailed, StartedAt: setupNow, Targets: []backup.FleetTargetResult{}, Error: "no backup policy on this server: set one with `teploy server backup-policy set`"}})
	finished, err := startDetachedRun(ctx, detachMock("finished 4244 /root/.config/teploy/backup-runs/run.IjKl9012\n"+detachResultMark+"\n"+string(failedRun)+"\n"+detachLogMark+"\n"), false, events.Actor{}, setupNow)
	if err != nil {
		t.Fatal(err)
	}
	writeFixture(t, "backup-detach-envelope/valid/finished.json", finished)

	died, err := startDetachedRun(ctx, detachMock("finished 4245 /root/.config/teploy/backup-runs/run.MnOp3456\n"+detachResultMark+"\n"+detachLogMark+"\nError: docker: permission denied\n"), false, events.Actor{}, setupNow)
	if err != nil {
		t.Fatal(err)
	}
	writeFixture(t, "backup-detach-envelope/valid/failed.json", died)
}

func TestContractsBackupFleetGolden(t *testing.T) {
	at := time.Date(2026, 11, 4, 3, 17, 4, 0, time.UTC)
	failedAt := at.Add(-time.Hour)
	key := "s3://teploy-backups/prod/_adopted/accessories/wordpress-shared-mysql/databases/wp_blog/20261104-031704-1f2e3d4c5b6a7988.sql.gz.age"
	newest := &backup.StatusObject{ID: "20261104-031704-1f2e3d4c5b6a7988", Key: key, SizeBytes: 2097152, CreatedAt: "2026-11-04T03:17:04Z", Encrypted: true}
	policy := backup.FleetPolicy{
		V: "1", Interval: "1h", Path: "/etc/teploy/backup-policy.json",
		Retention: backup.FleetRetention{KeepLast: 3, KeepDaily: 7, KeepWeekly: 4, KeepMonthly: 12, MaxAgeDays: 2},
		Excludes:  []string{"blog/volumes"},
		Adopted: []backup.AdoptedEntry{
			{Container: "wordpress-shared-mysql", Engine: "mysql", Databases: backup.DatabaseSelector{All: true}},
			{Container: "omni_postgres", Databases: backup.DatabaseSelector{Names: []string{"omni"}}},
		},
		Volumes: true, VolumeMaxGB: 20,
		HeartbeatURLs: []string{"https://dash.example.internal/api/push/secret-token"},
		Recipient:     "age1lggyhqrw2nlhcxprm67z43rta597azn8gknawjehu9d9dl0jq3yqqvfafg",
	}
	writeFixture(t, "backup-policy-envelope/valid/configured.json", policyDTO("192.0.2.10", policy, "37 * * * *"))
	writeFixture(t, "backup-policy-envelope/valid/unconfigured.json", policyDTO("192.0.2.10", backup.FleetPolicy{}, ""))

	status := backupStatusDTO{MachineInterface: MachineInterface, Host: "192.0.2.10", ObservedAt: at, FleetStatus: backup.FleetStatus{
		Target: backup.StatusTarget{Configured: true, Bucket: "teploy-backups", Region: "us-east-1", Prefix: "prod", HasCredentials: true, Reachable: true, IncomingLifecycle: backup.LifecycleCovered,
			PreviousPrefixes: []backup.PreviousPrefix{{Prefix: ""}}},
		Policy: backup.StatusPolicy{Configured: true, Path: policy.Path, Interval: "1h", CronInstalled: true, Retention: policy.Retention, Excludes: policy.Excludes, Adopted: policy.Adopted,
			Volumes: true, VolumeMaxGB: 20, HeartbeatCount: 1, HeartbeatHosts: []string{"https://dash.example.internal"}, Recipient: policy.Recipient},
		Encrypted: true, AWSCLI: true, AgeCLI: true,
		LastRun: &backup.StatusLastRun{At: at, Status: backup.RunPartial, TargetsOK: 3, TargetsFailed: 1, Omissions: []string{"redis-cache: a database container no policy entry covers (adopt or exclude it)"}, Warnings: []string{"blog-db: prune: shared backup namespace: another server (aaaaaaaaaaaaaaaa) also stores blog backups"}},
		Entries: []backup.StatusEntry{
			{Name: "blog-db", Kind: backup.TargetAccessory, App: "blog", Accessory: "db", Engine: "postgres", Detection: "env", State: "running", Coverage: backup.CoverageCovered, Schedule: "policy", Encrypted: true, LastSuccess: &at, Newest: &backup.StatusObject{ID: "20261104-031704-1f2e3d4c5b6a7988", Key: "s3://teploy-backups/prod/blog/accessories/db/20261104-031704-1f2e3d4c5b6a7988.pgdump.age", SizeBytes: 1048576, CreatedAt: "2026-11-04T03:17:04Z", Encrypted: true}, LastVerify: &backup.StatusVerify{At: at, OK: true, ID: "20261104-031704-1f2e3d4c5b6a7988", Metric: "tables=42"}},
			{Name: "wordpress-shared-mysql", Kind: backup.TargetAdopted, Accessory: "wordpress-shared-mysql", Engine: "mysql", Detection: "policy", State: "running", Unmanaged: true, Adopted: true, Coverage: backup.CoverageAdopted, Schedule: "policy", Encrypted: true, LastSuccess: &at, Newest: newest, Databases: []backup.StatusDatabase{{Name: "wp_blog", Newest: newest}}},
			{Name: "omni_postgres", Kind: backup.TargetAdopted, Accessory: "omni_postgres", Engine: "postgres", Detection: "env", State: "running", Unmanaged: true, Adopted: true, Coverage: backup.CoverageFailing, Schedule: "policy", Encrypted: true, LastFailure: &failedAt, LastError: "dumping omni: exit status 1", UncoveredDatabases: []string{"reports"}},
			{Name: "redis-cache", Kind: "unmanaged", Engine: "redis", Detection: "env", State: "running", Unmanaged: true, Coverage: backup.CoverageUncovered, Reason: "no policy entry covers this container (adopt or exclude it)", Schedule: "none"},
			{Name: "shop-db", Kind: backup.TargetAccessory, App: "shop", Accessory: "db", Engine: "postgres", Detection: "env", State: "running", Coverage: backup.CoverageStale, Reason: "a run succeeded, but the bucket holds no restorable object for it", Schedule: "own", ScheduleForm: "legacy", LastSuccess: &at},
			{Name: "analytics-ch", Kind: "unmanaged", Engine: "clickhouse-server", Detection: "image-name", State: "running", Unmanaged: true, Coverage: backup.CoverageUncovered, Reason: "teploy has no backup method for clickhouse-server: back it up another way and exclude it", Schedule: "none"},
			{Name: "blog/volumes", Kind: backup.TargetVolumes, App: "blog", Coverage: backup.CoverageExcluded, Schedule: "policy", Encrypted: true, SizeBytes: 53687091200, Reason: "50.00 GB is over the policy's volume_max_gb 20.00"},
		},
		UncoveredDatabases: []string{"analytics-ch", "omni_postgres/reports", "redis-cache"},
		Warnings:           []string{"cron marker teploy-accessory-backup:shop:db is a pre-D3 shell line that uploads plaintext whatever the policy says: rewrite it with `teploy server backup-target set`"},
	}}
	writeFixture(t, "backup-status-envelope/valid/fleet.json", status)
	writeFixture(t, "backup-status-envelope/valid/unconfigured.json", backupStatusDTO{MachineInterface: MachineInterface, Host: "192.0.2.10", ObservedAt: at, FleetStatus: backup.FleetStatus{
		Entries: []backup.StatusEntry{}, UncoveredDatabases: []string{},
	}})

	writeFixture(t, "backup-run-envelope/valid/partial.json", backupRunEnvelope{MachineInterface: MachineInterface, FleetRunResult: backup.FleetRunResult{
		Status: backup.RunPartial, StartedAt: at, DurationMs: 8123, Encrypted: true,
		Targets: []backup.FleetTargetResult{
			{Kind: backup.TargetAccessory, App: "blog", Accessory: "db", Container: "blog-db", Engine: "postgres", Status: backup.TargetOK, ID: "20261104-031704-1f2e3d4c5b6a7988", SizeBytes: 1048576, DurationMs: 900, Encrypted: true, Pruned: 2,
				Objects: []backup.BackupObject{{Key: "s3://teploy-backups/prod/blog/accessories/db/20261104-031704-1f2e3d4c5b6a7988.pgdump.age", Size: 1048576, Encrypted: true}}},
			{Kind: backup.TargetAdopted, App: backup.AdoptedApp, Accessory: "omni_postgres", Container: "omni_postgres", Engine: "postgres", Status: backup.TargetFailed, Reason: "dumping omni: exit status 1", Encrypted: true, FailedDatabases: map[string]string{"omni": "exit status 1"}},
			{Kind: backup.TargetVolumes, App: "blog", Status: backup.TargetExcluded, Reason: "volumes are 50.00 GB, over the policy's volume_max_gb 20.00; not backed up", SizeBytes: 53687091200, Encrypted: true, SizeGuard: true},
		},
		UncoveredContainers: []string{"redis-cache"},
		Omissions:           []string{"blog/volumes: volumes are 50.00 GB, over the policy's volume_max_gb 20.00; not backed up", "redis-cache: a database container no policy entry covers (adopt or exclude it)"},
		Heartbeats:          []backup.HeartbeatResult{{Host: "dash.example.internal", OK: true, Status: 200}},
	}})
	writeFixture(t, "backup-run-envelope/valid/skipped.json", backupRunEnvelope{MachineInterface: MachineInterface, FleetRunResult: backup.FleetRunResult{
		Status: "skipped", StartedAt: at, Targets: []backup.FleetTargetResult{}, Error: "another run holds the lock",
	}})
}

// TestContractsCloudGolden pins `teploy cloud ... --json` (cloud-v1): the
// envelopes are built by the same functions the commands call
// (cloudServersEnvelope, cloudProvidersEnvelope, cloudRegionsEnvelope,
// cloudSizesEnvelope, cloudServerRow) from Teploy Cloud's wire shapes,
// including the 0.0.0.0 placeholder a provisioning server carries.
func TestContractsCloudGolden(t *testing.T) {
	active := cloud.Server{ID: "3f2c9a7e-5b1d-4c8e-9a0f-1b2c3d4e5f60", Name: "web1", IPAddress: "203.0.113.7", Status: "active",
		Provider: "vultr", ProviderRegion: "ewr", ProviderSize: "vc2-1c-1gb", PriceMonthlyCents: 600}
	provisioning := cloud.Server{ID: "8a7b6c5d-4e3f-4a1b-8c9d-0e1f2a3b4c5d", Name: "web2", IPAddress: "0.0.0.0", Status: "provisioning",
		Provider: "vultr", ProviderRegion: "ewr", ProviderSize: "vc2-1c-1gb", PriceMonthlyCents: 600}

	writeFixture(t, "cloud-status-envelope/valid/key-works.json", cloudStatusDTO{MachineInterface: MachineInterface,
		BaseURL: cloud.DefaultBaseURL, LoggedIn: true, OrgID: "org_example", KeyWorks: true})
	writeFixture(t, "cloud-status-envelope/valid/key-rejected.json", cloudStatusDTO{MachineInterface: MachineInterface,
		BaseURL: cloud.DefaultBaseURL, LoggedIn: true, OrgID: "org_example",
		Error: (&cloud.APIError{Status: 401, Code: "UNAUTHORIZED", Message: "Invalid API key"}).Error()})
	writeFixture(t, "cloud-status-envelope/valid/logged-out.json", cloudStatusDTO{MachineInterface: MachineInterface, BaseURL: cloud.DefaultBaseURL})

	writeFixture(t, "cloud-servers-envelope/valid/servers.json", cloudServersEnvelope([]cloud.Server{active, provisioning}))
	writeFixture(t, "cloud-servers-envelope/valid/none.json", cloudServersEnvelope(nil))
	writeFixture(t, "cloud-providers-envelope/valid/providers.json", cloudProvidersEnvelope([]cloud.Provider{
		{Type: "vultr", Name: "Vultr", Description: "Cloud compute worldwide", ManagedAvailable: true},
		{Type: "hetzner", Name: "Hetzner Cloud", Description: "High-performance cloud servers in Europe"},
	}))
	writeFixture(t, "cloud-regions-envelope/valid/regions.json", cloudRegionsEnvelope("vultr", []cloud.Region{
		{ID: "ewr", Name: "New Jersey", Country: "US", Continent: "North America", Available: true},
		{ID: "fra", Name: "Frankfurt", Country: "DE", Continent: "Europe", Available: false},
	}))
	writeFixture(t, "cloud-sizes-envelope/valid/sizes.json", cloudSizesEnvelope("vultr", "ewr", []cloud.Size{
		{ID: "vc2-1c-1gb", VCPUs: 1, Memory: 1024, Disk: 25, PriceMonthlyCents: 600},
		{ID: "vc2-2c-4gb", Slug: "vc2-2c-4gb", Name: "2 vCPU, 4 GB", VCPUs: 2, Memory: 4096, Disk: 80, PriceMonthlyCents: 2400},
	}))

	ready := active
	writeFixture(t, "cloud-server-result/valid/created.json", cloudServerResultDTO{MachineInterface: MachineInterface, OK: true,
		Server: cloudServerRow(ready), ServersYML: "web1", Setup: cloudSetupSkipped})
	writeFixture(t, "cloud-server-result/valid/adopted.json", cloudServerResultDTO{MachineInterface: MachineInterface, OK: true,
		Server: cloudServerRow(ready), Adopted: true, ServersYML: "web1", Setup: cloudSetupSkipped})
	writeFixture(t, "cloud-server-result/valid/failed-after-purchase.json", cloudServerResultDTO{MachineInterface: MachineInterface,
		Server: cloudServerRow(provisioning), Setup: cloudSetupNotRun,
		Error:  "server web2 (id " + provisioning.ID + ") is not active with an address after 10m0s (status provisioning)",
		Resume: []string{"teploy", "cloud", "server", "attach", provisioning.ID, "--no-setup"}})
	writeFixture(t, "cloud-server-delete-result/valid/deleted.json", cloudServerDeleteDTO{MachineInterface: MachineInterface, OK: true,
		Server: cloudServerRow(active), ServersYMLRemoved: true})
}

// TestContractsSandboxGolden pins `teploy sandbox ... --json` (sandbox-v1).
// The run and exec documents are what the real commands printed, over the
// mock SSH connection to an engine in-process. The host documents come from
// the builder the command uses, with the version as an argument: bumping
// the pinned release must not move the corpus.
func TestContractsSandboxGolden(t *testing.T) {
	// printed is the document a successful command printed.
	printed := func(h *sandboxHarness, args ...string) json.RawMessage {
		t.Helper()
		h.out.Reset()
		if _, err := h.json(args...); err != nil {
			t.Fatalf("%v: %v", args, err)
		}
		return json.RawMessage(h.out.Bytes())
	}
	// failed is the document a command printed before failing: an exec whose
	// command did not end well still reports what it knows.
	failed := func(h *sandboxHarness, args ...string) json.RawMessage {
		t.Helper()
		h.flags.JSON = true
		h.out.Reset()
		if err := h.run(args...); err == nil {
			t.Fatalf("%v: succeeded where the fixture needs a failure", args)
		}
		h.flags.JSON = false
		return json.RawMessage(h.out.Bytes())
	}

	// ls: a running sandbox the CLI made, and a stopped one carrying
	// everything a run can.
	h := newInstalledSandboxHarness(t)
	h.nameServer("prod", "203.0.113.10", "deploy")
	made := sandboxTestID(0)
	engineState(h.engine, func() bool {
		cpu, rx, tx, disk := 1.5, int64(2048), int64(4096), int64(1048576)
		sampled := h.clock
		stopped, retain, leaseUntil := h.clock.Add(time.Hour), h.clock.Add(14*24*time.Hour), h.clock.Add(10*time.Minute)
		h.engine.runs = []sandbox.Run{
			{ID: made, Image: "alpine:3.20", Network: "allowlist", User: "ship", State: "running", CreatedAt: h.clock, ExpiresAt: h.clock.Add(30 * time.Minute), OnExpire: "destroy",
				Labels: map[string]string{"team": "x", sandboxRunLabel: "3f9a1c0b7d2e"},
				Usage:  sandbox.Usage{RunningSec: 60, CPUSeconds: &cpu, RxBytes: &rx, TxBytes: &tx, DiskBytes: &disk, SampledAt: &sampled}},
			{ID: sandboxTestID(1), Image: "alpine:3.20", Network: "none", User: "root", State: "stopped", CreatedAt: h.clock, ExpiresAt: h.clock.Add(30 * time.Minute), OnExpire: "stop",
				Labels: map[string]string{"a": "1"}, ForkedFrom: made, StoppedAt: &stopped, RetainUntil: &retain, Usage: sandbox.Usage{RunningSec: 300},
				Lease: &sandbox.Lease{Holder: "ship:run-1", Generation: 2, ExpiresAt: leaseUntil}},
		}
		return true
	})
	writeFixture(t, "sandbox-runs-envelope/valid/two-runs.json", printed(h, "ls"))
	h = newInstalledSandboxHarness(t)
	h.nameServer("prod", "203.0.113.10", "deploy")
	writeFixture(t, "sandbox-runs-envelope/valid/none.json", printed(h, "ls"))

	// new, stop and fork
	h = newInstalledSandboxHarness(t)
	h.nameServer("prod", "203.0.113.10", "deploy")
	writeFixture(t, "sandbox-run-result/valid/created.json", printed(h, "new", "--image", "alpine:3.20", "--ttl", "2h", "--network", "allowlist"))
	made = sandboxTestID(0)
	writeFixture(t, "sandbox-run-result/valid/stopped.json", printed(h, "stop", made))
	h.run("resume", made)
	writeFixture(t, "sandbox-run-result/valid/forked.json", printed(h, "fork", made))

	// exec: ended, failed, and a stream that died before the exit
	writeFixture(t, "sandbox-exec-result/valid/exited.json", printed(h, "exec", made, "--", "sh", "-c", "echo out; echo err >&2"))
	writeFixture(t, "sandbox-exec-result/valid/failed.json", failed(h, "exec", made, "--", "exit", "3"))

	// The error envelope of that failure, from the real envelope writer on
	// the real command's error: the command's status is teploy's, and the
	// class says it was the command that failed.
	h.flags.JSON = true
	h.out.Reset()
	_, err := h.json("exec", made, "--", "exit", "3")
	if err == nil {
		t.Fatal("a command exiting 3 succeeded")
	}
	var envelope bytes.Buffer
	if err := writeMachineErrorEnvelope(&envelope, err); err != nil {
		t.Fatal(err)
	}
	var document any
	if err := json.Unmarshal(envelope.Bytes(), &document); err != nil {
		t.Fatal(err)
	}
	writeFixture(t, "error-envelope/valid/command-failed.json", document)
	h.flags.JSON = false

	// exec: output that is not valid UTF-8, given as base64 beside its text
	writeFixture(t, "sandbox-exec-result/valid/binary-output.json", printed(h, "exec", made, "--", "printf", `\377\376\r\n`))

	// A timeout is the command's outcome too, with the status it ended with.
	h.engine.setExecHook(func(w http.ResponseWriter, req sandbox.ExecRequest) {
		sandboxSSE(w, req, [2]string{"stdout", "partial"}, [2]string{"exit", `{"exitCode":124,"timedOut":true}`})
	})
	writeFixture(t, "sandbox-exec-result/valid/timed-out.json", failed(h, "exec", made, "--timeout", "5s", "--", "sleep 9"))

	h.engine.setExecHook(func(w http.ResponseWriter, req sandbox.ExecRequest) { sandboxSSE(w, req, [2]string{"stdout", "half"}) })
	writeFixture(t, "sandbox-exec-result/valid/unknown-outcome.json", failed(h, "exec", made, "--", "true"))

	// rm and cp
	writeFixture(t, "sandbox-destroy-result/valid/destroyed.json", printed(h, "rm", "-y", made))
	made = withRun(h, "running")
	local := filepath.Join(t.TempDir(), "app.tar.gz")
	if err := os.WriteFile(local, []byte("payload"), 0o644); err != nil {
		t.Fatal(err)
	}
	writeFixture(t, "sandbox-copy-result/valid/to-sandbox.json", printed(h, "cp", local, made+":app.tar.gz"))
	writeFixture(t, "sandbox-copy-result/valid/from-sandbox.json", printed(h, "cp", made+":app.tar.gz", filepath.Join(t.TempDir(), "app.tar.gz")))

	// host: installed, upgraded (from the version it replaced), unchanged
	const addr, tokenFile, engine = "127.0.0.1:7439", "/var/lib/teploy-sandbox/token", "0.1.0"
	writeFixture(t, "sandbox-host-result/valid/installed.json", sandboxHostEnvelope("prod", "203.0.113.10", sandboxHostPlan{action: sandboxHostInstall}, engine, addr, tokenFile))
	writeFixture(t, "sandbox-host-result/valid/upgraded.json", sandboxHostEnvelope("prod", "203.0.113.10", sandboxHostPlan{action: sandboxHostUpgrade, from: "0.0.9"}, engine, addr, tokenFile))
	// An upgrade over a missing binary has no version to name: no `from`.
	writeFixture(t, "sandbox-host-result/valid/upgraded-no-binary.json", sandboxHostEnvelope("prod", "203.0.113.10", sandboxHostPlan{action: sandboxHostUpgrade}, engine, addr, tokenFile))
	writeFixture(t, "sandbox-host-result/valid/repaired.json", sandboxHostEnvelope("prod", "203.0.113.10", sandboxHostPlan{action: sandboxHostRepair, from: engine}, engine, addr, tokenFile))
	writeFixture(t, "sandbox-host-result/valid/unchanged.json", sandboxHostEnvelope("prod", "203.0.113.10", sandboxHostPlan{action: sandboxHostUnchanged}, engine, addr, tokenFile))
}
