package cli

import "sort"

// Machine-interface contract, version 2 (X02 S1/S2 — versioned resource
// and operation contracts, _internal/X02_RESOURCE_CONTRACT_ADR_2026-09-22.md
// §2.1-2.2, adopted by DELEGATED_DECISIONS_2026-09-23 D8/D9).
//
// MachineInterface is the version of teploy's machine-readable output
// contract. It rides at the root of every --json envelope a machine
// consumer parses — `version --json`, `app list --json`,
// `server status --json`, and `server list --json` — so a consumer
// (teploy-dash) can fail closed on an interface newer than the one it
// supports BEFORE submitting any mutation, instead of discovering the
// skew after the fact.
//
// Versioning rules (D8):
//   - additive changes (new fields, new capability tokens) do NOT bump;
//   - non-additive changes (field removal, rename, type or semantic
//     change, capability-token removal or redefinition) bump it.
//
// MI 1 is assigned to the envelope shapes as implemented at v0.1.37 plus
// the field itself — assigning it is the compatibility commitment X01
// lacked. MI 1's one recorded exclusion (`server list --json` emitted a
// bare map-of-servers root with no envelope object, so the field could
// not be added) is resolved by MI 2.
//
// MI 2 = MI 1 + the server-list envelope reshape, and NOTHING else:
// `server list --json` now emits {machine_interface, servers[],
// observed_at} with the per-server fields carried over (name, host,
// user, role, tags, vpn_ip, id), where it previously emitted the bare
// map-of-servers root. Removing the bare map from the wire is
// non-additive, and per D8 a non-additive change to ONE command's
// envelope bumps the interface for the whole binary — every envelope
// (version, app list, server status, server list, error) now reports
// machine_interface 2. No capability token was added, removed, or
// redefined; no other envelope shape changed.
const MachineInterface = 2

// Capability tokens advertised by `teploy version --json` (X02 §2.2).
// THIS BLOCK IS THE REGISTRY — the single source of the token set.
// Tokens are stable identifiers consumers code against: ADDING one is
// additive; REMOVING one or changing its meaning bumps
// MachineInterface. Every token must name a contract that has LANDED in
// this binary (TestCapabilityTokenRegistry pins the exact set).
const (
	// env set KEY --stdin reads the value verbatim from stdin; secrets
	// never travel in argv (cb7c0fc, dash UPSTREAM-1).
	CapEnvSetStdin = "env-set-stdin"
	// kv set KEY --stdin, the same stdin contract for KV values.
	CapKvSetStdin = "kv-set-stdin"
	// template deploy/install --var-stdin reads a JSON object that
	// overrides --var (cb7c0fc).
	CapTemplateVarStdin = "template-var-stdin"
	// server rename moves the whole record in one atomic commit,
	// preserving every field (72c57f9, dash UPSTREAM-2).
	CapServerRename = "server-rename"
	// server update changes only the flags passed, atomically (72c57f9).
	CapServerUpdate = "server-update"
	// autodeploy redeploy runs scheduled redeploys through the real
	// deploy engine (fenced lock, fetch, health gate) — no side engine.
	CapAutodeployRedeploy = "autodeploy-redeploy"
	// health.mode http | tcp | auto — explicit readiness probe modes,
	// validated at load, surfaced before the gate (C03).
	CapHealthModes = "health-modes"
	// attempt provenance.json: revision, context fingerprint, and the
	// immutable image digest resolved BEFORE execution (C04).
	CapProvenanceRecords = "provenance-records"
	// attempt readiness.json: durable readiness evidence written exactly
	// when the health gate passes (C01-4).
	CapReadinessReceipts = "readiness-receipts"
	// previews are keyed by <app>-p-<hex8> of sha256(app NUL branch) —
	// branch-distinct identity with legacy adoption/ambiguity contract
	// (C06).
	CapPreviewCanonicalID = "preview-canonical-id"
	// repair-debt.json: durable record-write failure debt, repaired by
	// the next deploy before its own work (C01-6).
	CapRepairDebt = "repair-debt"
	// preview updates are blue/green: candidate readiness-gated before
	// the route switch; predecessor retired only after (C06).
	CapPreviewBlueGreen = "preview-blue-green"
	// structured error envelope on stderr under --json (X02 §2.3).
	CapErrorEnvelope = "error-envelope"
	// `app list --json` emits the MI-1 machine envelope.
	CapAppListMachine = "app-list-machine"
	// `server status --json` emits the MI-1 machine envelope.
	CapServerStatusMachine = "server-status-machine"
	// `teploy doctor [--json] [--server]`: read-only diagnostics with
	// stable check names, ok/warn/fail results, remediations, and 0/1
	// exit semantics — 2 never (that stays drift's) (C09).
	CapDoctorDiagnostics = "doctor-diagnostics"
	// `teploy plan --out` / `teploy apply <file>`: plans carry a binding
	// identity (effective-config digest, target version, build inputs,
	// server/app, state generation) and apply refuses — naming what
	// drifted — when anything moved since the plan (C05). Applied
	// releases carry provenance.plan_id.
	CapPlanApply = "plan-apply"
	// `preview deploy --base-domain/--http-only/--allow-ip`: tailnet
	// preview mode, persisted in the preview record (inherited by
	// updates); `preview list --json` rows carry url with the served
	// scheme (DELEGATED_DECISIONS §10).
	CapPreviewExposure = "preview-exposure"
	// `build --untrusted`: build steps in an isolated, egress-confined
	// builder on the server; build types it cannot isolate are refused.
	CapBuildUntrusted = "build-untrusted-v1"
	// `preview deploy --egress public|none|open`: previews run on a confined
	// network, public internet only unless the flag says otherwise.
	CapPreviewEgress = "preview-egress-v1"
	// `deploy|preview deploy|preview destroy --trigger-stdin --json`:
	// bounded immutable trigger admission converges on the TARGET's
	// resident state — durable per-operation receipts under the app
	// lease, replay reconciliation before any preparation, truthful
	// committed/not_committed/unknown results (final JSON on nonzero).
	// Agreed reserved interface: cli-trigger-convergence-proposal.json.
	CapTriggerConvergence = "trigger-convergence-v1"
	// Preview destruction compares the admitted ownership ID/generation
	// (and optional updated_at token) against authority re-read under the
	// same lease; a renewed preview is refused before any route, container
	// or authority effect — including between prune's listing and destroy.
	CapPreviewCompareDestroy = "preview-compare-destroy-v1"
	// Server event history (server-authority spec §2.6): every mutating
	// command appends to /deployments/.teploy/apps/<app>/events.jsonl and
	// `teploy events [--app] [--since-seq] --json` reads it.
	CapEventsV1 = "events-v1"
	// --actor <client>[:<label>] and --actor-op <id> are accepted on every
	// command and recorded with each event.
	CapActorFlagV1 = "actor-flag-v1"
	// CapConfigHomeV1: `teploy config get|set|edit|diff|history|restore|
	// pull|push|home|purge-history`, Teploy-home deploys (`deploy --app X`
	// with no folder; `--image T` commits image: T first), schema-v3 state
	// with tombstones, folder deploys refused for Teploy-home apps, and
	// `config home teploy --from-server` / `init --from-server` (a config
	// rebuilt from server records, accepted only when its digest matches
	// the running release).
	CapConfigHomeV1 = "config-home-v1"
	// CapLockWaitV1: global --wait <duration> waits for another operation's
	// app lock; a refusal names the holder (client and operation id).
	CapLockWaitV1 = "lock-wait-v1"
	// CapConfigMergeV1: `config merge --base <commit> --file - --json`
	// (read-only key-level three-way merge with the current config).
	CapConfigMergeV1 = "config-merge-v1"
	// CapConfigUnprivilegedV1: `config ... --unprivileged` refuses changes
	// that reach the host (dash editors without the admin capability).
	CapConfigUnprivilegedV1 = "config-unprivileged-v1"
	// CapDeployHomeV1: `deploy --app X --image T --home teploy` creates a
	// new app in Teploy home from the ad-hoc flags, then deploys it.
	CapDeployHomeV1 = "deploy-home-v1"
	// CapGitSourceV1: Teploy-home apps may build from a git repository
	// (`git:` config key): credential, mirror, archive into the attempt dir.
	CapGitSourceV1 = "git-source-v1"
	// CapTriggerPollV1: `trigger poll [--app|--all] [--now] [--hint]` is the
	// single admitter (dedup, watermark+ancestry, force-push refusal).
	CapTriggerPollV1 = "trigger-poll-v1"
	// CapUndeployedListV1: `app list --include-undeployed` returns
	// never-deployed and removed Teploy-home apps in an "undeployed" array.
	CapUndeployedListV1 = "undeployed-list-v1"
	// CapBackupTargetV1: one backup target per server, stored outside
	// /deployments (age-encrypted credentials) and read at run time:
	// `server backup-target set|show|unset`, backup/DR commands defaulting
	// to it, cron lines calling only `backup run`, and `backup-target set`
	// rewriting teploy-managed backup cron lines to that form.
	CapBackupTargetV1 = "backup-target-v1"
	// CapBackupJSONV1: `backup create|list|restore --json` emit parsed,
	// versioned envelopes (backup-json-v1 rows: id, kind, accessory,
	// size_bytes, created_at, key; schedules discovered from teploy cron
	// markers) and restore quiesces the app under its fenced lock.
	CapBackupJSONV1 = "backup-json-v1"
	// CapBackupFleetV1 is the fleet engine (Slice 4): `server backup-policy`
	// (one cron line, `backup run --all`, adopted containers, GFS, heartbeats),
	// `backup status --json`, `backup fetch`, `backup keygen`, payload encryption
	// (.age objects), per-database series (`--database`, `--adopted`) and
	// previous-prefix lookup. backup-status-envelope, backup-run-envelope and
	// backup-policy-envelope pin the JSON.
	CapBackupFleetV1 = "backup-fleet-v1"
	// CapSecretStdinV1: `secret set KEY --stdin` reads the value verbatim
	// from stdin (never argv), and secret set/get/list/rm/rotate accept
	// folderless `--app X --host S` (provider from the app's Teploy
	// config when present).
	CapSecretStdinV1 = "secret-stdin-v1"
	// CapReleasesJsonV1: `releases --app X --host S --json` lists release
	// records newest first with current/rollback_available (+reason); the
	// human form is a table.
	CapReleasesJsonV1 = "releases-json-v1"
	// CapRollbackJsonV1: `rollback [--to X] --json` emits the machine
	// result {app, server, from, to, ok}; failures keep the error
	// envelope.
	CapRollbackJsonV1 = "rollback-json-v1"
	// CapRedeployV1: `teploy redeploy [--app X --host S] [--json]`
	// redeploys the current release's recorded image with env re-resolved
	// from .env, secrets and the recorded config, through the fenced
	// deploy engine; static apps are refused.
	CapRedeployV1 = "redeploy-v1"
	// CapEnvConfigGuardV1: `env set`/`env unset` refuse keys declared
	// under env:/env_literal: by the app's Teploy-home config, pointing
	// at `teploy config set` / dash Settings.
	CapEnvConfigGuardV1 = "env-config-guard-v1"
	// CapDomainsCheckV1: `teploy domains check [--server X] [--app A]
	// [--log-window D] --json` reports DNS (public resolvers), Caddy certificate
	// failures and the route per (server, app, host); read-only, runs from the
	// caller over SSH with nothing new on the server.
	CapDomainsCheckV1 = "domains-check-v1"
	// CapServerAuditV1: `teploy server audit <server> --json` (read-only
	// findings with evidence and a remedy argv or null) and its remedies
	// `route remove --app X`, `releases prune --keep N` and
	// `server prune --build-cache --dangling`. keep_versions unset now means 5
	// after a notice period. server-audit-envelope pins the JSON.
	CapServerAuditV1 = "server-audit-v1"
	// CapServerSiblingsV1: `teploy server siblings <server> --json` —
	// read-only sibling discovery (Programme B): teploy products by the
	// dev.teploy.product label (container's own, else its image's) and the
	// forgejo family by its OCI image labels, each row with version hints,
	// the teploy app name when managed, and published-port hints. No
	// probing, no DNS, no env, no credentials: the consumer probes and
	// confirms; unrecognised dev.teploy.product values pass through
	// verbatim. siblings-envelope pins the JSON.
	CapServerSiblingsV1 = "siblings-v1"
	// CapBackupSetupV1: what Dash's simple backup setup calls.
	// `server backup-preflight [--install-tools] [--upgrade-binary] --json`
	// (read-only unless a flag says otherwise; failed probes read as unknown),
	// `backup head <key> --bytes N --json` (ranged read, never decrypts, own
	// prefixes only) and `backup run --all --detach --json` (survives the
	// connection, same lock). `backup-target owners` skips previous locations
	// it cannot reach and `--clear` takes --json and no longer stops partway.
	// backup-preflight-envelope, backup-head-envelope and backup-detach-envelope
	// pin the JSON.
	CapBackupSetupV1 = "backup-setup-v1"
	// CapCloudV1: `teploy cloud` (Teploy Cloud managed servers). Every
	// --json document carries machine_interface: `cloud status`
	// (cloud-status-envelope; exits 0 under --json, the key check is in the
	// document), `cloud servers` (cloud-servers-envelope), `cloud regions`
	// without/with --provider (cloud-providers-envelope /
	// cloud-regions-envelope), `cloud sizes` (cloud-sizes-envelope),
	// `cloud server create|attach --yes --no-setup --json`
	// (cloud-server-result, printed whenever a server exists, with ok,
	// error and the resume argv) and `cloud server delete --yes --json`
	// (cloud-server-delete-result). `server create` sends its purchase once
	// and never re-posts it; an unknown outcome is reconciled by listing
	// and adopting the one new server of the name, else uncertain-outcome.
	CapCloudV1 = "cloud-v1"
	// CapSandboxV1: `teploy sandbox` — sandboxes on a server the user
	// manages (early access, self-hosted). The engine is the teploy-sandbox
	// daemon, reached over the SSH connection; the install is a pinned
	// release whose binary is checked against the hash this CLI pins for
	// it. Every --json document carries
	// machine_interface: sandbox-run-result (`new|stop|resume|fork --json`),
	// sandbox-runs-envelope (`ls --json`, with the engine's driver),
	// sandbox-exec-result (`exec --json`: captured output had from the
	// engine byte for byte (stdout_base64/stderr_base64 when a stream is
	// not valid UTF-8), printed only once the engine took the command;
	// exit_code null when the stream died before the exit),
	// sandbox-destroy-result (`rm --yes --json`),
	// sandbox-copy-result (`cp --json`) and sandbox-host-result (`host
	// --yes --json`: install, upgrade, repair, start or unchanged). An engine that
	// is not installed, not running, or without the driver asked for, and
	// a CLI build with no pinned hash for the engine release, are
	// error-envelope code `unsupported`; a create, fork or exec whose
	// outcome is unknown is `uncertain-outcome`; the engine's 409 is
	// `conflict`; a command run by `exec` that exited nonzero, or whose
	// timeout ended it, is `command-failed` (teploy exits with the
	// command's status; 255 for a failure of its own). Event kind
	// `sandbox.host` under `_fleet`.
	CapSandboxV1 = "sandbox-v1"
)

// MachineCapabilities returns every capability token this build
// advertises, sorted; `version --json` emits it verbatim.
func MachineCapabilities() []string {
	tokens := []string{
		CapEnvSetStdin,
		CapKvSetStdin,
		CapTemplateVarStdin,
		CapServerRename,
		CapServerUpdate,
		CapAutodeployRedeploy,
		CapHealthModes,
		CapProvenanceRecords,
		CapReadinessReceipts,
		CapPreviewCanonicalID,
		CapRepairDebt,
		CapPreviewBlueGreen,
		CapErrorEnvelope,
		CapAppListMachine,
		CapServerStatusMachine,
		CapDoctorDiagnostics,
		CapPlanApply,
		CapPreviewExposure,
		CapBuildUntrusted,
		CapPreviewEgress,
		CapTriggerConvergence,
		CapPreviewCompareDestroy,
		CapEventsV1,
		CapActorFlagV1,
		CapConfigHomeV1,
		CapUndeployedListV1,
		CapLockWaitV1,
		CapConfigMergeV1,
		CapConfigUnprivilegedV1,
		CapDeployHomeV1,
		CapGitSourceV1,
		CapTriggerPollV1,
		CapBackupTargetV1,
		CapBackupJSONV1,
		CapBackupFleetV1,
		CapSecretStdinV1,
		CapReleasesJsonV1,
		CapRollbackJsonV1,
		CapRedeployV1,
		CapEnvConfigGuardV1,
		CapDomainsCheckV1,
		CapServerAuditV1,
		CapServerSiblingsV1,
		CapBackupSetupV1,
		CapCloudV1,
		CapSandboxV1}
	sort.Strings(tokens)
	return tokens
}
