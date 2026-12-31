# AgentOps-Runtime

Rust runtime that turns recurring agent-workflow failure modes into
registered **gates** — one mechanism, one crate — executed through host
adapters. The minimal ReAct agent (Pi) is the design baseline; every gate
is defined against what a plain agent loop provably emits.

Design premise: **the runtime language is maximal** — gates define full
semantics and host adapters project the subset each host can express.
The complementary bottom-up direction (agent-native capability lifted
into a common language) is
[Adapter-For-All-Agents](https://github.com/Sublica/Adapters-for-All-Agents)
(`a4aa`) and
[Agents-With-Profiles](https://github.com/Sublica/Agents-with-Profiles)
(`agents-with-profiles`). See
[docs/design-direction.md](docs/design-direction.md).

AOR owns host-neutral workflow gate contracts, findings and evidence references.
The host owns operation execution, durable workflow execution, and enforcement.
Lifecycle hook declarations, installation, and hook DSL lowering belong to
external hook engines; AOR may consume lifecycle observations without duplicating
those adapters. AOR does not implement repository-content auditing, reviewer
agents, audit policy distribution, or publication custody. AOR evidence checks do
not replace an independent content audit, and an audit receipt does not grant
permission to publish.

```
Pi agent (baseline executor)
        │
AgentOps-Runtime (this repo)
  aor            core contracts + in-memory test implementations
  aor-<gate>     one crate per mechanism — policy only, no host code
  aor-defense-core  standalone command analysis and hook verdicts
  aor-store      SQLite adapter
  aor-migrate    import utility
  aor-runtime    only all-gate assembly + CLI/stdio
        │
┌───────┴────────┐
managed-dispatch    hook-observe       outbound-boundary
fail-closed      observe + events     fail-closed checker
managed agents   arbitrary hosts      push / PR / release
```

## Consumption

Use the Rust SDK, one-shot CLI or resident `aor serve` stdio protocol.
[Integration modes](docs/integration-modes.md) describes their contracts,
persistence boundaries and host-owned enforcement.

Run the [SDK example](crates/aor-runtime/examples/sdk.rs) from this checkout:

```sh
cargo run -p aor-runtime --example sdk
```

It selects one gate and then dispatches through the assembled runtime using
in-memory fixtures, not durable production storage.

## Runtime rules in 0.5.1

Only the defense gate can produce a refusal. Workflow issues, missing evidence,
lease conflicts and runtime rules produce information or warnings. A human
decision request carries `directive.host_target_state = "suspended"`. The host
decides how to pause the session.

Load a JSON rule set or a TOML document like this one with
`aor rules load <path>`. The CLI reads the file once and updates SQLite.
Use `aor rules list` to inspect lifecycle and effectiveness metrics.

```toml
[[rules]]
id = "poll"
title = "Repeated status checks"
signal = "tool_executed"
[rules.matcher]
tool_names = ["status"]
[rules.threshold]
min_hits = 3
window_turns = 5
cooldown_turns = 1
[rules.action]
kind = "emit_advisory"
template = "{{subject}} ran {{hits}} times. Wait for completion."
```

By default, a threshold crossing issues guidance, a second strike requests
an auxiliary review, and a further failure or disputed review requests a human
decision. Rules can request review on the first strike. Adaptive rules begin
in trial and retire on a single human override. Pinned rules stay enabled.
Only a live rule matching the tool signal takes over repeated-call checks.
Retired, suppressed and idle-only rules leave the static threshold in effect.
See [integration modes](docs/integration-modes.md) for feedback and transfer.

## Gates

| gate | crate | mechanism |
|---|---|---|
| handoff | `aor-handoff` | conclusion/verified/file-status index; digest-bound references replace paraphrase |
| dispatch | `aor-dispatch` | dispatch contract: completion channel, exclusive writes, acceptance |
| payload | `aor-payload` | handoff/dispatch payload budget; windowed reads; oversized-input split with structured repairs |
| verify | `aor-verify` | targeted checks free; full regression once; HEAD-bound evidence with digest |
| close | `aor-close` | stale delivery harvest; main/worktree reconciliation; evidence-bound DoD |
| decision | `aor-decision` | decision artifacts with stable id+digest; reference, not paraphrase |
| defense | `aor-defense` | checks commands and upstream verdicts for destructive actions, inbound deletion and defense tampering, with redacted evidence |
| resource | `aor-resource` | manifest-declared shared/exclusive resources; intersection checks; exclusive-lease renewal diagnostics |
| wait | `aor-wait` | completion notifications over polling; bounded backoff |

## Evidence binding and rejection codes

Durable evidence is an artifact plus its sha256. A reference without a
digest cannot prove what it points at, so `aor-handoff`, `aor-verify`
and `aor-close` bind claims to artifact bytes and report findings with
stable, machine-readable codes (`handoff.*`, `verify.*`, `close.*`).
Evidence gaps yield `Warn`. The host owns execution.

The 0.5.1 defense gate uses [`aor-defense-core` 0.1.1](crates/aor-defense-core/README.md).
Hosts can use the [defense API](docs/defense-api.md) without linking the
runtime or its SQLite adapter.

`aor-defense` checks dispatch, tool-call and verify events. It combines
structured verdicts with checks on the original payload. Each decision binds
the input digest to a `defense/<trace-or-timestamp>-<digest-prefix>.json`
artifact. Command text and free-form reasons stay out of these artifacts.
When credential markers are present, the runtime logs the observation digest
and verification evidence replaces sensitive commands with their digest.
Hosts must still keep credentials out of identifiers and metadata.

`aor-verify` writes `verify/objects/<sha256>.json` when both
`head_sha` and `result` are present. A half-declared binding, an
invalid HEAD or an empty result produces a `Warn` finding and no artifact.

The verification ID is `verify-<sha256>` with the full digest of the stored bytes.
The verify record pairs the artifact path with a JSON summary containing
`task`, `head_sha` and `sha256`. Repeated checks preserve prior evidence.
The runtime resolves IDs from the ledger even if the ID index is lost.
Legacy short IDs still resolve when unambiguous.

Pass `verification_id` to close a specific run. With only `todo_id`, the
runtime selects the newest record for that task on a single HEAD. Specify
`head_sha` or an ID when multiple HEADs match. A host can also supply the
artifact and digest directly.

```json
{
  "todo_id": "task-1",
  "verify_artifact": "verify/objects/<sha256>.json",
  "verify_sha256": "<sha256 hex of the artifact bytes>",
  "head_sha": "0123456789abcdef"
}
```

`aor-close` rejects a missing artifact, missing/malformed/mismatched
digest, non-substantive evidence (empty command or HEAD), a task or
HEAD that does not match `todo_id`/`head_sha`, or a non-passing
verification result. Each gap produces a `Warn` finding with a
`close.*` code. `aor-handoff` applies the same digest rule to
`handoff_index`/`handoff_ref`.

## Structured repair suggestions

Findings that have a mechanical fix carry a `repairs` array. Each entry is
`{action, message, params}`: `action` is a stable id a host can switch on,
`params` is the machine-readable payload, and `message` is the
human-facing instruction.

- `aor-payload` attaches `payload.split_task` (`tier`, `size_bytes`,
  `budget_bytes`, `overflow_bytes`), `payload.window_read`, and — for
  oversized inline content — `payload.path_reference` (`field`,
  `content_bytes`, `budget_bytes`). The same repair set is produced for a
  handoff body at `compact` and for a dispatch payload.
- `aor-resource` attaches `resource.renew_lease` and
  `resource.release_lease` to `resource.lease_expired`, and
  `resource.renew_lease` to `resource.lease_expiring`. The parameters name
  the exclusive resource, its `expires_ms`, the evaluation `now_ms`, and
  the remaining or overdue milliseconds.

Lease entries in `active_leases` may be strings or objects carrying
`name`, `expires_ms`, `acquired_ms` and `renewals`; `now_ms` and
`renew_lead_ms` override the evaluation clock and warning window.

## Trace ledger and temporary worktree cleanup

Records optionally carry the host trace they belong to. An event detail may
set `trace_id`, `traceId` or `trace`; the runtime stamps that id on every
record the event causes, and `aor-store` indexes `records(trace_id, ts_ms)`.
Query one trace newest-first with `aor records --trace <id>` (stdio:
`{"method":"records","params":{"trace_id":"..."}}`), optionally combined
with `--gate`.

Temporary worktree sandboxes are leases with a teardown contract.
`aor-resource` reads `worktrees` on a dispatch event. A sandbox whose
`state` is `failed`, `aborted`, `cancelled`, `timed_out` or `expired`, or
whose `expires_ms` has passed, produces a Warn
`resource.worktree_cleanup_required` finding. Its
`resource.cleanup_worktree` repair names the path, branch, `rollback_to`
base commit, force removal and branch deletion, so the host's teardown is
deterministic instead of guessed. The host then reports `worktree_cleanup`
(`removed`, `branch_deleted`, `dirty`): a claim that leaves a directory,
branch or dirty worktree behind, omits `branch_deleted`, or names a
different branch is Warn `resource.worktree_residue`, while a complete
claim is Info `resource.worktree_clean`. Send the cleanup
assertion with the same `trace_id` to keep acquire → timeout/failure →
cleanup evidence in one ledger chain.

## Enforcement model

Gate definitions are host-neutral. The same gate runs at different
strengths depending on which adapter executes it:

- `managed-dispatch` — a managed host owns the dispatch itself, so profiles here
  may fail closed on defense refusals.
- `hook-observe` — a lifecycle-hook host observes and raises threshold
  events; it never blocks native host behavior.
- `outbound-boundary` — outbound checkers; the executor owns
  defense refusals.

Every channel a gate applies to is declared in the gate's `profiles`;
partial support is `Incomplete`, never silently dropped.

## Storage

The CLI's SQLite store is the single source of truth — `records`
(trace-indexed), `observations` (tamper-evident hash-chained), `counters`,
`todos`, `memory`. Migration 4 adds `runtime_rules`, `trajectory_signals`,
`evolution_strikes` and `workspace_priors`. Keep the database and artifacts
outside Git worktrees. Markdown,
dashboards and any vault export are read-only projections. Existing
ledgers and curated notes migrate through `aor import`.

Pass `aor --data-dir <absolute-dir> [--config <file>] <command>` to select
the store and trusted JSON configuration. Without `--data-dir`, the CLI uses
`.agentops` under an absolute `HOME` or `USERPROFILE`. Without a valid root,
store access and updates fail. The optional default file is `config.json` in
the data directory. A named file must exist. For example:

```json
{"storage":{"database":"ledger/agentops.db"},"auto_update":{"demo":false}}
```

`storage.database` is absolute or relative to the data directory and defaults
to `agentops.db`. Artifacts stay under `artifacts/` in that directory, even
when the database is elsewhere. `aor update` uses the same configuration
and writes observations to the selected database. `auto_update` entries name
executables, not shell commands; relative paths require an account home.
`aor-store` commits each migration with its ledger row and SQLite header
and refuses newer database formats. Do not point the CLI at another service's
managed database. An embedded host supplies the `Store` and `ArtifactSink`
boundaries and owns their durability.

## Verify

`scripts/verify.sh` — fmt + clippy + tests.
