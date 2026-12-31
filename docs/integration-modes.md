# Integration modes

Consume AOR through the Rust SDK, the one-shot CLI or the resident stdio
service. All expose host-neutral gate findings; the host owns the operation
and decides how to enforce the verdict.

## SDK — embed the crates

Depend on `aor` and the independent `aor-<gate>` policy crates you need, or
use `aor-runtime` for the all-gate assembly. The complete runnable
[SDK example](../crates/aor-runtime/examples/sdk.rs) calls
`aor_handoff::HandoffGate.observe(&event, &mut context)` through the `Gate`
trait, then `Runtime::new(store, artifacts)` and `Runtime::dispatch(&event)`:

```sh
cargo run -p aor-runtime --example sdk
```

The example uses public `aor::mem::{MemStore, MemArtifacts, TestContext}`.
It is an in-memory fixture, not durable production storage. For a selected
gate, the host supplies a `GateContext` and persists its emitted records;
the assembled runtime accepts boxed `Store` and `ArtifactSink` implementations
and persists observations and emitted records through them.

`Runtime::dispatch` records host-supplied observations. A `verify` detail
containing a command and result does not execute that command or prove a
check ran; the host owns execution and the truth of the supplied evidence.

## CLI — one invocation per operation

The `aor` binary is supplied by `aor-runtime`. Event names are `dispatch`,
`compact`, `verify`, `close` and `toolcall`.

```sh
aor check compact '{}'        # verdict: warn; exits 10
aor observe toolcall '{}'     # records the observation and prints findings
aor sweep                    # runs gate sweeps and prints findings
aor records --gate verify --limit 10
```

`check` prints human-readable findings and a `verdict: allow|warn|refuse`
line. Exit codes are **0 allow, 10 warn, 20 refuse**. Invocation or runtime
errors are not gate verdicts; an unknown event fails without a verdict.
`observe` does not apply `check`'s verdict exit mapping. The host must
interpret the result and enforce its own operation, rather than treating
every process failure as refusal or every completed observation as permission.

`aor records --trace <id>` (or `--trace <id> --gate <gate>`) projects one
trace newest-first. An event detail may carry `trace_id`, `traceId` or
`trace`; the runtime stamps it on every record the event causes.

Findings may carry a stable rejection code (for example
`close.verification_missing`); `check` renders it in brackets. A finding
with a mechanical fix also carries `repairs`, an array of
`{action, message, params}` entries. `action` and `params` are stable per
gate (for example `resource.renew_lease` with `resource`, `expires_ms`
and `remaining_ms`), so a host can act without parsing `message`.
`resource.cleanup_worktree` carries the deterministic sandbox teardown
plan (`path`, `branch`, `rollback_to`, `force`, `delete_branch`, `reason`)
and `resource.verify_worktree_cleanup` names the evidence fields to report
back. A cleanup claim must positively report `branch_deleted` and, when it
names a `branch`, that branch must match the lease it resolves; an omitted
or contradictory claim is `resource.worktree_residue`, never
`resource.worktree_clean`. A close
without a digest-bound verification artifact yields `Warn`, so `check close`
exits 10. Exit 20 for a gate verdict is reserved for defense. See the README's
evidence-binding contract for the accepted artifact and digest fields.

The separate operator utility `aor update` executes explicitly configured
updater scripts. It is not required for gate consumption and is not exercised
by these examples.

## Rule management in 0.5.0

```sh
aor rules load rules.toml
aor rules list --scope demo
aor rules false-positive poll --scope demo
aor rules override poll --scope demo
aor rules export
aor rules import bundle.json
```

Load accepts JSON with a `rules` array and TOML with `[[rule]]` or `[[rules]]`.
It upserts each scope and ID, preserving metrics and leaving other rules alone.
Use `--revive-deactivated` to reactivate a suppressed or retired rule.
An omitted or empty scope is global. A scoped list includes global rules.
Feedback selects the matching workspace rule first, then the global rule.

Export prints JSON to stdout. It includes rules, metrics and workspace priors.
It excludes trajectory bodies and strikes, hashes path scopes to `scope:<16-hex>`
and scrubs sensitive strings and keys. Import verifies `bundle_sha256` over
the JSON pair of rule and prior arrays, preserves existing local rules and
upserts priors. The digest detects edits. It does not authenticate a sender.

## Resident stdio — `aor serve`

A non-Rust host can keep one `aor serve` process open and send one NDJSON
request per stdin line:

```json
{"id":1,"method":"check","params":{"kind":"compact","detail":{}}}
```

The response has `id: 1` and a `result` object containing `findings` and
`verdict: "warn"`; the host decides whether to continue.

| Method | Parameters | Result object |
|---|---|---|
| `observe`, `check` | `kind`, `detail` | `findings`, `verdict` |
| `sweep` | none | `findings` |
| `rules.load` | `source` text, `rules` array or local `path`, optional `revive_deactivated` | `loaded` count |
| `rules.list` | optional `workspace_scope` | `rules` |
| `rules.override` | `rule_id`, optional `workspace_scope` | `ok` |
| `rules.feedback` | feedback fields below | optional `directive` |
| `rules.export` | none | sanitized bundle |
| `rules.import` | `bundle` | `rules_imported`, `priors_imported` |
| `records` | optional `gate`, `trace_id`/`traceId`/`trace`, `limit` (default 50) | `records` |

Replies are `{"id":...,"result":...}` or `{"id":...,"error":"..."}`.
IDs are echoed as JSON values, not coerced to strings. A malformed line
produces an `id: null` error and the process continues with later requests;
an unknown method produces an error with its request ID. Close stdin and
await normal exit when finished. The resident service avoids reopening the
store for each request; it does not execute host operations.

Use `workspace_scope`, `session_key` (or event trace ID) and increasing
`turn_seq` values to isolate sessions and drive turn windows. When a passing verification
supplies a turn number, only the next turn earns resolution credit. A later
pass resets strikes without incrementing that metric. A tool call
can include `idle_ms` or a creation report such as `"schema_created":true`.
A verify failure can include `fingerprint`. Only consecutive matching
fingerprints count toward a repeated failure. The built-in polling advisory
applies when no tool or idle rules are loaded for that scope.

An explicit `detail.trajectory_signal` replaces inference for that signal
kind. Use `detail.rule_feedback` or send feedback directly. For example:

```json
{"id":2,"method":"check","params":{"kind":"tool-call","detail":{"trace":"t","turn_seq":3,"trajectory_signal":{"kind":"tool_executed","subject":"status"}}}}
{"id":3,"method":"rules.feedback","params":{"kind":"turn_resolution","session_key":"t","resolved":true}}
{"id":4,"method":"rules.feedback","params":{"kind":"false_positive","rule_id":"poll"}}
```

Use `kind: "auxiliary_review"` with `session_key`, `rule_id` and an `outcome`
object. Outcome kinds are `confirmed_issue` with optional `guidance`,
`dismissed_false_positive`, or `disputed` with a `summary`. A dispute returns
a suspension request. Directive findings remain warnings.

## Persistence and enforcement

CLI and stdio modes accept `--data-dir <absolute-dir>` (default `~/.agentops`)
and `--config <file>` (default `config.json` in that directory). Use the same
options on each invocation to share records. `storage.database` overrides
`agentops.db`; relative database paths and `artifacts/` use the data directory,
not the configuration file's directory. Only the default config can be absent.
`aor-store` opens its own schema and runs its migrations: use an AOR-owned
data directory, never another service's managed database. An embedded host
supplies its own `Store`/`ArtifactSink` boundary instead of redirecting the
CLI into an unrelated store.

Architecture guarantees apply in every mode:

- **Gate independence** — `aor-<gate>` depends on `aor` core alone; a
  gate's failure never reaches a sibling. SDK hosts can depend only on the
  gates they enforce.
- **Enforcement ownership** — gates emit findings and verdicts; they never
  block host operations. Fail-closed execution belongs to the host's own
  executor per channel (`managed-dispatch`, `outbound-boundary`);
  `hook-observe` only observes, collects and raises threshold events.
- **Declared coverage** — each gate's `DESCRIPTOR.profiles` names the
  channels it implements; `Incomplete` is reported, never hidden.

## Skills

- [SDK skill](../skills/sdk/SKILL.md) — gate selection, findings, store
  injection and channel profiles.
