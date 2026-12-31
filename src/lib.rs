//! aor — AgentOps-Runtime core contracts.
//!
//! The runtime owns gate orchestration logic; host adapters own execution
//! strength. Every gate is its own crate (`aor-<gate>`) depending on `aor`
//! and nothing else. This crate holds only gate-neutral machinery: the
//! gate contract, event/finding/record types, the `Store` and
//! `ArtifactSink` traits, the `Threshold` primitive (collect to a
//! threshold, then emit — never block), shared evidence-binding
//! machinery, and in-memory implementations for gate tests and dry runs.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

pub mod rules;
pub use rules::*;

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug)]
pub struct Error(pub String);

impl Error {
    pub fn msg(m: impl Into<String>) -> Self {
        Self(m.into())
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Error {}

/// Unix epoch milliseconds — the runtime's single timestamp unit.
pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

/// Lowercase hex sha256 of raw evidence bytes. Evidence producers and
/// consumers share this one digest form so a declared digest never drifts
/// from the bytes an artifact sink stores.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Whether `value` is the canonical 64-character hexadecimal sha256 form.
pub fn is_sha256_hex(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit())
}

/// The host-supplied trace id carried by an event detail object.
///
/// Accepts `trace_id`, `traceId` or `trace`, in that order. The value is
/// trimmed and an empty value is treated as absent, so a host can pass an
/// unresolved placeholder without creating an empty trace bucket.
pub fn trace_id_from_detail(detail: &serde_json::Value) -> Option<String> {
    ["trace_id", "traceId", "trace"]
        .iter()
        .find_map(|key| detail.get(*key).and_then(serde_json::Value::as_str))
        .map(str::trim)
        .filter(|trace| !trace.is_empty())
        .map(str::to_string)
}

/// A reference to durable evidence: an artifact id plus the digest the
/// caller declares for its bytes. Gates bind claims to artifacts through
/// this pair; a bare reference cannot prove what it points at.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct EvidenceRef {
    /// Artifact id understood by the host's `ArtifactSink`.
    pub artifact: String,
    /// Declared lowercase hex sha256 of the artifact bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
}

impl EvidenceRef {
    pub fn new(artifact: impl Into<String>, sha256: Option<String>) -> Self {
        Self {
            artifact: artifact.into(),
            sha256,
        }
    }

    /// Parse an evidence reference from host JSON. Accepts a bare artifact
    /// string (no digest) or an object with `artifact`/`id` and
    /// `sha256`/`digest` keys. Empty artifact values yield `None`.
    pub fn from_value(value: &serde_json::Value) -> Option<Self> {
        match value {
            serde_json::Value::String(artifact) if !artifact.trim().is_empty() => Some(Self {
                artifact: artifact.clone(),
                sha256: None,
            }),
            serde_json::Value::Object(map) => {
                let artifact = map
                    .get("artifact")
                    .or_else(|| map.get("id"))
                    .and_then(|v| v.as_str())?
                    .trim();
                if artifact.is_empty() {
                    return None;
                }
                let sha256 = map
                    .get("sha256")
                    .or_else(|| map.get("digest"))
                    .and_then(|v| v.as_str())
                    .map(str::to_string);
                Some(Self {
                    artifact: artifact.to_string(),
                    sha256,
                })
            }
            _ => None,
        }
    }

    /// Check the reference against the sink. A confirmed absence is reported as
    /// `ArtifactMissing`; the caller turns the result into a coded finding.
    pub fn check(&self, artifacts: &dyn ArtifactSink) -> Result<EvidenceCheck> {
        let bytes = match artifacts.read_optional(&self.artifact)? {
            Some(bytes) => bytes,
            None => return Ok(EvidenceCheck::ArtifactMissing),
        };
        Ok(self.check_bytes(&bytes))
    }

    /// Check the same snapshot the caller will parse.
    pub fn check_bytes(&self, bytes: &[u8]) -> EvidenceCheck {
        let Some(declared) = self.sha256.as_deref() else {
            return EvidenceCheck::DigestMissing;
        };
        if !is_sha256_hex(declared) {
            return EvidenceCheck::DigestMalformed;
        }
        let computed = sha256_hex(bytes);
        if declared.eq_ignore_ascii_case(&computed) {
            EvidenceCheck::Verified
        } else {
            EvidenceCheck::DigestMismatch {
                declared: declared.to_string(),
                computed,
            }
        }
    }
}

/// Outcome of verifying an [`EvidenceRef`] against an artifact sink.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum EvidenceCheck {
    /// Artifact exists and its bytes match the declared digest.
    Verified,
    /// The sink has no artifact under the referenced id.
    ArtifactMissing,
    /// The reference carries no digest, so it cannot be verified.
    DigestMissing,
    /// The declared digest is not a 64-character hex sha256.
    DigestMalformed,
    /// The artifact exists but does not match the declared digest.
    DigestMismatch { declared: String, computed: String },
}

/// The verification evidence record shared by the verify producer and the
/// close consumer. Kept in core because two gate crates must agree on the
/// binding schema without importing each other's internals.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct VerificationEvidence {
    pub task: String,
    pub head_sha: String,
    #[serde(serialize_with = "serialize_command")]
    pub command: String,
    pub result: String,
    pub ts_ms: u64,
}

// Free text may include quoted, multiline or split credentials. Once a marker
// is present, retain the digest of the whole field instead of guessing where
// a value ends. Classification still runs on the original command.
fn credential_marker(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    lower
        .split(|c: char| !c.is_ascii_alphanumeric())
        .any(|word| word.ends_with("token"))
        || [
            "bearer",
            "authorization:",
            "private key",
            "private_key",
            "private-key",
            "privatekey",
            "api_key",
            "api-key",
            "apikey",
            "password",
            "passwd",
            "secret",
            "access_key",
            "access-key",
            "accesskey",
        ]
        .iter()
        .any(|marker| lower.contains(marker))
}

fn serialize_command<S: serde::Serializer>(
    command: &str,
    serializer: S,
) -> std::result::Result<S::Ok, S::Error> {
    if credential_marker(command) {
        serializer.serialize_str(&format!(
            "[redacted] sha256 {}",
            sha256_hex(command.as_bytes())
        ))
    } else {
        serializer.serialize_str(command)
    }
}

impl VerificationEvidence {
    /// Canonical JSON form written to the artifact sink.
    pub fn to_json(&self) -> Result<String> {
        serde_json::to_string(self)
            .map_err(|e| Error::msg(format!("serialize verification evidence: {e}")))
    }

    /// Lowercase hex sha256 of the canonical JSON — what a close request
    /// declares as the evidence digest.
    pub fn digest(&self) -> Result<String> {
        Ok(sha256_hex(self.to_json()?.as_bytes()))
    }

    /// Whether the recorded outcome counts as a passing check.
    pub fn is_passing(&self) -> bool {
        verification_passed(&self.result)
    }
}

/// Passing verification vocabulary. Producers store the host's `result`
/// verbatim; consumers use this one rule to decide whether it proves
/// completion. Anything unrecognized is not passing.
pub fn verification_passed(result: &str) -> bool {
    matches!(
        result.trim().to_ascii_lowercase().as_str(),
        "pass" | "passed" | "ok" | "success" | "succeeded"
    )
}

/// Structured verify record summary. The record's artifact field holds
/// the sink reference. No command or result is needed to select a run.
#[derive(Debug, Serialize, Deserialize)]
pub struct VerificationBinding {
    pub task: String,
    pub head_sha: String,
    pub sha256: String,
}

/// New handles carry the entire digest. The runtime also reads legacy short IDs.
pub fn verification_id_for_digest(digest: &str) -> String {
    format!("verify-{}", digest.to_ascii_lowercase())
}

fn immutable_artifact(id: &str) -> bool {
    // Filesystems may resolve case variants to the same object.
    let mut parts = id.split('/');
    parts
        .next()
        .is_some_and(|s| s.eq_ignore_ascii_case("verify"))
        && parts
            .next()
            .is_some_and(|s| s.eq_ignore_ascii_case("objects") || s.eq_ignore_ascii_case("ids"))
}

/// Execution channel a gate profile targets. Strength is decided by the
/// host adapter that runs the profile, not by the gate definition.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Enforcement {
    /// Managed-dispatch channel. The host executes the dispatch itself, so a
    /// profile here may fail closed.
    ManagedDispatch,
    /// Lifecycle-hook observation channel. Observation, collection and
    /// threshold-triggered events only; never blocks native host behavior.
    HookObserve,
    /// outbound boundary. Fail-closed checker entry for
    /// irreversible operations (push / PR / release).
    OutboundBoundary,
}

/// Implementation state of a declared profile. Partial support is declared
/// as `Incomplete`; a profile is never silently dropped.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ProfileState {
    Implemented,
    Incomplete,
}

/// One enforcement profile a gate declares.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Profile {
    pub enforcement: Enforcement,
    pub state: ProfileState,
}

impl Profile {
    pub const fn new(enforcement: Enforcement, state: ProfileState) -> Self {
        Self { enforcement, state }
    }
}

/// Static identity and declared coverage of a gate. Gate crates expose
/// theirs as a `pub const DESCRIPTOR` plus `pub fn descriptor()`.
#[derive(Clone, Debug)]
pub struct GateDescriptor {
    /// Stable gate id, e.g. `"handoff"`. Matches the crate suffix.
    pub name: &'static str,
    pub summary: &'static str,
    /// Every enforcement channel the gate applies to. Empty is a bug:
    /// a gate with no channel does nothing anywhere.
    pub profiles: &'static [Profile],
}

/// What kind of lifecycle/tool moment an event represents.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EventKind {
    /// Before a sub-agent dispatch.
    Dispatch,
    /// Before context compaction or session handoff.
    Compact,
    /// Before a verification command runs.
    Verify,
    /// Before a delivery/task is marked closed.
    Close,
    /// Any other intercepted tool call.
    ToolCall,
    /// Periodic runtime sweep tick (not host-driven).
    Sweep,
}

/// Lifecycle or tool event delivered to observing gates. `detail` is
/// host-provided JSON; gates document the fields they read.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Event {
    pub kind: EventKind,
    #[serde(default)]
    pub detail: serde_json::Value,
    pub ts_ms: u64,
}

impl Event {
    /// Observation for durable storage. Keep credential-bearing inputs out of
    /// the log even when the host records the event before running any gates.
    pub fn observation_detail(&self) -> std::borrow::Cow<'_, serde_json::Value> {
        if matches!(
            self.kind,
            EventKind::Dispatch | EventKind::ToolCall | EventKind::Verify
        ) || self.detail.get("trajectory_signal").is_some()
            || self.detail.get("rule_feedback").is_some()
        {
            let input = self.detail.to_string();
            if credential_marker(&input) {
                return std::borrow::Cow::Owned(serde_json::json!({
                    "redacted": true, "input_sha256": sha256_hex(input.as_bytes())
                }));
            }
        }
        std::borrow::Cow::Borrowed(&self.detail)
    }

    pub fn new(kind: EventKind, detail: serde_json::Value) -> Self {
        Self {
            kind,
            detail,
            ts_ms: now_ms(),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Severity {
    Info,
    Warn,
    High,
}

/// One machine-readable repair step attached to a [`Finding`]. A host can
/// switch on `action` and consume `params` without parsing `message`; the
/// message stays the human-facing instruction.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Repair {
    /// Stable action id, e.g. `"payload.split_task"`.
    pub action: String,
    /// Human-facing one-line instruction for this action.
    pub message: String,
    /// Action parameters (budgets, resource names, deadlines, ...).
    /// Absent when the action needs no values.
    #[serde(default, skip_serializing_if = "serde_json::Value::is_null")]
    pub params: serde_json::Value,
}

impl Repair {
    pub fn new(action: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            action: action.into(),
            message: message.into(),
            params: serde_json::Value::Null,
        }
    }

    /// Attach the machine-readable parameters for this action.
    pub fn with_params(mut self, params: serde_json::Value) -> Self {
        self.params = params;
        self
    }
}

/// A gate output. Gates emit findings; whether a finding blocks is the
/// host channel's decision, never the gate's. `code` is the stable,
/// machine-readable rejection code for findings a host must act on; it is
/// absent on purely informational findings. `repairs` carries structured
/// remediation steps — present only when the gate can name a concrete fix.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Finding {
    pub gate: &'static str,
    pub severity: Severity,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    pub message: String,
    /// Optional durable artifact backing this finding.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact: Option<String>,
    /// Optional full evidence reference (`{ artifact, sha256 }`) produced
    /// with this finding so downstream consumers do not need to reconstruct
    /// the digest from a summary string.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence: Option<EvidenceRef>,
    /// Optional opaque verification handle resolving to `evidence`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verification_id: Option<String>,
    /// Structured repair steps, in the order a host should consider them.
    /// Empty when the finding is informational or has no mechanical fix.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub repairs: Vec<Repair>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub directive: Option<Box<RuntimeDirective>>,
}

impl Finding {
    pub fn new(gate: &'static str, severity: Severity, message: impl Into<String>) -> Self {
        Self {
            gate,
            severity,
            code: None,
            message: message.into(),
            artifact: None,
            evidence: None,
            verification_id: None,
            repairs: Vec::new(),
            directive: None,
        }
    }

    /// A finding carrying a stable rejection/acceptance code.
    pub fn coded(
        gate: &'static str,
        severity: Severity,
        code: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            code: Some(code.into()),
            ..Self::new(gate, severity, message)
        }
    }

    /// Attach a code to an existing finding.
    pub fn with_code(mut self, code: impl Into<String>) -> Self {
        self.code = Some(code.into());
        self
    }

    /// Attach a full evidence reference (and mirror its artifact id).
    pub fn with_evidence(mut self, evidence: EvidenceRef) -> Self {
        self.artifact = Some(evidence.artifact.clone());
        self.evidence = Some(evidence);
        self
    }

    /// Attach an opaque verification identifier.
    pub fn with_verification_id(mut self, verification_id: impl Into<String>) -> Self {
        self.verification_id = Some(verification_id.into());
        self
    }

    /// Attach one structured repair step.
    pub fn with_repair(mut self, repair: Repair) -> Self {
        self.repairs.push(repair);
        self
    }

    /// Attach structured repair steps in host consideration order.
    pub fn with_repairs(mut self, repairs: impl IntoIterator<Item = Repair>) -> Self {
        self.repairs.extend(repairs);
        self
    }
}

/// The aggregated answer a host asks before it owns an action.
/// Gates only emit findings; `Verdict` folds them into one decision the
/// channel applies — `managed-dispatch` and `outbound-boundary` hosts
/// treat `Refuse` as fail-closed, `hook-observe` treats it as advisory.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Verdict {
    Allow,
    Warn,
    Refuse,
}

impl Verdict {
    /// Only a high-severity defense finding can refuse an operation.
    pub fn of(findings: &[Finding]) -> Self {
        findings
            .iter()
            .fold(Verdict::Allow, |v, f| match f.severity {
                Severity::High if f.gate == "defense" => Verdict::Refuse,
                Severity::Warn | Severity::High if v == Verdict::Allow => Verdict::Warn,
                _ => v,
            })
    }

    pub fn refused(&self) -> bool {
        matches!(self, Verdict::Refuse)
    }
}

/// Evidence record persisted by the runtime's stores. The shared schema
/// keeps every gate's output queryable by the same projections.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Record {
    /// 0 = unassigned (store fills it in).
    #[serde(default)]
    pub id: i64,
    pub ts_ms: u64,
    pub gate: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channel: Option<Enforcement>,
    pub severity: Severity,
    /// Sanitized summary; secrets, tokens and private machine details are
    /// never recorded.
    pub summary: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact: Option<String>,
    /// Host-supplied trace this record belongs to. One event stamps the
    /// same trace id onto every record it causes, so a ledger query can
    /// reconstruct the full chain without parsing summaries.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trace_id: Option<String>,
}

/// A tracked work item. `state` is free-form so host
/// adapters can carry their native vocabulary; gates document the values
/// they understand (`in_progress`, `blocked`, `done`, ...).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Todo {
    pub id: String,
    pub title: String,
    pub state: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    pub updated_ms: u64,
    #[serde(default)]
    pub detail: serde_json::Value,
}

/// Curated durable memory. Raw streams go to
/// `observations`/`records`; entries here passed a curation decision.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct MemoryEntry {
    #[serde(default)]
    pub id: i64,
    /// rule | decision | preference | design | fact
    pub kind: String,
    pub title: String,
    pub body: String,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    pub created_ms: u64,
    pub updated_ms: u64,
}

/// The store contract every gate persists through. SQLite is the
/// production implementation (`aor-store`); `mem::MemStore` serves tests
/// and dry runs.
pub trait Store: Send + Sync {
    /// Apply an atomic rule, signal, strike and prior update. Do not reenter the store.
    fn rule_transaction(&self, operation: RuleOperation<'_>) -> Result<()>;
    fn runtime_rules(&self, scope: Option<&str>) -> Result<Vec<RuntimeRuleRecord>> {
        rules::transaction(self, |db| db.rules(scope))
    }
    fn session_strikes(&self, scope: &str, session: &str) -> Result<Vec<SessionStrikeState>> {
        rules::transaction(self, |db| db.strikes(scope, session))
    }
    fn trajectory_tail(
        &self,
        scope: &str,
        session: &str,
        limit: usize,
    ) -> Result<Vec<TrajectorySignal>> {
        rules::transaction(self, |db| db.trajectory_tail(scope, session, limit))
    }
    fn workspace_priors(&self, scope: Option<&str>) -> Result<Vec<WorkspacePrior>> {
        rules::transaction(self, |db| db.priors(scope))
    }
    fn upsert_prior(&self, prior: &WorkspacePrior) -> Result<()> {
        rules::transaction(self, |db| db.put_prior(prior))
    }
    fn append_record(&self, r: &Record) -> Result<i64>;
    fn records(&self, gate: Option<&str>, limit: usize) -> Result<Vec<Record>>;

    /// Records belonging to one host trace, newest first.
    ///
    /// Stores that can index the trace id should override this with an
    /// indexed lookup. The default keeps older stores source-compatible by
    /// scanning the unfiltered ledger; correctness is identical, only the
    /// cost differs.
    fn records_by_trace(&self, trace_id: &str, limit: usize) -> Result<Vec<Record>> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        for record in self.records(None, usize::MAX)? {
            if record.trace_id.as_deref() == Some(trace_id) {
                out.push(record);
                if out.len() == limit {
                    break;
                }
            }
        }
        Ok(out)
    }

    /// Raw observation stream — uncurated, real-time.
    fn append_observation(&self, kind: &str, detail: &serde_json::Value, ts_ms: u64)
        -> Result<i64>;

    /// Threshold primitives: record a hit and count hits in a window.
    fn counter_hit(&self, key: &str, ts_ms: u64) -> Result<()>;
    fn counter_count(&self, key: &str, since_ms: u64) -> Result<u64>;

    fn upsert_todo(&self, t: &Todo) -> Result<()>;
    fn todos(&self, state: Option<&str>) -> Result<Vec<Todo>>;

    fn append_memory(&self, m: &MemoryEntry) -> Result<i64>;
    fn memory(&self, kind: Option<&str>, limit: usize) -> Result<Vec<MemoryEntry>>;
}

/// Durable artifact sink: handoff indexes, decision memos, evidence files.
/// Returns a stable artifact id (a path or digest) callers embed in
/// records and references. Sinks must publish `verify/objects/` and
/// `verify/ids/` without replacement, allowing identical retries.
pub trait ArtifactSink: Send + Sync {
    fn write(&self, name: &str, bytes: &[u8]) -> Result<String>;
    fn read(&self, artifact: &str) -> Result<Vec<u8>>;
    /// Return None only for a confirmed absence. Older sinks without a
    /// distinct absence signal propagate their read errors conservatively.
    fn read_optional(&self, artifact: &str) -> Result<Option<Vec<u8>>> {
        self.read(artifact).map(Some)
    }
}

/// Collect-to-threshold primitive: hits accumulate in `Store` counters;
/// when `limit` hits land inside `window_ms` and no firing happened within
/// `cooldown_ms`, `hit` returns `true` once (an event, not a block).
pub struct Threshold {
    pub limit: u64,
    pub window_ms: u64,
    pub cooldown_ms: u64,
}

impl Threshold {
    pub const fn new(limit: u64, window_ms: u64, cooldown_ms: u64) -> Self {
        Self {
            limit,
            window_ms,
            cooldown_ms,
        }
    }

    pub fn hit(&self, store: &dyn Store, key: &str, now_ms: u64) -> Result<bool> {
        store.counter_hit(key, now_ms)?;
        let window_start = now_ms.saturating_sub(self.window_ms);
        if store.counter_count(key, window_start)? < self.limit {
            return Ok(false);
        }
        let fired_key = format!("{key}:__fired");
        let cooldown_start = now_ms.saturating_sub(self.cooldown_ms);
        if store.counter_count(&fired_key, cooldown_start)? > 0 {
            return Ok(false);
        }
        store.counter_hit(&fired_key, now_ms)?;
        Ok(true)
    }
}

/// Services the runtime hands a gate during `observe`/`sweep`.
pub trait GateContext {
    fn governor(&self) -> RuleGovernor<'_> {
        RuleGovernor::new(self.store())
    }
    fn store(&self) -> &dyn Store;
    fn artifacts(&self) -> &dyn ArtifactSink;
    /// Queue a record for the runtime to persist after the gate returns.
    fn emit(&mut self, record: Record);
}

/// The gate contract. Crates implement this over their `DESCRIPTOR`.
pub trait Gate {
    fn descriptor(&self) -> &'static GateDescriptor;

    /// Handle one observed event. Default: no-op.
    fn observe(&self, _event: &Event, _ctx: &mut dyn GateContext) -> Result<Vec<Finding>> {
        Ok(Vec::new())
    }

    /// Periodic sweep (stale-state harvest, reconciliation). Default: no-op.
    fn sweep(&self, _ctx: &mut dyn GateContext) -> Result<Vec<Finding>> {
        Ok(Vec::new())
    }
}

/// In-memory implementations for gate tests, dry runs and projections.
/// Not a production store — `aor-store` owns SQLite.
pub mod mem {
    use super::*;
    use std::sync::Mutex;

    #[derive(Default)]
    struct State {
        records: Vec<Record>,
        observations: Vec<(u64, String, serde_json::Value)>,
        counters: Vec<(String, u64)>,
        todos: Vec<Todo>,
        memory: Vec<MemoryEntry>,
    }

    /// In-memory `Store`. Order of `records`/`memory` results is
    /// newest-first, matching `aor-store` semantics.
    #[derive(Default)]
    pub struct MemStore {
        rules: Mutex<MemoryRules>,
        state: Mutex<State>,
    }

    impl MemStore {
        pub fn new() -> Self {
            Self::default()
        }

        /// Rows appended so far — the only read path observations have
        /// (they are write-side evidence, not a query surface).
        pub fn observation_count(&self) -> usize {
            self.state.lock().map(|s| s.observations.len()).unwrap_or(0)
        }
    }

    #[derive(Default, Clone)]
    struct MemoryRules {
        rules: std::collections::BTreeMap<(String, String), RuntimeRuleRecord>,
        strikes: std::collections::BTreeMap<(String, String, String, String), SessionStrikeState>,
        priors: std::collections::BTreeMap<(String, String), WorkspacePrior>,
        signals: Vec<TrajectorySignal>,
    }
    impl RuleStorage for MemoryRules {
        fn rules(&self, scope: Option<&str>) -> Result<Vec<RuntimeRuleRecord>> {
            Ok(self
                .rules
                .values()
                .filter(|r| scope.is_none_or(|s| r.spec.scope().is_empty() || r.spec.scope() == s))
                .cloned()
                .collect())
        }
        fn put_rule(&mut self, r: &RuntimeRuleRecord) -> Result<()> {
            self.rules
                .insert((r.spec.scope().into(), r.spec.id.clone()), r.clone());
            Ok(())
        }
        fn strikes(&self, scope: &str, session: &str) -> Result<Vec<SessionStrikeState>> {
            Ok(self
                .strikes
                .values()
                .filter(|s| s.workspace_scope == scope && s.session_key == session)
                .cloned()
                .collect())
        }
        fn put_strikes(&mut self, s: &SessionStrikeState) -> Result<()> {
            self.strikes.insert(
                (
                    s.workspace_scope.clone(),
                    s.session_key.clone(),
                    s.rule_scope.clone(),
                    s.rule_id.clone(),
                ),
                s.clone(),
            );
            Ok(())
        }
        fn clear_strikes(&mut self, scope: &str, id: &str) -> Result<()> {
            self.strikes
                .retain(|_, s| s.rule_scope != scope || s.rule_id != id);
            Ok(())
        }
        fn append_signal(&mut self, s: &TrajectorySignal) -> Result<()> {
            self.signals.push(s.clone());
            Ok(())
        }
        fn trajectory_tail(
            &self,
            scope: &str,
            session: &str,
            limit: usize,
        ) -> Result<Vec<TrajectorySignal>> {
            let mut tail: Vec<_> = self
                .signals
                .iter()
                .rev()
                .filter(|s| s.workspace_scope == scope && s.session_key == session)
                .take(limit)
                .cloned()
                .collect();
            tail.reverse();
            Ok(tail)
        }
        fn priors(&self, scope: Option<&str>) -> Result<Vec<WorkspacePrior>> {
            Ok(self
                .priors
                .values()
                .filter(|p| scope.is_none_or(|s| p.workspace_scope == s))
                .cloned()
                .collect())
        }
        fn put_prior(&mut self, p: &WorkspacePrior) -> Result<()> {
            self.priors
                .insert((p.workspace_scope.clone(), p.key.clone()), p.clone());
            Ok(())
        }
    }
    impl Store for MemStore {
        fn rule_transaction(&self, op: RuleOperation<'_>) -> Result<()> {
            let mut state = self.rules.lock().map_err(|e| Error::msg(e.to_string()))?;
            // Signals are append-only. Roll them back by length without copying the log.
            let signals = std::mem::take(&mut state.signals);
            let len = signals.len();
            let mut staged = MemoryRules {
                signals,
                ..state.clone()
            };
            if let Err(error) = op(&mut staged) {
                staged.signals.truncate(len);
                state.signals = staged.signals;
                return Err(error);
            }
            *state = staged;
            Ok(())
        }
        fn append_record(&self, r: &Record) -> Result<i64> {
            let mut s = self.state.lock().map_err(|e| Error::msg(e.to_string()))?;
            let mut r = r.clone();
            r.id = i64::try_from(s.records.len()).map_err(|e| Error::msg(e.to_string()))? + 1;
            s.records.push(r);
            i64::try_from(s.records.len()).map_err(|e| Error::msg(e.to_string()))
        }

        fn records(&self, gate: Option<&str>, limit: usize) -> Result<Vec<Record>> {
            let s = self.state.lock().map_err(|e| Error::msg(e.to_string()))?;
            Ok(s.records
                .iter()
                .rev()
                .filter(|r| gate.is_none_or(|g| r.gate == g))
                .take(limit)
                .cloned()
                .collect())
        }

        fn records_by_trace(&self, trace_id: &str, limit: usize) -> Result<Vec<Record>> {
            let s = self.state.lock().map_err(|e| Error::msg(e.to_string()))?;
            Ok(s.records
                .iter()
                .rev()
                .filter(|r| r.trace_id.as_deref() == Some(trace_id))
                .take(limit)
                .cloned()
                .collect())
        }

        fn append_observation(
            &self,
            kind: &str,
            detail: &serde_json::Value,
            ts_ms: u64,
        ) -> Result<i64> {
            let mut s = self.state.lock().map_err(|e| Error::msg(e.to_string()))?;
            s.observations
                .push((ts_ms, kind.to_string(), detail.clone()));
            i64::try_from(s.observations.len()).map_err(|e| Error::msg(e.to_string()))
        }

        fn counter_hit(&self, key: &str, ts_ms: u64) -> Result<()> {
            let mut s = self.state.lock().map_err(|e| Error::msg(e.to_string()))?;
            s.counters.push((key.to_string(), ts_ms));
            Ok(())
        }

        fn counter_count(&self, key: &str, since_ms: u64) -> Result<u64> {
            let s = self.state.lock().map_err(|e| Error::msg(e.to_string()))?;
            u64::try_from(
                s.counters
                    .iter()
                    .filter(|(k, ts)| k == key && *ts >= since_ms)
                    .count(),
            )
            .map_err(|e| Error::msg(e.to_string()))
        }

        fn upsert_todo(&self, t: &Todo) -> Result<()> {
            let mut s = self.state.lock().map_err(|e| Error::msg(e.to_string()))?;
            if let Some(existing) = s.todos.iter_mut().find(|x| x.id == t.id) {
                *existing = t.clone();
            } else {
                s.todos.push(t.clone());
            }
            Ok(())
        }

        fn todos(&self, state: Option<&str>) -> Result<Vec<Todo>> {
            let s = self.state.lock().map_err(|e| Error::msg(e.to_string()))?;
            Ok(s.todos
                .iter()
                .filter(|t| state.is_none_or(|st| t.state == st))
                .cloned()
                .collect())
        }

        fn append_memory(&self, m: &MemoryEntry) -> Result<i64> {
            let mut s = self.state.lock().map_err(|e| Error::msg(e.to_string()))?;
            let mut m = m.clone();
            m.id = i64::try_from(s.memory.len()).map_err(|e| Error::msg(e.to_string()))? + 1;
            s.memory.push(m);
            i64::try_from(s.memory.len()).map_err(|e| Error::msg(e.to_string()))
        }

        fn memory(&self, kind: Option<&str>, limit: usize) -> Result<Vec<MemoryEntry>> {
            let s = self.state.lock().map_err(|e| Error::msg(e.to_string()))?;
            Ok(s.memory
                .iter()
                .rev()
                .filter(|m| kind.is_none_or(|k| m.kind == k))
                .take(limit)
                .cloned()
                .collect())
        }
    }

    /// In-memory `ArtifactSink` keyed by artifact id.
    #[derive(Default)]
    pub struct MemArtifacts {
        inner: Mutex<std::collections::HashMap<String, Vec<u8>>>,
    }

    impl MemArtifacts {
        pub fn new() -> Self {
            Self::default()
        }
    }

    impl ArtifactSink for MemArtifacts {
        fn write(&self, name: &str, bytes: &[u8]) -> Result<String> {
            let mut m = self.inner.lock().map_err(|e| Error::msg(e.to_string()))?;
            // Artifact id == the caller's name, matching fs::FsArtifacts'
            // relative-path semantics: read() resolves the same string.
            let id = name.trim_start_matches('/').to_string();
            if immutable_artifact(&id) && m.get(&id).is_some_and(|old| old != bytes) {
                return Err(Error::msg(
                    "immutable artifact already exists with different bytes",
                ));
            }
            m.insert(id.clone(), bytes.to_vec());
            Ok(id)
        }

        fn read(&self, artifact: &str) -> Result<Vec<u8>> {
            self.read_optional(artifact)?
                .ok_or_else(|| Error::msg(format!("artifact not found: {artifact}")))
        }
        fn read_optional(&self, artifact: &str) -> Result<Option<Vec<u8>>> {
            let m = self
                .inner
                .lock()
                .map_err(|_| Error::msg("artifact storage unavailable"))?;
            Ok(m.get(artifact).cloned())
        }
    }

    /// Ready-made `GateContext` for gate tests and dry runs: drains emitted
    /// records into `emitted` for assertions.
    pub struct TestContext<S = MemStore, A = MemArtifacts>
    where
        S: Store,
        A: ArtifactSink,
    {
        pub store: S,
        pub artifacts: A,
        pub emitted: Vec<Record>,
    }

    impl<S: Store, A: ArtifactSink> TestContext<S, A> {
        pub fn new(store: S, artifacts: A) -> Self {
            Self {
                store,
                artifacts,
                emitted: Vec::new(),
            }
        }
    }

    impl<S: Store, A: ArtifactSink> GateContext for TestContext<S, A> {
        fn store(&self) -> &dyn Store {
            &self.store
        }
        fn artifacts(&self) -> &dyn ArtifactSink {
            &self.artifacts
        }
        fn emit(&mut self, record: Record) {
            self.emitted.push(record);
        }
    }
}

/// Filesystem implementations for production use.
/// Unlike `mem`, these sinks persist — `aor` binaries point them at a
/// data directory such as `~/.agentops/artifacts`.
pub mod fs {
    use super::*;

    /// Check before creating directories, including through symlinked parents.
    /// Both a checkout directory and a linked worktree have a .git entry.
    pub fn ensure_external_data_path(path: &std::path::Path) -> Result<()> {
        let absolute = std::path::absolute(path).map_err(|e| Error::msg(e.to_string()))?;
        for ancestor in absolute.ancestors() {
            let metadata = match ancestor.symlink_metadata() {
                Ok(m) => m,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => return Err(Error::msg(format!("check data path: {e}"))),
            };
            let target = ancestor
                .canonicalize()
                .map_err(|e| Error::msg(format!("resolve data path: {e}")))?;
            for dir in target.ancestors().skip(usize::from(target.is_file())) {
                if dir.file_name().is_some_and(|name| name == ".git")
                    || dir
                        .join(".git")
                        .try_exists()
                        .map_err(|e| Error::msg(format!("check checkout: {e}")))?
                {
                    return Err(Error::msg("runtime data must be outside Git worktrees"));
                }
            }
            if !metadata.is_symlink() {
                return Ok(());
            }
        }
        Err(Error::msg("cannot resolve runtime data path"))
    }

    /// Filesystem `ArtifactSink` rooted at a data directory (e.g.
    /// `~/.agentops/artifacts`). Artifact ids are relative paths.
    pub struct FsArtifacts {
        root: std::path::PathBuf,
    }

    impl FsArtifacts {
        pub fn new(root: impl Into<std::path::PathBuf>) -> Self {
            Self { root: root.into() }
        }
    }

    impl FsArtifacts {
        /// Resolve `name` inside `root`, refusing `..`, root and prefix
        /// components so an artifact id can never escape the sink. The id is
        /// a logical '/'-joined name on every platform — never an OS path.
        fn contained(&self, name: &str) -> Result<(std::path::PathBuf, String)> {
            use std::path::Component;
            let mut rel = std::path::PathBuf::new();
            let mut segments = Vec::new();
            for component in std::path::Path::new(name).components() {
                match component {
                    Component::Normal(seg) => {
                        rel.push(seg);
                        segments.push(seg.to_string_lossy().into_owned());
                    }
                    Component::CurDir => {}
                    _ => {
                        return Err(Error::msg(format!(
                            "artifact name escapes the sink root: {name}"
                        )))
                    }
                }
            }
            if rel.as_os_str().is_empty() {
                return Err(Error::msg("empty artifact name"));
            }
            let id = segments.join("/");
            Ok((self.root.join(&rel), id))
        }
    }

    impl ArtifactSink for FsArtifacts {
        fn write(&self, name: &str, bytes: &[u8]) -> Result<String> {
            let (path, id) = self.contained(name)?;
            ensure_external_data_path(&path)?;
            let parent = path
                .parent()
                .ok_or_else(|| Error::msg("missing artifact parent"))?;
            std::fs::create_dir_all(parent).map_err(|e| Error::msg(e.to_string()))?;
            if immutable_artifact(&id) {
                use std::io::Write;
                // Publish only complete bytes. Concurrent producers may race
                // to install the same object, but can never replace it.
                let mut file = tempfile::NamedTempFile::new_in(parent)
                    .map_err(|e| Error::msg(format!("stage artifact: {e}")))?;
                file.write_all(bytes)
                    .and_then(|()| file.as_file().sync_all())
                    .map_err(|e| Error::msg(format!("write artifact: {e}")))?;
                if let Err(e) = file.persist_noclobber(&path) {
                    if e.error.kind() != std::io::ErrorKind::AlreadyExists {
                        return Err(Error::msg(format!("publish artifact: {e}")));
                    }
                    if self.read(&id)? != bytes {
                        return Err(Error::msg(
                            "immutable artifact already exists with different bytes",
                        ));
                    }
                }
            } else {
                std::fs::write(&path, bytes).map_err(|e| Error::msg(e.to_string()))?;
            }
            Ok(id)
        }

        fn read(&self, artifact: &str) -> Result<Vec<u8>> {
            let (path, _) = self.contained(artifact)?;
            std::fs::read(path).map_err(|e| Error::msg(e.to_string()))
        }
        fn read_optional(&self, artifact: &str) -> Result<Option<Vec<u8>>> {
            let (path, _) = self.contained(artifact)?;
            match std::fs::read(path) {
                Ok(bytes) => Ok(Some(bytes)),
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
                Err(_) => Err(Error::msg("artifact_read_failed")),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::fs::FsArtifacts;
    use super::ArtifactSink;

    #[test]
    fn fs_artifacts_refuses_escape_names() {
        let dir = std::env::temp_dir().join(format!("aor-fsart-{}", std::process::id()));
        let sink = FsArtifacts::new(&dir);
        for name in ["../evil", "/abs/evil", "a/../../b", "..", "/"] {
            assert!(sink.write(name, b"x").is_err(), "accepted {name}");
            assert!(sink.read(name).is_err(), "read {name}");
        }
        let id = sink.write("memo/ok.json", b"{}").unwrap();
        assert_eq!(id, "memo/ok.json");
        assert_eq!(sink.read(&id).unwrap(), b"{}");
        assert_eq!(sink.read_optional("memo/missing").unwrap(), None);
        assert!(sink.read_optional("memo").is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }
}

#[cfg(test)]
mod verdict_tests {
    use super::{Finding, Severity, Verdict};

    #[test]
    fn verdict_folds_worst_severity() {
        let f = |s: Severity| Finding::new("defense", s, "m");
        assert_eq!(Verdict::of(&[]), Verdict::Allow);
        assert_eq!(Verdict::of(&[f(Severity::Info)]), Verdict::Allow);
        assert_eq!(
            Verdict::of(&[f(Severity::Warn), f(Severity::Info)]),
            Verdict::Warn
        );
        assert_eq!(
            Verdict::of(&[f(Severity::Warn), f(Severity::High)]),
            Verdict::Refuse
        );
        assert!(Verdict::Refuse.refused());
        assert!(!Verdict::Warn.refused());
    }

    #[test]
    fn non_defense_cannot_refuse_even_with_a_misclassified_finding() {
        let finding = Finding::coded("g", Severity::High, "g.rejected", "no");
        assert_eq!(finding.code.as_deref(), Some("g.rejected"));
        assert_eq!(Verdict::of(&[finding]), Verdict::Warn);
    }
}

#[cfg(test)]
mod repair_tests {
    use super::{Finding, Repair, Severity};
    use serde_json::json;

    #[test]
    fn finding_carries_ordered_repairs_and_serializes_them() {
        let finding = Finding::coded("g", Severity::Warn, "g.over", "over")
            .with_repair(Repair::new("g.first", "do first"))
            .with_repairs([Repair::new("g.second", "do second").with_params(json!({"n": 2}))]);
        assert_eq!(finding.repairs.len(), 2);
        assert_eq!(finding.repairs[0].action, "g.first");
        assert!(finding.repairs[0].params.is_null());

        let value = serde_json::to_value(&finding).unwrap();
        assert_eq!(value["repairs"][0]["action"], "g.first");
        assert!(value["repairs"][0].get("params").is_none());
        assert_eq!(value["repairs"][1]["params"]["n"], 2);
    }

    #[test]
    fn findings_without_repairs_omit_the_field() {
        let value = serde_json::to_value(Finding::new("g", Severity::Info, "ok")).unwrap();
        assert!(value.get("repairs").is_none());

        let decoded: Repair = serde_json::from_value(json!({
            "action": "g.fix",
            "message": "do it",
        }))
        .unwrap();
        assert!(decoded.params.is_null());
    }
}

#[cfg(test)]
mod trace_tests {
    use super::mem::MemStore;
    use super::{trace_id_from_detail, Record, Severity, Store};
    use serde_json::json;

    #[test]
    fn trace_id_accepts_snake_kebab_and_short_keys() {
        assert_eq!(
            trace_id_from_detail(&json!({"trace_id": " trace-a "})).as_deref(),
            Some("trace-a")
        );
        assert_eq!(
            trace_id_from_detail(&json!({"traceId": "trace-b"})).as_deref(),
            Some("trace-b")
        );
        assert_eq!(
            trace_id_from_detail(&json!({"trace": "trace-c"})).as_deref(),
            Some("trace-c")
        );
        assert!(trace_id_from_detail(&json!({"trace_id": "   "})).is_none());
        assert!(trace_id_from_detail(&json!({"trace_id": 7})).is_none());
        assert!(trace_id_from_detail(&json!({})).is_none());
    }

    #[test]
    fn mem_store_queries_records_by_trace_newest_first() {
        let store = MemStore::new();
        let record = |trace: Option<&str>, gate: &str, summary: &str| Record {
            id: 0,
            ts_ms: 1,
            gate: gate.to_string(),
            channel: None,
            severity: Severity::Info,
            summary: summary.to_string(),
            artifact: None,
            trace_id: trace.map(str::to_string),
        };
        store
            .append_record(&record(Some("trace-a"), "verify", "first"))
            .unwrap();
        store
            .append_record(&record(Some("trace-b"), "resource", "other"))
            .unwrap();
        store
            .append_record(&record(Some("trace-a"), "close", "second"))
            .unwrap();
        store
            .append_record(&record(None, "handoff", "untraced"))
            .unwrap();

        let records = store.records_by_trace("trace-a", 10).unwrap();
        assert_eq!(
            records
                .iter()
                .map(|r| r.summary.as_str())
                .collect::<Vec<_>>(),
            vec!["second", "first"]
        );
        assert!(records
            .iter()
            .all(|r| r.trace_id.as_deref() == Some("trace-a")));

        let limited = store.records_by_trace("trace-a", 1).unwrap();
        assert_eq!(limited.len(), 1);
        assert_eq!(limited[0].summary, "second");

        assert!(store.records_by_trace("trace-b", 0).unwrap().is_empty());
        assert!(store.records_by_trace("missing", 10).unwrap().is_empty());
    }
}

#[cfg(test)]
mod evidence_tests {
    use super::mem::MemArtifacts;
    use super::{
        is_sha256_hex, sha256_hex, verification_id_for_digest, verification_passed, ArtifactSink,
        EvidenceCheck, EvidenceRef, VerificationEvidence,
    };

    #[test]
    fn digest_is_canonical_sha256_hex() {
        let digest = sha256_hex(b"abc");
        assert_eq!(
            digest,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert!(is_sha256_hex(&digest));
        assert!(is_sha256_hex(&digest.to_uppercase()));
        assert!(!is_sha256_hex("abc"));
        assert!(!is_sha256_hex(&"g".repeat(64)));
    }

    #[test]
    fn evidence_ref_verifies_existing_artifact() {
        let sink = MemArtifacts::new();
        let artifact = sink.write("verify/t.json", b"{}").unwrap();
        let reference = EvidenceRef::new(artifact.clone(), Some(sha256_hex(b"{}")));
        assert_eq!(reference.check(&sink).unwrap(), EvidenceCheck::Verified);
    }

    #[test]
    fn evidence_ref_rejects_missing_digest_and_drift() {
        let sink = MemArtifacts::new();
        let artifact = sink.write("verify/t.json", b"{}").unwrap();
        assert_eq!(
            EvidenceRef::new(artifact.clone(), None)
                .check(&sink)
                .unwrap(),
            EvidenceCheck::DigestMissing
        );
        assert_eq!(
            EvidenceRef::new(artifact.clone(), Some("not-a-digest".into()))
                .check(&sink)
                .unwrap(),
            EvidenceCheck::DigestMalformed
        );
        let mismatch = EvidenceRef::new(artifact, Some("0".repeat(64)))
            .check(&sink)
            .unwrap();
        assert!(matches!(mismatch, EvidenceCheck::DigestMismatch { .. }));
        assert_eq!(
            EvidenceRef::new("verify/missing.json", Some("0".repeat(64)))
                .check(&sink)
                .unwrap(),
            EvidenceCheck::ArtifactMissing
        );
    }

    #[test]
    fn evidence_ref_parses_flat_and_object_forms() {
        let flat = EvidenceRef::from_value(&serde_json::json!("verify/a.json")).unwrap();
        assert_eq!(flat.artifact, "verify/a.json");
        assert!(flat.sha256.is_none());

        let object = EvidenceRef::from_value(&serde_json::json!({
            "artifact": "verify/b.json",
            "sha256": "ab".repeat(32),
        }))
        .unwrap();
        assert_eq!(object.artifact, "verify/b.json");
        assert_eq!(object.sha256.as_deref(), Some("ab".repeat(32).as_str()));

        assert!(EvidenceRef::from_value(&serde_json::json!("")).is_none());
        assert!(EvidenceRef::from_value(&serde_json::json!({})).is_none());
    }

    #[test]
    fn verification_evidence_binds_digest_and_outcome() {
        let evidence = VerificationEvidence {
            task: "t1".into(),
            head_sha: "abcdef1".into(),
            command: "cargo test".into(),
            result: "PASS".into(),
            ts_ms: 1,
        };
        assert!(evidence.is_passing());
        let digest = evidence.digest().unwrap();
        assert_eq!(digest, sha256_hex(evidence.to_json().unwrap().as_bytes()));
        assert!(verification_id_for_digest(&digest).starts_with("verify-"));
        assert_eq!(
            verification_id_for_digest(&digest).len(),
            "verify-".len() + 64
        );
        assert_eq!(
            verification_id_for_digest(&digest.to_uppercase()),
            verification_id_for_digest(&digest)
        );
        for passing in ["pass", "passed", "OK", " success ", "succeeded"] {
            assert!(verification_passed(passing), "{passing}");
        }
        for failing in ["fail", "failed", "error", "", "unknown"] {
            assert!(!verification_passed(failing), "{failing}");
        }
    }
}
