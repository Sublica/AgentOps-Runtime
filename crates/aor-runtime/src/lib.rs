//! aor-runtime — the AgentOps-Runtime assembly crate.
//!
//! The only crate allowed to know every gate. It owns registration order,
//! the observe/sweep engine, and the store/artifact wiring. Gate policy
//! stays inside each `aor-<gate>` crate; host adapters stay outside.

use aor::{
    verification_id_for_digest, ArtifactSink, Event, EventKind, EvidenceRef, Finding, Gate,
    GateContext, GateDescriptor, Record, Result, Severity, Store, VerificationEvidence,
};
use std::collections::BTreeSet;
mod rules;
pub use rules::RuleFeedback;

/// Stable machine-readable codes emitted by the runtime adapter when
/// resolving verification references for close events.
pub mod codes {
    pub const VERIFICATION_NOT_FOUND: &str = "runtime.verification_not_found";
    pub const VERIFICATION_AMBIGUOUS: &str = "runtime.verification_ambiguous";
    pub const VERIFICATION_CONFLICT: &str = "runtime.verification_conflict";
}

/// Keys that indicate a close event carries an explicit canonical evidence
/// reference (matching `aor-close`'s documented input vocabulary).
const EXPLICIT_CLOSE_EVIDENCE_KEYS: &[&str] = &[
    "evidence",
    "verification",
    "verify_artifact",
    "evidence_artifact",
    "evidence_ref",
    "verify_sha256",
    "evidence_sha256",
    "evidence_digest",
];

enum CloseResolution {
    PassThrough,
    Resolved(EvidenceRef),
    Warning(Finding),
}

/// Every registered gate, in stable order.
pub fn gates() -> Vec<Box<dyn Gate>> {
    vec![
        Box::new(aor_close::CloseGate),
        Box::new(aor_decision::DecisionGate),
        Box::new(aor_defense::DefenseGate),
        Box::new(aor_dispatch::DispatchGate),
        Box::new(aor_handoff::HandoffGate),
        Box::new(aor_payload::PayloadGate),
        Box::new(aor_resource::ResourceGate),
        Box::new(aor_verify::VerifyGate),
        Box::new(aor_wait::WaitGate),
    ]
}

/// Every registered gate descriptor, in stable order.
pub fn gate_descriptors() -> Vec<&'static GateDescriptor> {
    gates().iter().map(|g| g.descriptor()).collect()
}

/// The assembled runtime: gates over a shared store + artifact sink.
/// One event turns into per-gate findings plus emitted records; the credential-filtered
/// observation is persisted unconditionally so the SQLite store refreshes
/// alongside every observation.
pub struct Runtime {
    governance: aor::GovernanceConfig,
    store: Box<dyn Store>,
    artifacts: Box<dyn ArtifactSink>,
    gates: Vec<Box<dyn Gate>>,
}

struct Ctx<'a> {
    governor: &'a aor::RuleGovernor<'a>,
    store: &'a dyn Store,
    artifacts: &'a dyn ArtifactSink,
    emitted: Vec<Record>,
}

impl GateContext for Ctx<'_> {
    fn governor(&self) -> aor::RuleGovernor<'_> {
        self.governor.clone()
    }
    fn store(&self) -> &dyn Store {
        self.store
    }
    fn artifacts(&self) -> &dyn ArtifactSink {
        self.artifacts
    }
    fn emit(&mut self, record: Record) {
        self.emitted.push(record);
    }
}

impl Runtime {
    pub fn new(store: Box<dyn Store>, artifacts: Box<dyn ArtifactSink>) -> Self {
        Self {
            governance: Default::default(),
            store,
            artifacts,
            gates: gates(),
        }
    }

    #[cfg(test)]
    fn with_gates(
        store: Box<dyn Store>,
        artifacts: Box<dyn ArtifactSink>,
        gates: Vec<Box<dyn Gate>>,
    ) -> Self {
        Self {
            governance: Default::default(),
            store,
            artifacts,
            gates,
        }
    }

    /// Route one host event through every gate. Returns all findings;
    /// emitted records and the credential-filtered observation are persisted. A gate's
    /// failure never propagates to a sibling: it is caught, recorded as
    /// a durable observation and reported as a runtime-attributed
    /// finding, and the fan-out continues.
    pub fn dispatch(&self, event: &Event) -> Result<Vec<Finding>> {
        let kind = serde_json::to_value(event.kind)
            .map_err(|e| aor::Error::msg(format!("event kind: {e}")))?;
        let kind = kind
            .as_str()
            .ok_or_else(|| aor::Error::msg("expected a string event kind"))?;
        self.store
            .append_observation(kind, &event.observation_detail(), event.ts_ms)?;
        let trace_id = aor::trace_id_from_detail(&event.detail);
        let mut effective_event;
        let mut findings = Vec::new();
        let mut governor = self.governor();
        if self
            .explicit_rules(event, &mut governor, &mut findings)
            .is_err()
        {
            findings.push(Finding::coded(
                "runtime",
                Severity::Warn,
                "rules.input_error",
                "could not apply trajectory signal or feedback",
            ));
        }
        let mut unresolved_close = false;
        let dispatch_event = if event.kind == EventKind::Close {
            match self.resolve_close_evidence(&event.detail)? {
                CloseResolution::PassThrough => event,
                CloseResolution::Resolved(evidence) => {
                    effective_event = event.clone();
                    if let Some(obj) = effective_event.detail.as_object_mut() {
                        obj.insert(
                            "evidence".to_string(),
                            serde_json::to_value(&evidence)
                                .map_err(|e| aor::Error::msg(e.to_string()))?,
                        );
                    }
                    &effective_event
                }
                CloseResolution::Warning(finding) => {
                    unresolved_close = true;
                    findings.push(finding);
                    event
                }
            }
        } else {
            event
        };
        for gate in &self.gates {
            // A conflicting explicit reference cannot also produce a verified close.
            if unresolved_close && gate.descriptor().name == aor_close::DESCRIPTOR.name {
                continue;
            }
            let mut ctx = Ctx {
                governor: &governor,
                store: &*self.store,
                artifacts: &*self.artifacts,
                emitted: Vec::new(),
            };
            match gate.observe(dispatch_event, &mut ctx) {
                Ok(found) => findings.extend(found),
                Err(e) => findings.push(self.gate_failure("observe", &**gate, &e)),
            }
            for mut record in ctx.emitted {
                if record.trace_id.is_none() {
                    record.trace_id = trace_id.clone();
                }
                self.store.append_record(&record)?;
            }
        }
        Ok(findings)
    }

    /// Resolve a close event's `verification_id` (or auto-resolve the latest
    /// unambiguous stored verification record for `todo_id`) into a canonical
    /// [`EvidenceRef`] before forwarding to `aor-close`. Explicit canonical
    /// evidence fields are preserved verbatim and never overridden.
    fn resolve_close_evidence(&self, detail: &serde_json::Value) -> Result<CloseResolution> {
        let explicit_id = detail
            .get("verification_id")
            .or_else(|| detail.get("verificationId"))
            .filter(|v| !v.is_null());
        let has_explicit_evidence = EXPLICIT_CLOSE_EVIDENCE_KEYS
            .iter()
            .any(|key| detail.get(*key).is_some_and(|v| !v.is_null()));

        if let Some(raw_id) = explicit_id {
            let Some(id) = raw_id.as_str().map(str::trim).filter(|s| !s.is_empty()) else {
                return Ok(CloseResolution::Warning(Finding::coded(
                    "runtime",
                    Severity::Warn,
                    codes::VERIFICATION_NOT_FOUND,
                    "close verification_id must be a non-empty string",
                )));
            };
            let resolved = match self.resolve_verification_id(id)? {
                CloseResolution::Resolved(evidence) => evidence,
                other => return Ok(other),
            };
            if has_explicit_evidence {
                if let Some(explicit) = explicit_evidence_ref(detail) {
                    let sha_matches = explicit
                        .sha256
                        .as_deref()
                        .zip(resolved.sha256.as_deref())
                        .is_some_and(|(a, b)| a.eq_ignore_ascii_case(b));
                    if explicit.artifact != resolved.artifact || !sha_matches {
                        return Ok(CloseResolution::Warning(Finding::coded(
                            "runtime",
                            Severity::Warn,
                            codes::VERIFICATION_CONFLICT,
                            format!("verification_id {id} conflicts with explicit close evidence"),
                        )));
                    }
                }
                return Ok(CloseResolution::PassThrough);
            }
            return Ok(CloseResolution::Resolved(resolved));
        }

        if has_explicit_evidence {
            return Ok(CloseResolution::PassThrough);
        }

        let Some(todo_id) = detail
            .get("todo_id")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|id| !id.is_empty())
        else {
            return Ok(CloseResolution::PassThrough);
        };
        let head_filter = detail
            .get("head_sha")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|h| !h.is_empty());

        // Newest first. Select by task and HEAD before reading the object:
        // missing or damaged evidence must never revive an older pass.
        let mut seen_heads = BTreeSet::new();
        let mut candidates = Vec::new();
        for record in self.store.records(Some("verify"), usize::MAX)? {
            let Some(run) = StoredVerification::parse(record) else {
                return Ok(CloseResolution::Warning(Finding::coded(
                    "runtime",
                    Severity::Warn,
                    codes::VERIFICATION_CONFLICT,
                    "invalid verification record; specify verification_id",
                )));
            };
            let (task, head) = match run.subject {
                Some(subject) => subject,
                None => {
                    // Legacy summaries have no task or full HEAD.
                    let Some(bytes) = self.artifacts.read_optional(&run.artifact)? else {
                        continue;
                    };
                    let Ok(evidence) = serde_json::from_slice::<VerificationEvidence>(&bytes)
                    else {
                        continue;
                    };
                    (evidence.task, evidence.head_sha)
                }
            };
            if task != todo_id
                || head_filter.is_some_and(|h| !h.eq_ignore_ascii_case(&head))
                || !seen_heads.insert(head.to_ascii_lowercase())
            {
                continue;
            }
            candidates.push((EvidenceRef::new(run.artifact, Some(run.digest)), head));
        }

        match candidates.len() {
            0 => Ok(CloseResolution::PassThrough),
            1 => Ok(CloseResolution::Resolved(candidates.remove(0).0)),
            _ => {
                let ids: Vec<String> = candidates
                    .iter()
                    .filter_map(|(r, head)| {
                        r.sha256
                            .as_deref()
                            .map(|d| format!("{} (head {head})", verification_id_for_digest(d)))
                    })
                    .collect();
                Ok(CloseResolution::Warning(Finding::coded(
                    "runtime",
                    Severity::Warn,
                    codes::VERIFICATION_AMBIGUOUS,
                    format!(
                        "multiple verification candidates match todo_id {todo_id}; specify verification_id or head_sha: {}",
                        ids.join(", ")
                    ),
                )))
            }
        }
    }

    fn resolve_verification_id(&self, id: &str) -> Result<CloseResolution> {
        let key = id.strip_prefix("verify-").unwrap_or(id);
        let legacy = id.starts_with("verify-")
            && key.len() == 16
            && key.bytes().all(|b| b.is_ascii_hexdigit());
        if !legacy && !aor::is_sha256_hex(key) {
            return Ok(CloseResolution::Warning(Finding::coded(
                "runtime",
                Severity::Warn,
                codes::VERIFICATION_NOT_FOUND,
                format!("invalid verification_id: {id}"),
            )));
        }
        let key = key.to_ascii_lowercase();
        let mut seen = BTreeSet::new();
        let mut matches = Vec::new();
        for record in self.store.records(Some("verify"), usize::MAX)? {
            let Some(run) = StoredVerification::parse(record) else {
                continue;
            };
            if run.digest.starts_with(&key)
                && seen.insert((run.artifact.clone(), run.digest.clone()))
            {
                matches.push(EvidenceRef::new(run.artifact, Some(run.digest)));
            }
        }
        match matches.len() {
            1 => return Ok(CloseResolution::Resolved(matches.remove(0))),
            n if n > 1 => {
                return Ok(CloseResolution::Warning(Finding::coded(
                    "runtime",
                    Severity::Warn,
                    codes::VERIFICATION_AMBIGUOUS,
                    format!("verification_id {id} matches {n} distinct records"),
                )));
            }
            _ => {}
        }
        // New indexes are derived data. Only old short handles can refer
        // to pre-upgrade files without a surviving ledger record.
        if legacy {
            if let Some(bytes) = self
                .artifacts
                .read_optional(&format!("verify/ids/verify-{key}.json"))?
            {
                if let Ok(reference) = serde_json::from_slice::<EvidenceRef>(&bytes) {
                    if reference.artifact.starts_with("verify/")
                        && !reference.artifact.starts_with("verify/objects/")
                        && reference.sha256.as_deref().is_some_and(|digest| {
                            aor::is_sha256_hex(digest)
                                && digest.to_ascii_lowercase().starts_with(&key)
                        })
                    {
                        return Ok(CloseResolution::Resolved(reference));
                    }
                }
            }
        }
        Ok(CloseResolution::Warning(Finding::coded(
            "runtime",
            Severity::Warn,
            codes::VERIFICATION_NOT_FOUND,
            format!("verification_id not found: {id}"),
        )))
    }

    /// Periodic sweep across every gate (stale harvest, reconciliation).
    /// Sweep itself is an observation row so patrol cadence is auditable.
    pub fn sweep(&self) -> Result<Vec<Finding>> {
        self.store
            .append_observation("sweep", &serde_json::Value::Null, aor::now_ms())?;
        let mut findings = Vec::new();
        let governor = self.governor();
        if governor.sweep_stale_rules(aor::now_ms()).is_err() {
            findings.push(Finding::coded(
                "runtime",
                Severity::Warn,
                "rules.sweep_error",
                "could not sweep stale rules",
            ));
        }
        for gate in &self.gates {
            let mut ctx = Ctx {
                governor: &governor,
                store: &*self.store,
                artifacts: &*self.artifacts,
                emitted: Vec::new(),
            };
            match gate.sweep(&mut ctx) {
                Ok(found) => findings.extend(found),
                Err(e) => findings.push(self.gate_failure("sweep", &**gate, &e)),
            }
            for record in ctx.emitted {
                self.store.append_record(&record)?;
            }
        }
        Ok(findings)
    }

    /// Attribute a gate's failure durably — an observation row for
    /// forensics plus a finding so the host's verdict sees the hole.
    fn gate_failure(&self, stage: &str, gate: &dyn Gate, _error: &aor::Error) -> Finding {
        let name = gate.descriptor().name;
        let detail = serde_json::json!({"gate":name,"stage":stage,"error":"gate_failed"});
        let code = if self
            .store
            .append_observation("gate-error", &detail, aor::now_ms())
            .is_err()
        {
            "gate_failure_record_unavailable"
        } else {
            "gate_failed"
        };
        Finding::new(
            "runtime",
            Severity::Warn,
            format!("gate {name} {stage} failed ({code})"),
        )
    }

    pub fn store(&self) -> &dyn Store {
        &*self.store
    }

    /// Convenience: wrap a host tool call as a Dispatch/ToolCall event and
    /// dispatch it. Adapters call `dispatch` directly with richer kinds.
    pub fn observe_tool(&self, tool: &str, args: serde_json::Value) -> Result<Vec<Finding>> {
        self.dispatch(&Event::new(
            EventKind::ToolCall,
            serde_json::json!({ "tool": tool, "args": args }),
        ))
    }
}

struct StoredVerification {
    artifact: String,
    digest: String,
    subject: Option<(String, String)>,
}

impl StoredVerification {
    fn parse(record: Record) -> Option<Self> {
        let artifact = record.artifact?;
        let (digest, subject) = if record.summary.starts_with('{') {
            let Ok(binding) = serde_json::from_str::<aor::VerificationBinding>(&record.summary)
            else {
                return None;
            };
            (binding.sha256, Some((binding.task, binding.head_sha)))
        } else {
            // 0.5.0 stored a human-readable summary and a mutable path.
            let (_, digest) = record.summary.rsplit_once(" sha256 ")?;
            (digest.to_owned(), None)
        };
        if !aor::is_sha256_hex(&digest)
            || (artifact.starts_with("verify/objects/")
                && artifact != format!("verify/objects/{digest}.json"))
        {
            return None;
        }
        Some(Self {
            artifact,
            digest: digest.to_ascii_lowercase(),
            subject,
        })
    }
}

/// Extract an explicit canonical evidence reference from a close detail object
/// using the same key precedence as `aor-close`.
fn explicit_evidence_ref(detail: &serde_json::Value) -> Option<EvidenceRef> {
    for key in ["evidence", "verification"] {
        if let Some(value) = detail.get(key).filter(|v| !v.is_null()) {
            return EvidenceRef::from_value(value);
        }
    }
    let artifact = detail
        .get("verify_artifact")
        .or_else(|| detail.get("evidence_artifact"))
        .or_else(|| detail.get("evidence_ref"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|artifact| !artifact.is_empty())?;
    let sha256 = detail
        .get("verify_sha256")
        .or_else(|| detail.get("evidence_sha256"))
        .or_else(|| detail.get("evidence_digest"))
        .and_then(|v| v.as_str())
        .map(str::to_string);
    Some(EvidenceRef::new(artifact, sha256))
}

/// Render findings for CLI/projection consumers.
pub fn render_findings(findings: &[Finding]) -> String {
    findings
        .iter()
        .map(|f| {
            let code = f
                .code
                .as_deref()
                .map(|code| format!(" [{code}]"))
                .unwrap_or_default();
            let verification = f
                .verification_id
                .as_deref()
                .map(|id| format!(" (verification_id={id})"))
                .unwrap_or_default();
            format!(
                "[{}] ({}){} {}{}",
                f.gate,
                match f.severity {
                    Severity::Info => "info",
                    Severity::Warn => "warn",
                    Severity::High => "HIGH",
                },
                code,
                f.message,
                verification
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use aor::mem::{MemArtifacts, MemStore};
    use std::collections::HashSet;

    fn rt() -> (Runtime, std::sync::Arc<MemStore>) {
        let store = std::sync::Arc::new(MemStore::new());
        let rt = Runtime::new(
            Box::new(ArcStore(store.clone(), false)),
            Box::new(MemArtifacts::new()),
        );
        (rt, store)
    }

    /// MemStore behind Arc so tests can inspect what the runtime wrote.
    struct ArcStore(std::sync::Arc<MemStore>, bool);
    impl Store for ArcStore {
        fn rule_transaction(&self, op: aor::RuleOperation<'_>) -> Result<()> {
            self.0.rule_transaction(op)
        }
        fn append_record(&self, r: &Record) -> Result<i64> {
            self.0.append_record(r)
        }
        fn records(&self, gate: Option<&str>, limit: usize) -> Result<Vec<Record>> {
            self.0.records(gate, limit)
        }
        fn records_by_trace(&self, trace_id: &str, limit: usize) -> Result<Vec<Record>> {
            self.0.records_by_trace(trace_id, limit)
        }
        fn append_observation(
            &self,
            kind: &str,
            detail: &serde_json::Value,
            ts_ms: u64,
        ) -> Result<i64> {
            if self.1 && kind == "gate-error" {
                return Err(aor::Error::msg("private write failure"));
            }
            self.0.append_observation(kind, detail, ts_ms)
        }
        fn counter_hit(&self, key: &str, ts_ms: u64) -> Result<()> {
            self.0.counter_hit(key, ts_ms)
        }
        fn counter_count(&self, key: &str, since_ms: u64) -> Result<u64> {
            self.0.counter_count(key, since_ms)
        }
        fn upsert_todo(&self, t: &aor::Todo) -> Result<()> {
            self.0.upsert_todo(t)
        }
        fn todos(&self, state: Option<&str>) -> Result<Vec<aor::Todo>> {
            self.0.todos(state)
        }
        fn append_memory(&self, m: &aor::MemoryEntry) -> Result<i64> {
            self.0.append_memory(m)
        }
        fn memory(&self, kind: Option<&str>, limit: usize) -> Result<Vec<aor::MemoryEntry>> {
            self.0.memory(kind, limit)
        }
    }

    #[test]
    fn every_gate_declares_at_least_one_profile() {
        for d in gate_descriptors() {
            assert!(!d.profiles.is_empty(), "gate {} has no profiles", d.name);
        }
    }

    #[test]
    fn gate_names_are_unique() {
        let names: HashSet<_> = gate_descriptors().iter().map(|d| d.name).collect();
        assert_eq!(names.len(), gate_descriptors().len());
    }

    #[test]
    fn no_gate_declares_a_channel_twice() {
        for d in gate_descriptors() {
            let channels: HashSet<_> = d.profiles.iter().map(|p| p.enforcement).collect();
            assert_eq!(
                channels.len(),
                d.profiles.len(),
                "gate {} repeats an enforcement channel",
                d.name
            );
        }
    }

    #[test]
    fn dispatch_persists_raw_observation() {
        let (rt, store) = rt();
        rt.dispatch(&Event::new(
            EventKind::ToolCall,
            serde_json::json!({"tool": "x"}),
        ))
        .unwrap();
        // the raw observation lands even when no gate fires
        assert_eq!(store.observation_count(), 1);
        drop(store);
    }

    /// A gate that always fails — proves a gate error cannot starve its
    /// siblings (isolation is this workspace's first invariant).
    struct BrokenGate;
    impl Gate for BrokenGate {
        fn descriptor(&self) -> &'static aor::GateDescriptor {
            static D: aor::GateDescriptor = aor::GateDescriptor {
                name: "broken",
                summary: "always fails",
                profiles: &[],
            };
            &D
        }
        fn observe(&self, _e: &Event, _c: &mut dyn aor::GateContext) -> Result<Vec<Finding>> {
            Err(aor::Error::msg("boom"))
        }
    }

    #[test]
    fn diagnostic_write_failure_is_visible_without_leaking_details() {
        let store = std::sync::Arc::new(MemStore::new());
        let rt = Runtime::with_gates(
            Box::new(ArcStore(store, true)),
            Box::new(MemArtifacts::new()),
            vec![Box::new(BrokenGate), Box::new(BrokenGate)],
        );
        let findings = rt
            .dispatch(&Event::new(
                EventKind::ToolCall,
                serde_json::json!({"tool":"x"}),
            ))
            .unwrap();
        assert_eq!(findings.len(), 2);
        for finding in findings {
            assert!(finding.message.contains("gate_failure_record_unavailable"));
            assert!(!finding.message.contains("private") && !finding.message.contains("boom"));
        }
    }
    #[test]
    fn a_failing_gate_is_isolated_and_reported() {
        let store = std::sync::Arc::new(MemStore::new());
        let rt = Runtime::with_gates(
            Box::new(ArcStore(store.clone(), false)),
            Box::new(MemArtifacts::new()),
            vec![Box::new(BrokenGate), Box::new(aor_wait::WaitGate)],
        );
        let findings = rt
            .dispatch(&Event::new(
                EventKind::ToolCall,
                serde_json::json!({"tool": "x"}),
            ))
            .unwrap();
        assert!(
            findings
                .iter()
                .any(|f| f.gate == "runtime" && f.message.contains("broken")),
            "gate failure must surface as a runtime finding"
        );
        assert_eq!(aor::Verdict::of(&findings), aor::Verdict::Warn);
        // a sibling gate still received the event
        assert!(
            store.observation_count() >= 2,
            "raw event + gate-error observation both persisted"
        );
    }

    #[test]
    fn emitted_records_carry_the_event_trace_id() {
        static EMIT: aor::GateDescriptor = aor::GateDescriptor {
            name: "emit",
            summary: "emits one record",
            profiles: &[],
        };
        struct EmitGate;
        impl Gate for EmitGate {
            fn descriptor(&self) -> &'static aor::GateDescriptor {
                &EMIT
            }
            fn observe(
                &self,
                event: &Event,
                ctx: &mut dyn aor::GateContext,
            ) -> Result<Vec<Finding>> {
                ctx.emit(Record {
                    id: 0,
                    ts_ms: event.ts_ms,
                    gate: "emit".to_string(),
                    channel: None,
                    severity: Severity::Info,
                    summary: "emitted".to_string(),
                    artifact: None,
                    trace_id: None,
                });
                Ok(Vec::new())
            }
        }

        let store = std::sync::Arc::new(MemStore::new());
        let rt = Runtime::with_gates(
            Box::new(ArcStore(store.clone(), false)),
            Box::new(MemArtifacts::new()),
            vec![Box::new(EmitGate)],
        );
        rt.dispatch(&Event::new(
            EventKind::ToolCall,
            serde_json::json!({"traceId": "trace-runtime-1"}),
        ))
        .unwrap();
        let traced = store.records_by_trace("trace-runtime-1", 10).unwrap();
        assert_eq!(traced.len(), 1);
        assert_eq!(traced[0].summary, "emitted");
        assert_eq!(traced[0].trace_id.as_deref(), Some("trace-runtime-1"));
        assert!(store
            .records_by_trace("trace-other", 10)
            .unwrap()
            .is_empty());
    }

    #[test]
    fn sweep_runs_without_panic() {
        let (rt, _store) = rt();
        rt.sweep().expect("sweep ok");
    }

    #[test]
    fn close_without_evidence_warns_on_through_the_assembly() {
        let (rt, _store) = rt();
        let findings = rt
            .dispatch(&Event::new(
                EventKind::Close,
                serde_json::json!({"todo_id": "task-1"}),
            ))
            .expect("dispatch");
        let close = findings
            .iter()
            .find(|f| f.gate == "close")
            .expect("close gate finding");
        assert_eq!(close.severity, Severity::Warn);
        assert_eq!(
            close.code.as_deref(),
            Some(aor_close::codes::VERIFICATION_MISSING)
        );
        assert!(!aor::Verdict::of(&findings).refused());
    }

    #[test]
    fn verify_to_close_round_trip_with_explicit_and_auto_resolved_verification_id() {
        let (rt, _store) = rt();
        let verified = rt
            .dispatch(&Event::new(
                EventKind::Verify,
                serde_json::json!({
                    "command": "cargo test -p aor-verify",
                    "task": "task-rt",
                    "head_sha": "0123456789abcdef",
                    "result": "pass",
                }),
            ))
            .expect("verify dispatch");
        let bound = verified
            .iter()
            .find(|f| f.code.as_deref() == Some(aor_verify::codes::EVIDENCE_BOUND))
            .expect("evidence bound finding");
        let verification_id = bound
            .verification_id
            .clone()
            .expect("verification_id on verify finding");
        let evidence_ref = bound
            .evidence
            .clone()
            .expect("full EvidenceRef on verify finding");
        assert!(evidence_ref
            .sha256
            .as_deref()
            .is_some_and(aor::is_sha256_hex));

        // Explicit verification_id resolves and passes close.
        let explicit_close = rt
            .dispatch(&Event::new(
                EventKind::Close,
                serde_json::json!({
                    "todo_id": "task-rt",
                    "verification_id": verification_id,
                }),
            ))
            .expect("explicit close");
        assert!(
            explicit_close
                .iter()
                .any(|f| f.code.as_deref() == Some(aor_close::codes::VERIFIED)),
            "explicit close findings: {explicit_close:?}"
        );
        assert!(!aor::Verdict::of(&explicit_close).refused());

        // Auto-resolved unambiguous latest verification_id also passes close.
        let auto_close = rt
            .dispatch(&Event::new(
                EventKind::Close,
                serde_json::json!({ "todo_id": "task-rt" }),
            ))
            .expect("auto close");
        assert!(
            auto_close
                .iter()
                .any(|f| f.code.as_deref() == Some(aor_close::codes::VERIFIED)),
            "auto close findings: {auto_close:?}"
        );
        assert!(!aor::Verdict::of(&auto_close).refused());

        // Canonical explicit evidence remains 100% compatible.
        let canonical_close = rt
            .dispatch(&Event::new(
                EventKind::Close,
                serde_json::json!({
                    "todo_id": "task-rt",
                    "evidence": evidence_ref,
                }),
            ))
            .expect("canonical close");
        assert!(canonical_close
            .iter()
            .any(|f| f.code.as_deref() == Some(aor_close::codes::VERIFIED)));
        assert!(!aor::Verdict::of(&canonical_close).refused());
    }

    #[test]
    fn legacy_short_id_and_summary_remain_readable() {
        let (rt, store) = rt();
        let bytes =
            br#"{"task":"old","head_sha":"abcdef1","command":"check","result":"pass","ts_ms":1}"#;
        let artifact = rt
            .artifacts
            .write("verify/old-abcdef1.json", bytes)
            .unwrap();
        let digest = aor::sha256_hex(bytes);
        let id = format!("verify-{}", &digest[..16]);
        let reference = EvidenceRef::new(&artifact, Some(digest.clone()));
        rt.artifacts
            .write(
                &format!("verify/ids/{id}.json"),
                &serde_json::to_vec(&reference).unwrap(),
            )
            .unwrap();
        let close = |handle: Option<&str>| {
            let event = Event::new(
                EventKind::Close,
                serde_json::json!({"todo_id":"old","verification_id":handle}),
            );
            assert!(rt
                .dispatch(&event)
                .unwrap()
                .iter()
                .any(|f| f.code.as_deref() == Some(aor_close::codes::VERIFIED)));
        };
        close(Some(&id));
        store
            .append_record(&Record {
                id: 0,
                ts_ms: 1,
                gate: "verify".into(),
                channel: None,
                severity: Severity::Info,
                summary: format!("evidence bound to HEAD abcdef1 sha256 {digest}"),
                artifact: Some(artifact),
                trace_id: None,
            })
            .unwrap();
        close(Some(&id));
        close(None);
    }

    #[test]
    fn close_warns_on_ambiguous_missing_and_conflicting_verification_id() {
        let (rt, _store) = rt();
        let v1 = rt
            .dispatch(&Event::new(
                EventKind::Verify,
                serde_json::json!({
                    "command": "cargo test",
                    "task": "task-ambig",
                    "head_sha": "1111111111111111",
                    "result": "pass",
                }),
            ))
            .unwrap();
        let v1_bound = v1
            .iter()
            .find(|f| f.code.as_deref() == Some(aor_verify::codes::EVIDENCE_BOUND))
            .unwrap();
        let v1_id = v1_bound.verification_id.clone().unwrap();
        let v1_ref = v1_bound.evidence.clone().unwrap();

        let v2 = rt
            .dispatch(&Event::new(
                EventKind::Verify,
                serde_json::json!({
                    "command": "cargo test",
                    "task": "task-ambig",
                    "head_sha": "2222222222222222",
                    "result": "pass",
                }),
            ))
            .unwrap();
        let v2_id = v2
            .iter()
            .find(|f| f.code.as_deref() == Some(aor_verify::codes::EVIDENCE_BOUND))
            .unwrap()
            .verification_id
            .clone()
            .unwrap();

        // Ambiguous: two different HEADs for the same task with no head_sha/id.
        let ambig = rt
            .dispatch(&Event::new(
                EventKind::Close,
                serde_json::json!({ "todo_id": "task-ambig" }),
            ))
            .unwrap();
        assert!(!aor::Verdict::of(&ambig).refused());
        assert!(
            ambig
                .iter()
                .any(|f| f.code.as_deref() == Some(codes::VERIFICATION_AMBIGUOUS)),
            "ambig findings: {ambig:?}"
        );

        // Disambiguated by head_sha succeeds.
        let by_head = rt
            .dispatch(&Event::new(
                EventKind::Close,
                serde_json::json!({
                    "todo_id": "task-ambig",
                    "head_sha": "1111111111111111",
                }),
            ))
            .unwrap();
        assert!(!aor::Verdict::of(&by_head).refused());
        assert!(by_head
            .iter()
            .any(|f| f.code.as_deref() == Some(aor_close::codes::VERIFIED)));

        // Disambiguated by explicit verification_id succeeds.
        let by_id = rt
            .dispatch(&Event::new(
                EventKind::Close,
                serde_json::json!({
                    "todo_id": "task-ambig",
                    "verification_id": v2_id,
                }),
            ))
            .unwrap();
        assert!(!aor::Verdict::of(&by_id).refused());
        assert!(by_id
            .iter()
            .any(|f| f.code.as_deref() == Some(aor_close::codes::VERIFIED)));

        // Unknown verification_id fails closed.
        let missing = rt
            .dispatch(&Event::new(
                EventKind::Close,
                serde_json::json!({
                    "todo_id": "task-ambig",
                    "verification_id": "verify-0000000000000000",
                }),
            ))
            .unwrap();
        assert!(!aor::Verdict::of(&missing).refused());
        assert!(missing
            .iter()
            .any(|f| f.code.as_deref() == Some(codes::VERIFICATION_NOT_FOUND)));

        // Conflicting verification_id + explicit evidence fails closed.
        let conflict = rt
            .dispatch(&Event::new(
                EventKind::Close,
                serde_json::json!({
                    "todo_id": "task-ambig",
                    "verification_id": v2_id,
                    "evidence": v1_ref,
                }),
            ))
            .unwrap();
        assert!(!aor::Verdict::of(&conflict).refused());
        assert!(conflict
            .iter()
            .any(|f| f.code.as_deref() == Some(codes::VERIFICATION_CONFLICT)));

        assert!(!conflict
            .iter()
            .any(|f| f.code.as_deref() == Some(aor_close::codes::VERIFIED)));

        // Matching verification_id + explicit evidence succeeds.
        let matching = rt
            .dispatch(&Event::new(
                EventKind::Close,
                serde_json::json!({
                    "todo_id": "task-ambig",
                    "verification_id": v1_id,
                    "evidence": v1_ref,
                }),
            ))
            .unwrap();
        assert!(!aor::Verdict::of(&matching).refused());
        assert!(matching
            .iter()
            .any(|f| f.code.as_deref() == Some(aor_close::codes::VERIFIED)));
    }

    #[test]
    fn close_auto_resolve_never_fabricates_passing_evidence() {
        let (rt, _store) = rt();
        rt.dispatch(&Event::new(
            EventKind::Verify,
            serde_json::json!({
                "command": "cargo test",
                "task": "task-fail",
                "head_sha": "3333333333333333",
                "result": "fail",
            }),
        ))
        .unwrap();
        let closed = rt
            .dispatch(&Event::new(
                EventKind::Close,
                serde_json::json!({ "todo_id": "task-fail" }),
            ))
            .unwrap();
        assert!(!aor::Verdict::of(&closed).refused());
        assert!(
            closed
                .iter()
                .any(|f| f.code.as_deref() == Some(aor_close::codes::VERIFICATION_NOT_PASSING)),
            "expected not_passing warning: {closed:?}"
        );
    }

    #[test]
    fn close_preserves_digest_missing_for_bare_explicit_artifact() {
        let (rt, _store) = rt();
        let verified = rt
            .dispatch(&Event::new(
                EventKind::Verify,
                serde_json::json!({
                    "command": "cargo test",
                    "task": "task-bare",
                    "head_sha": "4444444444444444",
                    "result": "pass",
                }),
            ))
            .unwrap();
        let artifact = verified
            .iter()
            .find(|f| f.code.as_deref() == Some(aor_verify::codes::EVIDENCE_BOUND))
            .unwrap()
            .artifact
            .clone()
            .unwrap();
        let closed = rt
            .dispatch(&Event::new(
                EventKind::Close,
                serde_json::json!({
                    "todo_id": "task-bare",
                    "verify_artifact": artifact,
                }),
            ))
            .unwrap();
        assert!(!aor::Verdict::of(&closed).refused());
        assert!(closed
            .iter()
            .any(|f| f.code.as_deref() == Some(aor_close::codes::DIGEST_MISSING)));
    }
}
