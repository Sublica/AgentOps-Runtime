//! Command policy for dispatch, tool calls and verification. Hosts own enforcement.
//! A structured allow can never override a rule matched on the original input.
#![forbid(unsafe_code)]

mod input;

use aor::{
    sha256_hex, trace_id_from_detail, Enforcement, Event, EventKind, EvidenceRef, Finding, Gate,
    GateContext, GateDescriptor, Profile, ProfileState, Record, Result, Severity, Verdict,
};
use serde::Serialize;

pub mod codes {
    pub const HIGH_RISK_REFUSED: &str = "defense.high_risk_refused";
    pub const SELF_TAMPER_REFUSED: &str = "defense.self_tamper_refused";
    pub const INBOUND_DELETE_REFUSED: &str = "defense.inbound_delete_refused";
    pub const LOW_RISK_WARN: &str = "defense.low_risk_warn";
    pub const VERIFIED: &str = "defense.verified";
}

pub const DESCRIPTOR: GateDescriptor = GateDescriptor {
    name: "defense",
    summary: "Assess command risk, protected paths and upstream defense verdicts.",
    profiles: &[
        Profile::new(Enforcement::ManagedDispatch, ProfileState::Implemented),
        Profile::new(Enforcement::HookObserve, ProfileState::Implemented),
        Profile::new(Enforcement::OutboundBoundary, ProfileState::Implemented),
    ],
};

pub const fn descriptor() -> &'static GateDescriptor {
    &DESCRIPTOR
}

// Highest priority wins across all independent fields of a single event.
#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
enum Decision {
    Verified,
    Warn,
    HighRisk,
    InboundDelete,
    SelfTamper,
}

impl Decision {
    fn details(self) -> (Severity, &'static str, &'static str) {
        use codes::*;
        match self {
            Self::Verified => (Severity::Info, VERIFIED, "No defense violation detected"),
            Self::Warn => (Severity::Warn, LOW_RISK_WARN, "Low-risk defense warning"),
            Self::InboundDelete => (
                Severity::High,
                INBOUND_DELETE_REFUSED,
                "Inbound cloud deletion",
            ),
            Self::HighRisk => (Severity::High, HIGH_RISK_REFUSED, "High-risk operation"),
            Self::SelfTamper => (
                Severity::High,
                SELF_TAMPER_REFUSED,
                "Protected configuration access",
            ),
        }
    }
}

// Commit to the whole input without retaining any host-supplied free text,
// including supposedly sanitized commands, reasons, private keys or tool args.
#[derive(Serialize)]
struct Evidence<'a> {
    kind: EventKind,
    ts_ms: u64,
    code: &'a str,
    verdict: Verdict,
    input_sha256: String,
}

pub struct DefenseGate;

impl Gate for DefenseGate {
    fn descriptor(&self) -> &'static GateDescriptor {
        descriptor()
    }

    fn observe(&self, event: &Event, ctx: &mut dyn GateContext) -> Result<Vec<Finding>> {
        if !matches!(
            event.kind,
            EventKind::Dispatch | EventKind::ToolCall | EventKind::Verify
        ) {
            return Ok(Vec::new());
        }
        let Some(decision) = input::assess(event) else {
            return Ok(Vec::new());
        };
        let (severity, code, message) = decision.details();
        let finding = Finding::coded(DESCRIPTOR.name, severity, code, message);
        let trace_id = trace_id_from_detail(&event.detail);
        let stem = trace_id
            .as_deref()
            .filter(|id| {
                id.len() <= 96
                    && id
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
            })
            .map_or_else(|| event.ts_ms.to_string(), str::to_owned);
        let evidence = Evidence {
            kind: event.kind,
            ts_ms: event.ts_ms,
            code,
            verdict: Verdict::of(std::slice::from_ref(&finding)),
            input_sha256: sha256_hex(event.detail.to_string().as_bytes()),
        };
        let bytes = serde_json::to_vec(&evidence).map_err(|e| aor::Error::msg(e.to_string()))?;
        let digest = sha256_hex(&bytes);
        let name = format!("defense/{stem}-{digest:.16}.json");
        let artifact = match ctx.artifacts().write(&name, &bytes) {
            Ok(id) => id,
            // Losing the evidence sink must never downgrade an identified threat.
            Err(_) if evidence.verdict.refused() => {
                return Ok(vec![
                    finding,
                    Finding::coded(
                        DESCRIPTOR.name,
                        Severity::Warn,
                        "defense.evidence_unavailable",
                        "Could not persist defense evidence",
                    ),
                ])
            }
            Err(error) => return Err(error),
        };
        ctx.emit(Record {
            id: 0,
            ts_ms: event.ts_ms,
            gate: DESCRIPTOR.name.into(),
            channel: None,
            severity: finding.severity,
            summary: format!("{code} sha256 {digest}"),
            artifact: Some(artifact.clone()),
            trace_id,
        });
        Ok(vec![
            finding.with_evidence(EvidenceRef::new(artifact, Some(digest)))
        ])
    }
}

#[cfg(test)]
mod tests;
