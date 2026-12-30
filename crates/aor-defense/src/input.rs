//! Decode only fields with execution or targeting semantics. In particular,
//! never walk arbitrary source text, patch bodies or user-facing explanations.
use super::Decision;
use aor::{Event, EventKind};
use aor_defense_core::{
    evaluate_invocation, evaluate_json, CommandDefensePolicy, DefenseContext, HighRiskViolation,
    SelfTamperPolicy, ToolInvocation,
};
use serde_json::Value;

fn field<'a>(value: &'a Value, key: &str) -> Option<&'a str> {
    value.get(key)?.as_str()
}

fn upstream(value: &Value) -> Option<Decision> {
    use Decision::*;
    let mut result = None;
    for key in ["layer", "violation", "code", "verdict"] {
        let Some(s) = field(value, key) else { continue };
        let normalized = s.trim().to_ascii_lowercase().replace(['-', ' '], "_");
        let decision = match normalized
            .strip_prefix("defense.")
            .map_or(normalized.as_str(), |s| s)
        {
            "self_tamper" | "self_tamper_refused" | "tamper" | "self_protection" => SelfTamper,
            "inbound_delete"
            | "inbound_delete_refused"
            | "inbound_cloud_delete"
            | "cloud_delete" => InboundDelete,
            "high" | "high_risk" | "high_risk_refused" | "deny" | "denied" | "refuse"
            | "refused" | "block" | "blocked" | "reject" | "rejected" => HighRisk,
            "low" | "low_risk" | "low_risk_warn" | "warn" | "warning" => Warn,
            "allow" | "allowed" | "pass" | "ok" | "verified" | "clean" => Verified,
            _ => continue,
        };
        result = result.max(Some(decision));
    }
    if value.get("violation").and_then(Value::as_bool) == Some(true) && result <= Some(Verified) {
        return Some(HighRisk);
    }
    result
}

pub(super) fn assess(event: &Event) -> Option<Decision> {
    let detail = &event.detail;
    let cloud = event.kind == EventKind::Dispatch
        && (detail.get("inbound_cloud").and_then(Value::as_bool) == Some(true)
            || field(detail, "source") == Some("cloud"));
    let mut result = upstream(detail).max(payload(detail, cloud));
    if let Some(defense) = detail.get("defense").filter(|v| v.is_object()) {
        result = result.max(upstream(defense)).max(payload(defense, cloud));
    }
    result
}

fn payload(value: &Value, cloud: bool) -> Option<Decision> {
    let context = if cloud {
        DefenseContext::InboundCloud
    } else {
        DefenseContext::RuntimeExecution
    };
    // Ordinary local deletion policy belongs to the host. Keep the gate's
    // established findings for immutable rules and upstream warnings.
    let policy = CommandDefensePolicy {
        enabled: false,
        ..Default::default()
    };
    let invocation = ToolInvocation::from_hook_payload(value);
    let verdict = if cloud {
        // A dispatch can mix hook commands with independent prompt/body fields.
        evaluate_json(&policy, context, value)
    } else if invocation.commands.is_empty() && invocation.candidate_paths.is_empty() {
        let verdict = evaluate_json(&policy, context, value);
        if !verdict.has_high_risk()
            && !["text", "instructions", "prompt"]
                .iter()
                .any(|k| value.get(k).is_some())
        {
            return None;
        }
        verdict
    } else {
        evaluate_invocation(&policy, context, &invocation, &SelfTamperPolicy::from_env())
    };
    Some(
        if verdict.high_risk.contains(&HighRiskViolation::SelfTamper) {
            Decision::SelfTamper
        } else if verdict
            .high_risk
            .contains(&HighRiskViolation::CloudDirectDelete)
        {
            Decision::InboundDelete
        } else if verdict.has_high_risk() {
            Decision::HighRisk
        } else {
            Decision::Verified
        },
    )
}
