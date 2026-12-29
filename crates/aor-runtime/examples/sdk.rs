use aor::mem::{MemArtifacts, MemStore, TestContext};
use aor::{Event, EventKind, Gate, Severity, Verdict};
use aor_runtime::Runtime;
use serde_json::json;

fn main() -> aor::Result<()> {
    let event = Event::new(EventKind::Compact, json!({}));
    let mut context = TestContext::new(MemStore::new(), MemArtifacts::new());
    let selected = aor_handoff::HandoffGate.observe(&event, &mut context)?;
    if selected.len() != 1 || selected[0].severity != Severity::Warn {
        return Err(aor::Error::msg("expected one handoff warning"));
    }
    let runtime = Runtime::new(Box::new(MemStore::new()), Box::new(MemArtifacts::new()));
    let findings = runtime.dispatch(&event)?;
    if !findings
        .iter()
        .any(|finding| finding.gate == "handoff" && finding.severity == Severity::Warn)
    {
        return Err(aor::Error::msg("missing runtime handoff warning"));
    }
    println!(
        "{}",
        json!({"findings": findings, "verdict": Verdict::of(&findings)})
    );
    Ok(())
}
