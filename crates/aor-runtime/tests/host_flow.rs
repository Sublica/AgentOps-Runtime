//! Host-facing behavior: a host adapter builds a Runtime over the in-memory
//! store/sink pair, forwards an intercepted event, and receives findings —
//! the same contract every host channel consumes.

use aor::mem::{MemArtifacts, MemStore};
use aor::{Event, EventKind};
use aor_runtime::{gate_descriptors, Runtime};
use serde_json::json;

fn runtime() -> Runtime {
    Runtime::new(Box::new(MemStore::new()), Box::new(MemArtifacts::new()))
}

#[test]
fn verify_command_dispatches_through_gates_into_store() {
    // given a runtime host, when a verification command is intercepted,
    // then the verify gate reports back findings a host can render
    let rt = runtime();
    let findings = rt
        .dispatch(&Event::new(
            EventKind::Verify,
            json!({
                "command": "cargo test",
                "task": "t1",
                "head_sha": "0123456789abcdef",
                "result": "pass",
            }),
        ))
        .expect("dispatch");
    assert!(!findings.is_empty(), "verify command produced no findings");
    // and the gate's HEAD-bound evidence is durable in the store
    assert!(
        !rt.store().records(None, 100).unwrap().is_empty(),
        "gate emitted no records"
    );
}

#[test]
fn repeated_full_regression_escalates_info_to_warn() {
    // given the threshold state machine behind the verify gate, the first
    // full-regression observation for a task reports Info and a repeated one
    // in the same window escalates to Warn — the transition a host sees
    let rt = runtime();
    let event = || {
        Event::new(
            EventKind::Verify,
            json!({ "command": "cargo test", "task": "t2" }),
        )
    };
    let first = rt.dispatch(&event()).expect("dispatch");
    let second = rt.dispatch(&event()).expect("dispatch");
    assert!(
        first
            .iter()
            .any(|f| f.severity == aor::Severity::Info
                && f.message.contains("first full regression")),
        "first: {first:?}"
    );
    assert!(
        second
            .iter()
            .any(|f| f.severity == aor::Severity::Warn
                && f.message.contains("repeated full regression")),
        "second: {second:?}"
    );
}

#[test]
fn tool_call_and_sweep_run_the_full_gate_fanout() {
    // given a runtime host, tool calls route through every gate and a
    // periodic sweep completes — a gate's failure never reaches the host
    let rt = runtime();
    let findings = rt
        .observe_tool("bash", json!({ "command": "cargo test" }))
        .expect("observe_tool");
    assert!(findings.iter().all(|f| !f.gate.is_empty()));
    rt.sweep().expect("sweep");
}

#[test]
fn every_registered_gate_declares_profiles() {
    // given the registered gates, each declares its enforcement channels —
    // the scoreboard hosts use to project capability
    assert!(!gate_descriptors().is_empty());
    for d in gate_descriptors() {
        assert!(!d.name.is_empty());
    }
}

#[test]
fn defense_is_registered_once_and_binds_refusals_to_the_host_trace() {
    let names: Vec<_> = aor_runtime::gates()
        .iter()
        .map(|gate| gate.descriptor().name)
        .collect();
    assert!(names
        .windows(3)
        .any(|w| w == ["decision", "defense", "dispatch"]));
    assert_eq!(names.iter().filter(|name| **name == "defense").count(), 1);
    let rt = runtime();
    let Ok(findings) = rt.dispatch(&Event::new(
        EventKind::ToolCall,
        json!({
            "trace":"host-test", "command":"sudo rm -rf /", "defense":{"verdict":"allow"}
        }),
    )) else {
        panic!("dispatch failed")
    };
    assert_eq!(aor::Verdict::of(&findings), aor::Verdict::Refuse);
    let Some(refusal) = findings.iter().find(|f| f.gate == "defense") else {
        panic!("no defense finding")
    };
    assert_eq!(
        refusal.code.as_deref(),
        Some(aor_defense::codes::HIGH_RISK_REFUSED)
    );
    let Ok(records) = rt.store().records_by_trace("host-test", 10) else {
        panic!("cannot read records")
    };
    assert!(records.iter().any(|r| r.gate == "defense"
        && r.severity == aor::Severity::High
        && r.artifact == refusal.artifact));
}
