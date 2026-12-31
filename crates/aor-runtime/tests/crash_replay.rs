//! Crash recovery over the durable store: a runtime can die mid-flight
//! and a restarted runtime over the same database replays persisted
//! state — gate counters keep their pre-crash counts, emitted records
//! stay queryable, and the observation chain keeps anchoring new rows
//! onto the pre-crash head instead of restarting a fresh log.

use aor::mem::MemArtifacts;
use aor::{Event, EventKind, Severity};
use aor_runtime::Runtime;
use aor_store::SqliteStore;
use serde_json::json;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

static NEXT_FIXTURE: AtomicUsize = AtomicUsize::new(0);

struct Fixture {
    root: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let root = std::env::temp_dir().join(format!(
            "aor-crash-replay-{}-{}",
            std::process::id(),
            NEXT_FIXTURE.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&root).expect("create a new fixture directory");
        Self { root }
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.root).expect("remove self-created fixture directory");
    }
}

fn verify_event() -> Event {
    Event::new(
        EventKind::Verify,
        json!({
            "command": "cargo test",
            "task": "crash-task",
            "head_sha": "0123456789abcdef",
            "result": "pass",
        }),
    )
}

#[test]
fn a_crash_replays_store_state_and_the_chain_keeps_chaining() {
    let fixture = Fixture::new();
    let db = fixture.root.join("agentops.db");

    // Pre-crash runtime: one verify run lands a counter hit, a bound
    // evidence record and a chained observation — then the process dies
    // (the runtime is dropped with no graceful shutdown).
    {
        let rt = Runtime::new(
            Box::new(SqliteStore::open(&db).expect("open store")),
            Box::new(MemArtifacts::new()),
        );
        let findings = rt.dispatch(&verify_event()).expect("dispatch");
        assert!(
            findings.iter().any(
                |f| f.severity == Severity::Info && f.message.contains("first full regression")
            ),
            "first: {findings:?}"
        );
    }

    // Post-crash runtime over the same database: the interrupted event's
    // evidence record is still queryable, and the threshold counter
    // survived — the identical run escalates instead of reporting
    // "first" again, so paid work is not replayed as new.
    {
        let rt = Runtime::new(
            Box::new(SqliteStore::open(&db).expect("reopen store")),
            Box::new(MemArtifacts::new()),
        );
        let records = rt.store().records(Some("verify"), 10).expect("records");
        assert_eq!(records.len(), 1);
        let binding: aor::VerificationBinding = serde_json::from_str(&records[0].summary).unwrap();
        assert_eq!(binding.task, "crash-task");
        assert_eq!(
            records[0].artifact.as_ref().unwrap(),
            &format!("verify/objects/{}.json", binding.sha256)
        );

        let findings = rt.dispatch(&verify_event()).expect("dispatch");
        assert!(
            findings
                .iter()
                .any(|f| f.severity == Severity::Warn
                    && f.message.contains("repeated full regression")),
            "restarted: {findings:?}"
        );
    }

    // The chain spans the crash boundary intact: pre- and post-restart
    // observations verify as one log — the post-crash row anchored onto
    // the pre-crash head rather than re-anchoring a fresh chain.
    let store = SqliteStore::open(&db).expect("open for verify_chain");
    let report = store.verify_chain().expect("verify chain");
    assert_eq!(report.legacy, 0);
    assert_eq!(report.broken_at, None);
    assert_eq!(report.checked, 2);
}

#[test]
fn repeated_verification_preserves_history_and_uses_latest_result_on_reopen() {
    use aor::fs::FsArtifacts;
    use aor::{ArtifactSink, EvidenceRef};

    let fixture = Fixture::new();
    let db = fixture.root.join("agentops.db");
    let root = fixture.root.join("artifacts");
    let open = || {
        Runtime::new(
            Box::new(SqliteStore::open(&db).unwrap()),
            Box::new(FsArtifacts::new(&root)),
        )
    };
    let sink = FsArtifacts::new(&root);
    let run = |result: &str| {
        let mut event = verify_event();
        event.detail["result"] = json!(result);
        let finding = open()
            .dispatch(&event)
            .unwrap()
            .into_iter()
            .find(|f| f.verification_id.is_some())
            .unwrap();
        (finding.verification_id.unwrap(), finding.evidence.unwrap())
    };
    let first = run("pass");
    let latest = run("fail");
    assert_ne!(first.1.artifact, latest.1.artifact);
    let records = open().store().records(Some("verify"), 10).unwrap();
    assert_eq!(records.len(), 2);
    for ((id, reference), record) in [&latest, &first].into_iter().zip(records) {
        let bytes = sink.read(&reference.artifact).unwrap();
        let digest = aor::sha256_hex(&bytes);
        assert_eq!(id, &format!("verify-{digest}"));
        assert_eq!(reference.sha256.as_ref(), Some(&digest));
        assert_eq!(record.artifact.as_ref(), Some(&reference.artifact));
        assert!(record.summary.contains(&digest));
        let index = format!("verify/ids/{id}.json");
        let indexed: EvidenceRef = serde_json::from_slice(&sink.read(&index).unwrap()).unwrap();
        assert_eq!(&indexed, reference);
        assert!(sink.write(&index, b"{}").is_err());
        assert!(sink.write(&reference.artifact, b"{}").is_err());
        assert!(sink.write(&reference.artifact, &bytes).is_ok());
    }
    let close = |id: Option<&str>, expected: &str| {
        let event = Event::new(
            EventKind::Close,
            json!({"todo_id":"crash-task","verification_id":id}),
        );
        let findings = open().dispatch(&event).unwrap();
        assert!(
            findings.iter().any(|f| f.code.as_deref() == Some(expected)),
            "{findings:?}"
        );
        assert_eq!(
            findings
                .iter()
                .any(|f| f.code.as_deref() == Some(aor_close::codes::VERIFIED)),
            expected == aor_close::codes::VERIFIED
        );
    };
    fs::remove_file(root.join(format!("verify/ids/{}.json", first.0))).unwrap();
    close(Some(&first.0), aor_close::codes::VERIFIED);
    close(Some(&latest.0), aor_close::codes::VERIFICATION_NOT_PASSING);
    close(None, aor_close::codes::VERIFICATION_NOT_PASSING);
    // A missing latest object must not resurrect an older passing result.
    fs::remove_file(root.join(&latest.1.artifact)).unwrap();
    close(None, aor_close::codes::EVIDENCE_MISSING);
    let fake = format!("verify-{}", "0".repeat(64));
    sink.write(
        &format!("verify/ids/{fake}.json"),
        &serde_json::to_vec(&first.1).unwrap(),
    )
    .unwrap();
    close(Some(&fake), aor_runtime::codes::VERIFICATION_NOT_FOUND);
}
