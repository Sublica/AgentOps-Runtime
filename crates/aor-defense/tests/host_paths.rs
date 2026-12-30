//! The host supplies canonical paths. The leaf performs no filesystem operations.
#![cfg(unix)]

use aor_defense_core::{evaluate_hook_with_scope, HighRiskViolation, SelfTamperPolicy};
use serde_json::json;
use std::{fs, os::unix::fs::symlink};

#[test]
fn resolve_existing_symlink_before_appending_missing_leaf() {
    let root = std::env::temp_dir().join(format!("aor-defense-paths-{}", std::process::id()));
    assert!(fs::create_dir(&root).is_ok());
    let target = root.join(".claude");
    let alias = root.join("alias");
    assert!(fs::create_dir(&target).is_ok());
    assert!(symlink(&target, &alias).is_ok());
    let scope = SelfTamperPolicy::new()
        .with_workspace_root(&root)
        .with_path_resolver(|path| match fs::canonicalize(path) {
            Ok(path) => Some(path),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => panic!("path lookup failed: {e}"),
        });
    let payload = json!({"tool":"Write","tool_input":{"path":"alias/settings.local.json"}});
    let verdict = evaluate_hook_with_scope(&Default::default(), &payload, &scope);
    assert!(fs::remove_file(alias).is_ok());
    assert!(fs::remove_dir(target).is_ok());
    assert!(fs::remove_dir(root).is_ok());
    assert_eq!(verdict.high_risk, [HighRiskViolation::SelfTamper]);
}
