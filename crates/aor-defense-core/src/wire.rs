use serde_json::{json, Value};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HookWireEvent {
    PreToolUse,
    PermissionRequest,
    PreShellExec,
}
impl HookWireEvent {
    pub const fn pascal_name(self) -> &'static str {
        match self {
            Self::PreToolUse => "PreToolUse",
            Self::PermissionRequest => "PermissionRequest",
            Self::PreShellExec => "PreShellExec",
        }
    }
}
/// Host-ready wire output for a `PreToolUse` / pre-execution defense binary.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HookOutcome {
    /// JSON contract to write to `stdout`.
    pub stdout: Value,
    /// Diagnostic reason to write to `stderr` when blocked.
    pub stderr: Option<String>,
    /// Process exit status (`0` for structured JSON dialects; `2` for raw CLI /
    /// OpenCode process-exit veto fallback).
    pub exit_code: i32,
    /// Whether the action was blocked.
    pub blocked: bool,
}

/// Render the exact per-harness `PreToolUse` wire contract without ever
/// emitting `{"decision":"approve"}` when clean (which would auto-bypass host
/// permission prompts on Claude Code and Codex).
pub fn render_hook_outcome(harness: Option<&str>, block_reason: Option<&str>) -> HookOutcome {
    render_hook_event_outcome(harness, "PreToolUse", block_reason)
}

/// Render the per-harness wire contract for a specific [`HookWireEvent`].
pub fn render_hook_event_outcome(
    harness: Option<&str>,
    event: &str,
    block_reason: Option<&str>,
) -> HookOutcome {
    let event = match event
        .trim()
        .to_ascii_lowercase()
        .replace(['-', '_'], "")
        .as_str()
    {
        "permissionrequest" => HookWireEvent::PermissionRequest.pascal_name(),
        "pretooluse" | "" => HookWireEvent::PreToolUse.pascal_name(),
        "preshellexec" => HookWireEvent::PreShellExec.pascal_name(),
        _ => event,
    };
    let canonical = harness.map(|h| h.trim().to_ascii_lowercase());
    let Some(reason) = block_reason.map(str::trim).filter(|r| !r.is_empty()) else {
        let stdout = match canonical.as_deref() {
            Some("cursor") => json!({ "continue": true, "permission": "allow" }),
            _ => json!({}),
        };
        return HookOutcome {
            stdout,
            stderr: None,
            exit_code: 0,
            blocked: false,
        };
    };

    let reason_owned = reason.to_owned();
    match canonical.as_deref() {
        Some("cursor") => HookOutcome {
            stdout: json!({
                "continue": false,
                "permission": "deny",
                "user_message": reason,
                "agent_message": reason,
                "reason": reason,
            }),
            stderr: Some(reason_owned),
            exit_code: 0,
            blocked: true,
        },
        Some("gemini" | "gemini-cli" | "antigravity") => HookOutcome {
            stdout: json!({
                "decision": "deny",
                "reason": reason,
            }),
            stderr: Some(reason_owned),
            exit_code: 0,
            blocked: true,
        },
        Some(
            "claude" | "claude-code" | "claude-local" | "codex" | "devin" | "commandcode"
            | "command-code" | "grok",
        ) => {
            if event == "PermissionRequest" {
                HookOutcome {
                    stdout: json!({
                        "hookSpecificOutput": {
                            "hookEventName": "PermissionRequest",
                            "decision": {
                                "behavior": "deny",
                                "message": reason,
                            }
                        }
                    }),
                    stderr: Some(reason_owned),
                    exit_code: 0,
                    blocked: true,
                }
            } else {
                HookOutcome {
                    stdout: json!({
                        "decision": "block",
                        "reason": reason,
                        "hookSpecificOutput": {
                            "hookEventName": event,
                            "permissionDecision": "deny",
                            "permissionDecisionReason": reason,
                        }
                    }),
                    stderr: Some(reason_owned),
                    exit_code: 0,
                    blocked: true,
                }
            }
        }
        _ => HookOutcome {
            stdout: json!({
                "decision": "block",
                "blocked": true,
                "reason": reason,
            }),
            stderr: Some(reason_owned),
            exit_code: 2,
            blocked: true,
        },
    }
}
