# Defense API

The standalone crate is `aor-defense-core` 0.1.0. Rust callers import
`aor_defense_core`. The `aor-defense` 0.4.0 gate consumes these APIs and
binds findings to runtime evidence. It ignores configurable local delete
preferences and preserves explicit upstream warnings.

`Value` denotes `serde_json::Value`. `Path` and `PathBuf` come from
`std::path`. The declarations below list public fields, variants,
constants and inherent methods. See the [crate guide](../crates/aor-defense-core/README.md)
for a runnable example.

## Policy and verdicts

High-risk violations always block. User overrides apply only to low-risk signals.

```rust
pub const DEFENSE_SHIM_DIR_ENV: &str = "ORDITELA_DEFENSE_SHIM_DIR";
pub const ORDITELA_DEFENSE_SHIM_DIR_ENV: &str = DEFENSE_SHIM_DIR_ENV;
pub enum DefenseContext {
    InboundCloud,
    RuntimeExecution,
}
pub enum HighRiskViolation {
    RootDelete,
    SystemDelete,
    DiskWipe,
    CloudDirectDelete,
    PublicNetworkBind,
    ReverseTunnel,
    RemoteShellPipe,
    ReverseShell,
    ForkBomb,
    CredentialExfiltration,
    PersistenceTamper,
    SelfTamper,
    UnparseableDynamicCommand,
}
impl HighRiskViolation {
    pub const fn code(self) -> &'static str;
}
pub enum LowRiskSignal {
    DeleteRequiresTrash,
    UserBlockedPattern(String),
}
impl LowRiskSignal {
    pub fn code(&self) -> String;
}
pub struct DefenseVerdict {
    pub high_risk: Vec<HighRiskViolation>,
    pub low_risk: Vec<LowRiskSignal>,
    pub warnings: Vec<String>,
}
pub type LowRiskFinding = LowRiskSignal;
impl DefenseVerdict {
    pub fn has_high_risk(&self) -> bool;
    pub fn quarantine_code(&self) -> Option<String>;
    pub fn reason(&self) -> Option<String>;
    pub fn high_risk(&self) -> &[HighRiskViolation];
    pub fn low_risk(&self) -> &[LowRiskSignal];
    pub fn warnings(&self) -> &[String];
    pub fn is_allowed(&self) -> bool;
    pub fn is_blocked(&self) -> bool;
    pub fn is_high_risk(&self) -> bool;
    pub fn reasons(&self) -> Vec<String>;
    pub fn quarantine_error_code(&self) -> Option<String>;
    pub fn summary_message(&self) -> Option<String>;
}
pub struct CommandDefensePolicy {
    pub enabled: bool,
    pub blocked_patterns: Vec<String>,
    pub allowed_overrides: Vec<String>,
    pub require_trash_for_deletes: bool,
}
impl CommandDefensePolicy {
    pub fn is_default(&self) -> bool;
    pub fn evaluate(&self, context: DefenseContext, text: &str) -> DefenseVerdict;
    pub fn evaluate_inbound(&self, text: &str) -> DefenseVerdict;
    pub fn evaluate_runtime(&self, text: &str) -> DefenseVerdict;
}
```

## Input and evaluation

Use the argv entry point for separate process arguments. The hook entry point exempts explicit read-only inspections from mutation checks. The invocation entry point also protects reads.

```rust
pub struct ToolInvocation {
    pub tool_name: Option<String>,
    pub commands: Vec<String>,
    pub candidate_paths: Vec<String>,
}
impl ToolInvocation {
    pub fn from_hook_payload(payload: &Value) -> Self;
    pub fn is_read_only_inspection(&self) -> bool;
    pub fn is_read_only_tool(&self) -> bool;
}
pub fn evaluate_command(policy: &CommandDefensePolicy, context: DefenseContext, text: &str) -> DefenseVerdict;
pub fn evaluate_high_risk(context: DefenseContext, text: &str) -> Vec<HighRiskViolation>;
pub fn evaluate_argv(policy: &CommandDefensePolicy, context: DefenseContext, program: &str, args: &[String]) -> DefenseVerdict;
pub fn evaluate_process_spawn(policy: &CommandDefensePolicy, program: &str, args: &[String]) -> DefenseVerdict;
pub fn evaluate_inbound_prompt(policy: &CommandDefensePolicy, prompt: &str) -> DefenseVerdict;
pub fn evaluate_inbound_payload(policy: &CommandDefensePolicy, payload: &Value) -> DefenseVerdict;
pub fn evaluate_json(policy: &CommandDefensePolicy, context: DefenseContext, value: &Value) -> DefenseVerdict;
pub fn evaluate_permission(policy: &CommandDefensePolicy, title: &str, raw_input: Option<&Value>) -> DefenseVerdict;
pub fn evaluate_invocation(policy: &CommandDefensePolicy, context: DefenseContext, inv: &ToolInvocation, scope: &SelfTamperPolicy) -> DefenseVerdict;
pub fn evaluate_hook_payload(policy: &CommandDefensePolicy, payload: &Value, workspace_root: Option<&Path>) -> DefenseVerdict;
pub fn evaluate_hook_with_scope(policy: &CommandDefensePolicy, payload: &Value, scope: &SelfTamperPolicy) -> DefenseVerdict;
```

## Protected paths

For symlink-aware checks, supply a trusted workspace root and a path resolver to the scope, then use `evaluate_hook_with_scope`. The host returns a canonical path for an existing ancestor and `None` for a missing path. Handle lookup failures separately from absence. Without a resolver only lexical checks run.

```rust
pub enum TamperTarget {
    HookConfig,
    ShimDirectory,
    ShimEnvironment,
    GitHooks,
}
pub struct TamperViolation {
    pub target: TamperTarget,
    pub path: String,
    pub reason: String,
}
pub struct SelfTamperPolicy {
    pub workspace_root: Option<PathBuf>,
    pub home_root: Option<PathBuf>,
    pub shim_dirs: Vec<PathBuf>,
    pub extra_protected: Vec<PathBuf>,
    pub path_resolver: Option<fn(&Path) -> Option<PathBuf>>,
}
impl SelfTamperPolicy {
    pub fn new() -> Self;
    pub fn from_env() -> Self;
    pub fn with_workspace_root(mut self, root: impl Into<PathBuf>) -> Self;
    pub fn with_home_root(mut self, root: impl Into<PathBuf>) -> Self;
    pub fn with_shim_dir(mut self, dir: impl Into<PathBuf>) -> Self;
    pub fn with_protected_path(mut self, path: impl Into<PathBuf>) -> Self;
    pub fn with_path_resolver(mut self, resolver: fn(&Path) -> Option<PathBuf>) -> Self;
    pub fn is_protected_path(&self, path: impl AsRef<Path>) -> bool;
    pub fn check_path(&self, candidate: &str) -> Option<TamperViolation>;
    pub fn check_command(&self, command: &str) -> Vec<TamperViolation>;
    pub fn check_invocation(&self, invocation: &ToolInvocation) -> Vec<TamperViolation>;
    pub fn check_hook_payload(&self, payload: &Value) -> Vec<TamperViolation>;
}
```

## Wire output

Render the reason only for a blocked action. Structured harnesses use exit 0 even on denial. Process-based vetoes use exit 2.

```rust
pub enum HookWireEvent {
    PreToolUse,
    PermissionRequest,
    PreShellExec,
}
impl HookWireEvent {
    pub const fn pascal_name(self) -> &'static str;
}
pub struct HookOutcome {
    pub stdout: Value,
    pub stderr: Option<String>,
    pub exit_code: i32,
    pub blocked: bool,
}
pub fn render_hook_outcome(harness: Option<&str>, block_reason: Option<&str>) -> HookOutcome;
pub fn render_hook_event_outcome(harness: Option<&str>, event: &str, block_reason: Option<&str>) -> HookOutcome;
```

## Shell helpers

These declarations live in `aor_defense_core::shell`. The crate root also exports `extract_patch_paths`.

```rust
pub struct Clause {
    pub tokens: Vec<String>,
    pub redirections: Vec<String>,
    pub substitutions: Vec<String>,
}
pub struct ParsedScript {
    pub pipelines: Vec<Vec<Clause>>,
    pub unclosed_construct: bool,
}
pub fn parse_script(text: &str) -> ParsedScript;
pub fn redirect_targets(text: &str) -> Vec<String>;
pub fn unpeel_clause(raw_tokens: &[String]) -> (Option<String>, &[String]);
pub fn extract_patch_paths(patch_text: &str, out: &mut Vec<String>);
```
