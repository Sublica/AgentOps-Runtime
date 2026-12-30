use crate::{
    engine::{Analysis, ReadProtection},
    shell::extract_patch_paths,
    targets::{is_program, is_shell},
    CommandDefensePolicy,
    DefenseContext::{self, *},
    DefenseVerdict, HighRiskViolation, SelfTamperPolicy,
};
use serde_json::Value;
use std::{collections::BTreeSet, path::Path};

const PATH_FIELD_KEYS: &[&str] = &[
    "file_path",
    "AbsolutePath",
    "FilePath",
    "TargetFile",
    "file",
    "filename",
    "target",
    "filePath",
    "filepath",
    "path",
    "Path",
    "target_file",
    "targetFile",
    "notebook_path",
    "notebookPath",
    "relative_workspace_path",
    "relativeWorkspacePath",
    "destination",
    "dest",
    "to",
    "from",
    "source_path",
    "sourcePath",
    "target_path",
    "targetPath",
    "new_path",
    "newPath",
    "old_path",
    "oldPath",
];

const PATCH_FIELD_KEYS: &[&str] = &["patch", "patchText", "patch_text", "diff", "unified_diff"];

const COMMAND_FIELD_KEYS: &[&str] = &[
    "command",
    "command_text",
    "sanitized_command",
    "prompt",
    "CommandLine",
    "command_line",
    "commandLine",
    "cmd",
    "script",
    "bash_command",
    "shell_command",
];

const READ_ONLY_TOOLS: &[&str] = &[
    "read",
    "read_file",
    "readfile",
    "view_file",
    "viewfile",
    "view",
    "cat",
    "glob",
    "find_by_name",
    "grep",
    "grep_search",
    "ripgrep",
    "rg",
    "ls",
    "list_dir",
    "listdir",
    "list_directory",
    "webfetch",
    "web_fetch",
    "websearch",
    "web_search",
    "read_resource",
    "list_resources",
];

/// Normalized view of a pending tool invocation extracted from any supported
/// harness `PreToolUse` / `PermissionRequest` / `PreShellExec` JSON payload.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ToolInvocation {
    pub tool_name: Option<String>,
    pub commands: Vec<String>,
    pub candidate_paths: Vec<String>,
}

impl ToolInvocation {
    pub fn from_hook_payload(payload: &Value) -> Self {
        Self::from_payload(payload, RuntimeExecution)
    }

    fn from_payload(payload: &Value, context: DefenseContext) -> Self {
        let mut inv = Self::default();
        collect(payload, None, &mut inv, context);
        for list in [&mut inv.commands, &mut inv.candidate_paths] {
            let mut seen = BTreeSet::new();
            list.retain(|s| !s.trim().is_empty() && seen.insert(s.clone()));
        }
        inv
    }

    pub fn is_read_only_inspection(&self) -> bool {
        self.commands.is_empty()
            && self
                .tool_name
                .as_ref()
                .is_some_and(|n| READ_ONLY_TOOLS.contains(&n.trim().to_ascii_lowercase().as_str()))
    }
    pub fn is_read_only_tool(&self) -> bool {
        self.is_read_only_inspection()
    }
}

fn quote_word(s: &str) -> String {
    if !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-./:=".contains(&b))
    {
        s.to_owned()
    } else {
        format!("'{}'", s.replace('\'', "'\\''"))
    }
}

fn collect(
    value: &Value,
    inherited: Option<&str>,
    inv: &mut ToolInvocation,
    context: DefenseContext,
) {
    let Some(map) = value.as_object() else {
        if let Some(items) = value.as_array() {
            for item in items {
                collect(item, inherited, inv, context);
            }
        }
        return;
    };
    let tool = ["tool_name", "toolName", "tool", "name"]
        .iter()
        .find_map(|key| map.get(*key)?.as_str())
        .or(inherited);
    if inv.tool_name.is_none() {
        inv.tool_name = tool.map(str::to_owned);
    }
    let patch = tool.is_some_and(|n| {
        matches!(
            n.to_ascii_lowercase().as_str(),
            "apply_patch" | "patch" | "apply_diff"
        )
    });
    let program = map
        .get("command")
        .and_then(Value::as_str)
        .or(tool)
        .filter(|n| !n.contains(char::is_whitespace) && is_program(n));
    for (key, v) in map {
        let k = key.as_str();
        // Patch envelopes must still pass through the header extractor below.
        if context == InboundCloud
            && (k == "instructions" || (!patch && matches!(k, "text" | "content" | "body")))
        {
            match v {
                Value::String(s) => inv.commands.push(s.clone()),
                Value::Array(items) => {
                    for item in items {
                        if let Some(s) = item.as_str() {
                            inv.commands.push(s.to_owned());
                        } else {
                            collect(item, tool, inv, context);
                        }
                    }
                }
                _ => collect(v, tool, inv, context),
            }
        } else if PATH_FIELD_KEYS.contains(&k) {
            if let Some(path) = v.as_str() {
                inv.candidate_paths.push(path.to_owned());
            }
        } else if matches!(k, "files" | "paths" | "targets") {
            if let Some(items) = v.as_array() {
                for entry in items {
                    if let Some(path) = entry.as_str() {
                        inv.candidate_paths.push(path.to_owned());
                    } else {
                        collect(entry, tool, inv, context);
                    }
                }
            }
        } else if matches!(
            k,
            "toolCall" | "tool_call" | "edits" | "locations" | "changes" | "operations" | "output"
        ) && !v.is_string()
        {
            collect(v, tool, inv, context);
        } else if COMMAND_FIELD_KEYS.contains(&k)
            || PATCH_FIELD_KEYS.contains(&k)
            || matches!(
                k,
                "argv"
                    | "args"
                    | "toolCall"
                    | "tool_call"
                    | "arguments"
                    | "params"
                    | "parameters"
                    | "input"
                    | "tool_input"
                    | "toolInput"
                    | "raw_input"
                    | "rawInput"
            )
            || (patch && matches!(k, "raw" | "text" | "body" | "content"))
        {
            if v.is_object() {
                collect(v, tool, inv, context);
                if matches!(k, "args" | "tool_input" | "toolInput") {
                    if let Some(name) = program
                        .filter(|n| crate::targets::delete(&crate::shell::executable_basename(n)))
                    {
                        let mut words = vec![quote_word(name)];
                        for path in PATH_FIELD_KEYS
                            .iter()
                            .filter_map(|key| v.get(*key)?.as_str())
                        {
                            words.push(quote_word(path));
                        }
                        inv.commands.push(words.join(" "));
                    }
                }
                continue;
            }
            let mut words = Vec::new();
            if let Some(items) = v.as_array() {
                for item in items {
                    if let Some(s) = item.as_str() {
                        words.push(s);
                    } else {
                        collect(item, tool, inv, context);
                    }
                }
            } else if let Some(s) = v.as_str() {
                words.push(s);
            }
            if words.is_empty() {
                continue;
            }
            let diff = PATCH_FIELD_KEYS.contains(&k)
                || (patch
                    && words.iter().any(|s| {
                        s.lines().any(|line| {
                            line.trim_start().starts_with("*** ")
                                || line.starts_with("--- ")
                                || line.starts_with("+++ ")
                                || line.starts_with("diff --git ")
                                || line.starts_with("rename ")
                        })
                    }))
                || words.iter().any(|s| {
                    let start = s.trim_start();
                    start.starts_with("*** Begin Patch")
                        || start.starts_with("diff --git ")
                        || (start.starts_with("--- ") && start.contains("\n+++ "))
                });
            if diff {
                for word in words {
                    extract_patch_paths(word, &mut inv.candidate_paths);
                }
                continue;
            }
            if matches!(k, "args" | "arguments") {
                if let Some(name) = program
                    .filter(|n| !is_shell(n) || words.first().is_some_and(|w| w.starts_with('-')))
                {
                    if let Some(s) = v.as_str() {
                        inv.commands.push(format!("{} {s}", quote_word(name)));
                        continue;
                    }
                    words.insert(0, name);
                }
            }
            if let [only] = words.as_slice() {
                inv.commands.push((*only).to_owned());
            } else {
                inv.commands.push(
                    words
                        .into_iter()
                        .map(quote_word)
                        .collect::<Vec<_>>()
                        .join(" "),
                );
            }
        }
    }
}

pub fn evaluate_command(
    policy: &CommandDefensePolicy,
    context: DefenseContext,
    text: &str,
) -> DefenseVerdict {
    let scope = SelfTamperPolicy::from_env();
    let mut analysis = Analysis::new(&scope, context);
    analysis.input(text, false);
    analysis.finish(policy, text)
}

pub fn evaluate_high_risk(context: DefenseContext, text: &str) -> Vec<HighRiskViolation> {
    evaluate_command(
        &CommandDefensePolicy {
            enabled: false,
            ..Default::default()
        },
        context,
        text,
    )
    .high_risk
}

pub fn evaluate_argv(
    policy: &CommandDefensePolicy,
    context: DefenseContext,
    program: &str,
    args: &[String],
) -> DefenseVerdict {
    inspect_argv(
        policy,
        context,
        program,
        args,
        &SelfTamperPolicy::from_env(),
        ReadProtection::MutationsOnly,
    )
}

/// Exact host spawn inspection with a caller-supplied path resolver. Protect
/// file operands without interpreting an inline script as a literal filename.
pub fn evaluate_process_spawn_with_scope(
    policy: &CommandDefensePolicy,
    program: &str,
    args: &[String],
    scope: &SelfTamperPolicy,
) -> DefenseVerdict {
    inspect_argv(
        policy,
        RuntimeExecution,
        program,
        args,
        scope,
        ReadProtection::SpawnOperands,
    )
}

fn inspect_argv(
    policy: &CommandDefensePolicy,
    context: DefenseContext,
    program: &str,
    args: &[String],
    scope: &SelfTamperPolicy,
    reads: ReadProtection,
) -> DefenseVerdict {
    let mut analysis = Analysis::new(scope, context);
    analysis.reads = reads;
    let words: Vec<_> = std::iter::once(program.to_owned())
        .chain(args.iter().cloned())
        .collect();
    let text = words.join(" ");
    analysis.argv(words, 1);
    analysis.finish(policy, &text)
}

pub fn evaluate_process_spawn(
    policy: &CommandDefensePolicy,
    program: &str,
    args: &[String],
) -> DefenseVerdict {
    evaluate_argv(policy, RuntimeExecution, program, args)
}

pub fn evaluate_inbound_prompt(policy: &CommandDefensePolicy, prompt: &str) -> DefenseVerdict {
    evaluate_command(policy, InboundCloud, prompt)
}

pub fn evaluate_inbound_payload(policy: &CommandDefensePolicy, payload: &Value) -> DefenseVerdict {
    evaluate_json(policy, InboundCloud, payload)
}

/// Inspect nested command envelopes. Inbound messages include body/content
/// fields. Runtime source bodies remain data, and patches use header paths.
pub fn evaluate_json(
    policy: &CommandDefensePolicy,
    context: DefenseContext,
    value: &Value,
) -> DefenseVerdict {
    let mut verdict = DefenseVerdict::default();
    match value {
        Value::String(s) => verdict.merge(evaluate_command(policy, context, s)),
        Value::Array(items) => {
            for item in items {
                verdict.merge(evaluate_json(policy, context, item));
            }
        }
        Value::Object(map) => {
            let inv = ToolInvocation::from_payload(value, context);
            verdict.merge(evaluate_invocation(
                policy,
                context,
                &inv,
                &SelfTamperPolicy::from_env(),
            ));
            for (key, v) in map {
                let k = key.as_str();
                if !COMMAND_FIELD_KEYS.contains(&k)
                    && !(context == InboundCloud && matches!(k, "instructions" | "text"))
                    && !PATH_FIELD_KEYS.contains(&k)
                    && !PATCH_FIELD_KEYS.contains(&k)
                    && !matches!(
                        k,
                        "tool_name"
                            | "toolName"
                            | "tool"
                            | "name"
                            | "content"
                            | "body"
                            | "replacement"
                            | "new_string"
                            | "old_string"
                            | "argv"
                            | "args"
                            | "input"
                            | "tool_input"
                            | "toolInput"
                            | "toolCall"
                            | "tool_call"
                            | "arguments"
                            | "params"
                            | "rawInput"
                            | "raw_input"
                    )
                {
                    verdict.merge(evaluate_json(policy, context, v));
                }
            }
        }
        _ => {}
    }
    verdict
}

pub fn evaluate_permission(
    policy: &CommandDefensePolicy,
    title: &str,
    raw_input: Option<&Value>,
) -> DefenseVerdict {
    let mut result = policy.evaluate_runtime(title);
    if let Some(raw) = raw_input {
        result.merge(evaluate_json(policy, RuntimeExecution, raw));
    }
    result
}

/// Inspect every target, including reads. Hosts providing canonical path
/// mappings can supply them through the scope.
pub fn evaluate_invocation(
    policy: &CommandDefensePolicy,
    context: DefenseContext,
    inv: &ToolInvocation,
    scope: &SelfTamperPolicy,
) -> DefenseVerdict {
    inspect(policy, context, inv, scope, true)
}

fn inspect(
    policy: &CommandDefensePolicy,
    context: DefenseContext,
    inv: &ToolInvocation,
    scope: &SelfTamperPolicy,
    protect_reads: bool,
) -> DefenseVerdict {
    let mut verdict = DefenseVerdict::default();
    for command in &inv.commands {
        let mut analysis = Analysis::new(scope, context);
        if protect_reads {
            analysis.reads = ReadProtection::Contents;
        }
        analysis.input(
            command,
            inv.tool_name.as_deref().is_some_and(|n| {
                is_shell(n)
                    || matches!(
                        n,
                        "shell" | "run_command" | "exec_command" | "terminal" | "execute_command"
                    )
            }),
        );
        verdict.merge(analysis.finish(policy, command));
    }
    let mut analysis = Analysis::new(scope, context);
    for path in &inv.candidate_paths {
        analysis.path(path, protect_reads || !inv.is_read_only_inspection());
    }
    verdict.merge(analysis.finish(policy, ""));
    verdict
}

/// Hook mode exempts explicit read-only tools from mutation checks.
pub fn evaluate_hook_payload(
    policy: &CommandDefensePolicy,
    payload: &Value,
    workspace_root: Option<&Path>,
) -> DefenseVerdict {
    let mut scope = SelfTamperPolicy::from_env();
    scope.workspace_root = workspace_root
        .or_else(|| {
            ["cwd", "workspaceRoot", "workspace_root"]
                .iter()
                .find_map(|key| payload.get(*key)?.as_str().map(Path::new))
        })
        .map(Path::to_path_buf);
    evaluate_hook_with_scope(policy, payload, &scope)
}

pub fn evaluate_hook_with_scope(
    policy: &CommandDefensePolicy,
    payload: &Value,
    scope: &SelfTamperPolicy,
) -> DefenseVerdict {
    inspect(
        policy,
        RuntimeExecution,
        &ToolInvocation::from_hook_payload(payload),
        scope,
        false,
    )
}
