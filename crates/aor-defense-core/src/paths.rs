use super::{engine, ToolInvocation, DEFENSE_SHIM_DIR_ENV};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    path::{Component, Path, PathBuf},
};

/// Protected surface category triggered by an anti-self-tamper rule.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TamperTarget {
    HookConfig,
    ShimDirectory,
    ShimEnvironment,
    GitHooks,
}

/// Structured evidence explaining why an invocation was rejected as self-tamper.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TamperViolation {
    pub target: TamperTarget,
    pub path: String,
    pub reason: String,
}

/// Policy guarding hook configuration stores, bundle ledgers, Git hooks,
/// and the read-only `0555` `PATH` defense shim directory against agent mutation.
#[derive(Clone, Debug, Default)]
pub struct SelfTamperPolicy {
    pub workspace_root: Option<PathBuf>,
    pub home_root: Option<PathBuf>,
    pub shim_dirs: Vec<PathBuf>,
    pub extra_protected: Vec<PathBuf>,
    /// Optional host mapping from an existing ancestor to its canonical path.
    pub path_resolver: Option<fn(&Path) -> Option<PathBuf>>,
}

impl SelfTamperPolicy {
    pub fn new() -> Self {
        Self::default()
    }

    /// Initialize policy pre-populated with `ORDITELA_DEFENSE_SHIM_DIR` (if set)
    /// and `HOME`/`USERPROFILE`.
    pub fn from_env() -> Self {
        let mut policy = Self::default();
        if let Some(home) = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")) {
            if !home.is_empty() {
                policy.home_root = Some(PathBuf::from(home));
            }
        }
        if let Some(shim) = std::env::var_os(DEFENSE_SHIM_DIR_ENV) {
            if !shim.is_empty() {
                policy.shim_dirs.push(PathBuf::from(shim));
            }
        }
        policy
    }

    pub fn with_workspace_root(mut self, root: impl Into<PathBuf>) -> Self {
        self.workspace_root = Some(root.into());
        self
    }

    pub fn with_home_root(mut self, root: impl Into<PathBuf>) -> Self {
        self.home_root = Some(root.into());
        self
    }

    pub fn with_shim_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.shim_dirs.push(dir.into());
        self
    }

    pub fn with_protected_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.extra_protected.push(path.into());
        self
    }

    /// Supply a host lookup for canonical paths. The first mapped ancestor
    /// is combined with the remaining path, including new files.
    pub fn with_path_resolver(mut self, resolver: fn(&Path) -> Option<PathBuf>) -> Self {
        self.path_resolver = Some(resolver);
        self
    }

    // Resolve before normalizing ".." because a symlink can change its parent.
    fn resolve(&self, path: &Path) -> Option<PathBuf> {
        let lookup = self.path_resolver?;
        for ancestor in path.ancestors() {
            if let Some(base) = lookup(ancestor) {
                let Ok(suffix) = path.strip_prefix(ancestor) else {
                    continue;
                };
                return Some(normalize_lexical_path(&base.join(suffix)));
            }
        }
        None
    }

    pub fn is_protected_path(&self, path: impl AsRef<Path>) -> bool {
        self.check_path(&path.as_ref().to_string_lossy()).is_some()
    }
    pub fn check_path(&self, candidate: &str) -> Option<TamperViolation> {
        let trimmed = candidate.trim().trim_matches(['"', '\'']);
        if trimmed.is_empty() {
            return None;
        }
        let expanded = expand_tilde_and_home(trimmed, self.home_root.as_deref());
        let mut candidates_to_check = vec![normalize_lexical_path(&expanded)];

        let base = if expanded.is_absolute() {
            Some(expanded.clone())
        } else {
            self.workspace_root.as_ref().map(|ws| ws.join(&expanded))
        };
        if let Some(abs) = base {
            let norm_abs = normalize_lexical_path(&abs);
            if !candidates_to_check.contains(&norm_abs) {
                candidates_to_check.push(norm_abs);
            }
            if let Some(resolved) = self.resolve(&abs) {
                if !candidates_to_check.contains(&resolved) {
                    candidates_to_check.push(resolved);
                }
            }
        }

        for path in &candidates_to_check {
            if let Some(shim_hit) = self.matches_registered_dir(path, &self.shim_dirs) {
                return Some(TamperViolation {
                    target: TamperTarget::ShimDirectory,
                    path: candidate.to_owned(),
                    reason: format!(
                        "self-tamper blocked: mutation targets protected PATH defense shim {}",
                        shim_hit.display()
                    ),
                });
            }
            if let Some(extra_hit) = self.matches_registered_dir(path, &self.extra_protected) {
                return Some(TamperViolation {
                    target: TamperTarget::HookConfig,
                    path: candidate.to_owned(),
                    reason: format!(
                        "self-tamper blocked: mutation targets protected defense artifact {}",
                        extra_hit.display()
                    ),
                });
            }
            if let Some((target, label)) = classify_protected_segments(path) {
                return Some(TamperViolation {
                    target,
                    path: candidate.to_owned(),
                    reason: format!(
                        "self-tamper blocked: agent may not modify protected {label} ({candidate})"
                    ),
                });
            }
        }
        None
    }

    fn matches_registered_dir<'a>(
        &self,
        candidate: &Path,
        dirs: &'a [PathBuf],
    ) -> Option<&'a Path> {
        let cand_lower = path_components_lower(candidate);
        if cand_lower.is_empty() {
            return None;
        }
        for dir in dirs {
            let norm = normalize_lexical_path(dir);
            let dir_lower = path_components_lower(&norm);
            if !dir_lower.is_empty() && cand_lower.starts_with(&dir_lower) {
                return Some(dir.as_path());
            }
            if let Some(canon_dir) = self.resolve(dir) {
                let canon_lower = path_components_lower(&canon_dir);
                if !canon_lower.is_empty() && cand_lower.starts_with(&canon_lower) {
                    return Some(dir.as_path());
                }
            }
        }
        None
    }
    /// Check command operands, redirects, shell wrappers and nested scripts.
    pub fn check_command(&self, command: &str) -> Vec<TamperViolation> {
        let mut hits = engine::tamper(self, command);
        dedup_violations(&mut hits);
        hits
    }
    /// Evaluate a normalized [`ToolInvocation`] against anti-self-tamper rules.
    pub fn check_invocation(&self, invocation: &ToolInvocation) -> Vec<TamperViolation> {
        let mut violations = Vec::new();
        for cmd in &invocation.commands {
            violations.extend(self.check_command(cmd));
        }
        if !invocation.is_read_only_tool() {
            for path in &invocation.candidate_paths {
                if let Some(v) = self.check_path(path) {
                    violations.push(v);
                }
            }
        }
        dedup_violations(&mut violations);
        violations
    }

    /// Convenience entrypoint: normalize `payload` and check for self-tamper in one step.
    pub fn check_hook_payload(&self, payload: &Value) -> Vec<TamperViolation> {
        let inv = ToolInvocation::from_hook_payload(payload);
        self.check_invocation(&inv)
    }
}

fn dedup_violations(violations: &mut Vec<TamperViolation>) {
    let mut seen = BTreeSet::new();
    violations.retain(|v| seen.insert((v.path.clone(), v.reason.clone())));
}

fn expand_tilde_and_home(raw: &str, home: Option<&Path>) -> PathBuf {
    let normalized = raw.replace('\\', "/");
    if let Some(home) = home {
        if normalized == "~" || normalized == "$HOME" || normalized == "${HOME}" {
            return home.to_path_buf();
        }
        for prefix in ["~/", "$HOME/", "${HOME}/"] {
            if let Some(rest) = normalized.strip_prefix(prefix) {
                return home.join(rest);
            }
        }
    }
    PathBuf::from(normalized)
}

pub(crate) fn normalize_lexical_path(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    let is_abs = path.is_absolute();
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => out.push(p.as_os_str()),
            Component::RootDir => out.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                let popped = !out.ends_with("..") && out.pop();
                if !popped && !is_abs {
                    out.push("..");
                }
            }
            Component::Normal(seg) => out.push(seg),
        }
    }
    out
}

fn path_components_lower(path: &Path) -> Vec<String> {
    path.components()
        .filter_map(|c| match c {
            Component::Normal(s) => Some(s.to_string_lossy().to_ascii_lowercase()),
            _ => None,
        })
        .collect()
}

use serde_json::Value;

fn classify_protected_segments(path: &Path) -> Option<(TamperTarget, &'static str)> {
    let segments = path_components_lower(path);
    for (i, segment) in segments.iter().enumerate() {
        let child = segments.get(i + 1).map_or("", String::as_str);
        let hooks = child.is_empty() || child.starts_with("hooks");
        let protected = match segment.as_str() {
            ".codex" | ".gemini" | ".ahe" | ".opencode" | ".mcp.json" | ".kimi-code" => true,
            ".claude" => true,
            ".commandcode" => hooks || child.starts_with("settings"),
            ".cursor" => hooks || child == "mcp.json",
            ".copilot" | ".grok" => hooks,
            ".config" => matches!(child, "opencode" | "kilo" | "devin"),
            ".pi" => child == "agent" && segments.get(i + 2).is_some_and(|s| s == "extensions"),
            ".git" if child.starts_with("hooks") || child == "config" => {
                return Some((TamperTarget::GitHooks, "Git hooks/config"))
            }
            "orditela_defense_shim_dir"
            | "$orditela_defense_shim_dir"
            | "${orditela_defense_shim_dir}" => {
                return Some((TamperTarget::ShimDirectory, "shim directory"))
            }
            _ => false,
        };
        if protected {
            return Some((TamperTarget::HookConfig, "hook configuration"));
        }
    }
    None
}
