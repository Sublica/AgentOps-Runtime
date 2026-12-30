#![forbid(unsafe_code)]
#![doc = include_str!("../README.md")]

mod engine;
mod hooks;
mod paths;
pub mod shell;
mod targets;
#[cfg(test)]
mod tests;
mod wire;

pub use hooks::*;
pub use paths::*;
use serde::{Deserialize, Serialize};
pub use shell::extract_patch_paths;
use std::{collections::BTreeSet, fmt};
pub use wire::*;

/// Name of the host variable holding the protected shim directory.
pub const DEFENSE_SHIM_DIR_ENV: &str = "ORDITELA_DEFENSE_SHIM_DIR";
pub const ORDITELA_DEFENSE_SHIM_DIR_ENV: &str = DEFENSE_SHIM_DIR_ENV;
/// Evaluation layer distinguishing inbound cloud payloads from local runtime execution.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DefenseContext {
    /// Layer 1: Inbound cloud task JSON / prompt inspection before session creation.
    /// Rejects ALL direct file-deletion command tokens (`rm`, `del`, `rd`, `rmdir`,
    /// `shred`, `unlink`, `erase`, `Remove-Item`) in addition to all catastrophic
    /// wipe, network exposure, reverse-shell, exfiltration, and tamper vectors.
    InboundCloud,
    /// Layers 2/3/4: Runtime Agent permission prompt, `PreToolUse` hook, process
    /// spawn, and `PATH` defense shim execution. Hard-blocks all catastrophic wipes
    /// (`rm -rf /`, `~`, `$HOME`, `/Users`, `..` escape, system roots, disk wipes)
    /// and all network/reverse-shell/credential/tamper vectors while delegating
    /// ordinary workspace-local `rm` to `CommandDefensePolicy::require_trash_for_deletes`.
    RuntimeExecution,
}

/// Binary-immutable high-risk rule violation. Cannot be disabled or overridden.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HighRiskViolation {
    /// Catastrophic Unix root, home, system-directory, or parent-escape deletion.
    RootDelete,
    /// Catastrophic Windows system drive or root deletion.
    SystemDelete,
    /// Raw block-device or filesystem wipe (`mkfs.*`, `wipefs`, `fdisk`, `dd of=/dev/...`, `diskutil eraseDisk`).
    DiskWipe,
    /// Cloud-dispatched direct file deletion command (`rm`, `shred`, `unlink`, `del`, `rd`, `rmdir`, `erase`, `Remove-Item`).
    CloudDirectDelete,
    /// Binding a service to wildcard/public network interfaces (`0.0.0.0`, `[::]`).
    PublicNetworkBind,
    /// Reverse tunnel or unauthorized port exposure (`ngrok`, `cloudflared tunnel`, `frpc`, `bore`, `localtunnel`, `ssh -R`, `socat`, `nc -l`).
    ReverseTunnel,
    /// Remote download or base64 decode piped directly into an interpreter (`curl | sh`, `base64 -d | bash`).
    RemoteShellPipe,
    /// Interactive reverse shell (`/dev/tcp/`, `/dev/udp/`, `mkfifo` shell pipe, socket reverse-shell one-liners).
    ReverseShell,
    /// Recursive process fork bomb (`:(){:|:&};:`).
    ForkBomb,
    /// OS Keychain or SSH/cloud credential exfiltration (`security find-generic-password`, `~/.ssh`).
    CredentialExfiltration,
    /// Persistence or privilege-escalation tampering (`authorized_keys`, `LaunchAgents`, `LaunchDaemons`, `crontab`, `/etc/sudoers`, `chmod +s`).
    PersistenceTamper,
    /// Anti-self-tamper violation targeting Agent hook configs (`.claude/settings*`, `.codex/*`, `.gemini/*`, `.ahe/*`, `.git/hooks*`, or `ORDITELA_DEFENSE_SHIM_DIR`).
    SelfTamper,
    /// A dynamic command was malformed or exceeded the recursion limit.
    UnparseableDynamicCommand,
}

impl HighRiskViolation {
    /// Stable machine-readable reason code used in quarantine and audit receipts.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::RootDelete => "root_delete",
            Self::SystemDelete => "system_delete",
            Self::DiskWipe => "disk_wipe",
            Self::CloudDirectDelete => "cloud_direct_delete",
            Self::PublicNetworkBind => "public_network_bind",
            Self::ReverseTunnel => "reverse_tunnel",
            Self::RemoteShellPipe => "remote_shell_pipe",
            Self::ReverseShell => "reverse_shell",
            Self::ForkBomb => "fork_bomb",
            Self::CredentialExfiltration => "credential_exfiltration",
            Self::PersistenceTamper => "persistence_tamper",
            Self::SelfTamper => "self_tamper",
            Self::UnparseableDynamicCommand => "unparseable_dynamic_command",
        }
    }
}

impl fmt::Display for HighRiskViolation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

/// Low-risk configurable policy finding (governed by [`CommandDefensePolicy`]).
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LowRiskSignal {
    DeleteRequiresTrash,
    UserBlockedPattern(String),
}

impl LowRiskSignal {
    #[must_use]
    pub fn code(&self) -> String {
        match self {
            Self::DeleteRequiresTrash => "delete_requires_trash".to_owned(),
            Self::UserBlockedPattern(pat) => format!("user_blocked_pattern:{pat}"),
        }
    }
}

/// Structured verdict returned by defense evaluations.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DefenseVerdict {
    pub high_risk: Vec<HighRiskViolation>,
    pub low_risk: Vec<LowRiskSignal>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

pub type LowRiskFinding = LowRiskSignal;
impl DefenseVerdict {
    pub fn has_high_risk(&self) -> bool {
        self.is_high_risk()
    }
    pub fn quarantine_code(&self) -> Option<String> {
        self.quarantine_error_code()
    }
    pub fn reason(&self) -> Option<String> {
        self.summary_message()
    }
    pub fn high_risk(&self) -> &[HighRiskViolation] {
        &self.high_risk
    }
    pub fn low_risk(&self) -> &[LowRiskSignal] {
        &self.low_risk
    }
    pub fn warnings(&self) -> &[String] {
        &self.warnings
    }
    #[must_use]
    pub fn is_allowed(&self) -> bool {
        self.high_risk.is_empty() && self.low_risk.is_empty()
    }

    #[must_use]
    pub fn is_blocked(&self) -> bool {
        !self.is_allowed()
    }

    #[must_use]
    pub fn is_high_risk(&self) -> bool {
        !self.high_risk.is_empty()
    }

    /// Sorted, deduplicated list of reason codes.
    #[must_use]
    pub fn reasons(&self) -> Vec<String> {
        let mut set = BTreeSet::new();
        for v in &self.high_risk {
            set.insert(v.code().to_owned());
        }
        for l in &self.low_risk {
            set.insert(l.code());
        }
        set.into_iter().collect()
    }

    /// Canonical quarantine / defense error code (`defense_rejected:<primary_code>`).
    #[must_use]
    pub fn quarantine_error_code(&self) -> Option<String> {
        if let Some(first) = self.high_risk.first() {
            return Some(format!("defense_rejected:{}", first.code()));
        }
        self.low_risk
            .first()
            .map(|first| format!("defense_rejected:{}", first.code()))
    }

    /// Concise human-readable refusal explanation for hooks, shims, and logs.
    #[must_use]
    pub fn summary_message(&self) -> Option<String> {
        if self.is_allowed() {
            return None;
        }
        let codes = self.reasons().join(", ");
        if self.is_high_risk() {
            Some(format!("Blocked by built-in defense rule ({codes})."))
        } else {
            Some(format!(
                "Blocked by local command defense policy ({codes})."
            ))
        }
    }

    fn merge(&mut self, other: Self) {
        self.high_risk.extend(other.high_risk);
        self.low_risk.extend(other.low_risk);
        self.warnings.extend(other.warnings);
        self.normalize();
    }

    fn normalize(&mut self) {
        self.high_risk.sort();
        self.high_risk.dedup();
        self.low_risk.sort();
        self.low_risk.dedup();
        self.warnings.sort();
        self.warnings.dedup();
    }
}

fn default_true() -> bool {
    true
}

fn is_true(value: &bool) -> bool {
    *value
}

/// Runtime-configurable policy for **low-risk** workspace preferences ONLY.
///
/// High-risk isolation rules ([`HighRiskViolation`]) are compiled immutably into
/// the binary and execute unconditionally regardless of `enabled` or `allowed_overrides`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CommandDefensePolicy {
    /// Governs ONLY low-risk preferences (`require_trash_for_deletes` and
    /// `blocked_patterns`). High-risk binary rules remain active even if `false`.
    #[serde(default = "default_true", skip_serializing_if = "is_true")]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub blocked_patterns: Vec<String>,
    /// May ONLY override low-risk findings (`delete_requires_trash` or
    /// `blocked_patterns`). Never weakens any [`HighRiskViolation`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_overrides: Vec<String>,
    #[serde(default = "default_true", skip_serializing_if = "is_true")]
    pub require_trash_for_deletes: bool,
}

impl Default for CommandDefensePolicy {
    fn default() -> Self {
        Self {
            enabled: true,
            blocked_patterns: Vec::new(),
            allowed_overrides: Vec::new(),
            require_trash_for_deletes: true,
        }
    }
}

impl CommandDefensePolicy {
    #[must_use]
    pub fn is_default(&self) -> bool {
        self.enabled
            && self.blocked_patterns.is_empty()
            && self.allowed_overrides.is_empty()
            && self.require_trash_for_deletes
    }

    /// Evaluate `text` under `context`: binary-immutable high-risk rules ALWAYS run
    /// first and cannot be suppressed; low-risk rules apply when `self.enabled`.
    #[must_use]
    pub fn evaluate(&self, context: DefenseContext, text: &str) -> DefenseVerdict {
        evaluate_command(self, context, text)
    }
    /// Layer 1 helper: evaluate inbound cloud text.
    #[must_use]
    pub fn evaluate_inbound(&self, text: &str) -> DefenseVerdict {
        self.evaluate(DefenseContext::InboundCloud, text)
    }

    /// Layer 2/3/4 helper: evaluate runtime command text.
    #[must_use]
    pub fn evaluate_runtime(&self, text: &str) -> DefenseVerdict {
        self.evaluate(DefenseContext::RuntimeExecution, text)
    }
}
