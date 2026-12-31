//! Host-defined trajectory rules. All decisions are advisory, including suspension requests.
use crate::{
    credential_marker, now_ms, sha256_hex, Error, Event, Finding, Result, Severity, Store,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
    time::Instant,
};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleOrigin {
    #[serde(alias = "Pinned")]
    Pinned,
    #[default]
    #[serde(alias = "Adaptive")]
    Adaptive,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleLifecycle {
    #[serde(alias = "Pinned")]
    Pinned,
    #[serde(alias = "Trial")]
    Trial,
    #[serde(alias = "Active")]
    Active,
    #[serde(alias = "Suppressed")]
    Suppressed,
    #[serde(alias = "Retired")]
    Retired,
}
impl RuleLifecycle {
    pub fn is_active_for_eval(self) -> bool {
        matches!(self, Self::Pinned | Self::Trial | Self::Active)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeactivationReason {
    HumanOverride,
    NegativeMarginalUtility,
    FalsePositiveRateBreach,
    StaleWindow,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrajectorySignalKind {
    #[serde(alias = "ToolExecuted", alias = "tool-executed")]
    ToolExecuted,
    #[serde(alias = "ModuleOrSchemaCreated", alias = "module-or-schema-created")]
    ModuleOrSchemaCreated,
    #[serde(alias = "VerificationFailed", alias = "verification-failed")]
    VerificationFailed,
    #[serde(
        alias = "RepeatedFailureFingerprint",
        alias = "repeated-failure-fingerprint"
    )]
    RepeatedFailureFingerprint,
    #[serde(alias = "IdleSilence", alias = "idle-silence")]
    IdleSilence,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SignalMatcher {
    pub tool_names: Vec<String>,
    pub artifact_kinds: Vec<String>,
    pub min_idle_ms: Option<u64>,
    pub metadata_equals: BTreeMap<String, String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RuleThresholdSpec {
    pub min_hits: u64,
    pub window_turns: Option<u64>,
    pub window_ms: Option<u64>,
    pub cooldown_turns: u64,
    pub cooldown_ms: u64,
}
impl Default for RuleThresholdSpec {
    fn default() -> Self {
        Self {
            min_hits: 1,
            window_turns: None,
            window_ms: None,
            cooldown_turns: 0,
            cooldown_ms: 0,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum RuntimeAction {
    #[serde(alias = "EmitAdvisory")]
    EmitAdvisory { template: String },
    #[serde(alias = "RequestAuxiliaryReview")]
    RequestAuxiliaryReview {
        focus: String,
        #[serde(default = "enabled")]
        include_trajectory_tail: bool,
        #[serde(default = "enabled")]
        include_structural_index: bool,
    },
    #[serde(alias = "EscalateHumanDecision")]
    EscalateHumanDecision { summary: String },
}
fn enabled() -> bool {
    true
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct EscalationPolicy {
    pub max_self_correction_strikes: u32,
    pub max_auxiliary_review_rounds: u32,
    pub auxiliary_focus: Option<String>,
    pub include_trajectory_tail: bool,
    pub include_structural_index: bool,
    pub escalation_summary: Option<String>,
}
impl Default for EscalationPolicy {
    fn default() -> Self {
        Self {
            max_self_correction_strikes: 2,
            max_auxiliary_review_rounds: 1,
            auxiliary_focus: None,
            include_trajectory_tail: true,
            include_structural_index: true,
            escalation_summary: None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeRuleSpec {
    pub id: String,
    pub title: String,
    #[serde(default)]
    pub origin: RuleOrigin,
    pub workspace_scope: Option<String>,
    pub signal: TrajectorySignalKind,
    #[serde(default)]
    pub matcher: SignalMatcher,
    #[serde(default)]
    pub threshold: RuleThresholdSpec,
    pub action: RuntimeAction,
    #[serde(default)]
    pub escalation: EscalationPolicy,
}
impl RuntimeRuleSpec {
    pub fn scope(&self) -> &str {
        self.workspace_scope.as_deref().unwrap_or_default()
    }
    pub fn validate(&self) -> Result<()> {
        if !(1..=128).contains(&self.id.len())
            || !self
                .id
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"._:-".contains(&c))
        {
            return Err(Error::msg("invalid runtime rule id"));
        }
        if self.title.trim().is_empty()
            || self.threshold.min_hits == 0
            || self.threshold.window_turns == Some(0)
            || self.escalation.max_self_correction_strikes == 0
            || self.escalation.max_auxiliary_review_rounds == 0
        {
            return Err(Error::msg(
                "rule requires a title and positive hit, turn and escalation limits",
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeRuleSet {
    #[serde(alias = "rule")]
    pub rules: Vec<RuntimeRuleSpec>,
}
impl RuntimeRuleSet {
    pub fn parse_json(input: &str) -> Result<Self> {
        let set: Self = if input.trim_start().starts_with('[') {
            Self {
                rules: serde_json::from_str(input).map_err(json_error)?,
            }
        } else {
            serde_json::from_str(input).map_err(json_error)?
        };
        set.validate()?;
        Ok(set)
    }
    pub fn parse_toml(input: &str) -> Result<Self> {
        let set: Self = toml::from_str(input).map_err(|e: toml::de::Error| {
            Error::msg(format!("invalid rule TOML at {:?}", e.span()))
        })?;
        set.validate()?;
        Ok(set)
    }
    pub fn parse_str(input: &str) -> Result<Self> {
        let input = input.trim_start();
        if input.starts_with('{') || (input.starts_with('[') && !input.starts_with("[[")) {
            Self::parse_json(input)
        } else {
            Self::parse_toml(input)
        }
    }
    pub fn validate(&self) -> Result<()> {
        let mut keys = BTreeSet::new();
        for rule in &self.rules {
            rule.validate()?;
            if !keys.insert((rule.scope(), &rule.id)) {
                return Err(Error::msg("duplicate runtime rule in scope"));
            }
        }
        Ok(())
    }
}
fn json_error(e: serde_json::Error) -> Error {
    Error::msg(format!(
        "rule JSON at {}:{} ({:?})",
        e.line(),
        e.column(),
        e.classify()
    ))
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct TrajectorySignal {
    #[serde(default)]
    pub workspace_scope: String,
    #[serde(default)]
    pub session_key: String,
    #[serde(default)]
    pub turn_seq: u64,
    pub kind: TrajectorySignalKind,
    pub subject: Option<String>,
    pub fingerprint: Option<String>,
    pub idle_ms: Option<u64>,
    #[serde(default)]
    pub detail: Value,
    #[serde(default = "now_ms")]
    pub ts_ms: u64,
}
impl TrajectorySignal {
    pub fn from_event(e: &Event, kind: TrajectorySignalKind) -> Self {
        let d = &e.detail;
        let field = |k: &str| d.get(k).and_then(Value::as_str).map(str::to_owned);
        Self {
            workspace_scope: field("workspace_scope").unwrap_or_default(),
            session_key: field("session_key")
                .or_else(|| crate::trace_id_from_detail(d))
                .unwrap_or_default(),
            turn_seq: d
                .get("turn_seq")
                .and_then(Value::as_u64)
                .unwrap_or_default(),
            kind,
            subject: field("subject")
                .or_else(|| field("tool"))
                .or_else(|| field("tool_name"))
                .or_else(|| field("command")),
            fingerprint: field("fingerprint").or_else(|| field("failure_fingerprint")),
            idle_ms: d.get("idle_ms").and_then(Value::as_u64),
            detail: e.observation_detail().into_owned(),
            ts_ms: e.ts_ms,
        }
    }
    fn redact(&mut self) {
        for key in [&mut self.workspace_scope, &mut self.session_key] {
            if credential_marker(key) {
                *key = opaque("redacted", key);
            }
        }
        for s in [&mut self.subject, &mut self.fingerprint]
            .into_iter()
            .flatten()
        {
            if credential_marker(s) {
                *s = format!("redacted:{}", sha256_hex(s.as_bytes()));
            }
        }
        if credential_marker(&self.detail.to_string()) {
            self.detail = serde_json::json!({"redacted":true});
        }
    }
    fn matches(&self, m: &SignalMatcher) -> bool {
        let field = |key: &str| self.detail.get(key).and_then(Value::as_str);
        let accepts = |list: &[String], v: Option<&str>| {
            list.is_empty() || v.is_some_and(|s| list.iter().any(|x| x == s))
        };
        accepts(
            &m.tool_names,
            field("tool")
                .or_else(|| field("tool_name"))
                .or(self.subject.as_deref()),
        ) && accepts(
            &m.artifact_kinds,
            field("artifact_kind").or(self.subject.as_deref()),
        ) && m
            .min_idle_ms
            .is_none_or(|min| self.idle_ms.is_some_and(|t| t >= min))
            && m.metadata_equals.iter().all(|(k, v)| {
                self.detail
                    .get("metadata")
                    .and_then(|d| d.get(k))
                    .and_then(Value::as_str)
                    .or_else(|| field(k))
                    == Some(v)
            })
    }
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct RuleEffectivenessMetrics {
    pub observations: u64,
    pub advisories_emitted: u64,
    pub resolved_next_turn: u64,
    pub human_overrides: u64,
    pub false_positives: u64,
    pub eval_count: u64,
    pub last_eval_latency_us: u64,
    pub eval_latency_mean_us: f64,
    pub eval_latency_m2_us: f64,
    pub eval_latency_ema_us: f64,
    pub utility_samples: u64,
    pub utility_mean: f64,
    pub utility_m2: f64,
    pub utility_ema: f64,
}
fn sample(x: f64, n: &mut u64, mean: &mut f64, m2: &mut f64, ema: &mut f64) {
    *n = n.saturating_add(1);
    let delta = x - *mean;
    *mean += delta / *n as f64;
    *m2 += delta * (x - *mean);
    *ema = if *n == 1 { x } else { *ema + 0.2 * (x - *ema) };
}
impl RuleEffectivenessMetrics {
    pub fn record_eval_latency_us(&mut self, us: u64) {
        self.last_eval_latency_us = us;
        sample(
            us as f64,
            &mut self.eval_count,
            &mut self.eval_latency_mean_us,
            &mut self.eval_latency_m2_us,
            &mut self.eval_latency_ema_us,
        );
    }
    pub fn record_utility(&mut self, value: f64) {
        sample(
            value,
            &mut self.utility_samples,
            &mut self.utility_mean,
            &mut self.utility_m2,
            &mut self.utility_ema,
        );
    }
    pub fn false_positive_rate(&self) -> f64 {
        self.false_positives as f64 / self.advisories_emitted.max(1) as f64
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RuntimeRuleRecord {
    pub spec: RuntimeRuleSpec,
    pub lifecycle: RuleLifecycle,
    pub deactivation_reason: Option<DeactivationReason>,
    pub metrics: RuleEffectivenessMetrics,
    pub last_seen_ms: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct SessionStrikeState {
    pub workspace_scope: String,
    pub session_key: String,
    pub rule_scope: String,
    pub rule_id: String,
    pub strikes: u32,
    pub review_rounds: u32,
    pub review_pending: bool,
    pub last_turn: Option<u64>,
    pub last_ts_ms: Option<u64>,
    pub pending: bool,
    pub suspended: bool,
    // Turn and timestamp pairs only. Signal bodies stay in the trajectory log.
    hits: Vec<(u64, u64)>,
    hit_count: u64,
    fingerprint: Option<String>,
}
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct WorkspacePrior {
    pub workspace_scope: String,
    pub key: String,
    pub value: Value,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SanitizedEvolutionBundle {
    pub rules: Vec<RuntimeRuleRecord>,
    pub priors: Vec<WorkspacePrior>,
    pub bundle_sha256: String,
}
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct BundleImportReport {
    pub rules_imported: usize,
    pub priors_imported: usize,
}

#[derive(Clone, Debug)]
pub struct GovernanceConfig {
    pub promotion_min_advisories: u64,
    pub min_utility_samples: u64,
    pub false_positive_min_samples: u64,
    pub max_false_positive_rate: f64,
    pub stale_window_ms: u64,
    pub trajectory_tail_limit: usize,
}
impl Default for GovernanceConfig {
    fn default() -> Self {
        Self {
            promotion_min_advisories: 3,
            min_utility_samples: 3,
            false_positive_min_samples: 5,
            max_false_positive_rate: 0.5,
            stale_window_ms: 30 * 24 * 60 * 60 * 1000,
            trajectory_tail_limit: 8,
        }
    }
}
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AuxiliaryReviewOutcome {
    ConfirmedIssue { guidance: Option<String> },
    DismissedFalsePositive,
    Disputed { summary: String },
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RuntimeDirective {
    pub rule_id: String,
    pub rule_scope: String,
    pub strikes: u32,
    pub action: RuntimeAction,
    pub trajectory_tail: Vec<TrajectorySignal>,
    pub host_target_state: Option<String>,
}
impl RuntimeDirective {
    pub fn into_finding(self, gate: &'static str) -> Finding {
        let (code, msg) = match &self.action {
            RuntimeAction::EmitAdvisory { template } => ("rules.advisory", template),
            RuntimeAction::RequestAuxiliaryReview { focus, .. } => {
                ("rules.auxiliary_review", focus)
            }
            RuntimeAction::EscalateHumanDecision { summary } => ("rules.human_decision", summary),
        };
        let mut finding = Finding::coded(gate, Severity::Warn, code, msg);
        finding.directive = Some(Box::new(self));
        finding
    }
}

/// Accessed inside one Store transaction. Scope filters include global rules.
pub trait RuleStorage {
    fn rules(&self, scope: Option<&str>) -> Result<Vec<RuntimeRuleRecord>>;
    fn put_rule(&mut self, rule: &RuntimeRuleRecord) -> Result<()>;
    fn strikes(&self, scope: &str, session: &str) -> Result<Vec<SessionStrikeState>>;
    fn put_strikes(&mut self, state: &SessionStrikeState) -> Result<()>;
    fn clear_strikes(&mut self, rule_scope: &str, id: &str) -> Result<()>;
    fn append_signal(&mut self, signal: &TrajectorySignal) -> Result<()>;
    fn trajectory_tail(
        &self,
        scope: &str,
        session: &str,
        limit: usize,
    ) -> Result<Vec<TrajectorySignal>>;
    fn priors(&self, scope: Option<&str>) -> Result<Vec<WorkspacePrior>>;
    fn put_prior(&mut self, prior: &WorkspacePrior) -> Result<()>;
}
pub type RuleOperation<'a> = Box<dyn FnOnce(&mut dyn RuleStorage) -> Result<()> + 'a>;

impl RuntimeRuleRecord {
    fn deactivate(&mut self, reason: DeactivationReason) {
        if self.lifecycle == RuleLifecycle::Pinned || self.lifecycle == RuleLifecycle::Retired {
            return;
        }
        self.lifecycle = match reason {
            DeactivationReason::HumanOverride | DeactivationReason::FalsePositiveRateBreach => {
                RuleLifecycle::Retired
            }
            DeactivationReason::NegativeMarginalUtility | DeactivationReason::StaleWindow => {
                RuleLifecycle::Suppressed
            }
        };
        self.deactivation_reason = Some(reason);
    }
    fn expire(&mut self, now: u64, c: &GovernanceConfig) -> bool {
        if matches!(self.lifecycle, RuleLifecycle::Trial | RuleLifecycle::Active)
            && now.saturating_sub(self.last_seen_ms) >= c.stale_window_ms
        {
            self.deactivate(DeactivationReason::StaleWindow);
            return true;
        }
        false
    }
    fn promote(&mut self, c: &GovernanceConfig) {
        let m = &self.metrics;
        if self.lifecycle == RuleLifecycle::Trial
            && m.advisories_emitted >= c.promotion_min_advisories
            && m.utility_ema > 0.
            && m.human_overrides == 0
        {
            self.lifecycle = RuleLifecycle::Active;
        }
    }
    fn false_positive(&mut self, c: &GovernanceConfig) {
        self.metrics.false_positives = self.metrics.false_positives.saturating_add(1);
        if self.metrics.advisories_emitted >= c.false_positive_min_samples
            && self.metrics.false_positive_rate() > c.max_false_positive_rate
        {
            self.deactivate(DeactivationReason::FalsePositiveRateBreach);
        }
    }
}

impl SessionStrikeState {
    fn reset(&mut self) {
        self.strikes = 0;
        self.review_rounds = 0;
        self.review_pending = false;
        self.pending = false;
        self.suspended = false;
        self.hits.clear();
        self.hit_count = 0;
        self.fingerprint = None;
        self.last_turn = None;
        self.last_ts_ms = None;
    }
    fn hit(&mut self, s: &TrajectorySignal, t: &RuleThresholdSpec) -> bool {
        let repeated = s.kind == TrajectorySignalKind::RepeatedFailureFingerprint;
        if repeated {
            if s.fingerprint.as_deref().is_none_or(str::is_empty) {
                return false;
            }
            if self.fingerprint != s.fingerprint {
                self.reset();
                self.fingerprint.clone_from(&s.fingerprint);
            }
        }
        if t.window_turns.is_some() || t.window_ms.is_some() {
            self.hits.retain(|&(turn, ts)| {
                t.window_turns
                    .is_none_or(|w| s.turn_seq.saturating_sub(turn) < w)
                    && t.window_ms.is_none_or(|w| s.ts_ms.saturating_sub(ts) <= w)
            });
            self.hits.push((s.turn_seq, s.ts_ms));
            self.hit_count = u64::try_from(self.hits.len()).unwrap_or(u64::MAX);
        } else {
            self.hit_count = self.hit_count.saturating_add(1);
        }
        let min = if repeated {
            t.min_hits.max(2)
        } else {
            t.min_hits
        };
        self.hit_count >= min
            && !self.suspended
            && self
                .last_turn
                .is_none_or(|turn| s.turn_seq.saturating_sub(turn) >= t.cooldown_turns)
            && self
                .last_ts_ms
                .is_none_or(|ts| s.ts_ms.saturating_sub(ts) >= t.cooldown_ms)
    }

    fn directive(
        &mut self,
        action: RuntimeAction,
        trajectory_tail: Vec<TrajectorySignal>,
    ) -> RuntimeDirective {
        self.review_pending = matches!(action, RuntimeAction::RequestAuxiliaryReview { .. });
        self.suspended = matches!(action, RuntimeAction::EscalateHumanDecision { .. });
        RuntimeDirective {
            rule_id: self.rule_id.clone(),
            rule_scope: self.rule_scope.clone(),
            strikes: self.strikes,
            action,
            trajectory_tail,
            host_target_state: self.suspended.then(|| "suspended".into()),
        }
    }
    fn advance(
        &mut self,
        s: &TrajectorySignal,
        spec: &RuntimeRuleSpec,
        db: &dyn RuleStorage,
        limit: usize,
    ) -> Result<RuntimeDirective> {
        self.strikes = self.strikes.saturating_add(1);
        self.last_turn = Some(s.turn_seq);
        self.last_ts_ms = Some(s.ts_ms);
        self.pending = true;
        let policy = &spec.escalation;
        let kind = serde_json::to_value(s.kind).map_err(json_error)?;
        let render = |text: &str| {
            text.replace("{{rule_id}}", &spec.id)
                .replace("{{signal}}", kind.as_str().unwrap_or_default())
                .replace("{{hits}}", &self.hit_count.to_string())
                .replace("{{turn_seq}}", &s.turn_seq.to_string())
                .replace("{{subject}}", s.subject.as_deref().unwrap_or_default())
                .replace(
                    "{{fingerprint}}",
                    s.fingerprint.as_deref().unwrap_or_default(),
                )
        };
        let review = matches!(spec.action, RuntimeAction::RequestAuxiliaryReview { .. })
            || (self.strikes > 1 && self.strikes >= policy.max_self_correction_strikes);
        let action = if self.strikes > policy.max_self_correction_strikes
            || (review && self.review_rounds >= policy.max_auxiliary_review_rounds)
        {
            let summary = match &spec.action {
                RuntimeAction::EscalateHumanDecision { summary } => summary,
                _ => &spec.title,
            };
            RuntimeAction::EscalateHumanDecision {
                summary: render(policy.escalation_summary.as_ref().unwrap_or(summary)),
            }
        } else if review {
            self.review_rounds = self.review_rounds.saturating_add(1);
            match &spec.action {
                RuntimeAction::RequestAuxiliaryReview {
                    focus,
                    include_trajectory_tail,
                    include_structural_index,
                } => RuntimeAction::RequestAuxiliaryReview {
                    focus: render(focus),
                    include_trajectory_tail: *include_trajectory_tail,
                    include_structural_index: *include_structural_index,
                },
                _ => RuntimeAction::RequestAuxiliaryReview {
                    focus: render(policy.auxiliary_focus.as_ref().unwrap_or(&spec.title)),
                    include_trajectory_tail: policy.include_trajectory_tail,
                    include_structural_index: policy.include_structural_index,
                },
            }
        } else {
            let text = match &spec.action {
                RuntimeAction::EmitAdvisory { template } => template,
                _ => &spec.title,
            };
            RuntimeAction::EmitAdvisory {
                template: render(text),
            }
        };
        let tail = if matches!(
            action,
            RuntimeAction::RequestAuxiliaryReview {
                include_trajectory_tail: true,
                ..
            }
        ) {
            db.trajectory_tail(&s.workspace_scope, &s.session_key, limit)?
        } else {
            Vec::new()
        };
        Ok(self.directive(action, tail))
    }
}

pub(crate) fn transaction<T>(
    store: &(impl Store + ?Sized),
    op: impl FnOnce(&mut dyn RuleStorage) -> Result<T>,
) -> Result<T> {
    let mut output = None;
    store.rule_transaction(Box::new(|db| {
        output = Some(op(db)?);
        Ok(())
    }))?;
    output.ok_or_else(|| Error::msg("store did not execute rule operation"))
}

#[derive(Clone)]
pub struct RuleGovernor<'a> {
    explicit_match: Option<TrajectorySignalKind>,
    store: &'a dyn Store,
    config: GovernanceConfig,
}
impl<'a> RuleGovernor<'a> {
    pub fn new(store: &'a dyn Store) -> Self {
        Self::with_config(store, GovernanceConfig::default())
    }
    pub fn with_config(store: &'a dyn Store, config: GovernanceConfig) -> Self {
        Self {
            store,
            config,
            explicit_match: None,
        }
    }
    pub fn list_rules(&self, scope: Option<&str>) -> Result<Vec<RuntimeRuleRecord>> {
        self.store.runtime_rules(scope)
    }
    pub fn upsert_prior(&self, prior: &WorkspacePrior) -> Result<()> {
        self.store.upsert_prior(prior)
    }
    pub fn priors(&self, scope: Option<&str>) -> Result<Vec<WorkspacePrior>> {
        self.store.workspace_priors(scope)
    }
    pub fn reload_rules_from_path(
        &self,
        path: impl AsRef<Path>,
        revive_deactivated: bool,
    ) -> Result<usize> {
        let input =
            std::fs::read_to_string(path).map_err(|e| Error::msg(format!("read rules: {e}")))?;
        self.load_rules_str(&input, revive_deactivated)
    }
    pub fn load_rules_str(&self, input: &str, revive_deactivated: bool) -> Result<usize> {
        let set = RuntimeRuleSet::parse_str(input)?;
        transaction(self.store, |db| {
            let count = set.rules.len();
            let mut existing = index_rules(db.rules(None)?);
            for spec in set.rules {
                let old = existing.remove(&(spec.scope().to_owned(), spec.id.clone()));
                let lifecycle = if spec.origin == RuleOrigin::Pinned {
                    RuleLifecycle::Pinned
                } else {
                    RuleLifecycle::Trial
                };
                let mut record = RuntimeRuleRecord {
                    spec,
                    lifecycle,
                    metrics: Default::default(),
                    last_seen_ms: now_ms(),
                    deactivation_reason: None,
                };
                if let Some(old) = old {
                    record.metrics = old.metrics;
                    if !old.lifecycle.is_active_for_eval() && !revive_deactivated {
                        record.lifecycle = old.lifecycle;
                        record.deactivation_reason = old.deactivation_reason;
                    } else if old.lifecycle == RuleLifecycle::Active
                        && record.spec.origin == RuleOrigin::Adaptive
                    {
                        record.lifecycle = RuleLifecycle::Active;
                    }
                    if !old.lifecycle.is_active_for_eval()
                        || old.spec.signal != record.spec.signal
                        || old.spec.matcher != record.spec.matcher
                        || old.spec.threshold != record.spec.threshold
                    {
                        db.clear_strikes(record.spec.scope(), &record.spec.id)?;
                    }
                }
                db.put_rule(&record)?;
            }
            Ok(count)
        })
    }

    pub fn observe_signal(&self, signal: &TrajectorySignal) -> Result<Vec<RuntimeDirective>> {
        self.evaluate(signal).map(|(_, directives)| directives)
    }
    /// Keep the actual match from this dispatch so gates need no second
    /// rule snapshot when skipping an already evaluated signal.
    pub fn observe_explicit(&mut self, signal: &TrajectorySignal) -> Result<Vec<RuntimeDirective>> {
        let (matched, directives) = self.evaluate(signal)?;
        self.explicit_match = matched.then_some(signal.kind);
        Ok(directives)
    }
    fn evaluate(&self, signal: &TrajectorySignal) -> Result<(bool, Vec<RuntimeDirective>)> {
        let mut s = signal.clone();
        s.redact();
        transaction(self.store, |db| {
            let mut output = Vec::new();
            let rules = db.rules(Some(&s.workspace_scope))?;
            let mut matched = false;
            db.append_signal(&s)?;
            let mut states = db.strikes(&s.workspace_scope, &s.session_key)?;
            for mut r in rules {
                if r.expire(s.ts_ms, &self.config) {
                    db.put_rule(&r)?;
                }
                if !r.lifecycle.is_active_for_eval()
                    || r.deactivation_reason.is_some()
                    || r.spec.signal != s.kind
                {
                    continue;
                }
                let start = Instant::now();
                let m = &mut r.metrics;
                m.observations = m.observations.saturating_add(1);
                if s.matches(&r.spec.matcher) {
                    matched = true;
                    r.last_seen_ms = r.last_seen_ms.max(s.ts_ms);
                    let mut state = match states
                        .iter()
                        .position(|x| x.rule_scope == r.spec.scope() && x.rule_id == r.spec.id)
                    {
                        Some(i) => states.swap_remove(i),
                        None => SessionStrikeState {
                            workspace_scope: s.workspace_scope.clone(),
                            session_key: s.session_key.clone(),
                            rule_scope: r.spec.scope().into(),
                            rule_id: r.spec.id.clone(),
                            ..Default::default()
                        },
                    };
                    if state.hit(&s, &r.spec.threshold) {
                        output.push(state.advance(
                            &s,
                            &r.spec,
                            db,
                            self.config.trajectory_tail_limit,
                        )?);
                        m.advisories_emitted = m.advisories_emitted.saturating_add(1);
                    }
                    db.put_strikes(&state)?;
                }
                m.record_eval_latency_us(
                    u64::try_from(start.elapsed().as_micros()).unwrap_or(u64::MAX),
                );
                r.promote(&self.config);
                db.put_rule(&r)?;
            }
            Ok((matched, output))
        })
    }

    /// An explicit host signal replaces inference for that same kind only.
    pub fn observe_inferred(
        &self,
        event: &Event,
        signal: &TrajectorySignal,
        gate: &'static str,
        findings: &mut Vec<Finding>,
    ) -> Result<bool> {
        if let Some(kind) = event
            .detail
            .get("trajectory_signal")
            .and_then(|v| v.get("kind"))
        {
            if serde_json::from_value::<TrajectorySignalKind>(kind.clone())
                .is_ok_and(|k| k == signal.kind)
            {
                return Ok(self.explicit_match == Some(signal.kind));
            }
        }
        let (dynamic, actions) = self.evaluate(signal)?;
        findings.extend(actions.into_iter().map(|d| d.into_finding(gate)));
        Ok(dynamic)
    }

    pub fn sweep_stale_rules(&self, now: u64) -> Result<usize> {
        transaction(self.store, |db| {
            let mut count = 0;
            for mut r in db.rules(None)? {
                if r.expire(now, &self.config) {
                    db.put_rule(&r)?;
                    count += 1;
                }
            }
            Ok(count)
        })
    }
    /// Unsequenced SDK feedback reports the outcome of the next turn.
    pub fn record_turn_resolution(&self, scope: &str, session: &str, resolved: bool) -> Result<()> {
        self.record_turn_resolution_at(scope, session, resolved, None)
    }

    /// A later pass still ends the episode, but cannot earn next-turn credit.
    pub fn record_turn_resolution_at(
        &self,
        scope: &str,
        session: &str,
        resolved: bool,
        turn: Option<u64>,
    ) -> Result<()> {
        transaction(self.store, |db| {
            let mut rules = index_rules(db.rules(Some(scope))?);
            for mut state in db.strikes(scope, session)? {
                let Some(r) = rules.get_mut(&(state.rule_scope.clone(), state.rule_id.clone()))
                else {
                    continue;
                };
                if !r.lifecycle.is_active_for_eval() {
                    continue;
                }
                let timing = turn.zip(state.last_turn);
                if timing.is_some_and(|(current, last)| current < last) {
                    continue;
                }
                if state.pending
                    && timing.is_none_or(|(current, last)| current.checked_sub(last) == Some(1))
                {
                    let m = &mut r.metrics;
                    m.record_utility(if resolved { 1.0 } else { -1.0 });
                    if resolved {
                        m.resolved_next_turn = m.resolved_next_turn.saturating_add(1);
                        r.promote(&self.config);
                    } else if m.utility_samples >= self.config.min_utility_samples
                        && m.utility_ema < 0.
                    {
                        r.deactivate(DeactivationReason::NegativeMarginalUtility);
                    }
                    state.pending = false;
                    db.put_rule(r)?;
                }
                if resolved {
                    state.reset();
                }
                db.put_strikes(&state)?;
            }
            Ok(())
        })
    }
    pub fn record_human_override(&self, scope: &str, id: &str) -> Result<()> {
        transaction(self.store, |db| {
            let mut r = lookup(db, scope, id)?;
            r.metrics.human_overrides = r.metrics.human_overrides.saturating_add(1);
            r.deactivate(DeactivationReason::HumanOverride);
            db.put_rule(&r)
        })
    }
    pub fn record_false_positive(&self, scope: &str, id: &str) -> Result<()> {
        transaction(self.store, |db| {
            let mut r = lookup(db, scope, id)?;
            r.false_positive(&self.config);
            db.put_rule(&r)
        })
    }
    pub fn record_auxiliary_review(
        &self,
        scope: &str,
        session: &str,
        id: &str,
        outcome: AuxiliaryReviewOutcome,
    ) -> Result<Option<RuntimeDirective>> {
        transaction(self.store, |db| {
            let mut r = lookup(db, scope, id)?;
            let mut state = db
                .strikes(scope, session)?
                .into_iter()
                .find(|s| {
                    s.rule_id == id
                        && s.rule_scope == r.spec.scope()
                        && s.review_pending
                        && !s.suspended
                })
                .filter(|_| r.lifecycle.is_active_for_eval())
                .ok_or_else(|| Error::msg("no active auxiliary review"))?;
            state.review_pending = false;
            let action = match outcome {
                AuxiliaryReviewOutcome::Disputed { summary } => {
                    Some(state.directive(RuntimeAction::EscalateHumanDecision { summary }, vec![]))
                }
                AuxiliaryReviewOutcome::DismissedFalsePositive => {
                    r.false_positive(&self.config);
                    db.put_rule(&r)?;
                    state.reset();
                    None
                }
                AuxiliaryReviewOutcome::ConfirmedIssue { guidance } => guidance.map(|template| {
                    state.directive(RuntimeAction::EmitAdvisory { template }, vec![])
                }),
            };
            db.put_strikes(&state)?;
            Ok(action)
        })
    }
}

fn lookup(db: &dyn RuleStorage, scope: &str, id: &str) -> Result<RuntimeRuleRecord> {
    db.rules(Some(scope))?
        .into_iter()
        .filter(|r| r.spec.id == id)
        .max_by_key(|r| r.spec.scope() == scope)
        .ok_or_else(|| Error::msg("unknown rule"))
}
fn index_rules(rows: Vec<RuntimeRuleRecord>) -> BTreeMap<(String, String), RuntimeRuleRecord> {
    rows.into_iter()
        .map(|r| ((r.spec.scope().into(), r.spec.id.clone()), r))
        .collect()
}

// Redact the entire field, including paths with spaces. Also process map keys:
// matcher metadata and prior objects can contain arbitrary host input.
fn sensitive(text: &str) -> bool {
    text.contains(['/', '\\'])
        || credential_marker(text)
        || text.to_ascii_lowercase().contains("authorization")
}
fn opaque(prefix: &str, text: &str) -> String {
    format!("{prefix}:{:.16}", sha256_hex(text.as_bytes()))
}
fn scrub(value: &mut Value) {
    match value {
        Value::String(s) if sensitive(s) => *s = opaque("redacted", s),
        Value::Array(items) => items.iter_mut().for_each(scrub),
        Value::Object(map) => {
            if map
                .get("key")
                .and_then(Value::as_str)
                .is_some_and(credential_marker)
            {
                if let Some(v) = map.get_mut("value") {
                    *v = Value::String("[redacted]".into());
                }
            }
            for (key, mut v) in std::mem::take(map) {
                if sensitive(&key) {
                    map.insert(opaque("redacted", &key), Value::String("[redacted]".into()));
                } else {
                    if key == "workspace_scope" {
                        if let Value::String(s) = &mut v {
                            if sensitive(s) {
                                *s = opaque("scope", s);
                            }
                        }
                    }
                    scrub(&mut v);
                    map.insert(key, v);
                }
            }
        }
        _ => {}
    }
}
impl SanitizedEvolutionBundle {
    fn digest(&self) -> Result<String> {
        Ok(sha256_hex(
            &serde_json::to_vec(&(&self.rules, &self.priors)).map_err(json_error)?,
        ))
    }
    fn sanitized(&self) -> Result<Self> {
        let mut value = serde_json::to_value(self).map_err(json_error)?;
        scrub(&mut value);
        let mut bundle: Self = serde_json::from_value(value).map_err(json_error)?;
        bundle.bundle_sha256 = bundle.digest()?;
        Ok(bundle)
    }
}
impl RuleGovernor<'_> {
    pub fn export_sanitized_bundle(&self) -> Result<SanitizedEvolutionBundle> {
        transaction(self.store, |db| {
            Ok(SanitizedEvolutionBundle {
                rules: db.rules(None)?,
                priors: db.priors(None)?,
                bundle_sha256: String::new(),
            })
        })?
        .sanitized()
    }
    pub fn import_sanitized_bundle(
        &self,
        bundle: &SanitizedEvolutionBundle,
    ) -> Result<BundleImportReport> {
        if bundle.digest()? != bundle.bundle_sha256 || bundle.sanitized()? != *bundle {
            return Err(Error::msg("invalid bundle digest or sensitive fields"));
        }
        RuntimeRuleSet {
            rules: bundle.rules.iter().map(|r| r.spec.clone()).collect(),
        }
        .validate()?;
        transaction(self.store, |db| {
            let existing = index_rules(db.rules(None)?);
            let mut report = BundleImportReport::default();
            for r in &bundle.rules {
                // Import never resurrects or overwrites local governance decisions.
                if !existing.contains_key(&(r.spec.scope().into(), r.spec.id.clone())) {
                    db.put_rule(r)?;
                    report.rules_imported += 1;
                }
            }
            for prior in &bundle.priors {
                db.put_prior(prior)?;
                report.priors_imported += 1;
            }
            Ok(report)
        })
    }
}
