use super::Runtime;
use aor::{
    AuxiliaryReviewOutcome, BundleImportReport, Error, Event, Finding, GovernanceConfig, Result,
    RuleGovernor, RuntimeDirective, RuntimeRuleRecord, SanitizedEvolutionBundle, TrajectorySignal,
    WorkspacePrior,
};
use serde::Deserialize;
use serde_json::Value;
use std::path::Path;

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum RuleFeedback {
    #[serde(alias = "override")]
    HumanOverride {
        rule_id: String,
    },
    FalsePositive {
        rule_id: String,
    },
    TurnResolution {
        resolved: bool,
        turn_seq: Option<u64>,
    },
    AuxiliaryReview {
        rule_id: String,
        outcome: AuxiliaryReviewOutcome,
    },
}

impl Runtime {
    pub fn with_governance(mut self, config: GovernanceConfig) -> Self {
        self.governance = config;
        self
    }
    pub fn governor(&self) -> RuleGovernor<'_> {
        RuleGovernor::with_config(self.store(), self.governance.clone())
    }
    pub fn load_rules_str(&self, input: &str, revive_deactivated: bool) -> Result<usize> {
        self.governor().load_rules_str(input, revive_deactivated)
    }
    pub fn reload_rules_from_path(
        &self,
        path: impl AsRef<Path>,
        revive_deactivated: bool,
    ) -> Result<usize> {
        self.governor()
            .reload_rules_from_path(path, revive_deactivated)
    }
    pub fn observe_signal(&self, signal: &TrajectorySignal) -> Result<Vec<RuntimeDirective>> {
        self.governor().observe_signal(signal)
    }
    pub fn record_turn_resolution(&self, scope: &str, session: &str, resolved: bool) -> Result<()> {
        self.governor()
            .record_turn_resolution(scope, session, resolved)
    }
    pub fn record_auxiliary_review(
        &self,
        scope: &str,
        session: &str,
        id: &str,
        outcome: AuxiliaryReviewOutcome,
    ) -> Result<Option<RuntimeDirective>> {
        self.governor()
            .record_auxiliary_review(scope, session, id, outcome)
    }
    pub fn record_human_override(&self, scope: &str, id: &str) -> Result<()> {
        self.governor().record_human_override(scope, id)
    }
    pub fn record_false_positive(&self, scope: &str, id: &str) -> Result<()> {
        self.governor().record_false_positive(scope, id)
    }
    pub fn list_rules(&self, scope: Option<&str>) -> Result<Vec<RuntimeRuleRecord>> {
        self.governor().list_rules(scope)
    }
    pub fn upsert_prior(&self, prior: &WorkspacePrior) -> Result<()> {
        self.governor().upsert_prior(prior)
    }
    pub fn priors(&self, scope: Option<&str>) -> Result<Vec<WorkspacePrior>> {
        self.governor().priors(scope)
    }
    pub fn export_sanitized_bundle(&self) -> Result<SanitizedEvolutionBundle> {
        self.governor().export_sanitized_bundle()
    }
    pub fn import_sanitized_bundle(
        &self,
        bundle: &SanitizedEvolutionBundle,
    ) -> Result<BundleImportReport> {
        self.governor().import_sanitized_bundle(bundle)
    }

    pub fn feedback(
        &self,
        scope: &str,
        session: &str,
        feedback: RuleFeedback,
    ) -> Result<Option<RuntimeDirective>> {
        match feedback {
            RuleFeedback::HumanOverride { rule_id } => {
                self.record_human_override(scope, &rule_id)?
            }
            RuleFeedback::FalsePositive { rule_id } => {
                self.record_false_positive(scope, &rule_id)?
            }
            RuleFeedback::TurnResolution { resolved, turn_seq } => self
                .governor()
                .record_turn_resolution_at(scope, session, resolved, turn_seq)?,
            RuleFeedback::AuxiliaryReview { rule_id, outcome } => {
                return self.record_auxiliary_review(scope, session, &rule_id, outcome)
            }
        }
        Ok(None)
    }
    pub(super) fn explicit_rules(
        &self,
        event: &Event,
        governor: &mut RuleGovernor<'_>,
        findings: &mut Vec<Finding>,
    ) -> Result<()> {
        let d = &event.detail;
        let trace = aor::trace_id_from_detail(d);
        let scope = d
            .get("workspace_scope")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let session = d
            .get("session_key")
            .and_then(Value::as_str)
            .or(trace.as_deref())
            .unwrap_or_default();
        if let Some(f) = d.get("rule_feedback") {
            let mut feedback = serde_json::from_value(f.clone())
                .map_err(|_| Error::msg("invalid rule_feedback"))?;
            if let RuleFeedback::TurnResolution { turn_seq, .. } = &mut feedback {
                if turn_seq.is_none() {
                    *turn_seq = d.get("turn_seq").and_then(Value::as_u64)
                }
            }
            let scope = f
                .get("workspace_scope")
                .and_then(Value::as_str)
                .unwrap_or(scope);
            let session = f
                .get("session_key")
                .and_then(Value::as_str)
                .unwrap_or(session);
            if let Some(directive) = self.feedback(scope, session, feedback)? {
                findings.push(directive.into_finding("runtime"));
            }
        }
        if let Some(raw) = d.get("trajectory_signal") {
            let mut signal: TrajectorySignal = serde_json::from_value(raw.clone())
                .map_err(|_| Error::msg("invalid trajectory_signal"))?;
            if raw.get("workspace_scope").is_none() {
                signal.workspace_scope = scope.into()
            }
            if raw.get("session_key").is_none() {
                signal.session_key = session.into()
            }
            if raw.get("turn_seq").is_none() {
                signal.turn_seq = d
                    .get("turn_seq")
                    .and_then(Value::as_u64)
                    .unwrap_or_default()
            }
            if raw.get("ts_ms").is_none() {
                signal.ts_ms = event.ts_ms
            }
            findings.extend(
                governor
                    .observe_explicit(&signal)?
                    .into_iter()
                    .map(|d| d.into_finding("runtime")),
            );
        }
        Ok(())
    }
}
