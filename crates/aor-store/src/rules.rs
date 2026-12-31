use super::{err, query_limit};
use aor::{
    Result, RuleStorage, RuntimeRuleRecord, SessionStrikeState, TrajectorySignal, WorkspacePrior,
};
use rusqlite::{params, Connection};
use serde::de::DeserializeOwned;

pub(super) struct RuleRows<'a>(pub &'a Connection);

impl RuleRows<'_> {
    fn rows<T: DeserializeOwned>(
        &self,
        sql: &str,
        params: impl rusqlite::Params,
    ) -> Result<Vec<T>> {
        let mut stmt = self.0.prepare(sql).map_err(err)?;
        let rows = stmt
            .query_map(params, |r| r.get::<_, String>(0))
            .map_err(err)?;
        rows.map(|r| serde_json::from_str(&r.map_err(err)?).map_err(err))
            .collect()
    }
}
impl RuleStorage for RuleRows<'_> {
    fn rules(&self, scope: Option<&str>) -> Result<Vec<RuntimeRuleRecord>> {
        self.rows("SELECT record FROM runtime_rules WHERE ?1 IS NULL OR workspace_scope IN ('',?1) ORDER BY workspace_scope,rule_id",[scope])
    }
    fn put_rule(&mut self, r: &RuntimeRuleRecord) -> Result<()> {
        self.0
            .execute(
                "INSERT INTO runtime_rules(workspace_scope,rule_id,record) VALUES(?,?,?)
            ON CONFLICT(workspace_scope,rule_id) DO UPDATE SET record=excluded.record",
                params![
                    r.spec.scope(),
                    r.spec.id,
                    serde_json::to_string(r).map_err(err)?
                ],
            )
            .map_err(err)?;
        Ok(())
    }
    fn strikes(&self, scope: &str, session: &str) -> Result<Vec<SessionStrikeState>> {
        self.rows("SELECT record FROM evolution_strikes WHERE workspace_scope=? AND session_key=? ORDER BY rule_scope,rule_id",[scope,session])
    }
    fn put_strikes(&mut self, s: &SessionStrikeState) -> Result<()> {
        self.0.execute("INSERT INTO evolution_strikes(workspace_scope,session_key,rule_scope,rule_id,record) VALUES(?,?,?,?,?)
            ON CONFLICT(workspace_scope,session_key,rule_scope,rule_id) DO UPDATE SET record=excluded.record",
            params![s.workspace_scope,s.session_key,s.rule_scope,s.rule_id,serde_json::to_string(s).map_err(err)?]).map_err(err)?;
        Ok(())
    }
    fn clear_strikes(&mut self, scope: &str, id: &str) -> Result<()> {
        self.0
            .execute(
                "DELETE FROM evolution_strikes WHERE rule_scope=? AND rule_id=?",
                [scope, id],
            )
            .map_err(err)?;
        Ok(())
    }
    fn append_signal(&mut self, s: &TrajectorySignal) -> Result<()> {
        self.0.execute("INSERT INTO trajectory_signals(workspace_scope,session_key,ts_ms,record) VALUES(?,?,?,?)",
        params![s.workspace_scope,s.session_key,i64::try_from(s.ts_ms).map_err(err)?,serde_json::to_string(s).map_err(err)?]).map_err(err)?;
        Ok(())
    }
    fn trajectory_tail(
        &self,
        scope: &str,
        session: &str,
        limit: usize,
    ) -> Result<Vec<TrajectorySignal>> {
        let mut tail=self.rows("SELECT record FROM trajectory_signals WHERE workspace_scope=? AND session_key=? ORDER BY id DESC LIMIT ?",params![scope,session,query_limit(limit)?])?;
        tail.reverse();
        Ok(tail)
    }
    fn priors(&self, scope: Option<&str>) -> Result<Vec<WorkspacePrior>> {
        self.rows("SELECT record FROM workspace_priors WHERE ?1 IS NULL OR workspace_scope=?1 ORDER BY workspace_scope,key",[scope])
    }
    fn put_prior(&mut self, p: &WorkspacePrior) -> Result<()> {
        self.0
            .execute(
                "INSERT INTO workspace_priors(workspace_scope,key,record) VALUES(?,?,?)
            ON CONFLICT(workspace_scope,key) DO UPDATE SET record=excluded.record",
                params![
                    p.workspace_scope,
                    p.key,
                    serde_json::to_string(p).map_err(err)?
                ],
            )
            .map_err(err)?;
        Ok(())
    }
}
