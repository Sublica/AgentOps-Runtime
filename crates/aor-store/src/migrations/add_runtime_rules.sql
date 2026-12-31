CREATE TABLE runtime_rules (
    workspace_scope TEXT NOT NULL,
    rule_id TEXT NOT NULL,
    record TEXT NOT NULL,
    PRIMARY KEY (workspace_scope, rule_id)
) WITHOUT ROWID;

CREATE TABLE workspace_priors (
    workspace_scope TEXT NOT NULL,
    key TEXT NOT NULL,
    record TEXT NOT NULL,
    PRIMARY KEY (workspace_scope, key)
) WITHOUT ROWID;

CREATE TABLE evolution_strikes (
    workspace_scope TEXT NOT NULL,
    session_key TEXT NOT NULL,
    rule_scope TEXT NOT NULL,
    rule_id TEXT NOT NULL,
    record TEXT NOT NULL,
    PRIMARY KEY (workspace_scope, session_key, rule_scope, rule_id)
) WITHOUT ROWID;
CREATE INDEX idx_strikes_rule ON evolution_strikes(rule_scope, rule_id);

CREATE TABLE trajectory_signals (
    id INTEGER PRIMARY KEY,
    workspace_scope TEXT NOT NULL,
    session_key TEXT NOT NULL,
    ts_ms INTEGER NOT NULL,
    record TEXT NOT NULL
);
CREATE INDEX idx_trajectory_session ON trajectory_signals(workspace_scope, session_key, id);
