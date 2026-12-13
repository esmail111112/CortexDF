-- =============================================================================
-- CortexDF -- Migration 012: MITRE ATT&CK mappings + Risk Scoring (Stage 7)
--
-- The first stage with investigative *judgement* logic. Both are:
--   * rule-based and fully explainable (every row carries a human `rationale`
--     / `reason` and a link back to what triggered it),
--   * case-level (they span evidence), rebuilt on demand,
--   * framed as a PRIORITISATION AID, never a verdict (see the UI disclaimer).
--
-- MITRE_Mappings: only deterministic signals we already have -> well-documented
-- ATT&CK techniques whose IDs were verified against current attack.mitre.org.
-- Deliberately NOT comprehensive: ambiguous signals (e.g. psscan/pslist
-- discrepancy) are not mapped to a specific technique.
--
-- Risk_Scores / Risk_Score_Components: additive point model. Weights are
-- documented in app/core/risk.py and are, by nature, somewhat arbitrary --
-- that is stated plainly and is acceptable for an educational tool.
--
-- All four tables are derived caches, rebuilt per case by
-- CaseManager.compute_risk(). The Findings that summarise a run are
-- append-only and superseded on recompute.
-- =============================================================================

CREATE TABLE IF NOT EXISTS MITRE_Mappings (
    mapping_id     INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id        TEXT    NOT NULL
                           REFERENCES Cases_Metadata(case_id) ON DELETE CASCADE,
    technique_id   TEXT    NOT NULL,          -- e.g. 'T1059.001'
    technique_name TEXT    NOT NULL,          -- e.g. 'Command and Scripting Interpreter: PowerShell'
    tactic         TEXT    NOT NULL,          -- e.g. 'Execution' (comma-joined if several)
    finding_id     INTEGER REFERENCES Findings(finding_id) ON DELETE SET NULL,
    ioc_id         INTEGER REFERENCES IOCs(ioc_id) ON DELETE SET NULL,
    rationale      TEXT    NOT NULL,          -- short human text: why this maps
    created_at     TEXT    NOT NULL,
    UNIQUE (case_id, technique_id, finding_id, ioc_id)
);

CREATE INDEX IF NOT EXISTS idx_mitre_case ON MITRE_Mappings (case_id);
CREATE INDEX IF NOT EXISTS idx_mitre_technique ON MITRE_Mappings (technique_id);

CREATE TABLE IF NOT EXISTS Risk_Scores (
    score_id     INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id      TEXT    NOT NULL
                         REFERENCES Cases_Metadata(case_id) ON DELETE CASCADE,
    total_score  INTEGER NOT NULL,
    band         TEXT    NOT NULL,            -- LOW / MODERATE / ELEVATED / HIGH (derived; see risk.py)
    computed_at  TEXT    NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_risk_case ON Risk_Scores (case_id, computed_at);

CREATE TABLE IF NOT EXISTS Risk_Score_Components (
    component_id  INTEGER PRIMARY KEY AUTOINCREMENT,
    score_id      INTEGER NOT NULL REFERENCES Risk_Scores(score_id) ON DELETE CASCADE,
    component_key TEXT    NOT NULL,           -- stable id of the rule, e.g. 'SECURITY_TOOL_DISABLED'
    points        INTEGER NOT NULL,
    reason        TEXT    NOT NULL,           -- human-readable, matches the brief's example table
    finding_id    INTEGER REFERENCES Findings(finding_id) ON DELETE SET NULL,
    ioc_id        INTEGER REFERENCES IOCs(ioc_id) ON DELETE SET NULL,
    mapping_id    INTEGER REFERENCES MITRE_Mappings(mapping_id) ON DELETE SET NULL,
    source_table  TEXT,                       -- for full traceability, same pattern as finding_sources
    source_row_id INTEGER
);

CREATE INDEX IF NOT EXISTS idx_risk_comp_score ON Risk_Score_Components (score_id);
