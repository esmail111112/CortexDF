-- =============================================================================
-- CortexDF -- Migration 004: Analysis_Runs (Stage 3)
--
-- Generic record of one analyzer execution. Reused by the Disk analyzer
-- (Stage 4) and Log analyzer (Stage 5) -- only `analyzer_type` widens.
--
-- Every run gets a row: RUNNING on start, then COMPLETED or FAILED. The literal
-- command line is stored for auditability (the report generator and the
-- investigator must be able to see exactly what produced a result set).
-- =============================================================================

CREATE TABLE IF NOT EXISTS Analysis_Runs (
    run_id            INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id           TEXT    NOT NULL
                              REFERENCES Cases_Metadata(case_id) ON DELETE CASCADE,
    evidence_id       INTEGER NOT NULL
                              REFERENCES Evidence_Artifacts(evidence_id) ON DELETE CASCADE,
    analyzer_type     TEXT    NOT NULL,          -- RAM / DISK / LOG (extended later)
    tool_name         TEXT    NOT NULL,          -- e.g. "volatility3"
    tool_version      TEXT,                      -- e.g. "2.28.0"
    plugin_or_module  TEXT,                      -- e.g. "windows.pslist"
    command_executed  TEXT,                      -- literal argv joined for audit
    status            TEXT    NOT NULL
                              CHECK (status IN ('RUNNING', 'COMPLETED', 'FAILED')),
    started_at        TEXT    NOT NULL,          -- ISO-8601 UTC
    finished_at       TEXT,                      -- ISO-8601 UTC, null while RUNNING
    output_path       TEXT,                      -- raw output file, null until COMPLETED
    error_message     TEXT                       -- populated on FAILED
);

CREATE INDEX IF NOT EXISTS idx_runs_case ON Analysis_Runs (case_id);
CREATE INDEX IF NOT EXISTS idx_runs_evidence ON Analysis_Runs (evidence_id);
CREATE INDEX IF NOT EXISTS idx_runs_type ON Analysis_Runs (analyzer_type);
