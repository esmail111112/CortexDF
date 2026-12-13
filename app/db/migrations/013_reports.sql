-- =============================================================================
-- CortexDF -- Migration 013: Reports (Stage 8, Part A)
--
-- One row per report *generation*. Reports are never overwritten -- each
-- generation writes a new timestamped file under data/<case_id>/reports/ and a
-- new row here (per the brief: "report versions, no replacing previous copies").
--
-- `file_path` is the absolute path of the written file. `format` is what was
-- actually produced ('HTML' always; 'PDF' only when a working PDF backend is
-- present -- see app/core/report.py, which falls back to HTML like the E01
-- deferral in Stage 4).
-- =============================================================================

CREATE TABLE IF NOT EXISTS Reports (
    report_id       INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id         TEXT    NOT NULL
                            REFERENCES Cases_Metadata(case_id) ON DELETE CASCADE,
    generated_at    TEXT    NOT NULL,            -- ISO-8601 UTC
    format          TEXT    NOT NULL CHECK (format IN ('HTML', 'PDF')),
    file_path       TEXT    NOT NULL,
    -- snapshot context: what the numbers in this report reflect
    risk_computed_at        TEXT,                -- Risk_Scores.computed_at at gen time (nullable)
    correlation_built_at    TEXT,                -- Timeline_Events.built_at at gen time (nullable)
    was_stale               INTEGER NOT NULL DEFAULT 0   -- 1 if risk/correlation was stale
);

CREATE INDEX IF NOT EXISTS idx_reports_case ON Reports (case_id, generated_at);
