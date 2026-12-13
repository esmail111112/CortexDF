-- =============================================================================
-- CortexDF -- Migration 010: Timeline_Events (Stage 6)
--
-- The unified, cross-source view. One row per point-in-time event projected
-- from a source row by a TimelineProjector (app/core/timeline.py). Every
-- `timestamp` is canonical UTC (app.core.timeutil.canonical_utc) so string
-- order == chronological order across RAM / Disk / Log without re-parsing.
--
-- Materialised per case by CaseManager.build_correlation(); a rebuild deletes
-- the case's rows and re-projects. NOT append-only -- it is a derived cache of
-- the source tables, which remain the system of record.
--
-- Deliberately does NOT hold Disk_MFT_Entries rows: at 100k-1M entries x 4 MACB
-- timestamps that projection is exposed on demand from Disk_MFT_Entries itself
-- (see TimelineProjector.mft / CaseManager.mft_timeline_*), never materialised.
--
-- (source_table, source_row_id) is a soft reference (rows live in 7 tables) so
-- it cannot be a real FK.
-- =============================================================================

CREATE TABLE IF NOT EXISTS Timeline_Events (
    timeline_event_id INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id           TEXT    NOT NULL
                              REFERENCES Cases_Metadata(case_id) ON DELETE CASCADE,
    evidence_id       INTEGER
                              REFERENCES Evidence_Artifacts(evidence_id) ON DELETE CASCADE,
    source_table      TEXT    NOT NULL,      -- 'RAM_Processes', 'Log_Events', ...
    source_row_id     INTEGER NOT NULL,      -- PK of the row in source_table
    timestamp         TEXT    NOT NULL,      -- canonical UTC (never null in this table)
    event_type        TEXT    NOT NULL,      -- PROCESS_CREATED / NETWORK_CONNECTION / ...
    summary           TEXT    NOT NULL,      -- one human-readable line
    details           TEXT    NOT NULL DEFAULT '{}',   -- JSON, reference to the source row
    built_at          TEXT    NOT NULL       -- ISO-8601 UTC of the build that made this row
);

CREATE INDEX IF NOT EXISTS idx_timeline_case_ts
    ON Timeline_Events (case_id, timestamp);
CREATE INDEX IF NOT EXISTS idx_timeline_case_type
    ON Timeline_Events (case_id, event_type);
CREATE INDEX IF NOT EXISTS idx_timeline_case_source
    ON Timeline_Events (case_id, source_table);
CREATE INDEX IF NOT EXISTS idx_timeline_evidence
    ON Timeline_Events (evidence_id);
CREATE INDEX IF NOT EXISTS idx_timeline_row
    ON Timeline_Events (source_table, source_row_id);
