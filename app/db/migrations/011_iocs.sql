-- =============================================================================
-- CortexDF -- Migration 011: IOCs + ioc_sources (Stage 6)
--
-- Indicators of compromise deterministically derived from the source tables
-- (app/core/ioc_extraction.py). One IOCs row per unique
-- (case_id, ioc_type, value); ioc_sources links it to every contributing row
-- (same shape as finding_sources, for symmetry).
--
-- Only IOC types we can back with real data are extracted:
--   IP_ADDRESS, FILE_PATH, COMMAND_LINE, DLL_NAME, REGISTRY_PERSISTENCE_VALUE
-- DOMAIN (no DNS source) and FILE_HASH (nothing hashes extracted files) are
-- intentionally NOT produced this stage.
--
-- Derived cache, rebuilt per case by CaseManager.build_correlation() -- not
-- append-only. The Findings that reference IOCs ARE append-only and are
-- superseded on rebuild.
-- =============================================================================

CREATE TABLE IF NOT EXISTS IOCs (
    ioc_id       INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id      TEXT    NOT NULL
                         REFERENCES Cases_Metadata(case_id) ON DELETE CASCADE,
    ioc_type     TEXT    NOT NULL,           -- IP_ADDRESS / FILE_PATH / COMMAND_LINE / ...
    value        TEXT    NOT NULL,
    first_seen   TEXT,                       -- canonical UTC, null if no contributing row had a time
    last_seen    TEXT,
    source_count INTEGER NOT NULL DEFAULT 0, -- number of contributing source rows
    built_at     TEXT    NOT NULL,
    UNIQUE (case_id, ioc_type, value)
);

CREATE TABLE IF NOT EXISTS ioc_sources (
    ioc_source_id INTEGER PRIMARY KEY AUTOINCREMENT,
    ioc_id        INTEGER NOT NULL REFERENCES IOCs(ioc_id) ON DELETE CASCADE,
    source_table  TEXT    NOT NULL,
    source_row_id INTEGER NOT NULL,
    UNIQUE (ioc_id, source_table, source_row_id)
);

CREATE INDEX IF NOT EXISTS idx_iocs_case_type  ON IOCs (case_id, ioc_type);
CREATE INDEX IF NOT EXISTS idx_iocs_value      ON IOCs (value);
CREATE INDEX IF NOT EXISTS idx_ioc_sources_ioc ON ioc_sources (ioc_id);
CREATE INDEX IF NOT EXISTS idx_ioc_sources_row ON ioc_sources (source_table, source_row_id);
