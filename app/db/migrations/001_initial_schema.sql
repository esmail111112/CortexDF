-- =============================================================================
-- CortexDF -- Migration 001: initial schema (Stage 1 / foundation)
--
-- Only the 4 tables required for the foundation stage are created here.
-- Later stages add their own numbered migration files (002_*.sql, 003_*.sql, ...)
-- for Timeline_Events, IOCs, MITRE_Mappings, Risk_Scores, etc.
--
-- Conventions:
--   * All timestamps are stored as ISO-8601 UTC strings ("YYYY-MM-DDTHH:MM:SS.ffffffZ").
--   * Text primary keys are used for human-facing IDs (case_id); surrogate
--     INTEGER keys are used elsewhere.
--   * Foreign keys are declared; the data-access layer enables
--     `PRAGMA foreign_keys = ON` on every connection.
-- =============================================================================

-- ---------------------------------------------------------------------------
-- Cases_Metadata -- one row per investigation case.
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS Cases_Metadata (
    case_id           TEXT    PRIMARY KEY,                 -- e.g. "CASE-2026-0001"
    title             TEXT    NOT NULL,
    description       TEXT    NOT NULL DEFAULT '',
    investigator_name TEXT    NOT NULL,
    created_at        TEXT    NOT NULL,                    -- ISO-8601 UTC
    status            TEXT    NOT NULL DEFAULT 'open'
                              CHECK (status IN ('open', 'closed', 'archived'))
);

-- ---------------------------------------------------------------------------
-- Evidence_Artifacts -- one row per imported evidence file.
-- (Import workflow itself is Stage 2; the table exists now so the schema and
--  the repository layer are stable.)
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS Evidence_Artifacts (
    evidence_id   INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id       TEXT    NOT NULL
                          REFERENCES Cases_Metadata(case_id) ON DELETE CASCADE,
    file_name     TEXT    NOT NULL,
    evidence_type TEXT    NOT NULL
                          CHECK (evidence_type IN ('RAM', 'Disk', 'Logs')),
    original_path TEXT    NOT NULL,                        -- absolute path to read-only original
    size_bytes    INTEGER,
    sha256        TEXT,                                    -- hex digest recorded at import
    imported_at   TEXT    NOT NULL                         -- ISO-8601 UTC
);

CREATE INDEX IF NOT EXISTS idx_evidence_case
    ON Evidence_Artifacts (case_id);

-- ---------------------------------------------------------------------------
-- Acquisition_Metadata -- how a given piece of evidence was acquired.
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS Acquisition_Metadata (
    acquisition_id     INTEGER PRIMARY KEY AUTOINCREMENT,
    evidence_id        INTEGER NOT NULL
                               REFERENCES Evidence_Artifacts(evidence_id) ON DELETE CASCADE,
    acquisition_tool   TEXT,
    tool_version       TEXT,
    acquisition_time   TEXT,                               -- ISO-8601 UTC
    source_description TEXT
);

CREATE INDEX IF NOT EXISTS idx_acquisition_evidence
    ON Acquisition_Metadata (evidence_id);

-- ---------------------------------------------------------------------------
-- Chain_Of_Custody -- append-only, hash-chained audit log.
--
-- Tamper-evidence: every row stores `previous_event_hash` (the `event_hash` of
-- the row before it, globally ordered by event_id) and its own `event_hash`,
-- computed as SHA-256 over the row's canonical field string plus the previous
-- hash. The first ("genesis") row chains from a fixed all-zero hash.
-- Altering any historical row changes its `event_hash`, which breaks
-- verification for every subsequent row.
--
-- `event_hash` is not in the original column list from the brief but is
-- required to persist the chain; see README "Design decisions".
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS Chain_Of_Custody (
    event_id            INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id             TEXT
                                REFERENCES Cases_Metadata(case_id) ON DELETE SET NULL,
    evidence_id         INTEGER
                                REFERENCES Evidence_Artifacts(evidence_id) ON DELETE SET NULL,
    actor               TEXT    NOT NULL,                  -- who performed the action
    timestamp           TEXT    NOT NULL,                  -- ISO-8601 UTC
    event_type          TEXT    NOT NULL,                  -- e.g. CASE_CREATED, CASE_OPENED
    result              TEXT,                              -- e.g. success / failure / detail
    tool_used           TEXT,
    previous_event_hash TEXT    NOT NULL,
    event_hash          TEXT    NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_custody_case
    ON Chain_Of_Custody (case_id);

CREATE INDEX IF NOT EXISTS idx_custody_evidence
    ON Chain_Of_Custody (evidence_id);

-- ---------------------------------------------------------------------------
-- Case_Sequence -- persistent per-year counter for case IDs.
--
-- A monotonic counter (rather than MAX(existing)+1) guarantees that a case ID
-- is never reused, even if the most recent case row is later deleted. This
-- matters for chain-of-custody: an ID must map to exactly one investigation
-- for all time.
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS Case_Sequence (
    year     INTEGER PRIMARY KEY,
    last_seq INTEGER NOT NULL
);
