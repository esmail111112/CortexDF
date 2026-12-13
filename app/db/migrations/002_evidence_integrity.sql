-- =============================================================================
-- CortexDF -- Migration 002: evidence integrity fields (Stage 2)
--
-- Changes to Evidence_Artifacts:
--   * size_bytes and sha256 become NOT NULL. The importer only inserts a row
--     after the copy + hash succeed (never insert-then-update), so a row can
--     no longer exist without proven integrity data.
--   * original_path is split into two columns:
--       - source_path : absolute path the file was imported FROM (audit trail)
--       - stored_path : path to the read-only original CortexDF now owns,
--                       under data/<case_id>/evidence/original/ . This is the
--                       path analyzers (Stage 3+, e.g. Volatility) receive.
--
-- SQLite cannot add NOT NULL via ALTER, so the table is rebuilt. The migration
-- runner disables foreign_keys and wraps this whole file in one transaction.
-- =============================================================================

CREATE TABLE Evidence_Artifacts__v2 (
    evidence_id   INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id       TEXT    NOT NULL
                          REFERENCES Cases_Metadata(case_id) ON DELETE CASCADE,
    file_name     TEXT    NOT NULL,
    evidence_type TEXT    NOT NULL
                          CHECK (evidence_type IN ('RAM', 'Disk', 'Logs')),
    source_path   TEXT    NOT NULL,
    stored_path   TEXT    NOT NULL,
    size_bytes    INTEGER NOT NULL,
    sha256        TEXT    NOT NULL,
    imported_at   TEXT    NOT NULL
);

INSERT INTO Evidence_Artifacts__v2
    (evidence_id, case_id, file_name, evidence_type,
     source_path, stored_path, size_bytes, sha256, imported_at)
SELECT
    evidence_id, case_id, file_name, evidence_type,
    original_path, original_path,
    COALESCE(size_bytes, 0), COALESCE(sha256, ''),
    imported_at
FROM Evidence_Artifacts;

DROP TABLE Evidence_Artifacts;

ALTER TABLE Evidence_Artifacts__v2 RENAME TO Evidence_Artifacts;

CREATE INDEX IF NOT EXISTS idx_evidence_case ON Evidence_Artifacts (case_id);
CREATE INDEX IF NOT EXISTS idx_evidence_type ON Evidence_Artifacts (evidence_type);
