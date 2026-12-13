-- =============================================================================
-- CortexDF -- Migration 018: additional segment files of a split EWF (E01) image
--
-- An E01 acquisition is often split into several files (.E01, .E02, ...). The
-- Evidence_Artifacts row describes segment 1 (its SHA-256 is the evidence
-- hash); every further segment is copied into the same evidence/original/
-- folder at import, hashed the same way, stored read-only, and recorded here so
-- the Integrity Validator re-verifies the WHOLE set before every analysis.
-- Rows are append-only history, exactly like Evidence_Artifacts.
-- =============================================================================

CREATE TABLE IF NOT EXISTS Evidence_Segments (
    segment_id      INTEGER PRIMARY KEY AUTOINCREMENT,
    evidence_id     INTEGER NOT NULL REFERENCES Evidence_Artifacts(evidence_id) ON DELETE CASCADE,
    segment_number  INTEGER NOT NULL,         -- 2, 3, ... (segment 1 is the evidence row itself)
    file_name       TEXT    NOT NULL,
    source_path     TEXT    NOT NULL,         -- where the segment was imported FROM
    stored_path     TEXT    NOT NULL,         -- read-only copy beside the evidence file
    size_bytes      INTEGER NOT NULL,
    sha256          TEXT    NOT NULL,
    imported_at     TEXT    NOT NULL,
    UNIQUE (evidence_id, segment_number)
);
CREATE INDEX IF NOT EXISTS idx_evidence_segments_evidence ON Evidence_Segments (evidence_id);
