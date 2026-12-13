-- =============================================================================
-- CortexDF -- Migration 014: Imported_Custody_Events (Stage 8, Part B)
--
-- A .cortexdf bundle carries the exported case's Chain_Of_Custody subsequence
-- with every event's ORIGINAL event_hash / previous_event_hash preserved
-- exactly (not re-anchored). Those events cannot go into this installation's
-- global Chain_Of_Custody chain -- their previous_event_hash points at events
-- from the origin database's other cases that are not in the bundle. Putting
-- them here instead means:
--   * the destination's global verify_custody_chain() is unaffected, and
--   * the imported subsequence's own internal self-consistency can still be
--     re-verified on the destination (each event_hash correctly derives from
--     its own fields + its previous_event_hash), which would be impossible if
--     the rows had been remapped into the main chain.
--
-- `local_case_id` is the (possibly re-ID'd) case in THIS database. Everything
-- else is verbatim from the bundle's audit-log.jsonl.
-- =============================================================================

CREATE TABLE IF NOT EXISTS Imported_Custody_Events (
    imported_id          INTEGER PRIMARY KEY AUTOINCREMENT,
    local_case_id        TEXT    NOT NULL
                                 REFERENCES Cases_Metadata(case_id) ON DELETE CASCADE,
    bundle_import_id     TEXT    NOT NULL,   -- groups one import batch (the bundle payload hash)
    imported_at          TEXT    NOT NULL,   -- ISO-8601 UTC of this import

    original_event_id    INTEGER,            -- event_id in the origin database
    original_case_id     TEXT,
    original_evidence_id INTEGER,
    actor                TEXT    NOT NULL,
    timestamp            TEXT    NOT NULL,
    event_type           TEXT    NOT NULL,
    result               TEXT,
    tool_used            TEXT,
    previous_event_hash  TEXT    NOT NULL,
    event_hash           TEXT    NOT NULL,
    self_consistent      INTEGER NOT NULL    -- 1 if event_hash == recompute(fields, previous_event_hash)
);

CREATE INDEX IF NOT EXISTS idx_imported_custody_case
    ON Imported_Custody_Events (local_case_id, imported_id);
