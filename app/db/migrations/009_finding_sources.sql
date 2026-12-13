-- =============================================================================
-- CortexDF -- Migration 009: finding_sources (Stage 6)
--
-- Generic join table: a Finding <-> the exact source rows that produced it.
-- Stage 5's Log rule-match Findings already carry `details.log_event_ids`; this
-- table generalises that link so every stage (RAM, Disk, IOC correlation, and
-- Stage 7 risk scoring) uses one mechanism to answer "which rows caused this?".
--
-- Append-only, like Findings / Chain_Of_Custody. A re-analysis writes a new
-- Finding (and new finding_sources rows); the old Finding is superseded, its
-- rows left in place for history.
--
-- (source_table, source_row_id) is a soft reference -- source rows live in
-- eight different tables, so this cannot be a real FK. source_row_id is the
-- `id` / `*_id` primary key of the row in `source_table`.
-- =============================================================================

CREATE TABLE IF NOT EXISTS finding_sources (
    finding_source_id INTEGER PRIMARY KEY AUTOINCREMENT,
    finding_id        INTEGER NOT NULL
                              REFERENCES Findings(finding_id) ON DELETE CASCADE,
    source_table      TEXT    NOT NULL,      -- e.g. 'Log_Events', 'RAM_Processes'
    source_row_id     INTEGER NOT NULL,      -- PK of the row in source_table
    added_at          TEXT    NOT NULL,      -- ISO-8601 UTC
    UNIQUE (finding_id, source_table, source_row_id)
);

CREATE INDEX IF NOT EXISTS idx_finding_sources_finding
    ON finding_sources (finding_id);
CREATE INDEX IF NOT EXISTS idx_finding_sources_row
    ON finding_sources (source_table, source_row_id);

-- One-time backfill: existing Log rule-match Findings -> finding_sources.
-- json_each over details.$.log_event_ids (SQLite JSON1). Idempotent via the
-- UNIQUE constraint + INSERT OR IGNORE, so re-running this migration file (it
-- won't, but defensively) or a later manual backfill is safe.
INSERT OR IGNORE INTO finding_sources (finding_id, source_table, source_row_id, added_at)
SELECT f.finding_id,
       'Log_Events',
       CAST(je.value AS INTEGER),
       strftime('%Y-%m-%dT%H:%M:%f000Z', 'now')
FROM Findings f,
     json_each(json_extract(f.details, '$.log_event_ids')) je
WHERE f.category = 'LOG'
  AND json_extract(f.details, '$.log_event_ids') IS NOT NULL
  AND je.value IS NOT NULL;
