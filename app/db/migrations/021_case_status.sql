-- =============================================================================
-- CortexDF -- Migration 021: case workflow status
--
-- Cases_Metadata already carried a `status` column from migration 001, but its
-- CHECK constraint was ('open', 'closed', 'archived') -- which conflated two
-- different ideas. This separates them for good:
--
--   status      -- WORKFLOW stage: OPEN / IN_PROGRESS / PAUSED / CLOSED
--   archived_at -- VISIBILITY / lifecycle (migration 008), NULL = active
--
-- The two are orthogonal: any status may be archived or not, so all eight
-- combinations are legal. 'archived' is therefore no longer a status value --
-- archiving is recorded only by archived_at, which this migration leaves
-- exactly as it is.
--
-- Nothing is deleted here and no case loses its archive state. SQLite cannot
-- alter a CHECK constraint, so the table is rebuilt in the same style as
-- migration 002; the runner disables foreign_keys and wraps the file in one
-- transaction.
--
-- Legacy value mapping (verified against the real store first, which held only
-- 'open'): 'open' -> OPEN, 'closed' -> CLOSED, and the legacy 'archived'
-- status -> CLOSED, because such a case's archived state is already recorded
-- in archived_at and CLOSED is the workflow stage it implied.
-- =============================================================================

CREATE TABLE Cases_Metadata__v2 (
    case_id           TEXT    PRIMARY KEY,
    title             TEXT    NOT NULL,
    description       TEXT    NOT NULL DEFAULT '',
    investigator_name TEXT    NOT NULL,
    created_at        TEXT    NOT NULL,
    status            TEXT    NOT NULL DEFAULT 'OPEN'
                              CHECK (status IN ('OPEN', 'IN_PROGRESS',
                                                'PAUSED', 'CLOSED')),
    archived_at       TEXT
);

INSERT INTO Cases_Metadata__v2
    (case_id, title, description, investigator_name, created_at, status, archived_at)
SELECT
    case_id, title, description, investigator_name, created_at,
    CASE UPPER(COALESCE(status, 'OPEN'))
        WHEN 'OPEN'        THEN 'OPEN'
        WHEN 'IN_PROGRESS' THEN 'IN_PROGRESS'
        WHEN 'PAUSED'      THEN 'PAUSED'
        WHEN 'CLOSED'      THEN 'CLOSED'
        WHEN 'ARCHIVED'    THEN 'CLOSED'
        ELSE 'OPEN'
    END,
    archived_at
FROM Cases_Metadata;

DROP TABLE Cases_Metadata;

ALTER TABLE Cases_Metadata__v2 RENAME TO Cases_Metadata;

CREATE INDEX IF NOT EXISTS idx_cases_status ON Cases_Metadata (status);
