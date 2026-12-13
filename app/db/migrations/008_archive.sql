-- =============================================================================
-- CortexDF -- Migration 008: archive (non-destructive) for cases and evidence
--
-- Adds one nullable timestamp column to each of Cases_Metadata and
-- Evidence_Artifacts. NULL  = active (the default for every existing row).
-- Non-NULL = the ISO-8601 UTC instant it was archived.
--
-- Archiving only sets this column and appends a Chain_Of_Custody event. No row
-- is ever deleted and no file on disk is touched -- unarchiving just clears the
-- column again. There is deliberately no "delete forever" path (this project's
-- whole design is append-only evidence integrity); that would be a separate,
-- far more carefully guarded change.
--
-- Purely additive: ALTER TABLE ADD COLUMN, no table rebuild, no data movement.
-- =============================================================================

ALTER TABLE Cases_Metadata     ADD COLUMN archived_at TEXT;
ALTER TABLE Evidence_Artifacts ADD COLUMN archived_at TEXT;

CREATE INDEX IF NOT EXISTS idx_cases_archived    ON Cases_Metadata (archived_at);
CREATE INDEX IF NOT EXISTS idx_evidence_archived ON Evidence_Artifacts (archived_at);
