-- =============================================================================
-- CortexDF -- Migration 019: mark ubiquitous system artifacts on IOCs
--
-- Real-case volume problem: ~14,000 IOCs, overwhelmingly Windows system DLLs
-- that load in nearly every process (ntdll.dll at 70-84 contributing rows).
-- `is_common` is a FREQUENCY fact from a static reference list
-- (app/core/common_artifacts.py) -- NOT a maliciousness judgement and NOT a
-- severity. Rows are never deleted: the UI hides them from the default view
-- behind a "show common system artifacts" toggle, exactly like the paged
-- $MFT / DLL volume reduction.
--
-- Set by the correlator on every rebuild; rows written before this migration
-- keep 0 until the case's timeline/IOCs are rebuilt.
-- =============================================================================

ALTER TABLE IOCs ADD COLUMN is_common INTEGER NOT NULL DEFAULT 0;

CREATE INDEX IF NOT EXISTS idx_iocs_case_common ON IOCs (case_id, is_common);
