-- =============================================================================
-- CortexDF -- Migration 020: case-relative frequency demotion + display grouping
--
-- Migration 019 demotes artifacts named on a STATIC reference list. That list
-- cannot know a given environment (an EDR agent or office suite loading its own
-- DLL into most processes), so this adds the self-adjusting half: how ubiquitous
-- a DLL_NAME / FILE_PATH actually is IN THIS CASE.
--
--   case_common_seen   -- distinct processes the artifact appears in
--   case_common_total  -- processes that were module-enumerated (the population)
--   case_common_ratio  -- seen / total, stored so the UI can show the measurement
--   is_case_common     -- ratio >= CASE_COMMON_RATIO_THRESHOLD at build time
--
-- Like `is_common` this is a FREQUENCY fact, never a maliciousness judgement and
-- never a severity: a DLL injected into most processes would also be flagged,
-- which is why these rows are demoted behind a toggle (showing the measured
-- ratio) and never deleted. NULL seen/total means "no process population to
-- measure against" (an IP, a command line, a path only seen on disk).
--
-- display_group is presentation only: the DLL_NAME and FILE_PATH IOCs produced
-- from the SAME RAM_Dlls rows share a key so the panel can show one row with
-- both type tags. Both IOCs rows and all their ioc_sources links stay
-- independent and separately reachable (Pivot Search, drill-through).
--
-- All four are recomputed by the correlator on every rebuild; rows written
-- before this migration keep their defaults until the case is rebuilt.
-- =============================================================================

ALTER TABLE IOCs ADD COLUMN is_case_common INTEGER NOT NULL DEFAULT 0;
ALTER TABLE IOCs ADD COLUMN case_common_seen INTEGER;
ALTER TABLE IOCs ADD COLUMN case_common_total INTEGER;
ALTER TABLE IOCs ADD COLUMN case_common_ratio REAL;
ALTER TABLE IOCs ADD COLUMN display_group TEXT;

CREATE INDEX IF NOT EXISTS idx_iocs_case_demoted
    ON IOCs (case_id, is_common, is_case_common);
CREATE INDEX IF NOT EXISTS idx_iocs_case_group ON IOCs (case_id, display_group);
