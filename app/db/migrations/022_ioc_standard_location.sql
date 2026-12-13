-- =============================================================================
-- CortexDF -- Migration 022: location-based IOC demotion (third mechanism)
--
-- Migrations 019 and 020 demote by REPETITION: named on a static reference list
-- (is_common), or measured present in most processes in this case
-- (is_case_common). This adds demotion by LOCATION: the file sits under a
-- standard Windows / Program Files install root.
--
-- This one is held to a stricter bar than the other two, because a location is
-- closer to a judgement than a frequency is. It describes WHERE a file is and
-- NOTHING ELSE. It is not a safety assessment: malicious files can and do live
-- in these directories (DLL side-loading inside a Program Files application, a
-- service binary written into System32, a hijacked WinSxS component). Every
-- surface that shows this demotion must say so -- app/core/common_artifacts.py
-- holds that exact wording in LOCATION_NOTE and the IOC panel quotes it.
--
-- As with the other two mechanisms nothing is deleted and nothing is merged:
-- the row stays, the toggle brings it back, and each mechanism keeps its own
-- reason tag so an investigator can see which one (or which combination) hid a
-- row. Recomputed by the correlator on every rebuild; rows written before this
-- migration stay 0 until the case is rebuilt.
-- =============================================================================

ALTER TABLE IOCs ADD COLUMN is_standard_location INTEGER NOT NULL DEFAULT 0;

CREATE INDEX IF NOT EXISTS idx_iocs_case_location
    ON IOCs (case_id, is_standard_location);
