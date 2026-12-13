-- =============================================================================
-- CortexDF -- Migration 003: unified Findings table (shared by Stages 2-8)
--
-- One row per investigator-facing result: a verification outcome, a suspicious
-- process, an IOC match, a MITRE technique, a risk reason. Plain-language
-- title/summary up front; raw technical backing in `details` (a JSON object).
--
-- Write-once / append-only, like Chain_Of_Custody. The only permitted mutation
-- is setting `superseded_by_id` when re-analysis produces a replacement.
-- =============================================================================

CREATE TABLE IF NOT EXISTS Findings (
    finding_id       INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id          TEXT    NOT NULL
                             REFERENCES Cases_Metadata(case_id) ON DELETE CASCADE,
    evidence_id      INTEGER
                             REFERENCES Evidence_Artifacts(evidence_id) ON DELETE SET NULL,
    category         TEXT    NOT NULL,           -- INTEGRITY / RAM / DISK / LOG / IOC / TIMELINE / MITRE / RISK
    severity         TEXT    NOT NULL
                             CHECK (severity IN ('INFO', 'WARNING', 'CRITICAL')),
    title            TEXT    NOT NULL,           -- short human sentence (UI headline)
    summary          TEXT    NOT NULL DEFAULT '',
    details          TEXT    NOT NULL DEFAULT '{}',   -- JSON object
    source_reference TEXT    NOT NULL DEFAULT '',
    created_at       TEXT    NOT NULL,           -- ISO-8601 UTC
    superseded_by_id INTEGER
                             REFERENCES Findings(finding_id) ON DELETE SET NULL
);

CREATE INDEX IF NOT EXISTS idx_findings_case ON Findings (case_id);
CREATE INDEX IF NOT EXISTS idx_findings_evidence ON Findings (evidence_id);
CREATE INDEX IF NOT EXISTS idx_findings_category ON Findings (category);
