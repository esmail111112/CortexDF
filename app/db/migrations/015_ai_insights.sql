-- =============================================================================
-- CortexDF -- Migration 015: AI_Insights (optional AI Case Explanation module)
--
-- The original project architecture named an "AI Explanation" module and an
-- `AI_Insights` table; they were not built across the 8 core stages. This adds
-- them as a strictly OPTIONAL aid.
--
-- One row per *generation*. An AI insight NARRATES already-computed, structured
-- case data (Attack Chain, Risk Score, MITRE mappings) into readable prose via
-- a LOCAL Ollama model. It never analyses raw evidence, never makes a new
-- determination, and is NOT a Finding or evidence -- the UI labels it as an
-- AI-generated summary that must be verified against the underlying data.
--
-- Append-only, like everything else in CortexDF: a regeneration writes a NEW
-- row, never overwrites. The only mutable columns are the three human-review
-- fields (`human_reviewed`, `human_reviewed_at`, `human_reviewer_note`), so an
-- unreviewed AI narrative is always visibly distinguishable from a reviewed one.
--
-- `input_data_hash` is the SHA-256 of exactly the structured JSON payload that
-- was fed to the model (for reproducibility / audit) -- NEVER a hash of raw
-- evidence, which the model never sees.
-- =============================================================================

CREATE TABLE IF NOT EXISTS AI_Insights (
    insight_id          INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id             TEXT    NOT NULL
                                REFERENCES Cases_Metadata(case_id) ON DELETE CASCADE,
    scope               TEXT    NOT NULL
                                CHECK (scope IN ('CASE_SUMMARY', 'ATTACK_CHAIN')),
    model_name          TEXT    NOT NULL,           -- e.g. 'llama3.2'
    model_version       TEXT    NOT NULL,           -- the Ollama tag, e.g. 'llama3.2:3b'
    generated_at        TEXT    NOT NULL,           -- ISO-8601 UTC
    input_data_hash     TEXT    NOT NULL,           -- SHA-256 of the structured input JSON
    generated_text      TEXT    NOT NULL,
    -- human review status (the ONLY mutable fields)
    human_reviewed      INTEGER NOT NULL DEFAULT 0,
    human_reviewed_at   TEXT,                       -- nullable
    human_reviewer_note TEXT                        -- nullable, free text
);

CREATE INDEX IF NOT EXISTS idx_ai_insights_case
    ON AI_Insights (case_id, scope, generated_at);
