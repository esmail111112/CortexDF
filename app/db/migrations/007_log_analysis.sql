-- =============================================================================
-- CortexDF -- Migration 007: unified Log_Events table (Stage 5)
--
-- All three log sub-modules (Windows Events, Sysmon, Network/Firewall) write
-- into ONE table so Stage 6 (Timeline / IOC) queries a single place.
--
-- `windows_event_id` is the Windows *Event ID* field (e.g. 4625), NOT this
-- table's PK -- the PK is `id`. Network-log rows leave `windows_event_id` NULL.
-- `timestamp` is always canonical UTC ("...Z") via app.core.timeutil.canonical_utc.
-- `details` is the full structured record as a JSON object.
-- =============================================================================

CREATE TABLE IF NOT EXISTS Log_Events (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    evidence_id      INTEGER NOT NULL REFERENCES Evidence_Artifacts(evidence_id) ON DELETE CASCADE,
    run_id           INTEGER NOT NULL REFERENCES Analysis_Runs(run_id) ON DELETE CASCADE,
    source           TEXT    NOT NULL,          -- WINDOWS_EVENT / SYSMON / NETWORK
    channel_or_log   TEXT,                      -- Security / System / Microsoft-Windows-Sysmon/Operational / pfirewall
    provider         TEXT,                      -- event provider name (EVTX only)
    windows_event_id INTEGER,                   -- Windows Event ID; NULL for network rows
    record_number    INTEGER,                   -- EventRecordID (EVTX) or line number (network)
    level            TEXT,                      -- EVTX Level (Information/Warning/Error/...)
    timestamp        TEXT,                      -- canonical UTC ("...Z"); NULL if unparseable
    computer_or_host TEXT,
    user             TEXT,                      -- SID or account; NULL when absent
    summary          TEXT    NOT NULL,          -- short human-readable one-liner
    details          TEXT    NOT NULL DEFAULT '{}',
    source_file      TEXT                       -- the .evtx / .log file this came from
);

CREATE INDEX IF NOT EXISTS idx_logev_evidence ON Log_Events (evidence_id);
CREATE INDEX IF NOT EXISTS idx_logev_run ON Log_Events (run_id);
CREATE INDEX IF NOT EXISTS idx_logev_source ON Log_Events (source);
CREATE INDEX IF NOT EXISTS idx_logev_eid ON Log_Events (windows_event_id);
CREATE INDEX IF NOT EXISTS idx_logev_time ON Log_Events (timestamp);
