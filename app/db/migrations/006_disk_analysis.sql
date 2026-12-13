-- =============================================================================
-- CortexDF -- Migration 006: normalised Disk analysis tables (Stage 4)
--
-- Limited scope per the project brief: NTFS $MFT, Prefetch, and a small set of
-- high-value Registry keys. No full filesystem walk, no carving, no imaging.
--
-- Column names are CortexDF's own (snake_case); parsers map the library output
-- (dissect.ntfs / regipy / SCCA) onto them -- see app/core/*_parser.py.
-- Timestamps are normalised to the canonical "...Z" form used everywhere else.
-- =============================================================================

CREATE TABLE IF NOT EXISTS Disk_MFT_Entries (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    evidence_id    INTEGER NOT NULL REFERENCES Evidence_Artifacts(evidence_id) ON DELETE CASCADE,
    run_id         INTEGER NOT NULL REFERENCES Analysis_Runs(run_id) ON DELETE CASCADE,
    entry_number   INTEGER,
    sequence_number INTEGER,
    file_name      TEXT,
    full_path      TEXT,                      -- best-effort reconstruction from parent refs
    is_directory   INTEGER,                   -- 0/1
    is_deleted     INTEGER,                   -- 0/1 (from record IN_USE flag)
    size_bytes     INTEGER,
    -- MACB, from $STANDARD_INFORMATION (SI); $FILE_NAME timestamps are Stage 6 concern
    si_modified    TEXT,
    si_accessed    TEXT,
    si_created     TEXT,
    si_entry_changed TEXT,
    parent_entry   INTEGER,
    partition_index INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_disk_mft_evidence ON Disk_MFT_Entries (evidence_id);
CREATE INDEX IF NOT EXISTS idx_disk_mft_run ON Disk_MFT_Entries (run_id);
CREATE INDEX IF NOT EXISTS idx_disk_mft_name ON Disk_MFT_Entries (file_name);

CREATE TABLE IF NOT EXISTS Disk_Prefetch_Entries (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    evidence_id     INTEGER NOT NULL REFERENCES Evidence_Artifacts(evidence_id) ON DELETE CASCADE,
    run_id          INTEGER NOT NULL REFERENCES Analysis_Runs(run_id) ON DELETE CASCADE,
    source_file     TEXT,                     -- the .pf file name
    executable_name TEXT,
    prefetch_hash   TEXT,
    run_count       INTEGER,
    last_run_times  TEXT,                     -- JSON array of ISO-8601 UTC (Prefetch keeps up to 8)
    last_run_time   TEXT,                     -- most recent, convenience
    volumes         TEXT,                     -- JSON array of {device, serial, created}
    referenced_files TEXT,                    -- JSON array of paths (may be large; kept as-is)
    referenced_count INTEGER
);
CREATE INDEX IF NOT EXISTS idx_disk_pf_evidence ON Disk_Prefetch_Entries (evidence_id);
CREATE INDEX IF NOT EXISTS idx_disk_pf_run ON Disk_Prefetch_Entries (run_id);
CREATE INDEX IF NOT EXISTS idx_disk_pf_exe ON Disk_Prefetch_Entries (executable_name);

CREATE TABLE IF NOT EXISTS Disk_Registry_Entries (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    evidence_id     INTEGER NOT NULL REFERENCES Evidence_Artifacts(evidence_id) ON DELETE CASCADE,
    run_id          INTEGER NOT NULL REFERENCES Analysis_Runs(run_id) ON DELETE CASCADE,
    hive_name       TEXT,                     -- SYSTEM / SOFTWARE / NTUSER.DAT / ...
    hive_path       TEXT,                     -- path to the hive within the image
    artifact        TEXT,                     -- 'run_key' / 'runonce' / 'recentdocs' / 'userassist'
    key_path        TEXT,
    value_name      TEXT,
    value_data      TEXT,
    key_last_write  TEXT                      -- ISO-8601 UTC
);
CREATE INDEX IF NOT EXISTS idx_disk_reg_evidence ON Disk_Registry_Entries (evidence_id);
CREATE INDEX IF NOT EXISTS idx_disk_reg_run ON Disk_Registry_Entries (run_id);
CREATE INDEX IF NOT EXISTS idx_disk_reg_artifact ON Disk_Registry_Entries (artifact);
