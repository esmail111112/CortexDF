-- Stage 3 addition: windows.info (system / OS context for a memory image).
--
-- windows.info is not a row-per-record plugin like the other six -- it emits a
-- flat list of {"Variable": <name>, "Value": <string>} pairs (20 of them on the
-- reference Windows 11 26100 image). It is therefore stored as ONE row per
-- analysis run rather than a normalised multi-row table.
--
-- Every Volatility value arrives as a string; the typed columns below are the
-- parsed form, and `raw_variables` keeps the original Variable/Value pairs
-- verbatim so nothing captured is lost to the parser's opinion.

CREATE TABLE IF NOT EXISTS RAM_System_Info (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    evidence_id         INTEGER NOT NULL REFERENCES Evidence_Artifacts(evidence_id) ON DELETE CASCADE,
    run_id              INTEGER NOT NULL REFERENCES Analysis_Runs(run_id) ON DELETE CASCADE,

    -- derived, for display ("Windows 11 (build 26100), x64")
    os_summary          TEXT,

    -- OS identity
    nt_major_version    INTEGER,        -- NtMajorVersion, e.g. 10
    nt_minor_version    INTEGER,        -- NtMinorVersion, e.g. 0
    build_number        INTEGER,        -- from "Major/Minor" ("15.26100" -> 26100)
    major_minor         TEXT,           -- that field verbatim
    nt_product_type     TEXT,           -- NtProductWinNt / NtProductServer / ...
    nt_system_root      TEXT,           -- C:\WINDOWS

    -- architecture / machine
    is_64bit            INTEGER,        -- 0/1, from "Is64Bit"
    is_pae              INTEGER,        -- 0/1, from "IsPAE"
    machine_type        INTEGER,        -- 34404 == 0x8664 (AMD64)
    processor_count     INTEGER,        -- KeNumberProcessors

    -- acquisition context
    system_time         TEXT,           -- canonical UTC: when the image was taken

    -- analysis provenance
    kernel_base         TEXT,           -- hex string as emitted
    dtb                 TEXT,
    kd_version_block    TEXT,
    layer_name          TEXT,
    memory_layer        TEXT,
    symbols             TEXT,           -- symbol table URL (contains a host path)

    raw_variables       TEXT            -- JSON: the full Variable/Value list
);

CREATE INDEX IF NOT EXISTS idx_ram_sysinfo_evidence ON RAM_System_Info (evidence_id);
CREATE INDEX IF NOT EXISTS idx_ram_sysinfo_run ON RAM_System_Info (run_id);
