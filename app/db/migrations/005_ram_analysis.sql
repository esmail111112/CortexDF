-- =============================================================================
-- CortexDF -- Migration 005: normalised RAM analysis tables (Stage 3)
--
-- Volatility 3 JSON output, parsed once into queryable rows. Stage 6 (IOC) and
-- Stage 7 (Timeline) read these, never the raw JSON.
--
-- Column names here are CortexDF's own (snake_case); the parser maps
-- Volatility's actual field names (PID, PPID, ImageFileName, Offset(V),
-- ForeignAddr, Owner, ...) onto them -- see app/core/volatility_parser.py.
--
-- pslist and psscan rows are BOTH kept (source_plugin distinguishes them):
-- psscan finding a process pslist missed is itself forensically significant,
-- so they are never de-duplicated.
-- =============================================================================

CREATE TABLE IF NOT EXISTS RAM_Processes (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    evidence_id   INTEGER NOT NULL REFERENCES Evidence_Artifacts(evidence_id) ON DELETE CASCADE,
    run_id        INTEGER NOT NULL REFERENCES Analysis_Runs(run_id) ON DELETE CASCADE,
    pid           INTEGER,
    ppid          INTEGER,
    process_name  TEXT,
    create_time   TEXT,                          -- ISO-8601 UTC or null
    exit_time     TEXT,                          -- ISO-8601 UTC or null
    offset        INTEGER,                       -- virtual offset (Offset(V))
    threads       INTEGER,
    session_id    INTEGER,
    wow64         INTEGER,                       -- 0/1
    source_plugin TEXT NOT NULL                  -- 'windows.pslist' | 'windows.psscan'
);
CREATE INDEX IF NOT EXISTS idx_ram_proc_evidence ON RAM_Processes (evidence_id);
CREATE INDEX IF NOT EXISTS idx_ram_proc_run ON RAM_Processes (run_id);
CREATE INDEX IF NOT EXISTS idx_ram_proc_pid ON RAM_Processes (pid);

CREATE TABLE IF NOT EXISTS RAM_Network_Connections (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    evidence_id   INTEGER NOT NULL REFERENCES Evidence_Artifacts(evidence_id) ON DELETE CASCADE,
    run_id        INTEGER NOT NULL REFERENCES Analysis_Runs(run_id) ON DELETE CASCADE,
    pid           INTEGER,
    process_name  TEXT,                          -- Owner
    protocol      TEXT,                          -- Proto: TCPv4 / UDPv6 / ...
    local_addr    TEXT,
    local_port    INTEGER,
    remote_addr   TEXT,
    remote_port   INTEGER,
    state         TEXT,                          -- LISTENING / ESTABLISHED / '' ...
    created_time  TEXT,                          -- ISO-8601 UTC or null
    offset        INTEGER,
    source_plugin TEXT NOT NULL                  -- 'windows.netscan' | 'windows.netstat'
);
CREATE INDEX IF NOT EXISTS idx_ram_net_evidence ON RAM_Network_Connections (evidence_id);
CREATE INDEX IF NOT EXISTS idx_ram_net_run ON RAM_Network_Connections (run_id);
CREATE INDEX IF NOT EXISTS idx_ram_net_remote ON RAM_Network_Connections (remote_addr);

CREATE TABLE IF NOT EXISTS RAM_Dlls (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    evidence_id   INTEGER NOT NULL REFERENCES Evidence_Artifacts(evidence_id) ON DELETE CASCADE,
    run_id        INTEGER NOT NULL REFERENCES Analysis_Runs(run_id) ON DELETE CASCADE,
    pid           INTEGER,
    process_name  TEXT,
    dll_name      TEXT,
    dll_path      TEXT,
    base_address  INTEGER,
    size          INTEGER,
    load_time     TEXT,
    source_plugin TEXT NOT NULL                  -- 'windows.dlllist'
);
CREATE INDEX IF NOT EXISTS idx_ram_dll_evidence ON RAM_Dlls (evidence_id);
CREATE INDEX IF NOT EXISTS idx_ram_dll_run ON RAM_Dlls (run_id);
CREATE INDEX IF NOT EXISTS idx_ram_dll_pid ON RAM_Dlls (pid);

CREATE TABLE IF NOT EXISTS RAM_CommandLines (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    evidence_id   INTEGER NOT NULL REFERENCES Evidence_Artifacts(evidence_id) ON DELETE CASCADE,
    run_id        INTEGER NOT NULL REFERENCES Analysis_Runs(run_id) ON DELETE CASCADE,
    pid           INTEGER,
    process_name  TEXT,
    command_line  TEXT,
    source_plugin TEXT NOT NULL                  -- 'windows.cmdline'
);
CREATE INDEX IF NOT EXISTS idx_ram_cmd_evidence ON RAM_CommandLines (evidence_id);
CREATE INDEX IF NOT EXISTS idx_ram_cmd_run ON RAM_CommandLines (run_id);
CREATE INDEX IF NOT EXISTS idx_ram_cmd_pid ON RAM_CommandLines (pid);
