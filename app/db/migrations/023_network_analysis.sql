-- =============================================================================
-- CortexDF -- Migration 023: Network Analysis (packet captures, PCAP / PCAPNG)
--
-- Part 1 -- a fourth evidence type.
--   Evidence_Artifacts.evidence_type carried CHECK IN ('RAM','Disk','Logs')
--   since migration 002. SQLite cannot alter a CHECK constraint, so the table
--   is rebuilt in the same style as 002 and 021 (the runner disables
--   foreign_keys and wraps this whole file in one transaction). Every column
--   and every row is carried across unchanged, and so are its three indexes.
--
--   One thing 002 did not carry and this rebuild must: the AUTOINCREMENT
--   high-water mark. Dropping the old table deletes its sqlite_sequence row,
--   and the new table's counter would restart at MAX(evidence_id) -- so an id
--   whose row was ever rolled back could be handed out again, and evidence ids
--   name the evidence/derived/<type>/<id>/ output folders. The old counter is
--   copied onto the new table before the old one is dropped (a verified
--   behaviour of SQLite, checked while writing this migration).
--
-- Part 2 -- the Network Analyzer's normalised tables. One row per:
--   Net_Capture_Info    capture FILE read (format, link types, frame counts,
--                       truncation / corruption facts) -- like RAM_System_Info
--   Net_Connections     connection (Zeek conn.log sense): 5-tuple, first/last
--                       seen, packets and bytes each way, TCP state
--   Net_Dns_Queries     DNS transaction: question, response code, answers
--   Net_Http_Requests   unencrypted HTTP/1.x request, paired with its response
--   Net_Tls_Handshakes  TLS ClientHello (+ ServerHello): SNI, ALPN, versions --
--                       read from the cleartext handshake, nothing decrypted
--   Net_Files           object transferred over HTTP: reconstructed to disk
--                       only when every byte is in the capture
--
-- `src_*` is the connection's ORIGINATOR (sender of the TCP SYN; for UDP /
-- ICMP the first sender) and `dst_*` its responder -- not "whoever sent this
-- packet". `flow_id` numbers connections within one evidence item's analysis
-- (like a Zeek uid); the DNS / HTTP / TLS / file rows carry the flow_id of the
-- connection they travelled on, so no row points at another table's primary
-- key (the .cortexdf importer re-numbers primary keys).
--
-- All timestamps are canonical UTC ("...Z") via app.core.timeutil formats.
-- =============================================================================

CREATE TABLE Evidence_Artifacts__v3 (
    evidence_id   INTEGER PRIMARY KEY AUTOINCREMENT,
    case_id       TEXT    NOT NULL
                          REFERENCES Cases_Metadata(case_id) ON DELETE CASCADE,
    file_name     TEXT    NOT NULL,
    evidence_type TEXT    NOT NULL
                          CHECK (evidence_type IN ('RAM', 'Disk', 'Logs', 'Network')),
    source_path   TEXT    NOT NULL,
    stored_path   TEXT    NOT NULL,
    size_bytes    INTEGER NOT NULL,
    sha256        TEXT    NOT NULL,
    imported_at   TEXT    NOT NULL,
    archived_at   TEXT
);

INSERT INTO Evidence_Artifacts__v3
    (evidence_id, case_id, file_name, evidence_type, source_path, stored_path,
     size_bytes, sha256, imported_at, archived_at)
SELECT
    evidence_id, case_id, file_name, evidence_type, source_path, stored_path,
    size_bytes, sha256, imported_at, archived_at
FROM Evidence_Artifacts;

-- carry the AUTOINCREMENT high-water mark (see header)
INSERT INTO sqlite_sequence (name, seq)
SELECT 'Evidence_Artifacts__v3', seq FROM sqlite_sequence
 WHERE name = 'Evidence_Artifacts'
   AND NOT EXISTS (SELECT 1 FROM sqlite_sequence WHERE name = 'Evidence_Artifacts__v3');

UPDATE sqlite_sequence
   SET seq = MAX(seq, COALESCE(
       (SELECT s2.seq FROM sqlite_sequence s2 WHERE s2.name = 'Evidence_Artifacts'), 0))
 WHERE name = 'Evidence_Artifacts__v3';

DROP TABLE Evidence_Artifacts;

ALTER TABLE Evidence_Artifacts__v3 RENAME TO Evidence_Artifacts;

CREATE INDEX IF NOT EXISTS idx_evidence_case     ON Evidence_Artifacts (case_id);
CREATE INDEX IF NOT EXISTS idx_evidence_type     ON Evidence_Artifacts (evidence_type);
CREATE INDEX IF NOT EXISTS idx_evidence_archived ON Evidence_Artifacts (archived_at);


CREATE TABLE IF NOT EXISTS Net_Capture_Info (
    id                        INTEGER PRIMARY KEY AUTOINCREMENT,
    evidence_id               INTEGER NOT NULL REFERENCES Evidence_Artifacts(evidence_id) ON DELETE CASCADE,
    run_id                    INTEGER NOT NULL REFERENCES Analysis_Runs(run_id) ON DELETE CASCADE,
    source_file               TEXT,             -- the capture file (or zip member) read
    file_format               TEXT,             -- pcap / pcapng
    gzip_compressed           INTEGER NOT NULL DEFAULT 0,
    byte_order                TEXT,
    sections                  INTEGER,
    interfaces                TEXT    NOT NULL DEFAULT '[]',   -- JSON
    linktypes                 TEXT    NOT NULL DEFAULT '{}',   -- JSON {linktype: frames}
    frame_count               INTEGER NOT NULL DEFAULT 0,
    captured_bytes            INTEGER NOT NULL DEFAULT 0,
    first_packet              TEXT,
    last_packet               TEXT,
    snaplen_truncated_frames  INTEGER NOT NULL DEFAULT 0,
    frames_without_timestamp  INTEGER NOT NULL DEFAULT 0,
    out_of_order_timestamps   INTEGER NOT NULL DEFAULT 0,
    truncated_tail            INTEGER NOT NULL DEFAULT 0,  -- file ended mid-record
    stopped_early             TEXT,                         -- corruption -> reason
    decode_stats              TEXT    NOT NULL DEFAULT '{}' -- JSON: what was not decoded, and why
);
CREATE INDEX IF NOT EXISTS idx_net_capinfo_evidence ON Net_Capture_Info (evidence_id);


CREATE TABLE IF NOT EXISTS Net_Connections (
    id                 INTEGER PRIMARY KEY AUTOINCREMENT,
    evidence_id        INTEGER NOT NULL REFERENCES Evidence_Artifacts(evidence_id) ON DELETE CASCADE,
    run_id             INTEGER NOT NULL REFERENCES Analysis_Runs(run_id) ON DELETE CASCADE,
    flow_id            INTEGER NOT NULL,
    protocol           TEXT    NOT NULL,        -- TCP / UDP / ICMP / ICMPv6 / <number>
    ip_version         INTEGER,
    src_ip             TEXT    NOT NULL,        -- originator
    src_port           INTEGER,
    dst_ip             TEXT    NOT NULL,        -- responder
    dst_port           INTEGER,
    first_seen         TEXT,
    last_seen          TEXT,
    duration_s         REAL,
    src_packets        INTEGER NOT NULL DEFAULT 0,
    dst_packets        INTEGER NOT NULL DEFAULT 0,
    src_bytes          INTEGER NOT NULL DEFAULT 0,    -- IP datagram bytes per the IP headers
    dst_bytes          INTEGER NOT NULL DEFAULT 0,
    state              TEXT,                    -- TCP only: S0 / REJ / S1 / SF / RSTO / RSTR / OTH (Zeek meanings)
    direction_inferred INTEGER NOT NULL DEFAULT 0,  -- 1 = TCP with no handshake seen
    first_frame        INTEGER,
    source_file        TEXT
);
CREATE INDEX IF NOT EXISTS idx_net_conn_evidence ON Net_Connections (evidence_id);
CREATE INDEX IF NOT EXISTS idx_net_conn_time     ON Net_Connections (evidence_id, first_seen);
CREATE INDEX IF NOT EXISTS idx_net_conn_flow     ON Net_Connections (evidence_id, flow_id);
CREATE INDEX IF NOT EXISTS idx_net_conn_dst      ON Net_Connections (dst_ip);


CREATE TABLE IF NOT EXISTS Net_Dns_Queries (
    id                 INTEGER PRIMARY KEY AUTOINCREMENT,
    evidence_id        INTEGER NOT NULL REFERENCES Evidence_Artifacts(evidence_id) ON DELETE CASCADE,
    run_id             INTEGER NOT NULL REFERENCES Analysis_Runs(run_id) ON DELETE CASCADE,
    flow_id            INTEGER,
    timestamp          TEXT,                    -- query time, else response time
    query_timestamp    TEXT,
    response_timestamp TEXT,
    transport          TEXT,                    -- udp / tcp
    client_ip          TEXT,
    client_port        INTEGER,
    server_ip          TEXT,
    server_port        INTEGER,
    transaction_id     INTEGER,
    query_name         TEXT    NOT NULL,        -- as seen on the wire
    query_type         TEXT,                    -- A / AAAA / MX / PTR / ... (or the number)
    rcode              TEXT,                    -- NOERROR / NXDOMAIN / ... ; NULL = no response captured
    answers            TEXT    NOT NULL DEFAULT '[]',   -- JSON [{name,type,value,ttl}]
    resolved_ips       TEXT    NOT NULL DEFAULT '[]',   -- JSON: the A / AAAA values only
    answer_count       INTEGER NOT NULL DEFAULT 0,
    retransmissions    INTEGER NOT NULL DEFAULT 0,
    source_file        TEXT
);
CREATE INDEX IF NOT EXISTS idx_net_dns_evidence ON Net_Dns_Queries (evidence_id);
CREATE INDEX IF NOT EXISTS idx_net_dns_time     ON Net_Dns_Queries (evidence_id, timestamp);
CREATE INDEX IF NOT EXISTS idx_net_dns_name     ON Net_Dns_Queries (query_name);


CREATE TABLE IF NOT EXISTS Net_Http_Requests (
    id                     INTEGER PRIMARY KEY AUTOINCREMENT,
    evidence_id            INTEGER NOT NULL REFERENCES Evidence_Artifacts(evidence_id) ON DELETE CASCADE,
    run_id                 INTEGER NOT NULL REFERENCES Analysis_Runs(run_id) ON DELETE CASCADE,
    flow_id                INTEGER NOT NULL,
    transaction_index      INTEGER NOT NULL,    -- 0-based position within its connection
    timestamp              TEXT,                -- request's first byte
    client_ip              TEXT,
    client_port            INTEGER,
    server_ip              TEXT,
    server_port            INTEGER,
    method                 TEXT    NOT NULL,
    host                   TEXT,                -- Host header as sent
    uri                    TEXT    NOT NULL,    -- request-target as sent
    http_version           TEXT,
    user_agent             TEXT,
    referer                TEXT,
    request_content_type   TEXT,
    request_body_bytes     INTEGER NOT NULL DEFAULT 0,
    status_code            INTEGER,             -- NULL = no response in the capture
    reason                 TEXT,
    response_timestamp     TEXT,
    response_content_type  TEXT,
    response_body_bytes    INTEGER,
    response_complete      INTEGER,             -- 1 / 0; NULL = no response
    source_file            TEXT
);
CREATE INDEX IF NOT EXISTS idx_net_http_evidence ON Net_Http_Requests (evidence_id);
CREATE INDEX IF NOT EXISTS idx_net_http_time     ON Net_Http_Requests (evidence_id, timestamp);
CREATE INDEX IF NOT EXISTS idx_net_http_flow     ON Net_Http_Requests (evidence_id, flow_id);


CREATE TABLE IF NOT EXISTS Net_Tls_Handshakes (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    evidence_id         INTEGER NOT NULL REFERENCES Evidence_Artifacts(evidence_id) ON DELETE CASCADE,
    run_id              INTEGER NOT NULL REFERENCES Analysis_Runs(run_id) ON DELETE CASCADE,
    flow_id             INTEGER NOT NULL,
    timestamp           TEXT,                   -- ClientHello's first byte
    client_ip           TEXT,
    client_port         INTEGER,
    server_ip           TEXT,
    server_port         INTEGER,
    server_name         TEXT,                   -- SNI; NULL = the client sent none
    alpn                TEXT    NOT NULL DEFAULT '[]',  -- JSON, offered protocols
    client_version      TEXT,                   -- ClientHello legacy_version
    offered_versions    TEXT    NOT NULL DEFAULT '[]',  -- JSON, supported_versions
    cipher_suite_count  INTEGER,
    server_hello_seen   INTEGER NOT NULL DEFAULT 0,
    server_version      TEXT,                   -- negotiated (ServerHello)
    cipher_suite        TEXT,                   -- negotiated, hex
    source_file         TEXT
);
CREATE INDEX IF NOT EXISTS idx_net_tls_evidence ON Net_Tls_Handshakes (evidence_id);
CREATE INDEX IF NOT EXISTS idx_net_tls_time     ON Net_Tls_Handshakes (evidence_id, timestamp);


CREATE TABLE IF NOT EXISTS Net_Files (
    id                 INTEGER PRIMARY KEY AUTOINCREMENT,
    evidence_id        INTEGER NOT NULL REFERENCES Evidence_Artifacts(evidence_id) ON DELETE CASCADE,
    run_id             INTEGER NOT NULL REFERENCES Analysis_Runs(run_id) ON DELETE CASCADE,
    flow_id            INTEGER NOT NULL,
    transaction_index  INTEGER NOT NULL,        -- matches Net_Http_Requests
    direction          TEXT    NOT NULL CHECK (direction IN ('response', 'request')),
    timestamp          TEXT,
    client_ip          TEXT,
    server_ip          TEXT,
    server_port        INTEGER,
    host               TEXT,
    uri                TEXT,
    file_name          TEXT,                    -- display name (Content-Disposition / URI), sanitised
    content_type       TEXT,
    content_encoding   TEXT,
    declared_length    INTEGER,                 -- Content-Length, if sent
    transferred_bytes  INTEGER NOT NULL DEFAULT 0,  -- entity bytes captured (de-chunked, still encoded)
    size_bytes         INTEGER,                 -- the saved file's size
    sha256             TEXT,                    -- of the saved file (decoded if content-encoded)
    transfer_sha256    TEXT,                    -- of the entity as transferred, when that differs
    status             TEXT    NOT NULL CHECK (status IN ('RECONSTRUCTED', 'INCOMPLETE', 'NOT_SAVED')),
    status_reason      TEXT,
    stored_path        TEXT,                    -- evidence/derived/network/<evidence_id>/files/...
    source_file        TEXT
);
CREATE INDEX IF NOT EXISTS idx_net_files_evidence ON Net_Files (evidence_id);
CREATE INDEX IF NOT EXISTS idx_net_files_sha256   ON Net_Files (sha256);
