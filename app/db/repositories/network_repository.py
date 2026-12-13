"""Data access for the Network Analyzer's tables (migration 023).

Writes are bulk (``executemany``) and made by the analyzer in short batches so
a long capture never holds one transaction -- and so the UI's database lock --
open for the whole read. Reads that can be large (connections, DNS, HTTP, TLS,
files) are paginated with SQL ``LIMIT`` / ``OFFSET``; the correlation build
streams the rows it projects in ``id`` order, one chunk at a time.
"""

from __future__ import annotations

import json
from typing import Iterator, List, Mapping, Optional, Sequence

from app.core.models import (
    NetCaptureInfo,
    NetConnection,
    NetDnsQuery,
    NetFile,
    NetHttpRequest,
    NetTlsHandshake,
)
from app.db.repositories.base import Expr, Nocase, Repository, Sort, order_by

__all__ = ["NetworkRepository", "NETWORK_TABLES", "BASIS_OBSERVED", "BASIS_PORT",
           "BASIS_NONE", "UNCLASSIFIED"]

# every table the analyzer owns, child-safe delete order
NETWORK_TABLES = ("Net_Files", "Net_Http_Requests", "Net_Tls_Handshakes",
                  "Net_Dns_Queries", "Net_Connections", "Net_Capture_Info")

_CONN_COLS = ("evidence_id", "run_id", "flow_id", "protocol", "ip_version",
              "src_ip", "src_port", "dst_ip", "dst_port", "first_seen", "last_seen",
              "duration_s", "src_packets", "dst_packets", "src_bytes", "dst_bytes",
              "state", "direction_inferred", "first_frame", "source_file",
              "app_protocol", "app_protocol_basis")

# app_protocol_basis values (migration 024)
BASIS_OBSERVED = "OBSERVED"
BASIS_PORT = "PORT"
BASIS_NONE = "NONE"
# the protocol filter / summary value for "no label applies"
UNCLASSIFIED = "(unidentified)"
# ALPN identifiers that mean HTTP runs inside the TLS session
_HTTP_ALPN = ("h2", "http/1.1", "http/1.0", "h3", "spdy/3.1", "spdy/3", "spdy/2")
_DNS_COLS = ("evidence_id", "run_id", "flow_id", "timestamp", "query_timestamp",
             "response_timestamp", "transport", "client_ip", "client_port",
             "server_ip", "server_port", "transaction_id", "query_name", "query_type",
             "rcode", "answers", "resolved_ips", "answer_count", "retransmissions",
             "source_file")
_HTTP_COLS = ("evidence_id", "run_id", "flow_id", "transaction_index", "timestamp",
              "client_ip", "client_port", "server_ip", "server_port", "method", "host",
              "uri", "http_version", "user_agent", "referer", "request_content_type",
              "request_body_bytes", "status_code", "reason", "response_timestamp",
              "response_content_type", "response_body_bytes", "response_complete",
              "source_file")
_TLS_COLS = ("evidence_id", "run_id", "flow_id", "timestamp", "client_ip",
             "client_port", "server_ip", "server_port", "server_name", "alpn",
             "client_version", "offered_versions", "cipher_suite_count",
             "server_hello_seen", "server_version", "cipher_suite", "source_file")
_FILE_COLS = ("evidence_id", "run_id", "flow_id", "transaction_index", "direction",
              "timestamp", "client_ip", "server_ip", "server_port", "host", "uri",
              "file_name", "content_type", "content_encoding", "declared_length",
              "transferred_bytes", "size_bytes", "sha256", "transfer_sha256", "status",
              "status_reason", "stored_path", "source_file")

# Sort allowlists: the only orders a paged view may request (see base.order_by).
CONNECTION_SORTS = {
    "first_seen": ("first_seen",), "protocol": ("protocol",),
    "app_protocol": ("app_protocol",),
    "src_ip": ("src_ip",), "src_port": ("src_port",),
    "dst_ip": ("dst_ip",), "dst_port": ("dst_port",), "state": ("state",),
    "packets": (Expr("src_packets + dst_packets"),),
    "bytes": (Expr("src_bytes + dst_bytes"),),
    "duration": ("duration_s",), "flow": ("flow_id",),
}
DNS_SORTS = {
    "timestamp": ("timestamp",), "client_ip": ("client_ip",), "server_ip": ("server_ip",),
    "query_name": (Nocase("query_name"),), "query_type": ("query_type",),
    "rcode": ("rcode",), "resolved_ips": ("resolved_ips",), "answers": ("answer_count",),
}
HTTP_SORTS = {
    "timestamp": ("timestamp",), "client_ip": ("client_ip",),
    "server": ("server_ip", "server_port"), "method": ("method",),
    "host": (Nocase("host"),), "uri": (Nocase("uri"),), "status": ("status_code",),
    "response_bytes": ("response_body_bytes",), "complete": ("response_complete",),
    "user_agent": (Nocase("user_agent"),),
}
TLS_SORTS = {
    "timestamp": ("timestamp",), "client_ip": ("client_ip",), "server_ip": ("server_ip",),
    "server_port": ("server_port",), "server_name": (Nocase("server_name"),),
    "alpn": ("alpn",), "offered_versions": ("offered_versions",),
    "negotiated": ("server_version",), "cipher_suite": ("cipher_suite",),
}
FILE_SORTS = {
    "timestamp": ("timestamp",), "status": ("status",), "direction": ("direction",),
    "file_name": (Nocase("file_name"),), "host": (Nocase("host"),), "uri": (Nocase("uri"),),
    "size": (Expr("IFNULL(size_bytes, transferred_bytes)"),), "sha256": ("sha256",),
    "reason": (Nocase("status_reason"),),
}

_JSON_COLS = {"answers", "resolved_ips", "alpn", "offered_versions"}
_BOOL_COLS = {"direction_inferred", "server_hello_seen", "response_complete"}


def _insert_sql(table: str, cols: Sequence[str]) -> str:
    return (f"INSERT INTO {table} ({', '.join(cols)}) "
            f"VALUES ({', '.join('?' for _ in cols)})")


def _values(obj, cols: Sequence[str]) -> tuple:
    out = []
    for c in cols:
        v = getattr(obj, c)
        if c in _JSON_COLS:
            v = json.dumps(v or [], default=str)
        elif c in _BOOL_COLS and v is not None:
            v = int(bool(v))
        out.append(v)
    return tuple(out)


def _like(text: str) -> str:
    return f"%{text.lower()}%"


class NetworkRepository(Repository):
    # -- write -----------------------------------------------------------
    def add_capture_info(self, info: NetCaptureInfo) -> int:
        rowid, _ = self._execute(
            """
            INSERT INTO Net_Capture_Info
                (evidence_id, run_id, source_file, file_format, gzip_compressed,
                 byte_order, sections, interfaces, linktypes, frame_count,
                 captured_bytes, first_packet, last_packet, snaplen_truncated_frames,
                 frames_without_timestamp, out_of_order_timestamps, truncated_tail,
                 stopped_early, decode_stats)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (info.evidence_id, info.run_id, info.source_file, info.file_format,
             int(bool(info.gzip_compressed)), info.byte_order, info.sections,
             json.dumps(info.interfaces, default=str),
             json.dumps({str(k): v for k, v in (info.linktypes or {}).items()}),
             info.frame_count, info.captured_bytes, info.first_packet, info.last_packet,
             info.snaplen_truncated_frames, info.frames_without_timestamp,
             info.out_of_order_timestamps, int(bool(info.truncated_tail)),
             info.stopped_early, json.dumps(info.decode_stats, default=str)),
        )
        info.id = rowid
        return rowid

    def add_connections(self, rows: Sequence[NetConnection]) -> int:
        return self._bulk("Net_Connections", _CONN_COLS, rows)

    def add_dns(self, rows: Sequence[NetDnsQuery]) -> int:
        return self._bulk("Net_Dns_Queries", _DNS_COLS, rows)

    def add_http(self, rows: Sequence[NetHttpRequest]) -> int:
        return self._bulk("Net_Http_Requests", _HTTP_COLS, rows)

    def add_tls(self, rows: Sequence[NetTlsHandshake]) -> int:
        return self._bulk("Net_Tls_Handshakes", _TLS_COLS, rows)

    def add_files(self, rows: Sequence[NetFile]) -> int:
        return self._bulk("Net_Files", _FILE_COLS, rows)

    def _bulk(self, table: str, cols, rows) -> int:
        if not rows:
            return 0
        self.db.execute_many(_insert_sql(table, cols), [_values(r, cols) for r in rows])
        return len(rows)

    def delete_for_evidence(self, evidence_id: int) -> None:
        for table in NETWORK_TABLES:
            self._execute(f"DELETE FROM {self._safe_table(table)} WHERE evidence_id = ?",
                          (evidence_id,))

    # -- existence / counts ----------------------------------------------
    def has_any(self, evidence_id: int) -> bool:
        return any(
            self._one(f"SELECT 1 FROM {t} WHERE evidence_id = ? LIMIT 1", (evidence_id,))
            is not None
            for t in ("Net_Connections", "Net_Dns_Queries", "Net_Http_Requests",
                      "Net_Tls_Handshakes", "Net_Capture_Info")
        )

    def counts(self, evidence_id: int) -> dict:
        out = {}
        for key, table in (("connections", "Net_Connections"), ("dns", "Net_Dns_Queries"),
                           ("http", "Net_Http_Requests"), ("tls", "Net_Tls_Handshakes"),
                           ("files", "Net_Files")):
            row = self._one(f"SELECT COUNT(*) FROM {table} WHERE evidence_id = ?", (evidence_id,))
            out[key] = int(row[0]) if row else 0
        row = self._one(
            "SELECT COUNT(*) FROM Net_Files WHERE evidence_id = ? AND status = 'RECONSTRUCTED'",
            (evidence_id,))
        out["files_reconstructed"] = int(row[0]) if row else 0
        return out

    def capture_info_for_evidence(self, evidence_id: int) -> List[NetCaptureInfo]:
        return [NetCaptureInfo.from_row(r) for r in self._all(
            "SELECT * FROM Net_Capture_Info WHERE evidence_id = ? ORDER BY id", (evidence_id,))]

    # -- connections -------------------------------------------------------
    _FLAGGED_CONN = (
        "id IN (SELECT fs.source_row_id FROM finding_sources fs "
        "JOIN Findings f ON f.finding_id = fs.finding_id "
        "WHERE fs.source_table = 'Net_Connections' "
        "AND f.superseded_by_id IS NULL AND f.evidence_id = ?)"
    )

    def _conn_filter(self, evidence_id, text, protocol, state, flagged, app_protocol=None,
                     app_basis=None):
        clauses, params = ["evidence_id = ?"], [evidence_id]
        if protocol:
            clauses.append("protocol = ?")
            params.append(protocol)
        if app_protocol == UNCLASSIFIED:
            clauses.append("app_protocol IS NULL")
        elif app_protocol:
            clauses.append("app_protocol = ?")
            params.append(app_protocol)
        if app_basis:
            clauses.append("app_protocol_basis = ?")
            params.append(app_basis)
        if state:
            clauses.append("state = ?")
            params.append(state)
        if text:
            clauses.append("(src_ip LIKE ? OR dst_ip LIKE ? OR CAST(dst_port AS TEXT) = ? "
                           "OR CAST(src_port AS TEXT) = ?)")
            params += [_like(text), _like(text), text.strip(), text.strip()]
        if flagged:
            clauses.append(self._FLAGGED_CONN)
            params.append(evidence_id)
        return " AND ".join(clauses), params

    def count_connections(self, evidence_id: int, *, text=None, protocol=None,
                          state=None, flagged=None, app_protocol=None,
                          app_basis=None) -> int:
        where, params = self._conn_filter(evidence_id, text, protocol, state, flagged,
                                          app_protocol, app_basis)
        row = self._one(f"SELECT COUNT(*) FROM Net_Connections WHERE {where}", tuple(params))
        return int(row[0]) if row else 0

    def connections_page(self, evidence_id: int, *, text=None, protocol=None, state=None,
                         flagged=None, app_protocol=None, app_basis=None,
                         offset: int = 0, limit: int = 200,
                         sort: Optional[Sort] = None) -> List[NetConnection]:
        where, params = self._conn_filter(evidence_id, text, protocol, state, flagged,
                                          app_protocol, app_basis)
        order = order_by(CONNECTION_SORTS, sort, default="first_seen ASC, id ASC")
        return [NetConnection.from_row(r) for r in self._page_rows(
            "Net_Connections", where, params, order, offset, limit)]

    # -- application protocol (migration 024) -------------------------------
    def needs_app_protocol(self, evidence_id: int) -> bool:
        """True if any connection of this evidence was never classified
        (analysed by 1.0.7 or earlier, or imported from such a bundle)."""
        return self._one(
            "SELECT 1 FROM Net_Connections WHERE evidence_id = ? "
            "AND app_protocol_basis IS NULL LIMIT 1", (evidence_id,)) is not None

    def classify_app_protocols(self, evidence_id: int,
                               well_known_ports: Mapping[int, str]) -> dict:
        """Label every connection of ``evidence_id`` with the protocol that ran
        over it, from the rows already stored. Idempotent.

        OBSERVED beats PORT: a flow on which a TLS ClientHello was parsed is
        TLS -- HTTPS when the server port is 443 or its ALPN offers HTTP --
        then a parsed HTTP request makes it HTTP, then a parsed DNS message
        DNS. Only a flow none of those were seen on falls back to its
        well-known port (the responder's first), marked PORT. The rest are
        NONE. Returns ``{basis: connection count}``.
        """
        eid = int(evidence_id)
        alpn_http = " OR ".join("t.alpn LIKE ?" for _ in _HTTP_ALPN)
        alpn_params = [f'%"{a}"%' for a in _HTTP_ALPN]
        self._execute(
            "UPDATE Net_Connections SET app_protocol = NULL, app_protocol_basis = NULL "
            "WHERE evidence_id = ?", (eid,))
        self._execute(
            "UPDATE Net_Connections SET app_protocol_basis = 'OBSERVED', app_protocol = "
            "CASE WHEN dst_port = 443 OR EXISTS (SELECT 1 FROM Net_Tls_Handshakes t "
            "  WHERE t.evidence_id = Net_Connections.evidence_id "
            f"  AND t.flow_id = Net_Connections.flow_id AND ({alpn_http})) "
            "THEN 'HTTPS' ELSE 'TLS' END "
            "WHERE evidence_id = ? AND flow_id IN "
            "(SELECT flow_id FROM Net_Tls_Handshakes WHERE evidence_id = ?)",
            (*alpn_params, eid, eid))
        for label, table in (("HTTP", "Net_Http_Requests"), ("DNS", "Net_Dns_Queries")):
            self._execute(
                f"UPDATE Net_Connections SET app_protocol = ?, app_protocol_basis = 'OBSERVED' "
                f"WHERE evidence_id = ? AND app_protocol_basis IS NULL AND flow_id IN "
                f"(SELECT flow_id FROM {self._safe_table(table)} "
                f"WHERE evidence_id = ? AND flow_id IS NOT NULL)",
                (label, eid, eid))
        ports = sorted((int(p), str(v)) for p, v in well_known_ports.items())
        if ports:
            values = ", ".join("(?, ?)" for _ in ports)
            flat = [x for pv in ports for x in pv]
            for col in ("dst_port", "src_port"):         # responder first
                self._execute(
                    f"WITH wk(port, label) AS (VALUES {values}) "
                    "UPDATE Net_Connections SET app_protocol_basis = 'PORT', app_protocol = "
                    f"(SELECT label FROM wk WHERE wk.port = Net_Connections.{col}) "
                    "WHERE evidence_id = ? AND app_protocol_basis IS NULL "
                    f"AND {col} IN (SELECT port FROM wk)",
                    (*flat, eid))
        self._execute(
            "UPDATE Net_Connections SET app_protocol_basis = 'NONE' "
            "WHERE evidence_id = ? AND app_protocol_basis IS NULL", (eid,))
        return {r["b"]: int(r["n"]) for r in self._all(
            "SELECT app_protocol_basis AS b, COUNT(*) AS n FROM Net_Connections "
            "WHERE evidence_id = ? GROUP BY app_protocol_basis", (eid,))}

    def app_protocol_summary(self, evidence_id: int) -> List[dict]:
        """One row per application protocol: connections, packets, bytes,
        first / last seen, and how many were OBSERVED vs PORT-inferred. The
        unlabelled connections are one row, :data:`UNCLASSIFIED`."""
        return [dict(r) for r in self._all(
            "SELECT IFNULL(app_protocol, ?) AS app_protocol, COUNT(*) AS connections, "
            "SUM(src_packets + dst_packets) AS packets, "
            "SUM(src_bytes + dst_bytes) AS bytes, "
            "MIN(first_seen) AS first_seen, MAX(last_seen) AS last_seen, "
            "SUM(app_protocol_basis = 'OBSERVED') AS observed, "
            "SUM(app_protocol_basis = 'PORT') AS port_inferred "
            "FROM Net_Connections WHERE evidence_id = ? "
            "GROUP BY IFNULL(app_protocol, ?) "
            "ORDER BY app_protocol IS NULL, connections DESC, app_protocol ASC",
            (UNCLASSIFIED, int(evidence_id), UNCLASSIFIED))]

    # Pattern detection reads only the groups that can possibly qualify, so its
    # memory tracks the candidates, not the capture. Keys use the originator /
    # responder vocabulary of app/core/net_patterns.py.
    _PATTERN_COLS = ("id, src_ip AS orig_ip, dst_ip AS resp_ip, dst_port AS resp_port, "
                     "protocol, first_seen, state, dst_packets AS resp_packets")
    _FAILED_ATTEMPT = ("((protocol = 'TCP' AND state IN ('S0', 'REJ')) "
                       "OR (protocol = 'UDP' AND dst_packets = 0))")

    def beacon_candidate_rows(self, evidence_id: int, *, min_connections: int) -> Iterator[dict]:
        groups = self._all(
            "SELECT src_ip, dst_ip, dst_port, protocol FROM Net_Connections "
            "WHERE evidence_id = ? AND first_seen IS NOT NULL "
            "GROUP BY src_ip, dst_ip, dst_port, protocol HAVING COUNT(*) >= ?",
            (evidence_id, int(min_connections)))
        for g in groups:
            for r in self._all(
                    f"SELECT {self._PATTERN_COLS} FROM Net_Connections "
                    "WHERE evidence_id = ? AND src_ip = ? AND dst_ip = ? AND dst_port IS ? "
                    "AND protocol = ? AND first_seen IS NOT NULL ORDER BY first_seen, id",
                    (evidence_id, g["src_ip"], g["dst_ip"], g["dst_port"], g["protocol"])):
                yield dict(r)

    def scan_candidate_rows(self, evidence_id: int, *, min_ports: int) -> Iterator[dict]:
        groups = self._all(
            "SELECT src_ip, dst_ip FROM Net_Connections "
            f"WHERE evidence_id = ? AND first_seen IS NOT NULL AND {self._FAILED_ATTEMPT} "
            "GROUP BY src_ip, dst_ip HAVING COUNT(DISTINCT dst_port) >= ?",
            (evidence_id, int(min_ports)))
        for g in groups:
            for r in self._all(
                    f"SELECT {self._PATTERN_COLS} FROM Net_Connections "
                    "WHERE evidence_id = ? AND src_ip = ? AND dst_ip = ? "
                    f"AND first_seen IS NOT NULL AND {self._FAILED_ATTEMPT} "
                    "ORDER BY first_seen, id",
                    (evidence_id, g["src_ip"], g["dst_ip"])):
                yield dict(r)

    def ip_aggregates(self, evidence_id: int, *, link_cap: int) -> List[dict]:
        """One row per distinct IP seen as a connection endpoint: how many
        endpoint slots it filled, first / last connection start, and the ids of
        its earliest ``link_cap`` connections (for ``ioc_sources``)."""
        rows = self._all(
            """
            WITH ends AS (
                SELECT id, src_ip AS ip, first_seen FROM Net_Connections WHERE evidence_id = ?
                UNION ALL
                SELECT id, dst_ip AS ip, first_seen FROM Net_Connections WHERE evidence_id = ?
            ),
            ranked AS (
                SELECT ip, id, first_seen,
                       ROW_NUMBER() OVER (PARTITION BY ip ORDER BY first_seen, id) AS rn,
                       COUNT(*) OVER (PARTITION BY ip) AS n,
                       MIN(first_seen) OVER (PARTITION BY ip) AS lo,
                       MAX(first_seen) OVER (PARTITION BY ip) AS hi
                  FROM ends
            )
            SELECT ip, id, rn, n, lo, hi FROM ranked WHERE rn <= ? ORDER BY ip, rn
            """, (evidence_id, evidence_id, int(link_cap)))
        out: dict = {}
        for r in rows:
            agg = out.get(r["ip"])
            if agg is None:
                agg = out[r["ip"]] = {"ip": r["ip"], "count": int(r["n"]),
                                      "first": r["lo"], "last": r["hi"], "ids": []}
            agg["ids"].append(int(r["id"]))
        return list(out.values())

    # -- DNS / HTTP / TLS / files: paged views ---------------------------
    def _page(self, table, model, evidence_id, clauses, params, order, offset, limit,
              sort=None, allowed=None):
        where = " AND ".join(["evidence_id = ?"] + clauses)
        if sort is not None:
            order = order_by(allowed, sort, default=order)
        return [model.from_row(r) for r in self._page_rows(
            table, where, (evidence_id, *params), order, offset, limit)]

    def _count(self, table, evidence_id, clauses, params) -> int:
        where = " AND ".join(["evidence_id = ?"] + clauses)
        row = self._one(f"SELECT COUNT(*) FROM {table} WHERE {where}", (evidence_id, *params))
        return int(row[0]) if row else 0

    @staticmethod
    def _dns_filter(text, rcode, qtype):
        c, p = [], []
        if text:
            c.append("(LOWER(query_name) LIKE ? OR client_ip LIKE ? OR server_ip LIKE ? "
                     "OR resolved_ips LIKE ?)")
            p += [_like(text)] * 4
        if rcode:
            if rcode == "(no response)":
                c.append("rcode IS NULL")
            else:
                c.append("rcode = ?")
                p.append(rcode)
        if qtype:
            c.append("query_type = ?")
            p.append(qtype)
        return c, p

    def count_dns(self, evidence_id, *, text=None, rcode=None, qtype=None) -> int:
        c, p = self._dns_filter(text, rcode, qtype)
        return self._count("Net_Dns_Queries", evidence_id, c, p)

    def dns_page(self, evidence_id, *, text=None, rcode=None, qtype=None,
                 offset=0, limit=200, sort: Optional[Sort] = None) -> List[NetDnsQuery]:
        c, p = self._dns_filter(text, rcode, qtype)
        return self._page("Net_Dns_Queries", NetDnsQuery, evidence_id, c, p,
                          "timestamp ASC, id ASC", offset, limit,
                          sort, DNS_SORTS)

    @staticmethod
    def _http_filter(text, method):
        c, p = [], []
        if text:
            c.append("(LOWER(host) LIKE ? OR LOWER(uri) LIKE ? OR LOWER(user_agent) LIKE ? "
                     "OR server_ip LIKE ? OR client_ip LIKE ? OR CAST(status_code AS TEXT) = ?)")
            p += [_like(text)] * 5 + [text.strip()]
        if method:
            c.append("method = ?")
            p.append(method)
        return c, p

    def count_http(self, evidence_id, *, text=None, method=None) -> int:
        c, p = self._http_filter(text, method)
        return self._count("Net_Http_Requests", evidence_id, c, p)

    def http_page(self, evidence_id, *, text=None, method=None, offset=0,
                  limit=200, sort: Optional[Sort] = None) -> List[NetHttpRequest]:
        c, p = self._http_filter(text, method)
        return self._page("Net_Http_Requests", NetHttpRequest, evidence_id, c, p,
                          "timestamp ASC, id ASC", offset, limit,
                          sort, HTTP_SORTS)

    @staticmethod
    def _tls_filter(text, sni_only):
        c, p = [], []
        if text:
            c.append("(LOWER(server_name) LIKE ? OR server_ip LIKE ? OR client_ip LIKE ?)")
            p += [_like(text)] * 3
        if sni_only == "with":
            c.append("server_name IS NOT NULL AND server_name != ''")
        elif sni_only == "without":
            c.append("(server_name IS NULL OR server_name = '')")
        return c, p

    def count_tls(self, evidence_id, *, text=None, sni=None) -> int:
        c, p = self._tls_filter(text, sni)
        return self._count("Net_Tls_Handshakes", evidence_id, c, p)

    def tls_page(self, evidence_id, *, text=None, sni=None, offset=0,
                 limit=200, sort: Optional[Sort] = None) -> List[NetTlsHandshake]:
        c, p = self._tls_filter(text, sni)
        return self._page("Net_Tls_Handshakes", NetTlsHandshake, evidence_id, c, p,
                          "timestamp ASC, id ASC", offset, limit,
                          sort, TLS_SORTS)

    @staticmethod
    def _files_filter(text, status):
        c, p = [], []
        if text:
            c.append("(LOWER(file_name) LIKE ? OR LOWER(uri) LIKE ? OR LOWER(host) LIKE ? "
                     "OR LOWER(sha256) LIKE ? OR LOWER(content_type) LIKE ?)")
            p += [_like(text)] * 5
        if status:
            c.append("status = ?")
            p.append(status)
        return c, p

    def count_files(self, evidence_id, *, text=None, status=None) -> int:
        c, p = self._files_filter(text, status)
        return self._count("Net_Files", evidence_id, c, p)

    def files_page(self, evidence_id, *, text=None, status=None, offset=0,
                   limit=200, sort: Optional[Sort] = None) -> List[NetFile]:
        c, p = self._files_filter(text, status)
        return self._page("Net_Files", NetFile, evidence_id, c, p,
                          "timestamp ASC, id ASC", offset, limit,
                          sort, FILE_SORTS)

    def get_file(self, file_id: int):
        row = self._one("SELECT * FROM Net_Files WHERE id = ?", (int(file_id),))
        return NetFile.from_row(row) if row else None

    def files_for_evidence(self, evidence_id: int) -> List[NetFile]:
        return self.files_page(evidence_id, limit=1_000_000)

    def raw_rows(self, table: str, evidence_id: int, *, chunk: int = 5000) -> Iterator[list]:
        """Plain row dicts of one network table, in id order, chunked (the
        module outputs). JSON columns are decoded so the output is one JSON
        document per row rather than JSON text inside JSON."""
        table = self._safe_table(table)
        last = 0
        while True:
            rows = self._all(
                f"SELECT * FROM {table} WHERE evidence_id = ? AND id > ? ORDER BY id LIMIT ?",
                (evidence_id, last, chunk))
            if not rows:
                return
            out = []
            for r in rows:
                d = dict(r)
                for c in _JSON_COLS & d.keys():
                    try:
                        d[c] = json.loads(d[c]) if d[c] else []
                    except (TypeError, ValueError):
                        pass
                out.append(d)
            yield out
            last = rows[-1]["id"]

    # -- streaming reads (correlation build) -----------------------------
    def _stream(self, table, model, evidence_id: int, chunk: int) -> Iterator[list]:
        last = 0
        while True:
            rows = self._all(
                f"SELECT * FROM {table} WHERE evidence_id = ? AND id > ? ORDER BY id LIMIT ?",
                (evidence_id, last, chunk))
            if not rows:
                return
            yield [model.from_row(r) for r in rows]
            last = rows[-1]["id"]

    def stream_dns(self, evidence_id: int, *, chunk: int = 5000):
        return self._stream("Net_Dns_Queries", NetDnsQuery, evidence_id, chunk)

    def stream_http(self, evidence_id: int, *, chunk: int = 5000):
        return self._stream("Net_Http_Requests", NetHttpRequest, evidence_id, chunk)

    def stream_tls(self, evidence_id: int, *, chunk: int = 5000):
        return self._stream("Net_Tls_Handshakes", NetTlsHandshake, evidence_id, chunk)

    # -- summaries (report / overview) -----------------------------------
    def top_values(self, evidence_ids: Sequence[int], table: str, column: str,
                   *, limit: int = 15) -> List[dict]:
        if not evidence_ids:
            return []
        table, column = self._safe_table(table), self._safe_ident(column)
        ph = ",".join("?" for _ in evidence_ids)
        return [dict(r) for r in self._all(
            f"SELECT {column} AS value, COUNT(*) AS n FROM {table} "
            f"WHERE evidence_id IN ({ph}) AND {column} IS NOT NULL AND {column} != '' "
            f"GROUP BY {column} ORDER BY n DESC, value ASC LIMIT ?",
            (*[int(e) for e in evidence_ids], int(limit)))]
