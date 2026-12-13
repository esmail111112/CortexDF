"""TLS handshakes -- the Network Analyzer's ``tls`` module.

Reads only the two cleartext handshake messages every TLS connection begins
with -- the client's ClientHello and the server's ServerHello -- and records
the Server Name Indication (the hostname the client asked for), the offered
ALPN protocols and versions, and the version / cipher suite the server chose.
**Nothing is decrypted** and no key material is used: this is the same domain
visibility a network sensor has over encrypted traffic.

The parser is in-tree (a few dozen lines of RFC 8446 section 4.1 structure)
rather than ``dpkt.ssl`` because a modern ClientHello does not fit in one TCP
segment -- a post-quantum key share makes it ~1.7 KB, over one Ethernet MTU --
and a handshake message may also span several TLS records. It is fed the
reassembled client byte stream (:class:`~app.core.net_stream.StreamBuffer`).
It was cross-checked against dpkt.ssl and scapy's TLS layer on the real
captures (same SNI values) and on a real OpenSSL 3 TLS 1.3 ClientHello.

Where a hello is looked for (and nowhere else): at the start of a direction's
byte stream (implicit TLS -- HTTPS, IMAPS, ...); right after a line break
(STARTTLS -- SMTP, IMAP, POP3, LDAP switch to TLS after a CRLF-terminated
command, as in the real ``imap-ssl`` Wireshark capture) or an XML element
(XMPP's ``</starttls>``, the real ``xmpp-ssl`` capture); and after
PostgreSQL's 8-byte SSLRequest (``pgsql-ssl``). Restricting candidates to those
positions -- rather than scanning for any ``16 03`` byte pair -- is what keeps
a random match inside binary data from being read as a handshake. QUIC (TLS
inside encrypted UDP) is not read.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional

from app.core.net_decode import PROTO_TCP
from app.core.net_stream import StreamBuffer

__all__ = [
    "TlsHandshake",
    "TlsCollector",
    "parse_client_hello",
    "parse_server_hello",
    "TLS_VERSION_NAMES",
    "NEED_MORE",
    "NOT_TLS",
]

# How far into each direction of a TCP connection a hello is looked for. Covers
# a STARTTLS exchange (a few command lines) plus the largest real hello, and
# bounds per-connection memory: a stream that grows past it without a hello is
# not a TLS connection and is released.
_HELLO_SEARCH_BYTES = 16 * 1024
# PostgreSQL asks for TLS with an 8-byte SSLRequest and the server answers "S"
_PG_SSLREQUEST = b"\x00\x00\x00\x08\x04\xd2\x16\x2f"
NEED_MORE = "need-more"
NOT_TLS = "not-tls"

TLS_VERSION_NAMES = {0x0300: "SSL 3.0", 0x0301: "TLS 1.0", 0x0302: "TLS 1.1",
                     0x0303: "TLS 1.2", 0x0304: "TLS 1.3"}


def _is_grease(v: int) -> bool:
    # RFC 8701 GREASE values: 0x0A0A, 0x1A1A, ... 0xFAFA
    return (v & 0x0F0F) == 0x0A0A and (v >> 8) == (v & 0xFF)


def _version_name(v: Optional[int]) -> Optional[str]:
    if v is None:
        return None
    return TLS_VERSION_NAMES.get(v, f"0x{v:04x}")


def _handshake_message(stream: bytes, want_type: int):
    """Collect the first handshake message from a byte stream of TLS records.

    Returns the message body, :data:`NEED_MORE` (records so far are fine but
    the message is incomplete), or :data:`NOT_TLS`.
    """
    hs = bytearray()
    off = 0
    while True:
        if len(stream) < off + 5:
            return NEED_MORE
        ctype, major = stream[off], stream[off + 1]
        if ctype != 0x16 or major != 0x03:
            return NOT_TLS
        (rlen,) = struct.unpack(">H", stream[off + 3:off + 5])
        if rlen == 0 or rlen > 18432:
            return NOT_TLS
        if len(stream) < off + 5 + rlen:
            hs.extend(stream[off + 5:])
        else:
            hs.extend(stream[off + 5:off + 5 + rlen])
        if len(hs) >= 4:
            if hs[0] != want_type:
                return NOT_TLS
            mlen = int.from_bytes(hs[1:4], "big")
            if len(hs) >= 4 + mlen:
                return bytes(hs[4:4 + mlen])
        if len(stream) < off + 5 + rlen:
            return NEED_MORE
        off += 5 + rlen


def _extensions(buf: bytes, off: int) -> Dict[int, bytes]:
    out: Dict[int, bytes] = {}
    if off + 2 > len(buf):
        return out
    (total,) = struct.unpack(">H", buf[off:off + 2])
    off += 2
    end = min(len(buf), off + total)
    while off + 4 <= end:
        etype, elen = struct.unpack(">HH", buf[off:off + 4])
        out.setdefault(etype, buf[off + 4:off + 4 + elen])
        off += 4 + elen
    return out


def parse_client_hello(stream: bytes):
    """ClientHello fields from the start of a client byte stream, or
    :data:`NEED_MORE` / :data:`NOT_TLS`."""
    body = _handshake_message(stream, 0x01)
    if not isinstance(body, bytes):
        return body
    try:
        (legacy,) = struct.unpack(">H", body[0:2])
        off = 2 + 32
        off += 1 + body[off]                                  # session id
        (cs_len,) = struct.unpack(">H", body[off:off + 2])
        suites = [s for s in struct.unpack(f">{cs_len // 2}H", body[off + 2:off + 2 + cs_len - cs_len % 2])
                  if not _is_grease(s)]
        off += 2 + cs_len
        off += 1 + body[off]                                  # compression methods
        ext = _extensions(body, off)
    except (IndexError, struct.error):
        return NOT_TLS
    sni = None
    raw = ext.get(0)
    if raw and len(raw) >= 5:
        i, end = 2, min(len(raw), 2 + struct.unpack(">H", raw[:2])[0])
        while i + 3 <= end:
            ntype, nlen = raw[i], struct.unpack(">H", raw[i + 1:i + 3])[0]
            if ntype == 0:
                sni = raw[i + 3:i + 3 + nlen].decode("ascii", "replace")
                break
            i += 3 + nlen
    alpn: List[str] = []
    raw = ext.get(16)
    if raw and len(raw) >= 2:
        i = 2
        while i < len(raw):
            n = raw[i]
            alpn.append(raw[i + 1:i + 1 + n].decode("ascii", "replace"))
            i += 1 + n
    versions: List[str] = []
    raw = ext.get(43)
    if raw:
        for j in range(1, 1 + raw[0], 2):
            if j + 2 <= len(raw):
                v = struct.unpack(">H", raw[j:j + 2])[0]
                if not _is_grease(v):
                    versions.append(_version_name(v))
    return {
        "server_name": sni, "alpn": alpn,
        "client_version": _version_name(legacy),
        "offered_versions": versions,
        "cipher_suite_count": len(suites),
    }


def parse_server_hello(stream: bytes):
    body = _handshake_message(stream, 0x02)
    if not isinstance(body, bytes):
        return body
    try:
        (legacy,) = struct.unpack(">H", body[0:2])
        off = 2 + 32
        off += 1 + body[off]
        (suite,) = struct.unpack(">H", body[off:off + 2])
        off += 3                                               # suite + compression
        ext = _extensions(body, off)
    except (IndexError, struct.error):
        return NOT_TLS
    selected = legacy
    raw = ext.get(43)
    if raw and len(raw) >= 2:
        selected = struct.unpack(">H", raw[:2])[0]
    return {"server_version": _version_name(selected), "cipher_suite": f"0x{suite:04x}"}


@dataclass
class TlsHandshake:
    flow_id: int
    client_ip: str
    client_port: Optional[int]
    server_ip: str
    server_port: Optional[int]
    ts_ns: Optional[int]
    server_name: Optional[str]
    alpn: List[str] = field(default_factory=list)
    client_version: Optional[str] = None
    offered_versions: List[str] = field(default_factory=list)
    cipher_suite_count: int = 0
    server_version: Optional[str] = None
    cipher_suite: Optional[str] = None
    server_hello_seen: bool = False
    source_file: str = ""


class _FlowTls:
    __slots__ = ("client", "server", "hello")

    def __init__(self, flow) -> None:
        self.client = StreamBuffer(_HELLO_SEARCH_BYTES)
        self.server = StreamBuffer(_HELLO_SEARCH_BYTES)
        self.client.isn = flow.orig_isn
        self.server.isn = flow.resp_isn
        self.hello: Optional[TlsHandshake] = None


def _offsets(stream: bytes, *, server: bool) -> List[int]:
    offs = [0]
    if not server and stream[:8] == _PG_SSLREQUEST:
        offs.append(8)
    if server and stream[:1] == b"S":
        offs.append(1)
    # a TLS record right after the end of a text line (SMTP / IMAP / POP3 /
    # LDAP STARTTLS) or of an XML element (XMPP's <starttls/>)
    for boundary in (b"\n", b">"):
        marker = boundary + b"\x16\x03"
        i = stream.find(marker)
        while i >= 0:
            offs.append(i + 1)
            i = stream.find(marker, i + 1)
    return sorted(set(offs))


def find_hello(stream: bytes, *, server: bool):
    """The first hello at a permitted position (see module docstring), with its
    offset; :data:`NEED_MORE` while one may still arrive; :data:`NOT_TLS`."""
    parse = parse_server_hello if server else parse_client_hello
    pending = False
    for off in _offsets(stream, server=server):
        res = parse(stream[off:])
        if isinstance(res, dict):
            res["stream_offset"] = off
            return res
        if res == NEED_MORE and off < len(stream):
            pending = True
    if pending or len(stream) < _HELLO_SEARCH_BYTES:
        return NEED_MORE
    return NOT_TLS


class TlsCollector:
    def __init__(self, emit: Callable[[TlsHandshake], None]) -> None:
        self._emit = emit
        self._flows: Dict[int, _FlowTls] = {}
        self._ignored: set = set()
        self.stats = {"client_hellos": 0, "with_sni": 0, "server_hellos": 0,
                      "after_starttls": 0}
        self.source_file = ""

    def wants(self, p) -> bool:
        return p.proto == PROTO_TCP

    def on_packet(self, p, flow, from_orig: bool) -> None:
        fid = flow.flow_id
        if fid in self._ignored or not p.payload:
            return
        st = self._flows.get(fid)
        if st is None:
            st = self._flows[fid] = _FlowTls(flow)
        if st.server.isn is None and flow.resp_isn is not None and not st.server.data:
            st.server.isn = flow.resp_isn
        if from_orig:
            if st.hello is not None:
                return
            st.client.add(p.seq, p.payload, p.ts_ns, p.payload_complete)
            res = find_hello(bytes(st.client.data), server=False)
            if res == NOT_TLS or (res == NEED_MORE and st.client.stopped):
                self._drop(fid)
                return
            if isinstance(res, dict):
                off = res.pop("stream_offset")
                self.stats["client_hellos"] += 1
                if off:
                    self.stats["after_starttls"] += 1
                if res["server_name"]:
                    self.stats["with_sni"] += 1
                st.hello = TlsHandshake(
                    flow_id=fid, client_ip=flow.orig_ip, client_port=flow.orig_port,
                    server_ip=flow.resp_ip, server_port=flow.resp_port,
                    ts_ns=st.client.ts_at(off), source_file=self.source_file, **res)
                st.client = None
                self._look_for_server_hello(fid, st)
            return
        st.server.add(p.seq, p.payload, p.ts_ns, p.payload_complete)
        if st.hello is not None:
            self._look_for_server_hello(fid, st)
        elif st.server.stopped:
            # the server has said 16 KiB without the client starting a handshake
            self._drop(fid)

    def _look_for_server_hello(self, fid: int, st: _FlowTls) -> None:
        if not st.server.data:
            return
        res = find_hello(bytes(st.server.data), server=True)
        if isinstance(res, dict):
            res.pop("stream_offset")
            self.stats["server_hellos"] += 1
            st.hello.server_hello_seen = True
            st.hello.server_version = res["server_version"]
            st.hello.cipher_suite = res["cipher_suite"]
            self._finish_flow(fid)
        elif res == NOT_TLS or st.server.stopped:
            self._finish_flow(fid)

    def _drop(self, fid: int) -> None:
        self._flows.pop(fid, None)
        self._ignored.add(fid)

    def _finish_flow(self, fid: int) -> None:
        st = self._flows.pop(fid, None)
        self._ignored.add(fid)
        if st is not None and st.hello is not None:
            self._emit(st.hello)

    def on_flow_end(self, flow) -> None:
        fid = flow.flow_id
        self._ignored.discard(fid)
        st = self._flows.pop(fid, None)
        if st is not None and st.hello is not None:
            self._emit(st.hello)

    def finish(self) -> None:
        for fid in sorted(self._flows):
            st = self._flows[fid]
            if st.hello is not None:
                self._emit(st.hello)
        self._flows.clear()
        self._ignored.clear()
