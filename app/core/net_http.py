"""Unencrypted HTTP/1.x -- the Network Analyzer's ``http`` module, and the
source of the ``files`` module's reconstructed objects.

A TCP connection is treated as HTTP when the first bytes its originator sends
are an HTTP request line (``GET /x HTTP/1.1`` ...) -- on any port, so HTTP on
8080 or a non-standard C2 port is found the same way as on 80. Both directions
are reassembled (:class:`~app.core.net_stream.StreamBuffer`); when the
connection ends, the client stream is split into requests and the server
stream into responses, paired in order (HTTP/1.1 answers in request order).

Message bodies follow RFC 9112 section 6 exactly, because "is this object
complete?" is the whole point of reconstruction:

  * responses to HEAD, and 1xx / 204 / 304 responses, have no body;
  * ``Transfer-Encoding: chunked`` -> the chunks are decoded;
  * ``Content-Length`` -> exactly that many bytes;
  * a response with neither -> the body runs to the end of the connection, and
    is complete only if the server's FIN was captured with no gap before it.

A body is **complete** only if every byte of it is in the reassembled stream.
A body that runs into a capture gap, a snaplen-truncated segment or the stream
cap, or that the connection ended before, is reported as incomplete with the
reason -- it is never padded, guessed at, or saved as if it were whole.

Not read: HTTPS (encrypted -- see the TLS module for its hostnames), HTTP/2
(binary framing, prior-knowledge or upgraded), tunnels after ``CONNECT`` or a
``101 Switching Protocols``.
"""

from __future__ import annotations

import re
import zlib
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Tuple
from urllib.parse import unquote, urlsplit

from app.core.net_decode import FIN, PROTO_TCP
from app.core.net_stream import StreamBuffer

__all__ = [
    "HttpBody",
    "HttpTransaction",
    "HttpCollector",
    "parse_requests",
    "parse_responses",
    "decode_content",
    "MAX_HTTP_STREAM_BYTES",
    "MAX_DECODED_BODY_BYTES",
    "HTTP_METHODS",
    "safe_object_name",
    "host_without_port",
]

# Largest direction of one connection held for reconstruction; an object
# beyond it is reported incomplete ("exceeds the reconstruction cap").
MAX_HTTP_STREAM_BYTES = 128 * 1024 * 1024
# gzip / deflate output is bounded too: a hostile server can send a small
# body that inflates to gigabytes.
MAX_DECODED_BODY_BYTES = 256 * 1024 * 1024
_MAX_HEADER_BYTES = 64 * 1024
_MAX_URI = 8192
_MAX_HEADER_VALUE = 1024

HTTP_METHODS = (b"GET", b"POST", b"HEAD", b"PUT", b"DELETE", b"OPTIONS",
                b"PATCH", b"CONNECT", b"TRACE", b"PROPFIND", b"PROPPATCH",
                b"MKCOL", b"COPY", b"MOVE", b"LOCK", b"UNLOCK", b"SEARCH")


def looks_like_http_request(data: bytes) -> bool:
    head = bytes(data[:16])
    return any(head.startswith(m + b" ") for m in HTTP_METHODS)


# ---------------------------------------------------------------- messages
@dataclass
class HttpBody:
    data: bytes = b""               # the entity as transferred (de-chunked, not decoded)
    declared_length: Optional[int] = None
    complete: bool = True
    reason: Optional[str] = None    # why it is incomplete


@dataclass
class _Message:
    start: int
    end: int                        # stream offset after the message
    first_line: str
    headers: List[Tuple[str, str]]
    body: HttpBody
    version: str = ""
    method: str = ""
    uri: str = ""
    status: Optional[int] = None
    reason: str = ""

    def header(self, name: str) -> Optional[str]:
        name = name.lower()
        for k, v in self.headers:
            if k.lower() == name:
                return v
        return None


def _parse_head(data: bytes, pos: int):
    """(first_line, headers, body_start) or None if the head is incomplete."""
    while data[pos:pos + 2] == b"\r\n":            # stray CRLFs between messages
        pos += 2
    limit = min(len(data), pos + _MAX_HEADER_BYTES)
    i = data.find(b"\r\n\r\n", pos, limit)
    sep = 4
    if i < 0:
        j = data.find(b"\n\n", pos, limit)
        if j < 0:
            return None
        i, sep = j, 2
    lines = data[pos:i].decode("iso-8859-1").replace("\r\n", "\n").split("\n")
    headers = []
    for line in lines[1:]:
        if ":" in line:
            k, v = line.split(":", 1)
            headers.append((k.strip(), v.strip()[:_MAX_HEADER_VALUE]))
    return lines[0], headers, pos, i + sep


def _chunked(data: bytes, pos: int) -> Tuple[HttpBody, int]:
    out = bytearray()
    while True:
        eol = data.find(b"\r\n", pos, pos + 1024)
        if eol < 0:
            return HttpBody(bytes(out), complete=False,
                            reason="the chunked body ends before its last chunk"), len(data)
        size_txt = data[pos:eol].split(b";", 1)[0].strip()
        try:
            size = int(size_txt, 16)
        except ValueError:
            return HttpBody(bytes(out), complete=False,
                            reason="malformed chunk size"), len(data)
        pos = eol + 2
        if size == 0:
            end = data.find(b"\r\n\r\n", pos - 2)          # trailers, then blank line
            if end < 0:
                return HttpBody(bytes(out), complete=True), len(data)
            return HttpBody(bytes(out), complete=True), end + 4
        if pos + size > len(data):
            out.extend(data[pos:])
            return HttpBody(bytes(out), complete=False,
                            reason="the chunked body is cut off in the capture"), len(data)
        out.extend(data[pos:pos + size])
        pos += size + 2


def _body(msg_headers, data: bytes, body_start: int, *, no_body: bool,
          until_eof_allowed: bool, eof_complete: bool, cut_reason: str) -> Tuple[HttpBody, int]:
    get = lambda n: next((v for k, v in msg_headers if k.lower() == n), None)  # noqa: E731
    if no_body:
        return HttpBody(), body_start
    te = (get("transfer-encoding") or "").lower()
    if "chunked" in te.split(",")[-1]:
        body, end = _chunked(data, body_start)
        if not body.complete:
            body.reason = f"{body.reason} ({cut_reason})"
        return body, end
    cl = get("content-length")
    if cl is not None:
        try:
            n = int(cl.split(",")[0].strip())
        except ValueError:
            return HttpBody(complete=False, reason="invalid Content-Length"), len(data)
        have = data[body_start:body_start + n]
        if len(have) < n:
            return HttpBody(bytes(have), declared_length=n, complete=False,
                            reason=f"{len(have):,} of {n:,} bytes captured ({cut_reason})"), len(data)
        return HttpBody(bytes(have), declared_length=n), body_start + n
    if not until_eof_allowed:
        return HttpBody(), body_start
    body = HttpBody(bytes(data[body_start:]))
    if not eof_complete:
        body.complete = False
        body.reason = f"the body runs to the end of the connection ({cut_reason})"
    return body, len(data)


def _cut_reason(sb: StreamBuffer) -> str:
    if sb.capped:
        return f"exceeds the {MAX_HTTP_STREAM_BYTES // (1024 * 1024)} MiB reconstruction cap"
    if sb.gap_at is not None:
        return sb.gap_reason or "bytes are missing from the capture"
    if not sb.fin:
        return "the connection was still open when the capture ended"
    return "the connection ended first"


def parse_requests(sb: StreamBuffer) -> List[_Message]:
    data = bytes(sb.data)
    out: List[_Message] = []
    pos = 0
    reason = _cut_reason(sb)
    while pos < len(data):
        head = _parse_head(data, pos)
        if head is None:
            break
        first, headers, start, body_start = head
        m = re.match(r"^(\S+) (\S+) (HTTP/\d\.\d)$", first.strip())
        if not m or m.group(1).encode() not in HTTP_METHODS:
            break
        body, end = _body(headers, data, body_start, no_body=False,
                          until_eof_allowed=False, eof_complete=False, cut_reason=reason)
        out.append(_Message(start=start, end=end, first_line=first, headers=headers,
                            body=body, version=m.group(3), method=m.group(1),
                            uri=m.group(2)[:_MAX_URI]))
        if not body.complete or m.group(1) == "CONNECT" or end <= pos:
            break
        pos = end
    return out


def parse_responses(sb: StreamBuffer, methods: List[str]) -> List[_Message]:
    data = bytes(sb.data)
    eof_complete = sb.fin and sb.gap_at is None and not sb.capped
    reason = _cut_reason(sb)
    out: List[_Message] = []
    pos, req_i = 0, 0
    while pos < len(data):
        head = _parse_head(data, pos)
        if head is None:
            break
        first, headers, start, body_start = head
        m = re.match(r"^(HTTP/\d\.\d) (\d{3})(?: (.*))?$", first.strip())
        if not m:
            break
        status = int(m.group(2))
        method = methods[req_i] if req_i < len(methods) else ""
        interim = 100 <= status < 200 and status != 101
        no_body = interim or status in (204, 304) or method == "HEAD" or status == 101
        body, end = _body(headers, data, body_start, no_body=no_body,
                          until_eof_allowed=True, eof_complete=eof_complete,
                          cut_reason=reason)
        msg = _Message(start=start, end=end, first_line=first, headers=headers,
                       body=body, version=m.group(1), status=status,
                       reason=(m.group(3) or "")[:200])
        if not interim:
            out.append(msg)
            req_i += 1
        if (not body.complete or status == 101 or end <= pos
                or (method == "CONNECT" and 200 <= status < 300)):
            break
        pos = end
    return out


# ---------------------------------------------------------------- content coding
def decode_content(data: bytes, encoding: Optional[str]) -> Tuple[Optional[bytes], Optional[str]]:
    """Undo ``Content-Encoding`` (gzip / deflate). Returns ``(decoded, error)``;
    ``decoded`` is None when the encoding is absent or cannot be undone."""
    enc = (encoding or "").strip().lower()
    if not enc or enc == "identity":
        return None, None
    if enc not in ("gzip", "x-gzip", "deflate"):
        return None, f"content-encoding {enc!r} is not decoded"
    attempts = [16 + zlib.MAX_WBITS] if "gzip" in enc else [zlib.MAX_WBITS, -zlib.MAX_WBITS]
    last_err = None
    for wbits in attempts:
        try:
            d = zlib.decompressobj(wbits)
            out = d.decompress(data, MAX_DECODED_BODY_BYTES + 1)
            if len(out) > MAX_DECODED_BODY_BYTES:
                return None, "decoded body would exceed the decode cap"
            return out + d.flush(), None
        except zlib.error as exc:
            last_err = str(exc)
    return None, f"{enc} decoding failed: {last_err}"


# ---------------------------------------------------------------- naming
_NAME_BAD = re.compile(r"[^A-Za-z0-9._-]+")


def safe_object_name(uri: Optional[str], content_disposition: Optional[str]) -> str:
    """A filesystem-safe display name for a transferred object: the
    Content-Disposition filename, else the last URI path segment."""
    name = None
    if content_disposition:
        m = re.search(r"filename\*=(?:UTF-8'')?([^;]+)", content_disposition, re.I) \
            or re.search(r'filename="?([^";]+)"?', content_disposition, re.I)
        if m:
            name = unquote(m.group(1).strip())
    if not name and uri:
        try:
            path = urlsplit(uri).path if "://" in uri else uri.split("?", 1)[0]
        except ValueError:
            path = uri.split("?", 1)[0]
        name = unquote(path.rstrip("/").rsplit("/", 1)[-1]) if path.strip("/") else ""
    name = _NAME_BAD.sub("_", (name or "").replace("\\", "/").rsplit("/", 1)[-1]).strip("._")
    return (name or "object")[:100]


def host_without_port(host: Optional[str]) -> Optional[str]:
    if not host:
        return None
    h = host.strip()
    if h.startswith("["):                             # [v6]:port
        return h[1:h.find("]")] if "]" in h else h
    if h.count(":") == 1:
        h = h.split(":", 1)[0]
    return h or None


# ---------------------------------------------------------------- collector
@dataclass
class HttpTransaction:
    flow_id: int
    transaction_index: int
    client_ip: str
    client_port: Optional[int]
    server_ip: str
    server_port: Optional[int]
    method: str
    uri: str
    version: str
    host: Optional[str]
    user_agent: Optional[str]
    referer: Optional[str]
    request_content_type: Optional[str]
    request_ts_ns: Optional[int]
    request_body: HttpBody = field(default_factory=HttpBody)
    status_code: Optional[int] = None
    reason: Optional[str] = None
    response_content_type: Optional[str] = None
    response_content_encoding: Optional[str] = None
    response_ts_ns: Optional[int] = None
    response_body: Optional[HttpBody] = None
    content_disposition: Optional[str] = None
    request_content_encoding: Optional[str] = None
    source_file: str = ""


class _FlowHttp:
    __slots__ = ("client", "server")

    def __init__(self, flow) -> None:
        self.client = StreamBuffer(MAX_HTTP_STREAM_BYTES)
        self.server = StreamBuffer(MAX_HTTP_STREAM_BYTES)
        self.client.isn = flow.orig_isn
        self.server.isn = flow.resp_isn


class HttpCollector:
    """Emits one :class:`HttpTransaction` per request when its connection ends."""

    def __init__(self, emit: Callable[[HttpTransaction], None]) -> None:
        self._emit = emit
        self._flows: Dict[int, _FlowHttp] = {}
        self._ignored: set = set()
        self.stats = {"connections": 0, "requests": 0, "responses": 0,
                      "midstream_connections": 0, "streams_with_gaps": 0,
                      "streams_capped": 0}
        self.source_file = ""

    def wants(self, p) -> bool:
        return p.proto == PROTO_TCP

    def on_packet(self, p, flow, from_orig: bool) -> None:
        fid = flow.flow_id
        if fid in self._ignored:
            return
        st = self._flows.get(fid)
        if st is None:
            if not p.payload:
                return
            if not from_orig or not looks_like_http_request(p.payload):
                self._ignored.add(fid)
                return
            st = self._flows[fid] = _FlowHttp(flow)
            self.stats["connections"] += 1
        if st.server.isn is None and flow.resp_isn is not None:
            st.server.isn = flow.resp_isn
        sb = st.client if from_orig else st.server
        if p.payload:
            sb.add(p.seq, p.payload, p.ts_ns, p.payload_complete)
        if p.tcp_flags & FIN:
            sb.fin = True

    def on_flow_end(self, flow) -> None:
        self._ignored.discard(flow.flow_id)
        st = self._flows.pop(flow.flow_id, None)
        if st is not None:
            self._transactions(flow, st)

    def finish(self) -> None:
        """End of capture. Every connection has already been ended by the
        FlowTracker (``on_flow_end``), so nothing is pending here."""
        self._flows.clear()
        self._ignored.clear()

    def _transactions(self, flow, st: _FlowHttp) -> None:
        for sb in (st.client, st.server):
            sb.finalize()
        if st.client.midstream:
            self.stats["midstream_connections"] += 1
        if st.client.gap_at is not None or st.server.gap_at is not None:
            self.stats["streams_with_gaps"] += 1
        if st.client.capped or st.server.capped:
            self.stats["streams_capped"] += 1
        requests = parse_requests(st.client)
        responses = parse_responses(st.server, [r.method for r in requests])
        self.stats["requests"] += len(requests)
        self.stats["responses"] += len(responses)
        for i, req in enumerate(requests):
            resp = responses[i] if i < len(responses) else None
            host = req.header("host")
            if not host and "://" in req.uri:
                try:
                    host = urlsplit(req.uri).netloc or None
                except ValueError:
                    host = None
            self._emit(HttpTransaction(
                flow_id=flow.flow_id, transaction_index=i,
                client_ip=flow.orig_ip, client_port=flow.orig_port,
                server_ip=flow.resp_ip, server_port=flow.resp_port,
                method=req.method, uri=req.uri, version=req.version, host=host,
                user_agent=req.header("user-agent"), referer=req.header("referer"),
                request_content_type=req.header("content-type"),
                request_content_encoding=req.header("content-encoding"),
                request_ts_ns=st.client.ts_at(req.start),
                request_body=req.body,
                status_code=resp.status if resp else None,
                reason=resp.reason if resp else None,
                response_content_type=resp.header("content-type") if resp else None,
                response_content_encoding=resp.header("content-encoding") if resp else None,
                content_disposition=resp.header("content-disposition") if resp else None,
                response_ts_ns=st.server.ts_at(resp.start) if resp else None,
                response_body=resp.body if resp else None,
                source_file=self.source_file,
            ))
