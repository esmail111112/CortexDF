"""DNS / TLS / HTTP parsing: real Wireshark captures as ground truth (the
values below were cross-checked against scapy's separate implementation in
Step 0), synthetic captures for what real ones cannot show on demand."""

from __future__ import annotations

import gzip
import hashlib
import ssl
from pathlib import Path

import pytest

from app.core.net_decode import PacketDecoder
from app.core.net_dns import DnsCollector
from app.core.net_flows import FlowTracker
from app.core.net_http import HttpCollector, decode_content, safe_object_name
from app.core.net_tls import NEED_MORE, NOT_TLS, TlsCollector, parse_client_hello
from app.core.pcap_reader import CaptureReader
from tests._synth_pcap import (
    PSH, T0, http_get, http_response, tcp_session, write_pcap,
)

NET = Path(__file__).parent / "fixtures" / "network"


def _run(path):
    """Drive the collectors over one capture exactly as the analyzer does."""
    dns_rows, tls_rows, http_rows = [], [], []
    dns, tls, http = DnsCollector(dns_rows.append), TlsCollector(tls_rows.append), \
        HttpCollector(http_rows.append)

    def on_close(flow):
        http.on_flow_end(flow)
        tls.on_flow_end(flow)

    tracker, dec = FlowTracker(on_close), PacketDecoder()
    with CaptureReader(path) as r:
        for f in r.frames():
            p = dec.decode(f)
            if p is None:
                continue
            flow, orig = tracker.update(p)
            if dns.wants(p):
                dns.on_packet(p, flow)
            if p.proto == 6:
                tls.on_packet(p, flow, orig)
                http.on_packet(p, flow, orig)
    tracker.finish()
    dns.finish(); tls.finish(); http.finish()
    return dns_rows, tls_rows, http_rows, dns.stats


# -- DNS ---------------------------------------------------------------------------
def test_real_dns_capture_transactions_and_answers():
    rows, _t, _h, stats = _run(NET / "dns.cap")
    assert len(rows) == 19 and stats["queries"] == 19 and stats["responses"] == 19
    by = {(r.query_name, r.query_type): r for r in rows}
    assert by[("www.netbsd.org", "A")].resolved_ips == ["204.152.190.12"]
    assert by[("www.netbsd.org", "AAAA")].resolved_ips == ["2001:4f8:4:7:2e0:81ff:fe52:9a6b"]
    assert by[("www.example.notginh", "AAAA")].rcode == "NXDOMAIN"
    mx = by[("google.com", "MX")]
    assert {a["type"] for a in mx.answers} == {"MX"} and mx.rcode == "NOERROR"
    ptr = by[("104.9.192.66.in-addr.arpa", "PTR")]
    assert ptr.answers[0]["value"] == "66-192-9-104.gen.twtelecom.net"
    assert all(r.query_ts_ns and r.response_ts_ns >= r.query_ts_ns for r in rows)


def test_real_dns_round_robin_answer():
    rows, *_ = _run(NET / "NTP_sync.pcap")
    assert rows[0].query_name == "us.pool.ntp.org"
    assert len(rows[0].resolved_ips) == 15


def test_real_dns_compression_loop_exploit_is_rejected_as_malformed():
    rows, _t, _h, stats = _run(NET / "zlip-1.pcap")
    assert rows == [] and stats["malformed"] == 1


# -- TLS -----------------------------------------------------------------------------
@pytest.mark.parametrize("name, expected", [
    ("pcapng-example.pcapng", [("en.wikipedia.org", ["http/1.1"], ["TLS 1.3", "TLS 1.2"], "TLS 1.3"),
                               ("tools.ietf.org", ["http/1.1"], ["TLS 1.3", "TLS 1.2"], "TLS 1.2")]),
    ("http2-16-ssl.pcapng", [("localhost", ["h2-16", "h2-14"], [], "TLS 1.2")]),
    # STARTTLS / SSLRequest: the handshake follows plaintext protocol exchange
    ("imap-ssl.pcapng", [(None, [], [], "TLS 1.2")]),
    ("xmpp-ssl.pcapng", [(None, [], [], "TLS 1.2")]),
    ("pgsql-ssl.pcapng", [(None, [], [], "TLS 1.2")]),
])
def test_real_tls_handshakes(name, expected):
    _d, rows, _h, _s = _run(NET / name)
    got = sorted(((r.server_name, r.alpn, r.offered_versions, r.server_version) for r in rows),
                 key=str)
    assert got == sorted(expected, key=str)
    assert all(r.server_hello_seen for r in rows)


def _real_client_hello(sni: str) -> bytes:
    """A genuine ClientHello produced by this machine's OpenSSL (not hand-built)."""
    ctx = ssl.create_default_context()
    inc, out = ssl.MemoryBIO(), ssl.MemoryBIO()
    s = ctx.wrap_bio(inc, out, server_hostname=sni)
    try:
        s.do_handshake()
    except ssl.SSLWantReadError:
        pass
    return out.read()


def test_real_openssl_client_hello_split_across_segments(tmp_path):
    hello = _real_client_hello("update.example-cdn.net")
    assert parse_client_hello(hello[:40]) == NEED_MORE
    assert parse_client_hello(b"GET / HTTP/1.1\r\n") == NOT_TLS
    # the hello arrives in two TCP segments, the SECOND one first (reordered)
    recs = tcp_session("10.0.0.5", "93.184.216.34", 50000, 443, T0, request=hello,
                       segment=200)
    req = [r for r in recs if len(r.data) > 60 and r.data[47] & PSH]
    recs = [r for r in recs if r not in req] + list(reversed(req))
    recs.sort(key=lambda r: r.ts if r not in req else T0 + 0.0035)
    p = write_pcap(tmp_path / "hello.pcap", recs)
    _d, rows, _h, _s = _run(p)
    assert len(rows) == 1 and rows[0].server_name == "update.example-cdn.net"
    assert "TLS 1.3" in rows[0].offered_versions


# -- HTTP ------------------------------------------------------------------------------
def test_real_http_requests_and_bodies():
    _d, _t, rows, _s = _run(NET / "http.cap")
    assert [(r.method, r.host, r.uri.split("?")[0]) for r in rows] == [
        ("GET", "www.ethereal.com", "/download.html"),
        ("GET", "pagead2.googlesyndication.com", "/pagead/ads")]
    first = rows[0]
    assert first.status_code == 200 and first.response_body.complete
    assert len(first.response_body.data) == 18070 == first.response_body.declared_length
    # sha256 of the object -- identical to what scapy's reassembly produces
    assert hashlib.sha256(first.response_body.data).hexdigest().startswith("9475e5443f55")
    assert first.user_agent.startswith("Mozilla/5.0")


def test_real_gzip_and_chunked_bodies_decode_to_the_verified_objects():
    _d, _t, rows, _s = _run(NET / "http_gzip.cap")
    body = rows[0].response_body
    decoded, err = decode_content(body.data, rows[0].response_content_encoding)
    assert err is None and len(decoded) == 109
    assert hashlib.sha256(decoded).hexdigest().startswith("eb41820883fb")

    _d, _t, rows, _s = _run(NET / "http-chunked-gzip.pcap")
    assert rows[0].host == "www.wireshark.org:8080"          # HTTP on a non-80 port
    decoded, err = decode_content(rows[0].response_body.data, rows[0].response_content_encoding)
    assert len(decoded) == 97845
    assert hashlib.sha256(decoded).hexdigest().startswith("bbe38a63f939")


def test_real_capture_without_connection_end_reports_bodies_incomplete():
    """http_redirects holds only the data packets -- no FIN -- and its responses
    carry no Content-Length: whether more body followed is unknowable."""
    _d, _t, rows, _s = _run(NET / "http_redirects.pcapng")
    assert len(rows) == 48
    assert all(r.response_body is not None and not r.response_body.complete for r in rows)


def _download(tmp_path, response, **kw):
    recs = tcp_session("10.0.0.5", "198.51.100.20", 51000, 80, T0,
                       request=http_get("/files/tool.exe", "dl.example.org"),
                       response=response, segment=500, **kw)
    return _run(write_pcap(tmp_path / "dl.pcap", recs))[2]


def test_complete_download_is_complete(tmp_path):
    body = bytes(range(256)) * 20
    rows = _download(tmp_path, http_response(body))
    assert rows[0].response_body.complete and rows[0].response_body.data == body


def test_chunked_download_is_dechunked(tmp_path):
    body = b"A" * 3000 + b"B" * 1234
    rows = _download(tmp_path, http_response(body, chunked=True))
    assert rows[0].response_body.complete and rows[0].response_body.data == body


def test_missing_segment_makes_the_object_incomplete(tmp_path):
    rows = _download(tmp_path, http_response(b"Z" * 5000), skip_server_segment=3)
    rb = rows[0].response_body
    assert rb.complete is False
    assert "never were" in rb.reason            # the hole is named, not papered over
    # only the bytes BEFORE the hole are held (3 of the 500-byte segments,
    # minus the response head); nothing after it is spliced on
    head = len(http_response(b"Z" * 5000)) - 5000
    assert rb.data == b"Z" * (3 * 500 - head)


def test_snaplen_cut_segment_makes_the_object_incomplete(tmp_path):
    rows = _download(tmp_path, http_response(b"Q" * 5000), snap_server_segment=2)
    assert rows[0].response_body.complete is False
    assert "snaplen" in rows[0].response_body.reason


def test_pipelined_requests_head_and_304_have_no_body(tmp_path):
    reqs = (b"HEAD /a HTTP/1.1\r\nHost: h.example\r\n\r\n"
            b"GET /b HTTP/1.1\r\nHost: h.example\r\n\r\n"
            b"GET /c HTTP/1.1\r\nHost: h.example\r\n\r\n")
    resp = (b"HTTP/1.1 200 OK\r\nContent-Length: 999\r\n\r\n"      # HEAD: no body
            b"HTTP/1.1 304 Not Modified\r\n\r\n"
            b"HTTP/1.1 100 Continue\r\n\r\n"
            b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nxyz")
    recs = tcp_session("10.0.0.5", "198.51.100.20", 51001, 80, T0, request=reqs, response=resp)
    rows = _run(write_pcap(tmp_path / "pipe.pcap", recs))[2]
    assert [(r.method, r.uri, r.status_code) for r in rows] == [
        ("HEAD", "/a", 200), ("GET", "/b", 304), ("GET", "/c", 200)]
    assert rows[0].response_body.data == b"" and rows[1].response_body.data == b""
    assert rows[2].response_body.data == b"xyz"


def test_content_decoding_is_bounded_and_honest():
    assert decode_content(gzip.compress(b"hello"), "gzip") == (b"hello", None)
    decoded, err = decode_content(b"not gzip at all", "gzip")
    assert decoded is None and "failed" in err
    assert decode_content(b"x", "br")[1] == "content-encoding 'br' is not decoded"


def test_object_names_are_safe_and_from_the_transfer():
    assert safe_object_name("/dl/Payload%20x.exe?x=1", None) == "Payload_x.exe"
    assert safe_object_name("/", None) == "object"
    assert safe_object_name("/x", 'attachment; filename="..\\..\\evil.dll"') == "evil.dll"
    assert safe_object_name("http://h/a/b/../../etc/passwd", None) == "passwd"
