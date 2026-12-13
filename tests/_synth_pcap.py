"""Format-correct synthetic packet captures for the Network Analyzer tests.

Built by hand with ``struct`` -- deliberately NOT with dpkt, the library the
analyzer parses with, so a symmetric misreading in dpkt could not hide here.
Real-traffic ground truth lives in tests/fixtures/network/ (public Wireshark
captures); these builders cover what those captures cannot: exact timing for
the pattern thresholds, deliberate damage (gaps, snaplen, corruption), and
format corners (nanosecond pcap, big-endian, pcapng simple packets).
"""

from __future__ import annotations

import gzip
import socket
import struct
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, List, Optional, Sequence, Tuple

FIN, SYN, RST, PSH, ACK = 0x01, 0x02, 0x04, 0x08, 0x10
MAC_A = b"\x02\x00\x00\x00\x00\x01"
MAC_B = b"\x02\x00\x00\x00\x00\x02"
T0 = 1_700_000_000.0          # 2023-11-14T22:13:20Z


# ------------------------------------------------------------------ packets
def _ip4(addr: str) -> bytes:
    return socket.inet_aton(addr)


def ipv4(src: str, dst: str, proto: int, payload: bytes, *, ident: int = 1,
         frag_offset: int = 0, more_fragments: bool = False, total_len: Optional[int] = None) -> bytes:
    flags = (0x2000 if more_fragments else 0) | (frag_offset // 8)
    tl = total_len if total_len is not None else 20 + len(payload)
    return struct.pack(">BBHHHBBH4s4s", 0x45, 0, tl, ident, flags, 64, proto, 0,
                       _ip4(src), _ip4(dst)) + payload


def ipv6(src: str, dst: str, nxt: int, payload: bytes) -> bytes:
    return struct.pack(">IHBB16s16s", 6 << 28, len(payload), nxt, 64,
                       socket.inet_pton(socket.AF_INET6, src),
                       socket.inet_pton(socket.AF_INET6, dst)) + payload


def tcp(sport: int, dport: int, seq: int, ack: int, flags: int, payload: bytes = b"") -> bytes:
    return struct.pack(">HHIIBBHHH", sport, dport, seq & 0xFFFFFFFF, ack & 0xFFFFFFFF,
                       5 << 4, flags, 65535, 0, 0) + payload


def udp(sport: int, dport: int, payload: bytes) -> bytes:
    return struct.pack(">HHHH", sport, dport, 8 + len(payload), 0) + payload


def ether(ip_packet: bytes, *, ethertype: int = 0x0800, vlan: Optional[int] = None) -> bytes:
    head = MAC_B + MAC_A
    if vlan is not None:
        head += struct.pack(">HH", 0x8100, vlan)
    return head + struct.pack(">H", ethertype) + ip_packet


def eth_tcp(src, dst, sport, dport, seq, ack, flags, payload=b"") -> bytes:
    return ether(ipv4(src, dst, 6, tcp(sport, dport, seq, ack, flags, payload)))


def eth_udp(src, dst, sport, dport, payload) -> bytes:
    return ether(ipv4(src, dst, 17, udp(sport, dport, payload)))


def dns_name(name: str) -> bytes:
    out = b""
    for label in name.rstrip(".").split("."):
        out += bytes([len(label)]) + label.encode()
    return out + b"\x00"


def dns_query(txid: int, name: str, qtype: int = 1) -> bytes:
    return struct.pack(">HHHHHH", txid, 0x0100, 1, 0, 0, 0) + dns_name(name) + struct.pack(">HH", qtype, 1)


def dns_response(txid: int, name: str, addrs: Sequence[str] = (), *, rcode: int = 0,
                 qtype: int = 1) -> bytes:
    head = struct.pack(">HHHHHH", txid, 0x8180 | rcode, 1, len(addrs), 0, 0)
    q = dns_name(name) + struct.pack(">HH", qtype, 1)
    ans = b"".join(b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 300, 4) + _ip4(a) for a in addrs)
    return head + q + ans


# ------------------------------------------------------------------ files
@dataclass
class Rec:
    ts: float
    data: bytes
    orig_len: Optional[int] = None
    linktype: int = 1
    ts_ns: Optional[int] = None     # exact time, when a float cannot hold it

    def nanos(self) -> int:
        return self.ts_ns if self.ts_ns is not None else int(round(self.ts * 10**9))


def write_pcap(path: Path, records: Iterable[Rec], *, linktype: int = 1,
               nanosecond: bool = False, big_endian: bool = False,
               snaplen: int = 262144, truncate_tail: int = 0, gz: bool = False) -> Path:
    e = ">" if big_endian else "<"
    magic = 0xA1B23C4D if nanosecond else 0xA1B2C3D4
    div = 10**9 if nanosecond else 10**6
    body = bytearray(struct.pack(e + "IHHiIII", magic, 2, 4, 0, 0, snaplen, linktype))
    for r in records:
        sec, rem = divmod(r.nanos(), 10**9)
        frac = rem // (10**9 // div)
        body += struct.pack(e + "IIII", sec, frac, len(r.data), r.orig_len or len(r.data))
        body += r.data
    if truncate_tail:
        body = body[:-truncate_tail]
    path = Path(path)
    path.write_bytes(gzip.compress(bytes(body)) if gz else bytes(body))
    return path


def _block(btype: int, body: bytes) -> bytes:
    pad = (-len(body)) % 4
    total = 12 + len(body) + pad
    return struct.pack("<II", btype, total) + body + b"\x00" * pad + struct.pack("<I", total)


def _opt(code: int, value: bytes) -> bytes:
    return struct.pack("<HH", code, len(value)) + value + b"\x00" * ((-len(value)) % 4)


def pcapng_bytes(interfaces: Sequence[Tuple[int, int]], packets: Sequence[Tuple[int, int, bytes]],
                 *, simple: Sequence[bytes] = ()) -> bytes:
    """``interfaces``: (linktype, tsresol_exponent) -- 6 = microseconds,
    9 = nanoseconds. ``packets``: (interface_id, ts_ns, data) -- integer
    nanoseconds, exact."""
    out = _block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
    for lt, exp in interfaces:
        out += _block(1, struct.pack("<HHI", lt, 0, 262144) + _opt(9, bytes([exp])) + _opt(0, b""))
    for iface, ts, data in packets:
        exp = interfaces[iface][1]
        ticks = ts * 10**exp // 10**9
        out += _block(6, struct.pack("<IIIII", iface, ticks >> 32, ticks & 0xFFFFFFFF,
                                     len(data), len(data)) + data)
    for data in simple:
        out += _block(3, struct.pack("<I", len(data)) + data)
    return out


# ------------------------------------------------------------------ scenarios
def tcp_session(client, server, cport, sport, t, *, request=b"", response=b"",
                segment: int = 1400, close: bool = True, isn_c: int = 1000,
                isn_s: int = 5000, skip_server_segment: Optional[int] = None,
                snap_server_segment: Optional[int] = None) -> List[Rec]:
    """A complete TCP conversation: handshake, request, response, FIN/FIN."""
    recs = [Rec(t, eth_tcp(client, server, cport, sport, isn_c, 0, SYN)),
            Rec(t + 0.001, eth_tcp(server, client, sport, cport, isn_s, isn_c + 1, SYN | ACK)),
            Rec(t + 0.002, eth_tcp(client, server, cport, sport, isn_c + 1, isn_s + 1, ACK))]
    t += 0.003
    cseq, sseq = isn_c + 1, isn_s + 1
    for off in range(0, len(request), segment):
        chunk = request[off:off + segment]
        recs.append(Rec(t, eth_tcp(client, server, cport, sport, cseq, sseq, PSH | ACK, chunk)))
        cseq += len(chunk)
        t += 0.001
    for i, off in enumerate(range(0, len(response), segment)):
        chunk = response[off:off + segment]
        frame = eth_tcp(server, client, sport, cport, sseq, cseq, PSH | ACK, chunk)
        if i != skip_server_segment:
            if i == snap_server_segment:
                recs.append(Rec(t, frame[:len(frame) - len(chunk) // 2], orig_len=len(frame)))
            else:
                recs.append(Rec(t, frame))
        sseq += len(chunk)
        t += 0.001
    if close:
        recs += [Rec(t, eth_tcp(client, server, cport, sport, cseq, sseq, FIN | ACK)),
                 Rec(t + 0.001, eth_tcp(server, client, sport, cport, sseq, cseq + 1, FIN | ACK)),
                 Rec(t + 0.002, eth_tcp(client, server, cport, sport, cseq + 1, sseq + 1, ACK))]
    return recs


def beacon_records(client="10.0.0.5", server="203.0.113.9", port=443, *, count=30,
                   interval=60.0, jitter: Sequence[float] = (), start=T0) -> List[Rec]:
    """``count`` short TCP connections to one destination, one every
    ``interval`` seconds plus the matching ``jitter`` offset."""
    recs: List[Rec] = []
    for i in range(count):
        t = start + i * interval + (jitter[i] if i < len(jitter) else 0.0)
        recs += tcp_session(client, server, 40000 + i, port, t,
                            request=b"\x17\x03\x03\x00\x05hello", response=b"\x17\x03\x03\x00\x02ok")
    recs.sort(key=lambda r: r.ts)
    return recs


def port_scan_records(scanner="198.51.100.7", target="10.0.0.20", ports=range(1, 101), *,
                      start=T0, spacing=0.01, answer="rst", sport=55555) -> List[Rec]:
    recs: List[Rec] = []
    for i, port in enumerate(ports):
        t = start + i * spacing
        recs.append(Rec(t, eth_tcp(scanner, target, sport, port, 777, 0, SYN)))
        if answer == "rst":
            recs.append(Rec(t + 0.0005, eth_tcp(target, scanner, port, sport, 0, 778, RST | ACK)))
        elif answer == "open":
            recs.append(Rec(t + 0.0005, eth_tcp(target, scanner, port, sport, 9000, 778, SYN | ACK)))
            recs.append(Rec(t + 0.0008, eth_tcp(scanner, target, sport, port, 778, 9001, ACK)))
    return recs


def http_response(body: bytes, *, headers: str = "", status: str = "200 OK",
                  chunked: bool = False) -> bytes:
    if chunked:
        mid = len(body) // 2 or 1
        payload = b"".join(b"%x\r\n" % len(part) + part + b"\r\n"
                           for part in (body[:mid], body[mid:]) if part) + b"0\r\n\r\n"
        head = f"HTTP/1.1 {status}\r\nTransfer-Encoding: chunked\r\n{headers}\r\n"
    else:
        payload = body
        head = f"HTTP/1.1 {status}\r\nContent-Length: {len(body)}\r\n{headers}\r\n"
    return head.encode() + payload


def http_get(path: str, host: str, *, ua: str = "test-agent/1.0") -> bytes:
    return (f"GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {ua}\r\n\r\n").encode()
