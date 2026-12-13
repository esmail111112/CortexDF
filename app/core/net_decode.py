"""Frame -> network/transport decoding for the Network Analyzer.

The only module that imports ``dpkt`` (the Step-0 library choice: pure Python,
no dependencies, ~16x faster than scapy on the same real captures and
producing identical packet / DNS / HTTP / SNI results). Everything above it
works on the plain :class:`Packet` it returns, so the library stays swappable
in one place -- the same seam pattern as ``evtx_reader`` for dissect.eventlog.

Layers:
  * link layer -- stripped in-tree by header arithmetic (Ethernet incl. 802.1Q
    / QinQ / PPPoE / MPLS, Linux cooked v1 + v2, BSD/OpenBSD loopback, raw IP).
    Doing this by hand instead of through dpkt's link classes keeps the raw
    network-layer bytes untouched: nothing is re-serialised, so what later
    stages parse is exactly what was captured.
  * IP -- dpkt parses IPv4 / IPv6 headers and the TCP / UDP / ICMP header.
  * IPv4 fragments are reassembled (``nmap -f`` in the real Wireshark nmap
    captures splits a TCP probe into 8-byte fragments; without reassembly that
    probe is invisible). Overlapping fragments are resolved first-arrival-wins
    and COUNTED -- overlap is itself an evasion technique (Teardrop), so it is
    reported, not silently smoothed over. IPv6 fragments are counted and not
    reassembled (rare, documented).

Nothing here validates checksums: captures taken on the sending host carry
offloaded (wrong) checksums on every outbound packet, and discarding those
would drop the most important half of the traffic.
"""

from __future__ import annotations

import socket
import struct
from collections import Counter, OrderedDict
from dataclasses import dataclass
from typing import Optional

__all__ = [
    "Packet",
    "PacketDecoder",
    "dpkt_available",
    "dpkt_version",
    "PROTO_NAMES",
    "FRAGMENT_TIMEOUT_NS",
]

PROTO_TCP, PROTO_UDP, PROTO_ICMP, PROTO_ICMP6 = 6, 17, 1, 58
PROTO_NAMES = {PROTO_TCP: "TCP", PROTO_UDP: "UDP", PROTO_ICMP: "ICMP",
               PROTO_ICMP6: "ICMPv6", 2: "IGMP", 47: "GRE", 50: "ESP", 132: "SCTP"}

# TCP flag bits
FIN, SYN, RST, PSH, ACK = 0x01, 0x02, 0x04, 0x08, 0x10

# An incomplete IPv4 datagram is abandoned after this long -- the Linux
# default (net.ipv4.ipfrag_time = 30 s).
FRAGMENT_TIMEOUT_NS = 30 * 10**9
_MAX_FRAGMENT_BUFFERS = 4096
_MAX_DATAGRAM = 65535

_ETH_IPV4, _ETH_IPV6 = 0x0800, 0x86DD
_ETH_VLAN = (0x8100, 0x88A8, 0x9100)
_ETH_PPPOE_SESSION = 0x8864
_ETH_MPLS = (0x8847, 0x8848)
_PPP_IPV4, _PPP_IPV6 = 0x0021, 0x0057


def dpkt_available() -> bool:
    import importlib
    try:
        importlib.import_module("dpkt")
    except Exception:
        return False
    return True


def dpkt_version() -> Optional[str]:
    try:
        import dpkt
    except Exception:
        return None
    return getattr(dpkt, "__version__", None)


@dataclass(slots=True)
class Packet:
    frame_index: int
    ts_ns: Optional[int]
    ip_version: int
    src: str
    dst: str
    proto: int
    sport: Optional[int]
    dport: Optional[int]
    ip_len: int                 # datagram length per the IP header (L3 bytes on the wire)
    payload: bytes              # the L4 payload as captured
    payload_complete: bool      # False when the frame was cut short by the snaplen
    tcp_flags: int = 0
    seq: int = 0
    ack: int = 0
    reassembled: bool = False   # rebuilt from IPv4 fragments


def _ip_text(raw: bytes) -> str:
    return socket.inet_ntop(socket.AF_INET6 if len(raw) == 16 else socket.AF_INET, raw)


class _Fragments:
    __slots__ = ("first_ns", "data", "covered", "total", "meta", "frame_index",
                 "truncated", "overlap")

    def __init__(self, ts_ns: int) -> None:
        self.first_ns = ts_ns
        self.data = bytearray()
        self.covered = bytearray()        # 1 byte per payload byte: 0 = missing
        self.total: Optional[int] = None  # payload length, known once MF=0 arrives
        self.meta: tuple = ()
        self.frame_index = 0
        self.truncated = False
        self.overlap = False

    def add(self, offset: int, payload: bytes) -> bool:
        """Place a fragment; returns True if any byte overlapped earlier data."""
        end = offset + len(payload)
        if end > len(self.data):
            grow = end - len(self.data)
            self.data.extend(b"\0" * grow)
            self.covered.extend(b"\0" * grow)
        overlapped = False
        for i, b in enumerate(payload):
            j = offset + i
            if self.covered[j]:
                overlapped = True        # first arrival wins
                continue
            self.data[j] = b
            self.covered[j] = 1
        return overlapped

    def complete(self) -> bool:
        return (self.total is not None and len(self.covered) >= self.total
                and all(self.covered[:self.total]))


class PacketDecoder:
    """Stateful (fragment buffers) frame decoder. ``stats`` counts everything
    that was not turned into a :class:`Packet`, so nothing is dropped silently."""

    def __init__(self) -> None:
        import dpkt
        self._dpkt = dpkt
        self.stats: Counter = Counter()
        self._frags: "OrderedDict[tuple, _Fragments]" = OrderedDict()

    # -- public ------------------------------------------------------
    def decode(self, frame) -> Optional[Packet]:
        net = self._network_layer(frame.linktype, frame.data)
        if net is None:
            return None
        version, raw_ip = net
        try:
            if version == 4:
                return self._ipv4(frame, raw_ip)
            return self._ipv6(frame, raw_ip)
        except (self._dpkt.UnpackError, self._dpkt.NeedData, struct.error, ValueError, IndexError):
            self.stats["malformed_ip"] += 1
            return None

    def expire(self, now_ns: Optional[int]) -> None:
        """Abandon fragment buffers older than FRAGMENT_TIMEOUT_NS."""
        if now_ns is None:
            return
        while self._frags:
            key, buf = next(iter(self._frags.items()))
            if now_ns - buf.first_ns <= FRAGMENT_TIMEOUT_NS:
                break
            del self._frags[key]
            self.stats["ipv4_fragments_timed_out"] += 1

    def finish(self) -> None:
        if self._frags:
            self.stats["ipv4_fragments_incomplete_at_end"] += len(self._frags)
            self._frags.clear()

    # -- link layer --------------------------------------------------
    def _network_layer(self, linktype: int, data: bytes):
        if linktype == 1:
            return self._ethernet(data)
        if linktype == 113:                        # Linux cooked v1: 16-byte header
            return self._by_ethertype(struct.unpack(">H", data[14:16])[0], data[16:]) \
                if len(data) >= 16 else self._short()
        if linktype == 276:                        # Linux cooked v2: 20-byte header
            return self._by_ethertype(struct.unpack(">H", data[0:2])[0], data[20:]) \
                if len(data) >= 20 else self._short()
        if linktype in (0, 108):                   # BSD (host order) / OpenBSD (network order)
            if len(data) < 4:
                return self._short()
            fam_le = struct.unpack("<I", data[:4])[0]
            fam_be = struct.unpack(">I", data[:4])[0]
            fam = fam_be if linktype == 108 else (fam_le if fam_le < 256 else fam_be)
            if fam == 2:
                return (4, data[4:])
            if fam in (10, 23, 24, 28, 30):
                return (6, data[4:])
            self.stats["non_ip_frames"] += 1
            return None
        if linktype in (101, 12, 14, 228, 229):    # raw IP
            return self._by_version(data)
        self.stats[f"unsupported_linktype_{linktype}"] += 1
        return None

    def _short(self):
        self.stats["truncated_link_header"] += 1
        return None

    def _by_version(self, data: bytes):
        if not data:
            return self._short()
        v = data[0] >> 4
        if v in (4, 6):
            return (v, data)
        self.stats["non_ip_frames"] += 1
        return None

    def _ethernet(self, data: bytes):
        if len(data) < 14:
            return self._short()
        etype = struct.unpack(">H", data[12:14])[0]
        off = 14
        while etype in _ETH_VLAN:                  # 802.1Q / QinQ tags
            if len(data) < off + 4:
                return self._short()
            etype = struct.unpack(">H", data[off + 2:off + 4])[0]
            off += 4
        if etype < 0x0600:                         # 802.3 length field (LLC) -- no IP here
            self.stats["non_ip_frames"] += 1
            return None
        return self._by_ethertype(etype, data[off:])

    def _by_ethertype(self, etype: int, payload: bytes):
        if etype == _ETH_IPV4:
            return (4, payload)
        if etype == _ETH_IPV6:
            return (6, payload)
        if etype == _ETH_PPPOE_SESSION and len(payload) >= 8:
            proto = struct.unpack(">H", payload[6:8])[0]
            if proto == _PPP_IPV4:
                return (4, payload[8:])
            if proto == _PPP_IPV6:
                return (6, payload[8:])
        if etype in _ETH_MPLS:
            off = 0
            while off + 4 <= len(payload):
                bottom = payload[off + 2] & 0x01
                off += 4
                if bottom:
                    return self._by_version(payload[off:])
            return self._short()
        self.stats["non_ip_frames"] += 1
        return None

    # -- IPv4 ----------------------------------------------------------
    def _ipv4(self, frame, raw: bytes) -> Optional[Packet]:
        dpkt = self._dpkt
        ip = dpkt.ip.IP(raw)
        hl = ip.hl * 4
        total = ip.len or len(raw)                 # 0 = TCP segmentation offload
        if ip.len == 0:
            self.stats["ipv4_zero_total_length"] += 1
        if ip.mf or ip.offset:
            return self._fragment(frame, ip, raw, hl, total)
        return self._transport(
            frame, 4, _ip_text(ip.src), _ip_text(ip.dst), ip.p, total,
            ip.data, complete=len(raw) >= total)

    def _fragment(self, frame, ip, raw: bytes, hl: int, total: int) -> Optional[Packet]:
        self.stats["ipv4_fragments"] += 1
        ts = frame.ts_ns or 0
        self.expire(frame.ts_ns)
        key = (ip.src, ip.dst, ip.id, ip.p)
        buf = self._frags.get(key)
        if buf is None:
            if len(self._frags) >= _MAX_FRAGMENT_BUFFERS:
                self._frags.popitem(last=False)
                self.stats["ipv4_fragment_buffers_evicted"] += 1
            buf = _Fragments(ts)
            buf.meta = (_ip_text(ip.src), _ip_text(ip.dst), ip.p)
            self._frags[key] = buf
        payload = raw[hl:total]
        if len(raw) < total:
            buf.truncated = True                   # snaplen cut a piece: never complete
        offset = ip.offset * 8
        if offset + len(payload) > _MAX_DATAGRAM:
            self.stats["ipv4_fragment_oversized"] += 1
            del self._frags[key]
            return None
        if buf.add(offset, payload) and not buf.overlap:
            buf.overlap = True
            self.stats["ipv4_overlapping_fragment_datagrams"] += 1
        if not ip.mf:
            buf.total = offset + len(payload)
        buf.frame_index = frame.index
        if not buf.complete():
            return None
        del self._frags[key]
        if buf.truncated:
            self.stats["ipv4_fragments_snaplen_truncated"] += 1
            return None
        self.stats["ipv4_datagrams_reassembled"] += 1
        data = bytes(buf.data[:buf.total])
        l4 = self._parse_l4(buf.meta[2], data)
        src, dst, proto = buf.meta
        pkt = self._transport(frame, 4, src, dst, proto, hl + len(data), l4, complete=True)
        if pkt is not None:
            pkt.reassembled = True
        return pkt

    def _parse_l4(self, proto: int, data: bytes):
        dpkt = self._dpkt
        cls = {PROTO_TCP: dpkt.tcp.TCP, PROTO_UDP: dpkt.udp.UDP,
               PROTO_ICMP: dpkt.icmp.ICMP}.get(proto)
        if cls is None:
            return data
        try:
            return cls(data)
        except (dpkt.UnpackError, dpkt.NeedData, struct.error):
            return data

    # -- IPv6 ----------------------------------------------------------
    def _ipv6(self, frame, raw: bytes) -> Optional[Packet]:
        dpkt = self._dpkt
        ip6 = dpkt.ip6.IP6(raw)
        total = (ip6.plen + 40) if ip6.plen else len(raw)
        if 44 in ip6.extension_hdrs:
            self.stats["ipv6_fragments_not_reassembled"] += 1
            return None
        return self._transport(
            frame, 6, _ip_text(ip6.src), _ip_text(ip6.dst), ip6.p, total,
            ip6.data, complete=len(raw) >= total)

    # -- transport -----------------------------------------------------
    def _transport(self, frame, version, src, dst, proto, ip_len, l4, *, complete) -> Optional[Packet]:
        dpkt = self._dpkt
        pkt = Packet(
            frame_index=frame.index, ts_ns=frame.ts_ns, ip_version=version,
            src=src, dst=dst, proto=proto, sport=None, dport=None, ip_len=ip_len,
            payload=b"", payload_complete=complete)
        if proto == PROTO_TCP:
            if not isinstance(l4, dpkt.tcp.TCP):
                self.stats["malformed_tcp"] += 1
                return None
            pkt.sport, pkt.dport = l4.sport, l4.dport
            pkt.tcp_flags, pkt.seq, pkt.ack = l4.flags, l4.seq, l4.ack
            pkt.payload = bytes(l4.data)
        elif proto == PROTO_UDP:
            if not isinstance(l4, dpkt.udp.UDP):
                self.stats["malformed_udp"] += 1
                return None
            pkt.sport, pkt.dport = l4.sport, l4.dport
            pkt.payload = bytes(l4.data)
        else:
            pkt.payload = bytes(l4.data) if hasattr(l4, "data") else bytes(l4 or b"")
        return pkt
