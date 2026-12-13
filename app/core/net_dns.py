"""DNS transactions -- the Network Analyzer's ``dns`` module.

One row per DNS *transaction*: a query (client -> server) paired with its
response by (client, server, ports, transaction id, question). A response whose
query was not captured still produces a row, from the response's own question
section, with ``query_timestamp`` empty -- the capture started after the query,
and that is recorded rather than hidden.

Scope, measured against the real Wireshark captures in Step 0:
  * DNS on port 53 over UDP, and over TCP when a segment carries whole
    length-prefixed messages (zone transfers and truncated-response retries);
  * answers are kept per record type as seen (A, AAAA, CNAME, MX, PTR, NS,
    TXT, SRV, ...); ``resolved_ips`` holds only the A / AAAA addresses so an
    exact IP pivot needs no text parsing;
  * mDNS (5353) and LLMNR (5355) use the DNS wire format but are link-local
    service discovery, not name resolution -- deliberately not parsed.

Parsing is dpkt's (via :mod:`app.core.net_decode`'s import). A message dpkt
cannot parse is counted as malformed -- the real ``zlip-*`` DNS
decompression-loop exploit captures are rejected in well under a millisecond.
"""

from __future__ import annotations

import socket
import struct
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Tuple

from app.core.net_decode import PROTO_TCP, PROTO_UDP

__all__ = [
    "DnsTransaction",
    "DnsCollector",
    "DNS_PORT",
    "DNS_TRANSACTION_TIMEOUT_NS",
    "QTYPE_NAMES",
    "RCODE_NAMES",
    "normalize_domain",
    "is_reverse_lookup_name",
]

DNS_PORT = 53
# A query with no response after this long is written out unanswered. Zeek's
# dns_session_timeout default is 10 s; a resolver retry arrives within it.
DNS_TRANSACTION_TIMEOUT_NS = 10 * 10**9
_MAX_ANSWERS_KEPT = 50

QTYPE_NAMES = {
    1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 13: "HINFO", 15: "MX",
    16: "TXT", 28: "AAAA", 33: "SRV", 35: "NAPTR", 39: "DNAME", 41: "OPT",
    43: "DS", 46: "RRSIG", 47: "NSEC", 48: "DNSKEY", 64: "SVCB", 65: "HTTPS",
    99: "SPF", 251: "IXFR", 252: "AXFR", 255: "ANY", 257: "CAA",
}
RCODE_NAMES = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN",
               4: "NOTIMP", 5: "REFUSED"}


def normalize_domain(name: Optional[str]) -> Optional[str]:
    """DNS names are case-insensitive and the root dot is implicit:
    ``WWW.Example.COM.`` and ``www.example.com`` are one name."""
    if not name:
        return None
    text = str(name).strip().rstrip(".").lower()
    return text or None


def is_reverse_lookup_name(name: Optional[str]) -> bool:
    """``4.3.2.1.in-addr.arpa`` / ``...ip6.arpa`` -- a PTR lookup encodes an IP
    address, it is not a domain the host tried to reach."""
    text = normalize_domain(name) or ""
    return text.endswith(".in-addr.arpa") or text.endswith(".ip6.arpa")


@dataclass
class DnsTransaction:
    flow_id: Optional[int]
    transport: str
    client_ip: str
    client_port: Optional[int]
    server_ip: str
    server_port: Optional[int]
    transaction_id: int
    query_name: str
    query_type: str
    query_ts_ns: Optional[int] = None
    response_ts_ns: Optional[int] = None
    rcode: Optional[str] = None
    answers: List[dict] = field(default_factory=list)
    resolved_ips: List[str] = field(default_factory=list)
    retransmissions: int = 0
    source_file: str = ""

    @property
    def ts_ns(self) -> Optional[int]:
        return self.query_ts_ns if self.query_ts_ns is not None else self.response_ts_ns


def _rr_value(dpkt, rr) -> Tuple[str, Optional[str]]:
    t = rr.type
    name = QTYPE_NAMES.get(t, str(t))
    try:
        if t == dpkt.dns.DNS_A:
            return name, socket.inet_ntop(socket.AF_INET, rr.ip)
        if t == dpkt.dns.DNS_AAAA:
            return name, socket.inet_ntop(socket.AF_INET6, rr.ip6)
        if t == dpkt.dns.DNS_CNAME:
            return name, rr.cname
        if t == dpkt.dns.DNS_PTR:
            return name, rr.ptrname
        if t == dpkt.dns.DNS_MX:
            return name, rr.mxname
        if t == dpkt.dns.DNS_NS:
            return name, rr.nsname
        if t == dpkt.dns.DNS_TXT:
            return name, " ".join(
                (x.decode("utf-8", "replace") if isinstance(x, bytes) else str(x))
                for x in (rr.text or []))[:500]
        if t == dpkt.dns.DNS_SRV:
            return name, f"{rr.priority} {rr.weight} {rr.port} {rr.srvname}"
    except (AttributeError, ValueError, OSError):
        pass
    return name, None


class DnsCollector:
    """Feed it every UDP/TCP packet; it emits :class:`DnsTransaction` rows."""

    def __init__(self, emit: Callable[[DnsTransaction], None]) -> None:
        import dpkt
        self._dpkt = dpkt
        self._emit = emit
        self._pending: Dict[tuple, DnsTransaction] = {}
        self.stats = {"messages": 0, "queries": 0, "responses": 0, "malformed": 0,
                      "unanswered": 0, "responses_without_query": 0}
        self.source_file = ""

    def wants(self, p) -> bool:
        return p.proto in (PROTO_UDP, PROTO_TCP) and DNS_PORT in (p.sport, p.dport)

    def on_packet(self, p, flow) -> None:
        if not p.payload:
            return
        if p.proto == PROTO_UDP:
            self._message(p, flow, p.payload, "udp")
            return
        # TCP: 2-byte length prefix; only whole messages inside one segment
        buf, off = p.payload, 0
        while off + 2 <= len(buf):
            (n,) = struct.unpack(">H", buf[off:off + 2])
            if n == 0 or off + 2 + n > len(buf):
                break
            self._message(p, flow, buf[off + 2:off + 2 + n], "tcp")
            off += 2 + n

    def _message(self, p, flow, raw: bytes, transport: str) -> None:
        dpkt = self._dpkt
        self.stats["messages"] += 1
        try:
            msg = dpkt.dns.DNS(raw)
        except Exception:        # dpkt raises several types on hostile input
            self.stats["malformed"] += 1
            return
        flow_id = flow.flow_id if flow is not None else None
        is_response = msg.qr == dpkt.dns.DNS_R
        if is_response:
            client, cport, server, sport = p.dst, p.dport, p.src, p.sport
            self.stats["responses"] += 1
        else:
            client, cport, server, sport = p.src, p.sport, p.dst, p.dport
            self.stats["queries"] += 1
        questions = list(msg.qd or [])
        if not questions:
            self.stats["malformed"] += 1
            return
        for q in questions:
            qname = q.name if isinstance(q.name, str) else str(q.name)
            qtype = QTYPE_NAMES.get(q.type, str(q.type))
            key = (client, cport, server, sport, msg.id, qname.lower(), qtype, transport)
            tx = self._pending.get(key)
            if not is_response:
                if tx is not None and tx.response_ts_ns is None:
                    tx.retransmissions += 1
                    continue
                self._pending[key] = DnsTransaction(
                    flow_id=flow_id, transport=transport, client_ip=client,
                    client_port=cport, server_ip=server, server_port=sport,
                    transaction_id=msg.id, query_name=qname, query_type=qtype,
                    query_ts_ns=p.ts_ns, source_file=self.source_file)
                continue
            if tx is None:
                self.stats["responses_without_query"] += 1
                tx = DnsTransaction(
                    flow_id=flow_id, transport=transport, client_ip=client,
                    client_port=cport, server_ip=server, server_port=sport,
                    transaction_id=msg.id, query_name=qname, query_type=qtype,
                    source_file=self.source_file)
            else:
                del self._pending[key]
            tx.response_ts_ns = p.ts_ns
            tx.rcode = RCODE_NAMES.get(msg.rcode, str(msg.rcode))
            for rr in list(msg.an or [])[:_MAX_ANSWERS_KEPT]:
                rtype, value = _rr_value(dpkt, rr)
                tx.answers.append({"name": rr.name, "type": rtype, "value": value,
                                   "ttl": getattr(rr, "ttl", None)})
                if rtype in ("A", "AAAA") and value and value not in tx.resolved_ips:
                    tx.resolved_ips.append(value)
            self._emit(tx)

    def expire(self, now_ns: Optional[int]) -> None:
        if now_ns is None:
            return
        stale = [k for k, tx in self._pending.items()
                 if tx.query_ts_ns is not None
                 and now_ns - tx.query_ts_ns > DNS_TRANSACTION_TIMEOUT_NS]
        for k in stale:
            self.stats["unanswered"] += 1
            self._emit(self._pending.pop(k))

    def finish(self) -> None:
        for k in sorted(self._pending, key=lambda k: self._pending[k].query_ts_ns or 0):
            self.stats["unanswered"] += 1
            self._emit(self._pending[k])
        self._pending.clear()
