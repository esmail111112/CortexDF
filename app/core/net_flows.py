"""Connection (flow) tracking -- the Network Analyzer's ``connections`` module.

A *connection* is one bidirectional conversation on a 5-tuple (protocol,
addresses, ports), in the same sense as a Zeek ``conn.log`` record:

  * TCP -- delimited by the handshake: a fresh SYN on a 5-tuple whose previous
    connection was closed (FIN both ways, or RST) starts a new connection, and
    so does a gap longer than :data:`TCP_IDLE_TIMEOUT_NS`.
  * UDP / ICMP / other IP protocols -- no handshake exists, so a connection
    is packets on the same tuple without a gap longer than
    :data:`UDP_IDLE_TIMEOUT_NS` / :data:`OTHER_IDLE_TIMEOUT_NS`.

The timeouts are Zeek's documented defaults (``init-bare.zeek``:
``tcp_inactivity_timeout = 5 min``, ``udp_inactivity_timeout = 1 min``,
``icmp_inactivity_timeout = 1 min``) rather than values invented here, so the
connection counts are comparable with a tool investigators already know.

The *originator* is the sender of the TCP SYN (without ACK) when the capture
contains it. When it does not (the capture began mid-connection) the sender of
the first packet seen is used and ``direction_inferred`` is set, so the
investigator can tell a measured direction from a guessed one.

Memory is bounded by the number of *concurrently open* connections, not the
size of the capture: closed and idle connections are handed to ``on_close``
as they end (the analyzer writes them to the database in batches).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable, Dict, List, Optional, Tuple

from app.core.net_decode import ACK, FIN, PROTO_TCP, PROTO_UDP, RST, SYN

__all__ = [
    "Flow",
    "FlowTracker",
    "TCP_IDLE_TIMEOUT_NS",
    "UDP_IDLE_TIMEOUT_NS",
    "OTHER_IDLE_TIMEOUT_NS",
    "TCP_CLOSE_DELAY_NS",
    "tcp_state",
    "TCP_STATE_DESCRIPTIONS",
]

TCP_IDLE_TIMEOUT_NS = 5 * 60 * 10**9     # Zeek tcp_inactivity_timeout
UDP_IDLE_TIMEOUT_NS = 60 * 10**9         # Zeek udp_inactivity_timeout
OTHER_IDLE_TIMEOUT_NS = 60 * 10**9       # Zeek icmp_inactivity_timeout
# A closed TCP connection (FIN both ways / RST) is kept this long for its last
# ACKs and retransmissions before it is written out -- Zeek's tcp_close_delay.
TCP_CLOSE_DELAY_NS = 5 * 10**9
_SWEEP_EVERY = 20_000                    # packets between idle sweeps

# A subset of Zeek's conn_state vocabulary, with the same meaning.
TCP_STATE_DESCRIPTIONS = {
    "S0": "connection attempt seen, no reply",
    "REJ": "connection attempt rejected (reset)",
    "S1": "connection established, not closed in the capture",
    "SF": "connection established and closed normally",
    "RSTO": "established, then reset by the originator",
    "RSTR": "established, then reset by the responder",
    "OTH": "no handshake seen (capture began mid-connection)",
}


@dataclass(slots=True)
class Flow:
    flow_id: int
    proto: int
    orig_ip: str
    orig_port: Optional[int]
    resp_ip: str
    resp_port: Optional[int]
    first_ns: Optional[int]
    last_ns: Optional[int]
    first_frame: int
    source_file: str
    direction_inferred: bool = False
    orig_pkts: int = 0
    resp_pkts: int = 0
    orig_bytes: int = 0
    resp_bytes: int = 0
    orig_flags: int = 0
    resp_flags: int = 0
    syn: bool = False          # pure SYN from the originator
    synack: bool = False       # SYN+ACK from the responder
    orig_fin: bool = False
    resp_fin: bool = False
    orig_rst: bool = False
    resp_rst: bool = False
    established: bool = False  # SYN, SYN+ACK and the originator's ACK all seen
    orig_isn: Optional[int] = None   # sequence number of the originator's first data byte
    resp_isn: Optional[int] = None

    @property
    def closed(self) -> bool:
        return self.orig_rst or self.resp_rst or (self.orig_fin and self.resp_fin)

    def state(self) -> Optional[str]:
        return tcp_state(self) if self.proto == PROTO_TCP else None


def tcp_state(f: Flow) -> str:
    if not f.syn:
        return "OTH"
    if not f.synack:
        return "REJ" if f.resp_rst else "S0"
    if f.orig_rst:
        return "RSTO"
    if f.resp_rst:
        return "RSTR"
    if f.orig_fin and f.resp_fin:
        return "SF"
    return "S1"


def _idle_limit(proto: int) -> int:
    if proto == PROTO_TCP:
        return TCP_IDLE_TIMEOUT_NS
    if proto == PROTO_UDP:
        return UDP_IDLE_TIMEOUT_NS
    return OTHER_IDLE_TIMEOUT_NS


_Key = Tuple[int, str, Optional[int], str, Optional[int]]


class FlowTracker:
    """Assigns every packet to a :class:`Flow`; emits flows as they end."""

    def __init__(self, on_close: Callable[[Flow], None], *, source_file: str = "") -> None:
        self._on_close = on_close
        self._active: Dict[_Key, Flow] = {}
        self._next_id = 1
        self._since_sweep = 0
        self._clock: Optional[int] = None
        self.source_file = source_file

    @property
    def next_flow_id(self) -> int:
        return self._next_id

    @staticmethod
    def _key(p) -> _Key:
        a = (p.src, p.sport)
        b = (p.dst, p.dport)
        lo, hi = (a, b) if (a[0], a[1] or 0) <= (b[0], b[1] or 0) else (b, a)
        return (p.proto, lo[0], lo[1], hi[0], hi[1])

    # -- per packet ----------------------------------------------------
    def update(self, p) -> Tuple[Flow, bool]:
        """Account ``p``; returns ``(flow, from_originator)``."""
        ts = p.ts_ns
        if ts is not None and (self._clock is None or ts > self._clock):
            self._clock = ts
        key = self._key(p)
        flow = self._active.get(key)
        pure_syn = p.proto == PROTO_TCP and (p.tcp_flags & SYN) and not (p.tcp_flags & ACK)

        if flow is not None:
            idle = (ts is not None and flow.last_ns is not None
                    and ts - flow.last_ns > _idle_limit(p.proto))
            restarted = pure_syn and (flow.closed or (flow.established and flow.orig_fin))
            if idle or restarted:
                self._close(key, flow)
                flow = None

        if flow is None:
            flow = self._open(key, p, pure_syn)

        from_orig = (p.src == flow.orig_ip and p.sport == flow.orig_port)
        if flow.orig_ip == flow.resp_ip and flow.orig_port == flow.resp_port:
            from_orig = True                        # a flow to itself
        self._account(flow, p, from_orig)

        self._since_sweep += 1
        if self._since_sweep >= _SWEEP_EVERY:
            self.sweep()
        return flow, from_orig

    def _open(self, key: _Key, p, pure_syn: bool) -> Flow:
        # a SYN+ACK seen first means the responder spoke first in the capture:
        # the originator is the OTHER side, and that is a measurement, not a guess
        synack_first = (p.proto == PROTO_TCP and (p.tcp_flags & SYN) and (p.tcp_flags & ACK))
        if synack_first:
            orig, resp = (p.dst, p.dport), (p.src, p.sport)
        else:
            orig, resp = (p.src, p.sport), (p.dst, p.dport)
        flow = Flow(
            flow_id=self._next_id, proto=p.proto,
            orig_ip=orig[0], orig_port=orig[1], resp_ip=resp[0], resp_port=resp[1],
            first_ns=p.ts_ns, last_ns=p.ts_ns, first_frame=p.frame_index,
            source_file=self.source_file,
            # UDP / ICMP / other have no handshake: the first sender IS the
            # originator by definition (Zeek's convention), not an inference.
            # Only a TCP connection first seen without its SYN or SYN+ACK is.
            direction_inferred=(p.proto == PROTO_TCP and not pure_syn and not synack_first),
        )
        self._next_id += 1
        self._active[key] = flow
        return flow

    @staticmethod
    def _account(flow: Flow, p, from_orig: bool) -> None:
        ts = p.ts_ns
        if ts is not None:
            if flow.first_ns is None or ts < flow.first_ns:
                flow.first_ns = ts
            if flow.last_ns is None or ts > flow.last_ns:
                flow.last_ns = ts
        flags = p.tcp_flags
        if from_orig:
            flow.orig_pkts += 1
            flow.orig_bytes += p.ip_len
            flow.orig_flags |= flags
        else:
            flow.resp_pkts += 1
            flow.resp_bytes += p.ip_len
            flow.resp_flags |= flags
        if p.proto != PROTO_TCP:
            return
        if flags & SYN:
            if from_orig and not (flags & ACK):
                flow.syn = True
                if flow.orig_isn is None:
                    flow.orig_isn = (p.seq + 1) & 0xFFFFFFFF
            elif not from_orig and (flags & ACK):
                flow.synack = True
                if flow.resp_isn is None:
                    flow.resp_isn = (p.seq + 1) & 0xFFFFFFFF
        elif from_orig and (flags & ACK) and flow.syn and flow.synack:
            flow.established = True
        if flags & FIN:
            if from_orig:
                flow.orig_fin = True
            else:
                flow.resp_fin = True
        if flags & RST:
            if from_orig:
                flow.orig_rst = True
            else:
                flow.resp_rst = True

    # -- ending flows --------------------------------------------------
    def _close(self, key: _Key, flow: Flow) -> None:
        self._active.pop(key, None)
        self._on_close(flow)

    def sweep(self) -> None:
        """Emit connections idle past their protocol's timeout, and closed TCP
        connections past the close delay."""
        self._since_sweep = 0
        now = self._clock
        if now is None:
            return
        expired: List[Tuple[_Key, Flow]] = [
            (k, f) for k, f in self._active.items()
            if f.last_ns is not None and (
                now - f.last_ns > _idle_limit(f.proto)
                or (f.proto == PROTO_TCP and f.closed and now - f.last_ns > TCP_CLOSE_DELAY_NS))
        ]
        for k, f in expired:
            self._close(k, f)

    def finish(self) -> None:
        """End of capture: emit every connection still open, oldest first."""
        for k, f in sorted(self._active.items(), key=lambda kv: kv[1].flow_id):
            self._close(k, f)
        self._active.clear()
