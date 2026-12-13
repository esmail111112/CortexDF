"""One direction of a TCP connection, reassembled into a byte stream.

Used by the TLS module (to read a ClientHello that spans several segments --
a modern post-quantum ClientHello is larger than one Ethernet MTU) and the HTTP
module (to rebuild requests, responses and transferred files).

The rule that matters for forensics: **the stream only ever holds bytes that
were actually captured, in sequence order, with no hole.** Everything that
would put a hole in it is recorded instead of papered over:

  * a segment cut short by the capture's snaplen -> ``gap_at`` (the bytes
    after it on the wire were never recorded);
  * a segment that never arrived (lost by the capture) -> ``gap_at`` at
    :meth:`finalize`, once it is certain the hole was never filled;
  * the per-stream byte cap -> ``capped``.

Retransmitted / overlapping data is resolved first-arrival-wins (bytes already
in the stream are never overwritten) and counted in ``overlapping_bytes``.
Out-of-order segments wait in a bounded holding area until the gap before them
is filled.
"""

from __future__ import annotations

from bisect import bisect_right
from typing import Dict, List, Optional, Tuple

__all__ = ["StreamBuffer"]

_WRAP = 1 << 32
_MAX_PENDING_BYTES = 8 * 1024 * 1024


class StreamBuffer:
    def __init__(self, cap_bytes: int) -> None:
        self.cap = cap_bytes
        self.isn: Optional[int] = None           # sequence number of stream byte 0
        self.midstream = False                   # no SYN seen: byte 0 is where the capture joined
        self.data = bytearray()
        self._pending: Dict[int, Tuple[bytes, Optional[int], bool]] = {}
        self._pending_bytes = 0
        self._marks: List[Tuple[int, Optional[int]]] = []   # (stream offset, ts_ns)
        self.gap_at: Optional[int] = None        # first offset whose bytes are missing
        self.gap_reason: Optional[str] = None
        self.capped = False
        self.fin = False
        self.overlapping_bytes = 0

    # -- state ---------------------------------------------------------
    @property
    def stopped(self) -> bool:
        return self.gap_at is not None or self.capped

    def on_syn(self, seq: int) -> None:
        if self.isn is None and not self.data:
            self.isn = (seq + 1) % _WRAP

    def ts_at(self, offset: int) -> Optional[int]:
        """Capture time of the segment that delivered stream byte ``offset``."""
        if not self._marks:
            return None
        i = bisect_right(self._marks, (offset, float("inf"))) - 1
        return self._marks[max(i, 0)][1]

    # -- data ----------------------------------------------------------
    def add(self, seq: int, payload: bytes, ts_ns: Optional[int], complete: bool) -> None:
        if not payload or self.stopped:
            return
        if self.isn is None:
            self.isn = seq % _WRAP
            self.midstream = True
        rel = (seq - self.isn) % _WRAP
        if rel >= _WRAP // 2:            # before byte 0 (an old retransmission)
            return
        end = len(self.data)
        if rel > end:
            if rel not in self._pending and self._pending_bytes + len(payload) <= _MAX_PENDING_BYTES:
                self._pending[rel] = (payload, ts_ns, complete)
                self._pending_bytes += len(payload)
            return
        self._append(rel, payload, ts_ns, complete)
        self._drain()

    def _append(self, rel: int, payload: bytes, ts_ns, complete: bool) -> None:
        end = len(self.data)
        skip = end - rel
        if skip >= len(payload):
            self.overlapping_bytes += len(payload)
            return
        if skip > 0:
            self.overlapping_bytes += skip
            payload = payload[skip:]
        room = self.cap - end
        if len(payload) > room:
            payload = payload[:max(room, 0)]
            self.capped = True
        if payload:
            self._marks.append((end, ts_ns))
            self.data.extend(payload)
        if not complete and not self.capped:
            # the snaplen cut this segment: whatever followed on the wire is unknown
            self.gap_at = len(self.data)
            self.gap_reason = "a segment was cut short by the capture's snaplen"

    def _drain(self) -> None:
        while self._pending and not self.stopped:
            end = len(self.data)
            ready = [r for r in self._pending if r <= end]
            if not ready:
                return
            for r in sorted(ready):
                payload, ts, complete = self._pending.pop(r)
                self._pending_bytes -= len(payload)
                if not self.stopped:
                    self._append(r, payload, ts, complete)

    def finalize(self) -> None:
        """No more packets will come: a hole before held segments is permanent."""
        if self._pending and not self.stopped:
            self.gap_at = len(self.data)
            self.gap_reason = (
                f"{len(self._pending)} later segment(s) were captured but the bytes "
                "before them never were (packet loss in the capture)")
        self._pending.clear()
        self._pending_bytes = 0
