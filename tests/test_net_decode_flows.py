"""Frame decoding (link layers, IPv4 fragment reassembly) and connection
tracking, against real captures where they contain the case and synthetic
packets where they cannot."""

from __future__ import annotations

from pathlib import Path

from app.core.net_decode import PacketDecoder
from app.core.net_flows import FlowTracker, tcp_state
from app.core.pcap_reader import CaptureReader, Frame
from tests._synth_pcap import (
    ACK, FIN, RST, SYN, T0, eth_tcp, eth_udp, ether, ipv4, ipv6, udp,
)

NET = Path(__file__).parent / "fixtures" / "network"


def _decode_file(path):
    d = PacketDecoder()
    with CaptureReader(path) as r:
        pkts = [p for p in (d.decode(f) for f in r.frames()) if p is not None]
    d.finish()
    return pkts, d.stats


def _frame(data, ts=T0, linktype=1, index=1, orig=None):
    return Frame(index=index, ts_ns=int(ts * 1e9), linktype=linktype, data=data,
                 orig_len=orig or len(data))


# -- decoding ---------------------------------------------------------------------
def test_real_pcapng_with_two_link_types_decodes_every_ip_packet():
    pkts, stats = _decode_file(NET / "pcapng-example.pcapng")
    assert len(pkts) == 631                       # all 631 frames carry IPv4
    assert sum(1 for p in pkts if p.proto == 6) == 453


def test_real_nmap_fragmented_probe_is_reassembled():
    """nmap -f splits its probe into 8-byte IPv4 fragments (real capture)."""
    pkts, stats = _decode_file(NET / "nmap_ACK_scan_on_port_80_2.pcap")
    assert stats["ipv4_fragments"] == 6
    assert stats["ipv4_datagrams_reassembled"] == 2
    rebuilt = [p for p in pkts if p.reassembled]
    assert len(rebuilt) == 2 and all(p.proto == 6 and p.dport == 80 for p in rebuilt)


def test_real_teardrop_overlapping_fragments_are_counted_not_hidden():
    _pkts, stats = _decode_file(NET / "teardrop.cap")
    assert stats["ipv4_overlapping_fragment_datagrams"] == 1


def test_link_layers_vlan_sll_loopback_raw_and_ipv6():
    d = PacketDecoder()
    inner = ipv4("10.1.1.1", "10.1.1.2", 17, udp(1, 2, b"abc"))
    import struct
    sll = struct.pack(">HHH8sH", 0, 1, 6, b"\x00" * 8, 0x0800) + inner
    sll2 = struct.pack(">HHiHBB8s", 0x0800, 0, 1, 1, 0, 6, b"\x00" * 8) + inner
    loop = struct.pack("<I", 2) + inner
    cases = [(ether(inner, vlan=42), 1), (sll, 113), (sll2, 276), (loop, 0), (inner, 101)]
    for data, lt in cases:
        p = d.decode(_frame(data, linktype=lt))
        assert p is not None and p.src == "10.1.1.1" and p.payload == b"abc", lt
    v6 = d.decode(_frame(ether(ipv6("2001:db8::1", "2001:db8::2", 17, udp(5, 53, b"q")),
                               ethertype=0x86DD)))
    assert v6.ip_version == 6 and v6.dst == "2001:db8::2" and v6.dport == 53
    assert d.decode(_frame(b"\x00" * 20, linktype=105)) is None
    assert d.stats["unsupported_linktype_105"] == 1


def test_snaplen_cut_payload_is_marked_incomplete():
    d = PacketDecoder()
    data = eth_tcp("10.0.0.1", "10.0.0.2", 1, 80, 1, 0, ACK, b"x" * 100)
    p = d.decode(_frame(data[:60], orig=len(data)))
    assert p is not None and p.payload_complete is False


# -- connections ---------------------------------------------------------------
def _track(frames):
    closed = []
    t = FlowTracker(closed.append)
    d = PacketDecoder()
    for i, (ts, data) in enumerate(frames, 1):
        p = d.decode(_frame(data, ts=ts, index=i))
        t.update(p)
    t.finish()
    return sorted(closed, key=lambda f: f.flow_id)


def test_tcp_states_follow_zeek_meanings():
    c, s = "10.0.0.1", "10.0.0.2"
    flows = _track([
        # S0: SYN, no answer
        (T0, eth_tcp(c, s, 1001, 80, 1, 0, SYN)),
        # REJ: SYN answered with RST
        (T0 + 1, eth_tcp(c, s, 1002, 81, 1, 0, SYN)),
        (T0 + 1.001, eth_tcp(s, c, 81, 1002, 0, 2, RST | ACK)),
        # SF: full handshake and FIN both ways
        (T0 + 2, eth_tcp(c, s, 1003, 82, 1, 0, SYN)),
        (T0 + 2.001, eth_tcp(s, c, 82, 1003, 9, 2, SYN | ACK)),
        (T0 + 2.002, eth_tcp(c, s, 1003, 82, 2, 10, ACK)),
        (T0 + 2.003, eth_tcp(c, s, 1003, 82, 2, 10, FIN | ACK)),
        (T0 + 2.004, eth_tcp(s, c, 82, 1003, 10, 3, FIN | ACK)),
        # OTH: mid-connection data only -> direction inferred
        (T0 + 3, eth_tcp(c, s, 1004, 83, 50, 60, ACK, b"data")),
    ])
    assert [tcp_state(f) for f in flows] == ["S0", "REJ", "SF", "OTH"]
    assert [f.direction_inferred for f in flows] == [False, False, False, True]
    sf = flows[2]
    assert (sf.orig_pkts, sf.resp_pkts) == (3, 2) and sf.orig_ip == c


def test_syn_ack_seen_first_sets_the_originator_correctly():
    flows = _track([(T0, eth_tcp("10.0.0.2", "10.0.0.1", 80, 1001, 9, 2, SYN | ACK))])
    assert flows[0].orig_ip == "10.0.0.1" and flows[0].direction_inferred is False


def test_udp_idle_gap_longer_than_zeek_timeout_starts_a_new_connection():
    c, s = "10.0.0.1", "10.0.0.9"
    flows = _track([
        (T0, eth_udp(c, s, 5000, 53, b"a")),
        (T0 + 59, eth_udp(c, s, 5000, 53, b"b")),       # within 60 s: same flow
        (T0 + 59 + 61, eth_udp(c, s, 5000, 53, b"c")),  # 61 s gap: new flow
    ])
    assert [f.orig_pkts for f in flows] == [2, 1]


def test_new_syn_after_close_is_a_new_connection():
    c, s = "10.0.0.1", "10.0.0.2"
    flows = _track([
        (T0, eth_tcp(c, s, 1001, 80, 1, 0, SYN)),
        (T0 + 0.1, eth_tcp(s, c, 80, 1001, 0, 2, RST | ACK)),
        (T0 + 1, eth_tcp(c, s, 1001, 80, 100, 0, SYN)),   # port reuse
    ])
    assert len(flows) == 2 and [tcp_state(f) for f in flows] == ["REJ", "S0"]
