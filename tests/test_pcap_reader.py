"""Capture-file framing: real captures (counts, link types, time spans) and
synthetic format corners (nanosecond / big-endian pcap, pcapng simple packets
and per-interface resolution, truncation, corruption, gzip)."""

from __future__ import annotations

import struct
from pathlib import Path

import pytest

from app.core.pcap_reader import (
    CaptureFormatError,
    CaptureReader,
    is_capture_file,
    sniff_capture_format,
)
from tests._synth_pcap import T0, Rec, eth_udp, pcapng_bytes, write_pcap

NET = Path(__file__).parent / "fixtures" / "network"


def _read(path):
    with CaptureReader(path) as r:
        frames = list(r.frames())
    return frames, r.info


# -- real captures ------------------------------------------------------------
@pytest.mark.parametrize("name, frames, fmt, linktypes", [
    ("http.cap", 43, "pcap", {1: 43}),
    ("dns.cap", 38, "pcap", {1: 38}),
    ("nmap_standard_scan.pcap", 2004, "pcap", {1: 2004}),
    ("http_redirects.pcapng", 271, "pcapng", {1: 271}),
    # two interfaces of DIFFERENT link types in one pcapng -- the case dpkt's
    # own pcapng reader mis-decodes (it applies the first interface to all)
    ("pcapng-example.pcapng", 631, "pcapng", {1: 453, 113: 178}),
])
def test_real_captures_frame_counts_and_link_types(name, frames, fmt, linktypes):
    got, info = _read(NET / name)
    assert len(got) == frames == info.frames
    assert info.file_format == fmt
    assert info.linktypes == linktypes
    assert not info.truncated_tail and info.stopped_early is None
    assert [f.index for f in got] == list(range(1, frames + 1))


def test_real_capture_time_span_is_exact():
    _frames, info = _read(NET / "http.cap")
    # first / last packet of Wireshark's http.cap (2004-05-13, microseconds)
    assert info.first_ts_ns == 1084443427311224000
    assert info.last_ts_ns == 1084443457704928000


def test_pcapng_example_interfaces_are_read_per_interface():
    frames, info = _read(NET / "pcapng-example.pcapng")
    assert {i["linktype"] for i in info.interfaces} == {1, 113}
    by_iface = {}
    for f in frames:
        by_iface.setdefault(f.interface_id, set()).add(f.linktype)
    assert all(len(v) == 1 for v in by_iface.values())


def test_format_sniffing_is_by_signature(tmp_path):
    assert sniff_capture_format(NET / "http.cap") == "pcap"
    assert sniff_capture_format(NET / "http2-16-ssl.pcapng") == "pcapng"
    not_cap = tmp_path / "notes.pcap"
    not_cap.write_text("hello")
    assert sniff_capture_format(not_cap) is None
    assert is_capture_file(NET / "dns.cap")
    assert not is_capture_file(not_cap)


# -- synthetic format corners ------------------------------------------------
def _pkt(i=0):
    return eth_udp("10.0.0.1", "10.0.0.2", 1000 + i, 2000, b"x" * 10)


def test_nanosecond_and_big_endian_pcap(tmp_path):
    p = write_pcap(tmp_path / "ns.pcap", [Rec(0, _pkt(), ts_ns=1_700_000_000_123_456_789)],
                   nanosecond=True, big_endian=True)
    frames, info = _read(p)
    assert info.nanosecond_resolution and info.byte_order == "big"
    assert frames[0].ts_ns == 1_700_000_000_123_456_789


def test_truncated_tail_keeps_complete_frames(tmp_path):
    recs = [Rec(T0 + i, _pkt(i)) for i in range(5)]
    p = write_pcap(tmp_path / "cut.pcap", recs, truncate_tail=7)
    frames, info = _read(p)
    assert len(frames) == 4
    assert info.truncated_tail is True
    assert info.stopped_early is None


def test_snaplen_truncation_is_counted(tmp_path):
    data = _pkt()
    p = write_pcap(tmp_path / "snap.pcap", [Rec(T0, data[:30], orig_len=len(data))])
    frames, info = _read(p)
    assert frames[0].snaplen_truncated and info.snaplen_truncated_frames == 1


def test_corrupt_record_stops_early_with_a_reason(tmp_path):
    p = write_pcap(tmp_path / "bad.pcap", [Rec(T0, _pkt()), Rec(T0 + 1, _pkt(1))])
    raw = bytearray(p.read_bytes())
    # second record header: caplen claims 2 GB
    second = 24 + 16 + len(_pkt())
    raw[second + 8:second + 12] = struct.pack("<I", 0x7FFFFFFF)
    p.write_bytes(bytes(raw))
    frames, info = _read(p)
    assert len(frames) == 1
    assert "corrupt" in (info.stopped_early or "")


def test_not_a_capture_raises(tmp_path):
    p = tmp_path / "x.pcap"
    p.write_bytes(b"MZ\x90\x00 not a capture at all")
    with pytest.raises(CaptureFormatError):
        _read(p)


def test_gzip_compressed_capture(tmp_path):
    p = write_pcap(tmp_path / "c.pcap.gz", [Rec(T0 + i, _pkt(i)) for i in range(3)], gz=True)
    frames, info = _read(p)
    assert len(frames) == 3 and info.gzip_compressed
    assert is_capture_file(p)


def test_pcapng_per_interface_resolution_and_simple_packets(tmp_path):
    raw = pcapng_bytes(
        [(1, 6), (101, 9)],                      # Ethernet in us, raw IP in ns
        [(0, 1_700_000_000_500_000_000, _pkt()),
         (1, 1_700_000_000_000_000_123, _pkt(1)[14:])],   # raw IP: no Ethernet header
        simple=[_pkt(2)])
    p = tmp_path / "multi.pcapng"
    p.write_bytes(raw)
    frames, info = _read(p)
    assert [f.linktype for f in frames] == [1, 101, 1]
    assert frames[0].ts_ns == 1_700_000_000_500_000_000
    assert frames[1].ts_ns == 1_700_000_000_000_000_123
    assert frames[2].ts_ns is None                 # simple packet block: no timestamp
    assert info.frames_without_timestamp == 1
    assert info.nanosecond_resolution
