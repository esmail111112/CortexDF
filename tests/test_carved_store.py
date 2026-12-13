"""Reconstructed network objects are stored neutralised, never as raw bytes.

Regression for the 2026-09-24 incident: network analysis of a ransomware capture
wrote the carved ``safecrypt.exe`` to the case folder verbatim, the endpoint
antivirus flagged CortexDF.exe as the process that dropped it, killed it and
rolled back its writes (see app/core/carved_store.py).
"""

from __future__ import annotations

import hashlib
import os
from pathlib import Path

import pytest

from app.core.carved_store import (
    HEADER_SIZE,
    MAGIC,
    NEUTRALISED_SUFFIX,
    CarvedObjectError,
    export_original,
    is_neutralised,
    neutralise,
    read_original,
    write_neutralised,
)
from app.core.case_manager import CaseManagerError
from app.core.events import CustodyEventType
from app.core.models import AcquisitionInput
from tests._synth_pcap import http_get, http_response, tcp_session, T0, write_pcap

# the shape a scanner keys on: a DOS header and the DOS-stub message. Harmless
# bytes, but exactly the markers that must never appear in a stored object.
_DOS_STUB = b"This program cannot be run in DOS mode."
PE_LIKE = (b"MZ\x90\x00\x03\x00\x00\x00\x04\x00\x00\x00\xff\xff" + b"\x00" * 50
           + _DOS_STUB + os.urandom(3000))


def _stored(tmp_path, content: bytes) -> Path:
    p = tmp_path / f"obj{NEUTRALISED_SUFFIX}"
    with open(p, "wb") as fh:
        write_neutralised(fh, content)
    return p


@pytest.mark.parametrize("content", [b"", b"x", PE_LIKE, os.urandom((1 << 20) + 17)],
                         ids=["empty", "one-byte", "pe-like", "over-1MiB"])
def test_round_trip_is_exact(tmp_path, content):
    p = _stored(tmp_path, content)
    assert p.read_bytes() == neutralise(content)          # streamed == one-shot
    assert read_original(p) == content
    assert p.stat().st_size == len(content) + HEADER_SIZE


def test_stored_form_carries_no_original_markers(tmp_path):
    raw = _stored(tmp_path, PE_LIKE).read_bytes()
    assert raw.startswith(MAGIC) and not raw[HEADER_SIZE:].startswith(b"MZ")
    assert _DOS_STUB not in raw
    assert PE_LIKE[:64] not in raw
    # the header records the original's hash and length, nothing else of it
    assert raw[len(MAGIC):len(MAGIC) + 32] == hashlib.sha256(PE_LIKE).digest()


def test_damaged_object_is_refused_not_silently_returned(tmp_path):
    p = _stored(tmp_path, PE_LIKE)
    data = bytearray(p.read_bytes())
    data[HEADER_SIZE + 100] ^= 0x01
    p.write_bytes(bytes(data))
    with pytest.raises(CarvedObjectError, match="damaged"):
        read_original(p)
    p.write_bytes(bytes(data[:HEADER_SIZE + 10]))           # truncated
    with pytest.raises(CarvedObjectError):
        read_original(p)


def test_export_writes_verified_original_and_leaves_nothing_on_failure(tmp_path):
    p = _stored(tmp_path, PE_LIKE)
    out = tmp_path / "out.bin"
    assert export_original(p, out) == hashlib.sha256(PE_LIKE).hexdigest()
    assert out.read_bytes() == PE_LIKE
    data = bytearray(p.read_bytes())
    data[-1] ^= 0xFF
    p.write_bytes(bytes(data))
    bad = tmp_path / "bad.bin"
    with pytest.raises(CarvedObjectError):
        export_original(p, bad)
    assert not bad.exists() and not (tmp_path / "bad.bin.part").exists()


def test_objects_stored_raw_before_1_0_8_still_read(tmp_path):
    legacy = tmp_path / "abc__page.html.extracted"
    legacy.write_bytes(b"<html>legacy raw object</html>")
    assert not is_neutralised(legacy)
    assert read_original(legacy) == b"<html>legacy raw object</html>"
    assert export_original(legacy, tmp_path / "x") == hashlib.sha256(
        b"<html>legacy raw object</html>").hexdigest()


# -- through the real analyzer --------------------------------------------------
@pytest.fixture()
def carved(manager, tmp_path):
    case = manager.create_case("Carving", "", "Investigator")
    recs = tcp_session("10.0.2.4", "10.0.2.15", 49188, 8000, T0,
                       request=http_get("/safecrypt.exe", "10.0.2.15:8000"),
                       response=http_response(
                           PE_LIKE, headers="Content-Type: application/x-msdos-program\r\n"),
                       segment=900)
    ev = manager.import_evidence(case.case_id, write_pcap(tmp_path / "dl.pcap", recs),
                                 "Network", AcquisitionInput(acquisition_tool="tcpdump"),
                                 on_duplicate=lambda _i: True)
    manager.run_network_analysis(ev.evidence_id)
    [f] = manager.net_files_page(ev.evidence_id)
    return ev, f


def test_analyzer_never_writes_the_carved_executable_to_disk(carved):
    ev, f = carved
    assert f.status == "RECONSTRUCTED" and f.file_name == "safecrypt.exe"
    assert f.sha256 == hashlib.sha256(PE_LIKE).hexdigest()     # hash of the ORIGINAL
    folder = Path(f.stored_path).parent
    for p in folder.rglob("*"):
        if p.is_file():
            raw = p.read_bytes()
            assert not raw.startswith(b"MZ") and _DOS_STUB not in raw, p
    assert read_original(f.stored_path) == PE_LIKE


def test_export_is_explicit_verified_and_in_the_chain_of_custody(manager, carved, tmp_path):
    ev, f = carved
    dest = tmp_path / "exported" / "safecrypt.exe"
    dest.parent.mkdir()
    sha = manager.export_network_object(f.id, dest)
    assert sha == f.sha256 and dest.read_bytes() == PE_LIKE
    [event] = [e for e in manager.evidence_custody_events(ev.evidence_id)
               if e.event_type == CustodyEventType.OBJECT_EXPORTED]
    assert f.sha256 in event.result and "safecrypt.exe" in event.result
    assert manager.verify_custody_chain()[0] is True


def test_export_refuses_an_object_that_was_not_stored(manager, carved, tmp_path):
    with pytest.raises(CaseManagerError, match="no such"):
        manager.export_network_object(999_999, tmp_path / "x")
