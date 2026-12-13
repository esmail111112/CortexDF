"""The real Wireshark sample captures are byte-exact ground truth (see
tests/fixtures/network/PROVENANCE.txt) -- a line-ending conversion or a
re-download of a different revision must fail here, not silently shift what
every parser test below measures."""

from __future__ import annotations

import hashlib
import re
from pathlib import Path

NET = Path(__file__).parent / "fixtures" / "network"


def _provenance() -> dict:
    out = {}
    for line in (NET / "PROVENANCE.txt").read_text(encoding="utf-8").splitlines():
        m = re.match(r"^(\S+\.(?:pcap|pcapng|cap))\s+([0-9a-f]{64})\s", line)
        if m:
            out[m.group(1)] = m.group(2)
    return out


def test_every_fixture_is_listed_with_its_hash():
    listed = _provenance()
    on_disk = {p.name for p in NET.iterdir() if p.suffix in (".pcap", ".pcapng", ".cap")}
    assert on_disk == set(listed)
    assert len(listed) == 15


def test_every_fixture_matches_its_recorded_sha256():
    for name, digest in _provenance().items():
        assert hashlib.sha256((NET / name).read_bytes()).hexdigest() == digest, name
