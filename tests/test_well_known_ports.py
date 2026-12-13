"""The static well-known-ports reference table."""

from __future__ import annotations

import pytest

from app.core.well_known_ports import WELL_KNOWN_PORTS, known_service


@pytest.mark.parametrize(
    "port,label",
    [
        (80, "HTTP"), (443, "HTTPS"), (22, "SSH"), (21, "FTP"), (23, "Telnet"),
        (25, "SMTP"), (53, "DNS"), (3389, "RDP"), (445, "SMB"), (389, "LDAP"),
        (3306, "MySQL"), (5432, "PostgreSQL"),
    ],
)
def test_common_ports_resolve(port, label):
    assert known_service(port) == label


def test_accepts_numeric_strings():
    assert known_service("443") == "HTTPS"
    assert known_service(" 22 ") == "SSH"


def test_unknown_or_invalid_returns_none():
    assert known_service(54321) is None
    assert known_service(0) is None
    assert known_service(99999) is None
    assert known_service(None) is None
    assert known_service("") is None
    assert known_service("not-a-port") is None
    assert known_service("80x") is None


def test_table_is_sane():
    assert len(WELL_KNOWN_PORTS) >= 60
    assert all(0 < p < 65536 for p in WELL_KNOWN_PORTS)
    assert all(isinstance(v, str) and v for v in WELL_KNOWN_PORTS.values())


def test_labels_are_not_risk_language():
    # this is reference data, never a verdict
    joined = " ".join(WELL_KNOWN_PORTS.values()).lower()
    for word in ("suspicious", "malicious", "risky", "bad", "danger"):
        assert word not in joined
