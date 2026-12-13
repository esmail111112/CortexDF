"""normalize_pivot_value -- the one function every comparison in Pivot Search
goes through. Case / whitespace / quote / path-separator edge cases."""

from __future__ import annotations

import pytest

from app.core.pivot_search import (
    MIN_PIVOT_LENGTH,
    PivotValueTooShort,
    looks_like_ip,
    normalize_pivot_value,
    validate_pivot_length,
)


@pytest.mark.parametrize("raw,kind,expected", [
    # case-fold for names / paths / text
    ("ADVAPI32.DLL", "name", "advapi32.dll"),
    ("Svchost.Exe", None, "svchost.exe"),
    ("KERNELBASE.dll", "text", "kernelbase.dll"),
    # whitespace
    ("  explorer.exe  ", "name", "explorer.exe"),
    ("\tcmd.exe\n", "name", "cmd.exe"),
    # one layer of surrounding quotes
    ('"C:\\Program Files\\x.exe"', "path", "c:\\program files\\x.exe"),
    ("'powershell.exe'", "name", "powershell.exe"),
    # path separator folding + trailing-separator drop
    ("C:/Windows/System32", "path", "c:\\windows\\system32"),
    ("C:\\Windows\\System32\\", "path", "c:\\windows\\system32"),
    ("C:\\\\Windows\\\\Temp", "path", "c:\\windows\\temp"),
    # drive root keeps its separator
    ("C:\\", "path", "c:\\"),
    # addresses: trimmed only, never case-folded content that matters, zone id kept
    ("  10.0.0.5  ", "addr", "10.0.0.5"),
    ("FE80::1%eth0", "addr", "FE80::1%eth0"),
    # default (kind=None) folds separators AND case -- matches "value from the UI"
    ("C:/WINDOWS/notepad.EXE", None, "c:\\windows\\notepad.exe"),
])
def test_normalize(raw, kind, expected):
    assert normalize_pivot_value(raw, kind) == expected


def test_normalize_is_idempotent():
    for v in ("C:/Foo/Bar/", '"BAZ.DLL"', "  x.exe "):
        once = normalize_pivot_value(v)
        assert normalize_pivot_value(once) == once


def test_none_and_empty():
    assert normalize_pivot_value(None) == ""
    assert normalize_pivot_value("") == ""
    assert normalize_pivot_value("   ") == ""


def test_min_length_guard():
    assert MIN_PIVOT_LENGTH == 3
    validate_pivot_length("abc")             # ok
    with pytest.raises(PivotValueTooShort):
        validate_pivot_length("ab")
    with pytest.raises(PivotValueTooShort):
        validate_pivot_length("")


def test_looks_like_ip():
    assert looks_like_ip("192.168.0.1")
    assert looks_like_ip("10.0.0.255")
    assert looks_like_ip("fe80::1")
    assert not looks_like_ip("999.1.1.1")
    assert not looks_like_ip("explorer.exe")
    assert not looks_like_ip("")


def test_addr_kind_not_separator_folded():
    # an addr should never be mangled by path logic
    assert normalize_pivot_value("2001:db8::/32", "addr") == "2001:db8::/32"
