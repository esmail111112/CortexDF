"""CortexDF describes itself as a digital forensics platform, not "DFIR".

It analyses evidence; it performs no incident response (no containment,
isolation or remediation). "DFIR" may appear only where it names the external
field or third-party material -- the allowlist below says where, and why.
"""

from __future__ import annotations

import subprocess
from pathlib import Path

from app import version

ROOT = Path(__file__).resolve().parent.parent

# path -> why "DFIR" legitimately appears there
ALLOWED_DFIR = {
    "README.md": "cites a public 'CTF / DFIR' memory image (the external field)",
    "DISTRIBUTION.md": "the 1.0.9 release note saying the term was dropped",
    "tests/test_ram_integration.py": "same citation of that public image",
    "app/core/common_artifacts.py": r"an example folder name, D:\DFIR\, in a comment",
    "tests/test_ioc_location.py": r"that folder name as an IOC path fixture",
    "tests/test_product_wording.py": "this test",
    "tests/test_report_render.py": "asserts the report does NOT contain the term",
}


def test_window_title_and_version_resource_say_digital_forensics():
    assert version.APP_TAGLINE == "Digital Forensics Platform"
    assert "Digital Forensics Platform" in version.window_title(1)
    info = (ROOT / "packaging" / "version_info.txt").read_text(encoding="utf-8")
    assert "StringStruct('FileDescription', 'CortexDF - Digital Forensics Platform')" in info


def test_dfir_only_where_it_names_the_field():
    out = subprocess.run(["git", "grep", "-l", "-i", "dfir"], cwd=ROOT,
                         capture_output=True, text=True).stdout.split()
    assert set(out) <= set(ALLOWED_DFIR), set(out) - set(ALLOWED_DFIR)
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "DFIR (Digital Forensics & Incident Response) platform" not in readme
    assert "does not perform incident response" in readme
