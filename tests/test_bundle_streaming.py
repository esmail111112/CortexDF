"""Streaming ``.cortexdf`` container (format v2): chunked authenticated
encryption, bounded memory, and clean rejection of truncated / tampered bundles.

The one cryptographic invariant -- no GCM nonce is ever reused under the bundle
key -- is asserted explicitly, not incidentally.
"""

from __future__ import annotations

import hashlib
import os
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

from app.core import bundle, signing

PW = "correct horse battery staple"


@pytest.fixture()
def signing_key(tmp_path):
    return signing.ensure_keypair(tmp_path / "keys")


def _write(tmp_path, inner, *, chunk_size, key, name="b.cortexdf"):
    out = tmp_path / name
    manifest = bundle.write_bundle(
        out, inner, case_id="CASE-2026-0001", tool_version="test",
        schema_migrations=[1, 2, 3], passphrase=PW, signing_key=key,
        chunk_size=chunk_size,
    )
    return out, manifest


def _files_under(root: Path):
    return [Path(dp) / n for dp, _d, ns in os.walk(root) for n in ns]


# --------------------------------------------------------------------------- #
# nonce uniqueness  (explicit)
# --------------------------------------------------------------------------- #
class _SpyAESGCM:
    """Wraps the real AESGCM, recording every (nonce) it is asked to use."""

    _RealAESGCM = bundle.AESGCM
    calls: list = []            # (op, key_id, nonce)

    def __init__(self, key):
        self._real = _SpyAESGCM._RealAESGCM(key)
        self._key_id = hashlib.sha256(key).hexdigest()[:8]

    def encrypt(self, nonce, data, aad):
        _SpyAESGCM.calls.append(("enc", self._key_id, nonce))
        return self._real.encrypt(nonce, data, aad)

    def decrypt(self, nonce, data, aad):
        _SpyAESGCM.calls.append(("dec", self._key_id, nonce))
        return self._real.decrypt(nonce, data, aad)


def test_no_nonce_is_ever_reused_under_the_key(tmp_path, signing_key, monkeypatch):
    _SpyAESGCM.calls = []
    monkeypatch.setattr(bundle, "AESGCM", _SpyAESGCM)

    # several files, several of them spanning many chunks
    inner = {
        "a.bin": os.urandom(4096 * 5 + 7),      # 6 chunks
        "b.bin": os.urandom(4096 * 3),          # exactly 3 chunks
        "c.bin": b"",                           # 1 (empty) chunk
        "d.bin": os.urandom(10),                # 1 chunk
        "meta": b"x" * 100,
    }
    out, manifest = _write(tmp_path, inner, chunk_size=4096, key=signing_key)

    enc = [nonce for op, _kid, nonce in _SpyAESGCM.calls if op == "enc"]
    assert len(enc) == sum(f["chunks"] for f in manifest["payload_files"])
    assert len(enc) == len(set(enc)), "a GCM nonce was reused during export"

    # nonce == 4-byte bundle prefix || 8-byte big-endian global chunk counter,
    # counter strictly 0,1,2,... across the whole payload
    prefix = bytes.fromhex(manifest["cipher"]["nonce_prefix"])
    assert len(prefix) == 4
    for i, nonce in enumerate(enc):
        assert nonce == prefix + i.to_bytes(8, "big")

    # a single key was used for the whole bundle
    assert len({kid for _op, kid, _n in _SpyAESGCM.calls}) == 1

    # and decryption regenerates the identical nonce sequence
    _SpyAESGCM.calls = []
    bundle.extract_bundle(out, PW, tmp_path / "x")
    dec = [nonce for op, _kid, nonce in _SpyAESGCM.calls if op == "dec"]
    assert dec == enc


def test_nonce_prefix_differs_between_two_exports(tmp_path, signing_key):
    inner = {"a.bin": b"hello world" * 10}
    _o1, m1 = _write(tmp_path, inner, chunk_size=64, key=signing_key, name="1.cortexdf")
    _o2, m2 = _write(tmp_path, inner, chunk_size=64, key=signing_key, name="2.cortexdf")
    assert m1["cipher"]["nonce_prefix"] != m2["cipher"]["nonce_prefix"]
    assert m1["kdf"]["salt"] != m2["kdf"]["salt"]


# --------------------------------------------------------------------------- #
# round-trip byte identity, multi-chunk
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("size", [
    0, 1, 4096, 4096 * 3,                       # boundary cases
    4096 * 3 + 123,                             # spans 3 chunk boundaries (4 chunks)
    4096 * 9 + 4095,                            # spans 9 boundaries
])
def test_round_trip_is_byte_identical(tmp_path, signing_key, size):
    payload = os.urandom(size)
    src = tmp_path / "evidence.raw"
    src.write_bytes(payload)

    out, manifest = _write(
        tmp_path, {"case-data.db": b"tiny", "evidence/e.raw": src},
        chunk_size=4096, key=signing_key,
    )
    pf = {f["name"]: f for f in manifest["payload_files"]}
    assert pf["evidence/e.raw"]["chunks"] == max(1, -(-size // 4096))
    assert pf["evidence/e.raw"]["sha256"] == hashlib.sha256(payload).hexdigest()

    dest = tmp_path / "out"
    extracted = bundle.extract_bundle(out, PW, dest)
    got = extracted.files["evidence/e.raw"].read_bytes()
    assert got == payload
    assert hashlib.sha256(got).hexdigest() == hashlib.sha256(payload).hexdigest()


def test_open_bundle_still_returns_bytes(tmp_path, signing_key):
    out, _ = _write(tmp_path, {"a": b"one", "b/c": b"two"}, chunk_size=16, key=signing_key)
    opened = bundle.open_bundle(out, PW)
    assert opened.files == {"a": b"one", "b/c": b"two"}


# --------------------------------------------------------------------------- #
# truncation is rejected, nothing written
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("keep", [
    lambda n: n - 1,          # drop the last byte (corrupts MANIFEST_LEN trailer)
    lambda n: n - 80,         # into the signature / manifest
    lambda n: n // 2,         # mid-payload: trailer gone entirely
    lambda n: 9,              # header only
])
def test_truncated_bundle_is_rejected_before_any_write(tmp_path, signing_key, keep):
    src = tmp_path / "e.raw"
    src.write_bytes(os.urandom(4096 * 4 + 5))
    out, _ = _write(tmp_path, {"case-data.db": b"x", "evidence/e.raw": src},
                    chunk_size=4096, key=signing_key)

    raw = out.read_bytes()
    out.write_bytes(raw[:keep(len(raw))])

    with pytest.raises(bundle.BundleError):
        bundle.verify_bundle(out)

    dest = tmp_path / "out"
    with pytest.raises(bundle.BundleError):
        bundle.extract_bundle(out, PW, dest)
    assert _files_under(dest) == []


def test_payload_truncation_with_faked_trailer_is_caught(tmp_path, signing_key):
    """Chop the tail off the payload but graft the real trailer back on: the
    payload hash no longer matches what the (signed) manifest declares."""
    src = tmp_path / "e.raw"
    src.write_bytes(os.urandom(4096 * 6))
    out, _ = _write(tmp_path, {"case-data.db": b"x", "evidence/e.raw": src},
                    chunk_size=4096, key=signing_key)

    raw = bytearray(out.read_bytes())
    mlen = int.from_bytes(raw[-4:], "big")
    trailer = bytes(raw[-(4 + 64 + mlen):])          # manifest + sig + len
    body = raw[:-(4 + 64 + mlen)]
    out.write_bytes(bytes(body[:-4096]) + trailer)   # lose one chunk of payload

    with pytest.raises(bundle.BundleVerificationError):
        bundle.verify_bundle(out)


# --------------------------------------------------------------------------- #
# tampered chunk is rejected, nothing written
# --------------------------------------------------------------------------- #
def test_tampered_ciphertext_byte_fails_verification(tmp_path, signing_key):
    src = tmp_path / "e.raw"
    src.write_bytes(os.urandom(4096 * 4))
    out, _ = _write(tmp_path, {"case-data.db": b"x", "evidence/e.raw": src},
                    chunk_size=4096, key=signing_key)

    raw = bytearray(out.read_bytes())
    raw[bundle._HEAD_LEN + 20] ^= 0xFF            # a byte inside the first frame
    out.write_bytes(bytes(raw))

    with pytest.raises(bundle.BundleVerificationError):
        bundle.verify_bundle(out)


def test_tampered_chunk_fails_its_gcm_tag_before_writing_plaintext(tmp_path, signing_key):
    """Skip the up-front payload-hash check and confirm the per-chunk GCM tag is
    what stops a mid-file bit-flip -- and that no plaintext reaches disk."""
    payload = os.urandom(4096 * 5)               # 5 chunks
    src = tmp_path / "e.raw"
    src.write_bytes(payload)
    out, _ = _write(tmp_path, {"case-data.db": b"x", "evidence/e.raw": src},
                    chunk_size=4096, key=signing_key)

    raw = bytearray(out.read_bytes())
    # frame 0 = case-data.db (1 byte -> 1+16 ct). frame 1 starts after
    # [4-byte len][17-byte ct]. Flip a byte well inside frame 2's ciphertext.
    off = bundle._HEAD_LEN + 4 + (1 + 16) + 4 + (4096 + 16) + 4 + 50
    raw[off] ^= 0x01
    out.write_bytes(bytes(raw))

    dest = tmp_path / "out"
    with pytest.raises(bundle.BundleDecryptError) as ei:
        bundle.extract_bundle(out, PW, dest, verify_payload_first=False)
    assert "chunk" in str(ei.value).lower()
    assert _files_under(dest) == [], "a tampered bundle left plaintext on disk"


def test_wrong_passphrase_is_a_clean_decrypt_error(tmp_path, signing_key):
    src = tmp_path / "e.raw"
    src.write_bytes(os.urandom(4096 * 3))
    out, _ = _write(tmp_path, {"case-data.db": b"x", "evidence/e.raw": src},
                    chunk_size=4096, key=signing_key)

    dest = tmp_path / "out"
    with pytest.raises(bundle.BundleDecryptError):
        bundle.extract_bundle(out, "not the passphrase", dest)
    assert _files_under(dest) == []

    assert bundle.peek_bundle(out, PW)["case_id"] == "CASE-2026-0001"
    with pytest.raises(bundle.BundleDecryptError):
        bundle.peek_bundle(out, "nope")


def test_reordered_frames_fail_the_position_aad(tmp_path, signing_key):
    """Two same-size chunks swapped: the chunk-index AAD no longer matches."""
    payload = os.urandom(4096 * 4)
    src = tmp_path / "e.raw"
    src.write_bytes(payload)
    out, _ = _write(tmp_path, {"evidence/e.raw": src}, chunk_size=4096, key=signing_key)

    raw = bytearray(out.read_bytes())
    fl = 4096 + 16                                # ciphertext length of a full chunk
    frame = 4 + fl
    base = bundle._HEAD_LEN
    f1 = bytes(raw[base:base + frame])
    f2 = bytes(raw[base + frame:base + 2 * frame])
    raw[base:base + 2 * frame] = f2 + f1          # swap chunk 0 and chunk 1
    out.write_bytes(bytes(raw))

    dest = tmp_path / "out"
    with pytest.raises(bundle.BundleError):        # payload hash or GCM/AAD
        bundle.extract_bundle(out, PW, dest)
    assert _files_under(dest) == []


# --------------------------------------------------------------------------- #
# peak memory is bounded, not proportional to file size
# --------------------------------------------------------------------------- #
_MEM_CHILD = textwrap.dedent(r"""
    import os, sys, hashlib, tempfile
    sys.path.insert(0, os.getcwd())
    from app.core import bundle, signing

    size = int(sys.argv[1])
    work = tempfile.mkdtemp(prefix="memtest_")
    src = os.path.join(work, "big.raw")
    block = (b"CORTEXDF" * 2048)[:16384]         # 16 KiB
    h = hashlib.sha256()
    with open(src, "wb") as f:
        written = 0
        while written < size:
            n = min(len(block), size - written)
            f.write(block[:n]); h.update(block[:n]); written += n
    src_sha = h.hexdigest()

    key = signing.ensure_keypair(os.path.join(work, "k"))
    out = os.path.join(work, "b.cortexdf")
    bundle.write_bundle(out, {"case-data.db": b"x" * 4096, "evidence/big.raw": src},
                        case_id="C", tool_version="t", schema_migrations=[1],
                        passphrase="pw pw pw pw", signing_key=key)
    dest = os.path.join(work, "extracted")
    ex = bundle.extract_bundle(out, "pw pw pw pw", dest)
    got = ex.files["evidence/big.raw"]
    gh = hashlib.sha256()
    with open(got, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            gh.update(chunk)
    assert gh.hexdigest() == src_sha, "round trip corrupted the file"

    import psutil, shutil
    peak = psutil.Process().memory_info().peak_wset
    shutil.rmtree(work, ignore_errors=True)
    print(peak)
""")


def _child_peak_bytes(size_bytes: int) -> int:
    proc = subprocess.run(
        [sys.executable, "-c", _MEM_CHILD, str(size_bytes)],
        capture_output=True, text=True, cwd=os.getcwd(), timeout=600,
    )
    assert proc.returncode == 0, proc.stderr
    return int(proc.stdout.strip().splitlines()[-1])


def test_peak_memory_does_not_scale_with_evidence_size(tmp_path):
    # the child measures peak RSS with psutil; skip cleanly if it isn't
    # installed (it is not a hard project dependency -- see requirements.txt)
    pytest.importorskip("psutil")
    small = _child_peak_bytes(64 * 1024 * 1024)          # 64 MiB
    large = _child_peak_bytes(1536 * 1024 * 1024)        # 1.5 GiB  (24x bigger)

    mib = 1024 * 1024
    # export + extract of a 1.5 GiB file must stay well under it in RAM
    assert large < 700 * mib, f"peak working set {large/mib:.0f} MiB for a 1.5 GiB file"
    # and it must not grow with the file: a 24x size increase adds < 128 MiB
    assert large - small < 128 * mib, (
        f"peak grew {(large - small)/mib:.0f} MiB going 64 MiB -> 1.5 GiB "
        f"(small={small/mib:.0f}, large={large/mib:.0f})"
    )
