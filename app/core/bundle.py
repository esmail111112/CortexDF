"""The ``.cortexdf`` export-bundle container -- NOT a renamed ZIP.

Format version 2 (streaming / chunked)
--------------------------------------
Everything is processed in fixed-size chunks so peak memory during export *and*
import is bounded by one chunk (~64 MiB) regardless of evidence-file size. A
15 GB memory image no longer means 15 GB (let alone 3x that) of RAM.

Single-file layout (all offsets from byte 0)::

    MAGIC            8 bytes    b"CORTEXDF"
    FORMAT_VERSION   1 byte     2
    PAYLOAD          variable   a sequence of frames, one per chunk:
                                    FRAME_LEN  uint32 BE   (len of CIPHERTEXT)
                                    CIPHERTEXT FRAME_LEN    AES-256-GCM output
                                                           (chunk plaintext + 16-byte tag)
                                files appear in the order listed in the manifest's
                                ``payload_files``; each file is 1..N consecutive frames
    MANIFEST         M bytes    UTF-8 JSON, PLAINTEXT (a recipient reads metadata and
                                verifies the signature before decrypting anything)
    SIGNATURE        64 bytes   Ed25519 over  MAGIC || FORMAT_VERSION || MANIFEST
                                || payload_sha256 (32 raw bytes)
    MANIFEST_LEN     4 bytes    uint32 BE -- a trailer, so a reader can seek from EOF
                                to find the manifest without scanning the payload

``payload_sha256`` (hex, in the manifest) is the SHA-256 of the whole PAYLOAD
region (every frame, length prefixes included). Tamper with any ciphertext byte
-> that hash mismatches AND the affected chunk's GCM tag fails. Tamper with the
manifest -> the signature fails. Truncate the file -> the trailer is unreadable
or the payload is shorter than the manifest declares. Every case is caught by
:func:`verify_bundle` before anything is decrypted or written.

Chunk encryption
----------------
One AES-256 key = ``scrypt(passphrase)``. One random 4-byte ``nonce_prefix`` per
bundle. The 96-bit GCM nonce for chunk *k* (counted across the entire payload,
starting at 0) is ``nonce_prefix || k`` as an 8-byte big-endian counter. The
counter is strictly monotonic and never resets, so **no nonce is ever reused
under the key** -- the one cryptographic invariant that must hold. Each chunk
also carries associated data ``name || 0x1f || chunk_index`` binding it to its
file and position, so a reordered or swapped frame fails authentication.

Format version 1 (legacy, read-only)
------------------------------------
The original "read whole file -> tar in memory -> encrypt whole tar" container.
Still readable (:func:`verify_bundle` / :func:`open_bundle` dispatch on the
version byte) so old metadata-mode bundles keep importing; never written any
more. A v1 *full-evidence* bundle for a multi-GB image could not be produced on
a typical machine anyway.

Key derivation: scrypt(passphrase) -> 32-byte AES key. The passphrase is
supplied by the investigator at export time and never stored.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import tarfile
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Dict, Iterator, List, Optional, Union

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from app.core import signing

__all__ = [
    "MAGIC", "FORMAT_VERSION", "LEGACY_FORMAT_VERSION", "DEFAULT_CHUNK_SIZE",
    "write_bundle", "read_manifest", "verify_bundle", "peek_bundle",
    "extract_bundle", "open_bundle",
    "ExtractedBundle", "OpenedBundle",
    "BundleError", "BundleVerificationError", "BundleDecryptError",
]

MAGIC = b"CORTEXDF"
FORMAT_VERSION = 2
LEGACY_FORMAT_VERSION = 1

_SCRYPT_N = 2 ** 15
_SCRYPT_R = 8
_SCRYPT_P = 1

# 64 MiB: big enough that per-chunk AES-GCM + I/O overhead is negligible, small
# enough that a couple of chunks in flight is a trivial memory footprint.
DEFAULT_CHUNK_SIZE = 64 * 1024 * 1024

_MAGIC_LEN = len(MAGIC)
_VERSION_LEN = 1
_HEAD_LEN = _MAGIC_LEN + _VERSION_LEN            # magic + version
_FRAME_LEN_BYTES = 4                             # uint32 BE per-frame length prefix
_GCM_TAG_LEN = 16
_NONCE_PREFIX_LEN = 4
_NONCE_COUNTER_LEN = 8
_SIG_LEN = 64
_MANIFEST_LEN_BYTES = 4
_STREAM_READ = 1024 * 1024                       # 1 MiB reads for the hash passes

# -- v1 (legacy) constants
_V1_HEADER_FIXED = _MAGIC_LEN + 1 + 4            # magic + version + manifest_len


class BundleError(RuntimeError):
    pass


class BundleVerificationError(BundleError):
    """Signature / content-hash / structure check failed -- do NOT import."""


class BundleDecryptError(BundleError):
    """Wrong passphrase, or a chunk's ciphertext/tag is corrupt."""


# a small in-memory blob or an on-disk file to stream from
InnerSource = Union[bytes, bytearray, "os.PathLike[str]", str, Path]


# --------------------------------------------------------------------------- #
# shared helpers
# --------------------------------------------------------------------------- #
def _derive_key(passphrase: str, salt: bytes) -> bytes:
    return Scrypt(salt=salt, length=32, n=_SCRYPT_N, r=_SCRYPT_R, p=_SCRYPT_P).derive(
        passphrase.encode("utf-8")
    )


def _nonce(prefix: bytes, counter: int) -> bytes:
    """96-bit GCM nonce for one chunk: 4-byte bundle prefix + 8-byte BE counter.

    The counter is global across the whole payload and strictly increasing, so
    the (key, nonce) pair is unique for every chunk of every file.
    """
    return prefix + counter.to_bytes(_NONCE_COUNTER_LEN, "big")


def _aad(name: str, chunk_index: int) -> bytes:
    """Associated data binding a chunk to its file + position in that file."""
    return name.encode("utf-8") + b"\x1f" + chunk_index.to_bytes(4, "big")


def _chunk_count(size: int, chunk_size: int) -> int:
    """Frames a file of ``size`` bytes occupies (a 0-byte file still gets one)."""
    if size <= 0:
        return 1
    return (size + chunk_size - 1) // chunk_size


def _iter_plaintext_chunks(src: InnerSource, chunk_size: int) -> Iterator[bytes]:
    """Yield ``src`` in <=``chunk_size`` blocks; always at least one block."""
    if isinstance(src, (bytes, bytearray)):
        if not src:
            yield b""
            return
        for i in range(0, len(src), chunk_size):
            yield bytes(src[i:i + chunk_size])
        return
    produced = False
    with open(os.fspath(src), "rb") as fh:
        while True:
            block = fh.read(chunk_size)
            if not block:
                if not produced:
                    yield b""
                return
            produced = True
            yield block


def _safe_relative(name: str) -> Path:
    """Validate an inner-file name and return it as a relative Path.

    Rejects absolute paths, drive letters, NUL, and any ``..`` / empty
    component (checking both separators, not just the host's) so a tampered
    manifest cannot make extraction write outside ``dest_dir``.
    """
    raw = str(name)
    parts = [seg for seg in raw.replace("\\", "/").split("/") if seg not in ("", ".")]
    if (not parts or "\x00" in raw or raw.startswith("/")
            or ":" in raw.replace("\\", "/").split("/")[0]
            or any(seg == ".." for seg in parts)):
        raise BundleVerificationError(f"unsafe inner file name in bundle: {name!r}")
    return Path(*parts)


# --------------------------------------------------------------------------- #
# write  (always v2)
# --------------------------------------------------------------------------- #
def write_bundle(
    out_path: Path | str,
    inner_files: Dict[str, InnerSource],
    *,
    case_id: str,
    tool_version: str,
    schema_migrations: list,
    passphrase: str,
    signing_key,
    extra: Optional[dict] = None,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
    os_urandom: Optional[Callable[[int], bytes]] = None,
) -> dict:
    """Build the encrypted, signed, **streaming** bundle.

    ``inner_files`` maps an inner path to either ``bytes`` (small synthesized
    content) or a filesystem path (streamed chunk-by-chunk, never fully read).
    Returns the manifest that was written.
    """
    rnd = os_urandom or os.urandom
    if not passphrase:
        raise BundleError("a passphrase is required to export a bundle")
    if chunk_size <= 0:
        raise BundleError("chunk_size must be positive")

    salt = rnd(16)
    nonce_prefix = rnd(_NONCE_PREFIX_LEN)
    key = _derive_key(passphrase, salt)
    aes = AESGCM(key)

    names = sorted(inner_files)
    payload_hasher = hashlib.sha256()
    payload_files: List[dict] = []
    counter = 0

    out = Path(out_path)
    tmp_out = out.with_name(out.name + f".part-{os.getpid()}-{int(time.time()*1000)}")
    try:
        with open(tmp_out, "wb") as fh:
            fh.write(MAGIC)
            fh.write(bytes([FORMAT_VERSION]))

            for name in names:
                src = inner_files[name]
                file_hasher = hashlib.sha256()
                size = 0
                chunks = 0
                for plain in _iter_plaintext_chunks(src, chunk_size):
                    ct = aes.encrypt(_nonce(nonce_prefix, counter), plain, _aad(name, chunks))
                    frame_len = len(ct).to_bytes(_FRAME_LEN_BYTES, "big")
                    fh.write(frame_len)
                    fh.write(ct)
                    payload_hasher.update(frame_len)
                    payload_hasher.update(ct)
                    file_hasher.update(plain)
                    size += len(plain)
                    chunks += 1
                    counter += 1
                payload_files.append({
                    "name": name,
                    "size": size,
                    "sha256": file_hasher.hexdigest(),
                    "chunks": chunks,
                })

            payload_sha256 = payload_hasher.hexdigest()

            pub_pem = signing.public_pem(signing_key)
            manifest = {
                "tool": "CortexDF",
                "tool_version": tool_version,
                "format_version": FORMAT_VERSION,
                "created_at": time.strftime("%Y-%m-%dT%H:%M:%S.000000Z", time.gmtime()),
                "case_id": case_id,
                "schema_migrations": list(schema_migrations),
                "kdf": {"algo": "scrypt", "n": _SCRYPT_N, "r": _SCRYPT_R, "p": _SCRYPT_P,
                        "salt": salt.hex()},
                "cipher": {
                    "algo": "AES-256-GCM",
                    "mode": "chunked-stream",
                    "chunk_size": chunk_size,
                    "nonce_prefix": nonce_prefix.hex(),
                    "nonce_scheme": "nonce_prefix(4) || chunk_counter(8, big-endian); "
                                    "counter increments once per chunk across the whole "
                                    "payload, starting at 0",
                },
                "payload_sha256": payload_sha256,
                "payload_files": payload_files,
                "signer_fingerprint": signing.fingerprint(pub_pem),
                "signer_public_key": pub_pem.decode("ascii"),
            }
            manifest.update(extra or {})

            manifest_bytes = json.dumps(manifest, sort_keys=True).encode("utf-8")
            signed_blob = (MAGIC + bytes([FORMAT_VERSION]) + manifest_bytes
                           + bytes.fromhex(payload_sha256))
            signature = signing.sign(signing_key, signed_blob)

            fh.write(manifest_bytes)
            fh.write(signature)
            fh.write(len(manifest_bytes).to_bytes(_MANIFEST_LEN_BYTES, "big"))
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_out, out)
    except BaseException:
        try:
            os.unlink(tmp_out)
        except OSError:
            pass
        raise
    return manifest


# --------------------------------------------------------------------------- #
# read -- v2 structure parsing
# --------------------------------------------------------------------------- #
@dataclass
class _V2Layout:
    version: int
    manifest_bytes: bytes
    manifest: dict
    signature: bytes
    payload_start: int
    payload_end: int          # exclusive


def _peek_version(fh) -> int:
    fh.seek(0)
    head = fh.read(_HEAD_LEN)
    if len(head) < _HEAD_LEN or head[:_MAGIC_LEN] != MAGIC:
        raise BundleVerificationError("not a .cortexdf bundle (bad magic)")
    return head[_MAGIC_LEN]


def _read_v2_layout(fh) -> _V2Layout:
    version = _peek_version(fh)
    if version != FORMAT_VERSION:
        raise BundleVerificationError(f"unsupported bundle format version {version}")

    fsize = fh.seek(0, os.SEEK_END)
    min_size = _HEAD_LEN + _MANIFEST_LEN_BYTES + _SIG_LEN
    if fsize < min_size:
        raise BundleVerificationError("bundle truncated (smaller than a valid header)")

    fh.seek(fsize - _MANIFEST_LEN_BYTES)
    mlen = int.from_bytes(fh.read(_MANIFEST_LEN_BYTES), "big")
    manifest_start = fsize - _MANIFEST_LEN_BYTES - _SIG_LEN - mlen
    if mlen <= 0 or manifest_start < _HEAD_LEN:
        raise BundleVerificationError("bundle truncated or corrupt (bad manifest length)")

    fh.seek(manifest_start)
    manifest_bytes = fh.read(mlen)
    signature = fh.read(_SIG_LEN)
    if len(manifest_bytes) != mlen or len(signature) != _SIG_LEN:
        raise BundleVerificationError("bundle truncated (manifest / signature)")
    try:
        manifest = json.loads(manifest_bytes)
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise BundleVerificationError(f"corrupt manifest: {exc}")

    return _V2Layout(
        version=version, manifest_bytes=manifest_bytes, manifest=manifest,
        signature=signature, payload_start=_HEAD_LEN, payload_end=manifest_start,
    )


def _verify_v2(fh, layout: _V2Layout, expected_fingerprint: Optional[str]) -> dict:
    manifest = layout.manifest
    try:
        pub = signing.load_public_key(manifest["signer_public_key"].encode("ascii"))
    except Exception as exc:
        raise BundleVerificationError(f"bad signer public key in manifest: {exc}")

    payload_sha256 = manifest.get("payload_sha256", "")
    signed_blob = (MAGIC + bytes([layout.version]) + layout.manifest_bytes
                   + bytes.fromhex(payload_sha256 or ""))
    if not signing.verify(pub, layout.signature, signed_blob):
        raise BundleVerificationError(
            "signature check failed -- bundle was altered after export "
            "(or signed by a different key)")

    h = hashlib.sha256()
    remaining = layout.payload_end - layout.payload_start
    if remaining < 0:
        raise BundleVerificationError("bundle corrupt (negative payload length)")
    fh.seek(layout.payload_start)
    while remaining:
        block = fh.read(min(_STREAM_READ, remaining))
        if not block:
            raise BundleVerificationError(
                "bundle truncated (payload shorter than the manifest declares)")
        h.update(block)
        remaining -= len(block)
    if h.hexdigest() != payload_sha256:
        raise BundleVerificationError("payload hash mismatch -- ciphertext was altered")

    if expected_fingerprint and manifest.get("signer_fingerprint") != expected_fingerprint:
        raise BundleVerificationError(
            f"signer fingerprint {manifest.get('signer_fingerprint')!r} does not match "
            f"the expected {expected_fingerprint!r}")
    return manifest


def read_manifest(path: Path | str) -> dict:
    """Parse the plaintext manifest WITHOUT verifying or decrypting anything."""
    with open(path, "rb") as fh:
        version = _peek_version(fh)
        if version == LEGACY_FORMAT_VERSION:
            return _v1_read_parts(Path(path))[2]
        return _read_v2_layout(fh).manifest


def verify_bundle(path: Path | str, *, expected_fingerprint: Optional[str] = None) -> dict:
    """Verify signature + payload hash + structural integrity. No decryption.

    Raises :class:`BundleVerificationError`. Call this before prompting for a
    passphrase.
    """
    with open(path, "rb") as fh:
        version = _peek_version(fh)
        if version == LEGACY_FORMAT_VERSION:
            return _verify_v1(Path(path), expected_fingerprint)
        layout = _read_v2_layout(fh)
        return _verify_v2(fh, layout, expected_fingerprint)


# --------------------------------------------------------------------------- #
# decrypt / extract  (streaming)
# --------------------------------------------------------------------------- #
@dataclass
class ExtractedBundle:
    manifest: dict
    dir: Path
    files: Dict[str, Path] = field(default_factory=dict)   # inner name -> extracted path


def peek_bundle(path: Path | str, passphrase: str) -> dict:
    """Verify, then decrypt **only the first chunk** to confirm the passphrase.

    Cheap check for a pre-import preview: raises :class:`BundleDecryptError` on a
    wrong passphrase without materialising any evidence file.
    """
    with open(path, "rb") as fh:
        version = _peek_version(fh)
        if version == LEGACY_FORMAT_VERSION:
            return _open_bundle_v1(Path(path), passphrase).manifest
        layout = _read_v2_layout(fh)
        manifest = _verify_v2(fh, layout, None)

        files_meta = manifest.get("payload_files") or []
        if not files_meta:
            return manifest
        key = _derive_key(passphrase, bytes.fromhex(manifest["kdf"]["salt"]))
        prefix = bytes.fromhex(manifest["cipher"]["nonce_prefix"])
        fh.seek(layout.payload_start)
        flen = int.from_bytes(fh.read(_FRAME_LEN_BYTES), "big")
        ct = fh.read(flen)
        try:
            AESGCM(key).decrypt(_nonce(prefix, 0), ct, _aad(files_meta[0]["name"], 0))
        except InvalidTag:
            raise BundleDecryptError(
                "could not decrypt -- wrong passphrase, or the bundle is corrupt")
    return manifest


def extract_bundle(
    path: Path | str,
    passphrase: str,
    dest_dir: Path | str,
    *,
    expected_fingerprint: Optional[str] = None,
    verify_payload_first: bool = True,
) -> ExtractedBundle:
    """Verify, then stream every inner file into ``dest_dir/<inner name>``.

    Each chunk is authenticated (GCM tag, plus the file/position AAD) **before**
    its plaintext is written; each file's running SHA-256, byte count and chunk
    count are checked against the manifest as its last chunk lands. Any failure
    deletes whatever was written and raises -- a truncated or tampered bundle
    never yields a partial evidence file.

    Peak memory is one chunk of plaintext + one of ciphertext, whatever the file
    size.
    """
    dest = Path(dest_dir)
    dest.mkdir(parents=True, exist_ok=True)

    with open(path, "rb") as fh:
        version = _peek_version(fh)
        if version == LEGACY_FORMAT_VERSION:
            opened = _open_bundle_v1(Path(path), passphrase)
            out: Dict[str, Path] = {}
            for name, data in opened.files.items():
                fp = dest / _safe_relative(name)
                fp.parent.mkdir(parents=True, exist_ok=True)
                fp.write_bytes(data)
                out[name] = fp
            return ExtractedBundle(manifest=opened.manifest, dir=dest, files=out)

        layout = _read_v2_layout(fh)
        if verify_payload_first:
            _verify_v2(fh, layout, expected_fingerprint)
        else:
            # still need signer + fingerprint check + a parsed manifest
            _verify_v2_signature_only(layout, expected_fingerprint)
        manifest = layout.manifest

        key = _derive_key(passphrase, bytes.fromhex(manifest["kdf"]["salt"]))
        prefix = bytes.fromhex(manifest["cipher"]["nonce_prefix"])
        aes = AESGCM(key)
        files_meta = manifest.get("payload_files") or []

        out = {}
        written: List[Path] = []
        counter = 0
        fh.seek(layout.payload_start)
        try:
            for fm in files_meta:
                name = fm["name"]
                exp_size = int(fm["size"])
                exp_sha = fm["sha256"]
                exp_chunks = int(fm["chunks"])
                target = dest / _safe_relative(name)
                target.parent.mkdir(parents=True, exist_ok=True)
                written.append(target)   # tracked for cleanup even if it fails mid-write

                file_hasher = hashlib.sha256()
                size = 0
                with open(target, "wb") as w:
                    for idx in range(exp_chunks):
                        header = fh.read(_FRAME_LEN_BYTES)
                        if len(header) < _FRAME_LEN_BYTES:
                            raise BundleVerificationError(
                                f"bundle truncated inside {name!r} (frame header)")
                        flen = int.from_bytes(header, "big")
                        ct = fh.read(flen)
                        if len(ct) < flen:
                            raise BundleVerificationError(
                                f"bundle truncated inside {name!r} (frame body)")
                        try:
                            plain = aes.decrypt(_nonce(prefix, counter), ct, _aad(name, idx))
                        except InvalidTag:
                            raise BundleDecryptError(
                                f"chunk {idx} of {name!r} failed authentication -- "
                                "wrong passphrase, or the bundle was tampered with / "
                                "truncated")
                        w.write(plain)
                        file_hasher.update(plain)
                        size += len(plain)
                        counter += 1

                if size != exp_size:
                    raise BundleVerificationError(
                        f"{name!r} size mismatch after extraction "
                        f"(manifest {exp_size}, got {size})")
                if file_hasher.hexdigest() != exp_sha:
                    raise BundleVerificationError(
                        f"{name!r} content hash mismatch after extraction")
                out[name] = target
        except BaseException:
            for p in written:
                try:
                    p.unlink()
                except OSError:
                    pass
            raise

    return ExtractedBundle(manifest=manifest, dir=dest, files=out)


def _verify_v2_signature_only(layout: _V2Layout, expected_fingerprint: Optional[str]) -> dict:
    manifest = layout.manifest
    try:
        pub = signing.load_public_key(manifest["signer_public_key"].encode("ascii"))
    except Exception as exc:
        raise BundleVerificationError(f"bad signer public key in manifest: {exc}")
    payload_sha256 = manifest.get("payload_sha256", "")
    signed_blob = (MAGIC + bytes([layout.version]) + layout.manifest_bytes
                   + bytes.fromhex(payload_sha256 or ""))
    if not signing.verify(pub, layout.signature, signed_blob):
        raise BundleVerificationError("signature check failed")
    if expected_fingerprint and manifest.get("signer_fingerprint") != expected_fingerprint:
        raise BundleVerificationError("signer fingerprint mismatch")
    return manifest


# --------------------------------------------------------------------------- #
# open_bundle -- backward-compatible "everything into memory" helper
# --------------------------------------------------------------------------- #
@dataclass
class OpenedBundle:
    manifest: dict
    files: Dict[str, bytes]      # inner path -> bytes


def open_bundle(path: Path | str, passphrase: str) -> OpenedBundle:
    """Verify, decrypt and return every inner file **in memory**.

    Kept for callers and tests that want the whole thing as bytes; it
    materialises everything, so for a full-evidence bundle prefer
    :func:`extract_bundle`. On any failure nothing is written to disk.
    """
    with open(path, "rb") as fh:
        version = _peek_version(fh)
    if version == LEGACY_FORMAT_VERSION:
        return _open_bundle_v1(Path(path), passphrase)

    with tempfile.TemporaryDirectory(prefix="cortexdf_open_") as td:
        extracted = extract_bundle(path, passphrase, td)
        files = {name: Path(p).read_bytes() for name, p in extracted.files.items()}
    return OpenedBundle(manifest=extracted.manifest, files=files)


# --------------------------------------------------------------------------- #
# format version 1 -- legacy read path (never written any more)
# --------------------------------------------------------------------------- #
def _v1_tar_bytes(files: Dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tar:
        for name in sorted(files):
            data = files[name]
            info = tarfile.TarInfo(name=name)
            info.size = len(data)
            info.mtime = 0
            tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def _v1_untar(data: bytes) -> Dict[str, bytes]:
    out: Dict[str, bytes] = {}
    with tarfile.open(fileobj=io.BytesIO(data), mode="r") as tar:
        for m in tar.getmembers():
            if not m.isfile():
                continue
            f = tar.extractfile(m)
            out[m.name] = f.read() if f else b""
    return out


def _v1_read_parts(path: Path):
    raw = Path(path).read_bytes()
    if len(raw) < _V1_HEADER_FIXED or raw[:_MAGIC_LEN] != MAGIC:
        raise BundleVerificationError("not a .cortexdf bundle (bad magic)")
    version = raw[_MAGIC_LEN]
    if version != LEGACY_FORMAT_VERSION:
        raise BundleVerificationError(f"unsupported bundle format version {version}")
    mlen = int.from_bytes(raw[_MAGIC_LEN + 1:_V1_HEADER_FIXED], "big")
    m_start = _V1_HEADER_FIXED
    m_end = m_start + mlen
    sig_end = m_end + _SIG_LEN
    if len(raw) < sig_end:
        raise BundleVerificationError("bundle truncated (header/signature)")
    manifest_bytes = raw[m_start:m_end]
    signature = raw[m_end:sig_end]
    ciphertext = raw[sig_end:]
    try:
        manifest = json.loads(manifest_bytes)
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise BundleVerificationError(f"corrupt manifest: {exc}")
    return version, manifest_bytes, manifest, signature, ciphertext


def _verify_v1(path: Path, expected_fingerprint: Optional[str]) -> dict:
    version, manifest_bytes, manifest, signature, ciphertext = _v1_read_parts(path)
    try:
        pub = signing.load_public_key(manifest["signer_public_key"].encode("ascii"))
    except Exception as exc:
        raise BundleVerificationError(f"bad signer public key in manifest: {exc}")

    payload_sha256 = manifest.get("payload_sha256", "")
    signed_blob = MAGIC + bytes([version]) + manifest_bytes + bytes.fromhex(payload_sha256 or "")
    if not signing.verify(pub, signature, signed_blob):
        raise BundleVerificationError("signature check failed -- bundle was altered "
                                      "after export (or signed by a different key)")
    if hashlib.sha256(ciphertext).hexdigest() != payload_sha256:
        raise BundleVerificationError("payload hash mismatch -- ciphertext was altered")
    if expected_fingerprint and manifest.get("signer_fingerprint") != expected_fingerprint:
        raise BundleVerificationError(
            f"signer fingerprint {manifest.get('signer_fingerprint')!r} does not match "
            f"the expected {expected_fingerprint!r}")
    return manifest


def _open_bundle_v1(path: Path, passphrase: str) -> OpenedBundle:
    manifest = _verify_v1(path, None)
    _, _, _, _, ciphertext = _v1_read_parts(path)

    salt = bytes.fromhex(manifest["kdf"]["salt"])
    nonce = bytes.fromhex(manifest["cipher"]["nonce"])
    key = _derive_key(passphrase, salt)
    try:
        tar_bytes = AESGCM(key).decrypt(nonce, ciphertext, None)
    except InvalidTag:
        raise BundleDecryptError("could not decrypt -- wrong passphrase, or the "
                                 "bundle is corrupt")

    if hashlib.sha256(tar_bytes).hexdigest() != manifest.get("plaintext_sha256"):
        raise BundleVerificationError("decrypted content hash mismatch")

    files = _v1_untar(tar_bytes)
    for name, digest in manifest.get("inner_sha256", {}).items():
        if name not in files:
            raise BundleVerificationError(f"bundle is missing declared file {name!r}")
        if hashlib.sha256(files[name]).hexdigest() != digest:
            raise BundleVerificationError(f"inner file {name!r} hash mismatch")
    return OpenedBundle(manifest=manifest, files=files)
