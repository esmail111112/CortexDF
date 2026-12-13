"""Objects rebuilt from evidence are stored *neutralised*, never as raw bytes.

The Network Analyzer reconstructs every complete HTTP object in a capture, and a
capture from an incident routinely carries the attacker's payload. Written to
disk verbatim, that payload is a live executable created by CortexDF: on
2026-09-24 an unmodified ``safecrypt.exe`` (ransomware, carved from
``ransom_traffic.pcapng``) was written to the case folder, the endpoint
antivirus flagged CortexDF.exe as the process that dropped it two seconds
later, killed it and then rolled back everything it had written -- taking the
Windows session down with it. A ``.extracted`` suffix only stops a double-click;
a scanner still sees an ``MZ`` image being written.

So a stored object is: a fixed header (magic, SHA-256 and length of the original
bytes) followed by the original XOR-ed with a 64-byte keystream derived from
that SHA-256. Nothing of the original byte pattern survives on disk, the
transform is its own inverse, and :func:`read_original` checks the recovered
bytes against the recorded hash, so an altered or truncated file is refused
rather than silently returned. ``Net_Files.sha256`` stays the hash of the
*original* object -- the value an investigator compares with threat intel.

The original bytes are re-created only when the investigator explicitly asks for
them (:func:`export_original`).
"""

from __future__ import annotations

import hashlib
import os
from pathlib import Path
from typing import BinaryIO, Union

__all__ = [
    "MAGIC",
    "NEUTRALISED_SUFFIX",
    "HEADER_SIZE",
    "CarvedObjectError",
    "neutralise",
    "write_neutralised",
    "is_neutralised",
    "read_original",
    "export_original",
]

PathLike = Union[str, "os.PathLike[str]"]

MAGIC = b"CDFNEUT1"
# suffix of a stored object: not an extension anything is registered to open
NEUTRALISED_SUFFIX = ".cdfneut"
HEADER_SIZE = len(MAGIC) + 32 + 8        # magic, sha256 digest, original length
_KEY_LABEL = b"CortexDF neutralised object v1"
_CHUNK = 1 << 20


class CarvedObjectError(ValueError):
    """A stored object is not a readable neutralised object, or its content no
    longer matches the hash recorded when it was stored."""


def _keystream(digest: bytes) -> bytes:
    k1 = hashlib.sha256(_KEY_LABEL + digest).digest()
    return k1 + hashlib.sha256(digest + k1).digest()      # 64 bytes


def _xor(data: bytes, key: bytes, start: int = 0) -> bytes:
    """``data`` XOR the repeating ``key``, aligned as if ``data`` began at
    offset ``start`` of the whole object."""
    if not data:
        return b""
    shift = start % len(key)
    rolled = key[shift:] + key[:shift]
    reps = -(-len(data) // len(rolled))
    stream = (rolled * reps)[:len(data)]
    x = int.from_bytes(data, "little") ^ int.from_bytes(stream, "little")
    return x.to_bytes(len(data), "little")


def _header(digest: bytes, length: int) -> bytes:
    return MAGIC + digest + int(length).to_bytes(8, "big")


def neutralise(content: bytes) -> bytes:
    """The complete stored form of ``content`` (header + transformed bytes)."""
    digest = hashlib.sha256(content).digest()
    key = _keystream(digest)
    out = bytearray(_header(digest, len(content)))
    for i in range(0, len(content), _CHUNK):
        out += _xor(content[i:i + _CHUNK], key, i)
    return bytes(out)


def write_neutralised(fh: BinaryIO, content: bytes) -> None:
    """Stream the stored form of ``content`` into an open binary file."""
    digest = hashlib.sha256(content).digest()
    key = _keystream(digest)
    fh.write(_header(digest, len(content)))
    for i in range(0, len(content), _CHUNK):
        fh.write(_xor(content[i:i + _CHUNK], key, i))


def is_neutralised(path: PathLike) -> bool:
    try:
        with open(path, "rb") as fh:
            return fh.read(len(MAGIC)) == MAGIC
    except OSError:
        return False


def _decode(fh: BinaryIO, sink) -> str:
    head = fh.read(HEADER_SIZE)
    if len(head) < HEADER_SIZE or not head.startswith(MAGIC):
        raise CarvedObjectError("not a CortexDF neutralised object")
    digest = head[len(MAGIC):len(MAGIC) + 32]
    length = int.from_bytes(head[len(MAGIC) + 32:], "big")
    key = _keystream(digest)
    h = hashlib.sha256()
    pos = 0
    while True:
        block = fh.read(_CHUNK)
        if not block:
            break
        plain = _xor(block, key, pos)
        pos += len(block)
        h.update(plain)
        sink(plain)
    if pos != length or h.digest() != digest:
        raise CarvedObjectError(
            f"stored object is damaged: {pos:,} of {length:,} bytes, and its content "
            "no longer matches the SHA-256 recorded when it was stored")
    return digest.hex()


def read_original(path: PathLike) -> bytes:
    """The original object bytes, verified against the stored hash.

    Objects written by CortexDF before 1.0.8 were stored raw; those are
    returned as they are."""
    with open(path, "rb") as fh:
        if fh.read(len(MAGIC)) != MAGIC:
            fh.seek(0)
            return fh.read()
        fh.seek(0)
        parts: list = []
        _decode(fh, parts.append)
        return b"".join(parts)


def export_original(path: PathLike, dest: PathLike) -> str:
    """Write the verified original bytes of a stored object to ``dest``.

    Returns the SHA-256 of what was written. Nothing is left at ``dest`` when
    the stored object fails verification. ``dest`` then holds whatever the
    object is -- possibly live malware -- which is why this runs only on an
    explicit investigator action."""
    dest = Path(dest)
    tmp = dest.with_name(dest.name + ".part")
    try:
        with open(path, "rb") as src, open(tmp, "wb") as out:
            if src.read(len(MAGIC)) != MAGIC:        # a pre-1.0.8 raw object
                src.seek(0)
                h = hashlib.sha256()
                for block in iter(lambda: src.read(_CHUNK), b""):
                    h.update(block)
                    out.write(block)
                sha = h.hexdigest()
            else:
                src.seek(0)
                sha = _decode(src, out.write)
        os.replace(tmp, dest)
        return sha
    except BaseException:
        try:
            tmp.unlink()
        except OSError:
            pass
        raise
