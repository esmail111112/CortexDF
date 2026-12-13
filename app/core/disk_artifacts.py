"""Where the disk sub-modules get their raw material.

Two providers behind one interface so the analyzer code is identical whether
the evidence is a full disk image or a folder of artifacts an examiner already
carved out:

  * :class:`ImageArtifacts` -- open a disk image read-only (raw or E01), work
    out its layout (:func:`~app.core.disk_image.inspect_image`), then walk the
    NTFS volume for ``$MFT`` / ``Windows\\Prefetch`` / registry hives, or list
    the files of an ext2/3/4 volume.
  * :class:`LooseArtifacts` -- a standalone ``$MFT`` file and/or directories of
    ``.pf`` files and hive files. Also what the tests use.

NTFS artifact location is deliberately robust against real images:
  * path components match case-insensitively (XP writes ``WINDOWS\\system32``);
  * user hives are looked for under ``Users\\`` (Vista+) *and*
    ``Documents and Settings\\`` (XP / 2003);
  * if ``dissect.ntfs`` cannot load the volume's metadata files ($Secure,
    $UsnJrnl) the volume is re-opened from its $MFT alone;
  * if a directory index ($I30) cannot be read, the directory's children are
    found by scanning $MFT records for their parent reference instead.
Every such fallback is recorded in :attr:`ImageArtifacts.notes`, and every file
that could not be read in :attr:`ImageArtifacts.unreadable`, so the analyzer
reports them instead of silently producing fewer rows.

The analyzer never opens the evidence path itself -- it receives a provider,
already built from the verified path handed back by
``CaseManager.open_evidence_for_analysis``.
"""

from __future__ import annotations

import shutil
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import BinaryIO, Callable, Dict, Iterator, List, Optional, Set, Tuple

from app.core.disk_image import (
    DiskImageError,
    ImageLayout,
    NoNtfsVolumeError,
    Volume,
    ewf_segment_set,
    identify_container,
    inspect_image,
    open_image,
)
from app.core.fileops import safe_component

__all__ = ["ImageArtifacts", "LooseArtifacts", "MftSource", "DiskArtifactError"]

_PREFETCH_DIR = ("Windows", "Prefetch")
_CONFIG_DIR = ("Windows", "System32", "config")
_CONFIG_HIVES = ("SYSTEM", "SOFTWARE", "SAM")
_PROFILE_ROOTS = (("Users",), ("Documents and Settings",))
_ROOT_SEGMENT = 5

# (name, read-the-file callable, is_directory)
DirEntry = Tuple[str, Callable[[], bytes], bool]


class DiskArtifactError(Exception):
    pass


@dataclass
class MftSource:
    kind: str                       # "stream" | "volume"
    partition_index: int = 0
    other_ntfs_partitions: int = 0  # count of NTFS volumes NOT analysed (-> WARNING)
    stream: Optional[BinaryIO] = None
    ntfs: object = None


@dataclass
class LooseArtifacts:
    mft_path: Optional[Path] = None
    prefetch_dir: Optional[Path] = None
    hive_dir: Optional[Path] = None
    _open: List[BinaryIO] = field(default_factory=list)

    def __post_init__(self) -> None:
        self.mft_path = Path(self.mft_path) if self.mft_path else None
        self.prefetch_dir = Path(self.prefetch_dir) if self.prefetch_dir else None
        self.hive_dir = Path(self.hive_dir) if self.hive_dir else None

    @contextmanager
    def mft_source(self) -> Iterator[Optional[MftSource]]:
        if not self.mft_path or not self.mft_path.is_file():
            yield None
            return
        fh = open(self.mft_path, "rb")
        try:
            yield MftSource(kind="stream", stream=fh)
        finally:
            fh.close()

    def iter_prefetch(self) -> Iterator[Tuple[str, bytes]]:
        if not self.prefetch_dir or not self.prefetch_dir.is_dir():
            return
        for pf in sorted(self.prefetch_dir.glob("*.pf")):
            yield pf.name, pf.read_bytes()

    def iter_hives(self, dest_dir: Path) -> Iterator[Tuple[str, Path]]:
        if not self.hive_dir or not self.hive_dir.is_dir():
            return
        dest_dir.mkdir(parents=True, exist_ok=True)
        for hive in sorted(self.hive_dir.iterdir()):
            if not hive.is_file():
                continue
            out = dest_dir / hive.name
            shutil.copyfile(hive, out)
            yield hive.name, out


def _open_ntfs_from_mft_only(stream):
    """Open an NTFS volume without $Secure / $UsnJrnl.

    ``dissect.ntfs.NTFS(fh)`` also loads the security descriptor stream and the
    change journal; on a truncated or partly damaged volume those reads fail
    (EOFError) even though the $MFT itself -- all this analyzer needs -- is
    intact. This repeats the library's own $MFT bootstrap (boot sector ->
    $MFT record 0 -> its data runs, extended by an $ATTRIBUTE_LIST) and stops.
    """
    from dissect.ntfs import NTFS
    from dissect.ntfs.c_ntfs import ATTRIBUTE_TYPE_CODE
    from dissect.ntfs.mft import Mft, MftRecord
    from dissect.ntfs.ntfs import _get_dataruns_from_attribute_list

    ntfs = NTFS(boot=stream)
    ntfs.fh = stream
    record = MftRecord.from_fh(
        stream, ntfs.boot_sector.MftStartLcn * ntfs.cluster_size, ntfs=ntfs)
    ntfs.mft = Mft(record.open(), ntfs=ntfs)
    if ATTRIBUTE_TYPE_CODE.ATTRIBUTE_LIST in record.attributes:
        for datarun in _get_dataruns_from_attribute_list(record):
            ntfs.mft.fh.runlist += datarun
    return ntfs


def _volume_stream(fh: BinaryIO, volume: Volume, media_size: int):
    if not volume.offset:
        return fh
    from dissect.util.stream import RangeStream

    size = volume.size or max(0, media_size - volume.offset)
    return RangeStream(fh, volume.offset, size)


@dataclass
class ImageArtifacts:
    image_path: Path
    notes: List[str] = field(default_factory=list, init=False)
    unreadable: Dict[str, List[str]] = field(default_factory=dict, init=False)
    missing_dirs: Set[str] = field(default_factory=set, init=False)
    _layout: Optional[ImageLayout] = field(default=None, init=False, repr=False)
    _mft_children: Optional[dict] = field(default=None, init=False, repr=False)

    def __post_init__(self) -> None:
        self.image_path = Path(self.image_path)

    # -- layout ---------------------------------------------
    def layout(self) -> ImageLayout:
        """Container + partition table + filesystem of every volume (cached).

        Raises :class:`DiskImageError` with an investigator-facing message when
        the image cannot be opened at all.
        """
        if self._layout is None:
            with open_image(self.image_path) as fh:
                layout = inspect_image(fh)
            if identify_container(self.image_path) == "ewf":
                layout.container = "ewf"
                layout.ewf_segments = [s.path.name for s in ewf_segment_set(self.image_path)]
            self._layout = layout
        return self._layout

    def _note(self, message: str) -> None:
        if message not in self.notes:
            self.notes.append(message)

    def _unreadable(self, module: str, message: str) -> None:
        self.unreadable.setdefault(module, []).append(message)

    # -- NTFS -----------------------------------------------
    @contextmanager
    def _ntfs(self):
        layout = self.layout()
        if not layout.ntfs:
            raise NoNtfsVolumeError(f"no NTFS volume in the image: {layout.describe()}")
        volume = layout.ntfs[0]
        with open_image(self.image_path) as fh:
            yield volume, self._open_ntfs(_volume_stream(fh, volume, layout.media_size))

    def _open_ntfs(self, stream):
        from dissect.ntfs import NTFS

        try:
            return NTFS(stream)
        except Exception as exc:
            ntfs = _open_ntfs_from_mft_only(stream)
            self._note(
                "The NTFS volume's metadata files could not all be loaded "
                f"({type(exc).__name__}: {exc}); it was opened from its $MFT alone "
                "(security descriptors and $UsnJrnl skipped). $MFT, Prefetch and "
                "Registry results are unaffected."
            )
            return ntfs

    @contextmanager
    def mft_source(self) -> Iterator[Optional[MftSource]]:
        layout = self.layout()
        if layout.scheme == "standalone-mft":
            with open_image(self.image_path) as fh:
                yield MftSource(kind="stream", stream=fh)
            return
        with self._ntfs() as (volume, ntfs):
            yield MftSource(
                kind="volume",
                partition_index=volume.index,
                other_ntfs_partitions=len(layout.ntfs) - 1,
                ntfs=ntfs,
            )

    def _index_children(self, record) -> Dict[str, Tuple[str, object]]:
        out: Dict[str, Tuple[str, object]] = {}
        for entry in record.iterdir(ignore_dos=True):
            try:
                name = entry.attribute.file_name
            except Exception:
                continue
            if name:
                out.setdefault(name.lower(), (name, entry))
        return out

    def _dir_entries_via_index(self, ntfs, parts) -> Optional[List[DirEntry]]:
        node = ntfs.mft.get(_ROOT_SEGMENT)
        for part in parts:
            hit = self._index_children(node).get(part.lower())
            if hit is None:
                return None
            node = hit[1].dereference()
            if not node.is_dir():
                return None
        entries: List[DirEntry] = []
        for name, entry in self._index_children(node).values():
            record = entry.dereference()
            entries.append((name, (lambda r=record: r.open().read()), record.is_dir()))
        return entries

    def _children_from_mft(self, ntfs) -> dict:
        """parent segment -> [(name, segment, is_dir)], from every in-use record."""
        if self._mft_children is None:
            from dissect.ntfs.c_ntfs import ATTRIBUTE_TYPE_CODE, FILE_NAME_DOS

            children: dict = {}
            for record in ntfs.mft.segments():
                try:
                    if not record.header.Flags & 0x0001:
                        continue
                    for fn in record.attributes[ATTRIBUTE_TYPE_CODE.FILE_NAME]:
                        if fn.flags == FILE_NAME_DOS:
                            continue
                        parent = fn.attr.ParentDirectory
                        pseg = parent.SegmentNumberLowPart | (
                            getattr(parent, "SegmentNumberHighPart", 0) << 32)
                        children.setdefault(pseg, []).append(
                            (fn.file_name, record.segment, record.is_dir()))
                        break
                except Exception:
                    continue
            self._mft_children = children
        return self._mft_children

    def _dir_entries_via_mft(self, ntfs, parts) -> Optional[List[DirEntry]]:
        children = self._children_from_mft(ntfs)
        seg = _ROOT_SEGMENT
        for part in parts:
            match = [s for (n, s, d) in children.get(seg, []) if d and n.lower() == part.lower()]
            if not match:
                return None
            seg = match[0]
        return [
            (name, (lambda s=s: ntfs.mft.get(s).open().read()), is_dir)
            for (name, s, is_dir) in children.get(seg, [])
        ]

    def _dir_entries(self, ntfs, parts) -> Optional[List[DirEntry]]:
        """Children of the directory ``parts`` (case-insensitive); None if absent."""
        where = "\\".join(parts)
        try:
            entries = self._dir_entries_via_index(ntfs, parts)
        except Exception as exc:
            self._note(
                f"The directory index of {where} could not be read "
                f"({type(exc).__name__}: {exc}); its files were located by "
                "scanning $MFT records instead."
            )
            entries = self._dir_entries_via_mft(ntfs, parts)
        if entries is None:
            self.missing_dirs.add(where)
        return entries

    def _read(self, module: str, label: str, opener) -> Optional[bytes]:
        try:
            return opener()
        except Exception as exc:
            self._unreadable(module, f"{label}: could not be read from the image "
                                     f"({type(exc).__name__}: {exc})")
            return None

    def iter_prefetch(self) -> Iterator[Tuple[str, bytes]]:
        with self._ntfs() as (_volume, ntfs):
            for name, opener, is_dir in sorted(self._dir_entries(ntfs, _PREFETCH_DIR) or []):
                if is_dir or not name.lower().endswith(".pf"):
                    continue
                data = self._read("prefetch", name, opener)
                if data is not None:
                    yield name, data

    def iter_hives(self, dest_dir: Path) -> Iterator[Tuple[str, Path]]:
        dest_dir.mkdir(parents=True, exist_ok=True)
        # Entry names come from the (untrusted) evidence image's $MFT; a crafted
        # image could carry a name like "..\..\x". safe_component() refuses any
        # such name, so every written hive copy stays a bare file in dest_dir.
        with self._ntfs() as (_volume, ntfs):
            for name, opener, is_dir in sorted(self._dir_entries(ntfs, _CONFIG_DIR) or []):
                if is_dir or name.upper() not in _CONFIG_HIVES:
                    continue
                data = self._read("registry", name, opener)
                if data is None:
                    continue
                out = dest_dir / safe_component(name.upper())
                out.write_bytes(data)
                yield name.upper(), out

            profile_roots_found = []
            for root in _PROFILE_ROOTS:
                users = self._dir_entries(ntfs, root)
                if users is None:
                    continue
                profile_roots_found.append(root)
                for user, _op, user_is_dir in sorted(users):
                    if not user_is_dir:
                        continue
                    for fname, fopener, fdir in self._dir_entries(ntfs, root + (user,)) or []:
                        if fdir or fname.upper() != "NTUSER.DAT":
                            continue
                        label = f"{user}/NTUSER.DAT"
                        data = self._read("registry", label, fopener)
                        if data is None:
                            continue
                        try:
                            stem = safe_component(user)
                        except ValueError:
                            stem = f"profile{len(label)}"
                        out = dest_dir / f"{stem}_NTUSER.DAT"
                        out.write_bytes(data)
                        yield label, out
            if profile_roots_found:
                # only one of Users / Documents and Settings is expected to exist
                for root in _PROFILE_ROOTS:
                    self.missing_dirs.discard("\\".join(root))

    # -- ext2/3/4 ----------------------------------------------
    @contextmanager
    def ext_volumes(self):
        """Yield ``[(volume, ExtFS or None, error or None), ...]`` for every ext volume."""
        layout = self.layout()
        try:
            from dissect.extfs import ExtFS
        except ImportError as exc:
            raise DiskImageError(
                "ext2/3/4 support needs the `dissect.extfs` package, which is not "
                "installed in this environment (`pip install dissect.extfs`)."
            ) from exc
        with open_image(self.image_path) as fh:
            out = []
            for volume in layout.ext:
                try:
                    out.append((volume, ExtFS(_volume_stream(fh, volume, layout.media_size)), None))
                except Exception as exc:
                    out.append((volume, None, f"{type(exc).__name__}: {exc}"))
            yield out
