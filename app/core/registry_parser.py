"""Parse a small, high-value set of Registry keys with ``regipy``.

Limited scope per the project brief -- persistence-relevant keys, not a hive
dump:

  * ``run_key``   -- Run / RunOnce (SOFTWARE + NTUSER), persistence
  * ``recentdocs`` -- Explorer\\RecentDocs (NTUSER), best-effort
  * ``userassist`` -- Explorer\\UserAssist (NTUSER), best-effort (ROT13 names)

``regipy.RegistryHive`` needs a real file path, so the analyzer extracts each
hive out of the image to ``derived/disk/<id>/hives/`` first (that extraction
also serves as the saved raw artifact).
"""

from __future__ import annotations

import codecs
import struct
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional

from app.core.models import DiskRegistryEntry
from app.core.timeutil import canonical_utc

__all__ = ["RegistryParser", "RegistryParseError", "TARGET_ARTIFACTS"]


class RegistryParseError(Exception):
    pass


# artifact -> {hive_type: [key paths]}
TARGET_ARTIFACTS: Dict[str, Dict[str, List[str]]] = {
    "run_key": {
        "software": [
            r"\Microsoft\Windows\CurrentVersion\Run",
            r"\Microsoft\Windows\CurrentVersion\RunOnce",
            r"\Wow6432Node\Microsoft\Windows\CurrentVersion\Run",
            r"\Wow6432Node\Microsoft\Windows\CurrentVersion\RunOnce",
            r"\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
        ],
        "ntuser": [
            r"\Software\Microsoft\Windows\CurrentVersion\Run",
            r"\Software\Microsoft\Windows\CurrentVersion\RunOnce",
        ],
    },
    "recentdocs": {
        "ntuser": [r"\Software\Microsoft\Windows\CurrentVersion\Explorer\RecentDocs"],
    },
    "userassist": {
        "ntuser": [r"\Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist"],
    },
}


@dataclass
class _KeyInfo:
    hive_type: Optional[str]
    hive_name: Optional[str]


class RegistryParser:
    def parse_hive(
        self, hive_path: Path | str, *, evidence_id: int, run_id: int,
        hive_label: Optional[str] = None,
    ) -> List[DiskRegistryEntry]:
        from regipy.exceptions import RegistryKeyNotFoundException
        from regipy.registry import RegistryHive

        hive_path = Path(hive_path)
        try:
            hive = RegistryHive(str(hive_path))
        except Exception as exc:
            raise RegistryParseError(f"could not open hive {hive_path.name}: {exc}") from exc

        hive_type = (getattr(hive, "hive_type", None) or "").lower() or None
        info = _KeyInfo(
            hive_type=hive_type,
            hive_name=hive_label or getattr(hive, "name", None) or hive_path.name,
        )

        rows: List[DiskRegistryEntry] = []
        for artifact, by_type in TARGET_ARTIFACTS.items():
            key_paths = self._key_paths_for(by_type, hive_type)
            for kp in key_paths:
                try:
                    key = hive.get_key(kp)
                except (RegistryKeyNotFoundException, Exception):
                    continue
                rows.extend(self._rows_for_key(key, artifact, kp, info, evidence_id, run_id))
        return rows

    # -- helpers -----------------------------------------
    @staticmethod
    def _key_paths_for(by_type: Dict[str, List[str]], hive_type: Optional[str]) -> List[str]:
        if hive_type and hive_type in by_type:
            return by_type[hive_type]
        # Unknown hive type: try everything (dedup).
        seen: List[str] = []
        for paths in by_type.values():
            for p in paths:
                if p not in seen:
                    seen.append(p)
        return seen

    def _rows_for_key(
        self, key, artifact: str, key_path: str, info: _KeyInfo, evidence_id: int, run_id: int
    ) -> List[DiskRegistryEntry]:
        last_write = canonical_utc(getattr(getattr(key, "header", None), "last_modified", None))

        def mk(value_name, value_data, kp=key_path, lw=last_write):
            return DiskRegistryEntry(
                evidence_id=evidence_id, run_id=run_id,
                hive_name=info.hive_name, hive_path=None, artifact=artifact,
                key_path=kp, value_name=value_name,
                value_data=None if value_data is None else str(value_data)[:2000],
                key_last_write=lw,
            )

        rows: List[DiskRegistryEntry] = []

        if artifact == "run_key":
            for v in self._iter_values(key):
                rows.append(mk(v[0], v[1]))
            return rows

        if artifact == "recentdocs":
            for v in self._iter_values(key):
                rows.append(mk(v[0], self._maybe_text(v[1])))
            for sub in self._iter_subkeys(key):
                sub_lw = canonical_utc(getattr(getattr(sub, "header", None), "last_modified", None))
                for v in self._iter_values(sub):
                    rows.append(mk(v[0], self._maybe_text(v[1]),
                                   kp=f"{key_path}\\{self._name(sub)}", lw=sub_lw))
            return rows

        if artifact == "userassist":
            for guid in self._iter_subkeys(key):
                try:
                    count_key = None
                    for child in self._iter_subkeys(guid):
                        if self._name(child).lower() == "count":
                            count_key = child
                            break
                    if count_key is None:
                        continue
                    kp = f"{key_path}\\{self._name(guid)}\\Count"
                    lw = canonical_utc(getattr(getattr(count_key, "header", None), "last_modified", None))
                    for v in self._iter_values(count_key):
                        name = self._rot13(v[0])
                        rows.append(mk(name, self._userassist_data(v[1]), kp=kp, lw=lw))
                except Exception:
                    continue
            return rows

        return rows

    @staticmethod
    def _iter_values(key):
        try:
            for v in key.get_values():
                name = getattr(v, "name", None) or "(default)"
                yield name, getattr(v, "value", None)
        except Exception:
            return

    @staticmethod
    def _iter_subkeys(key):
        try:
            yield from key.iter_subkeys()
        except Exception:
            return

    @staticmethod
    def _name(key) -> str:
        return getattr(key, "name", None) or getattr(getattr(key, "header", None), "key_name", "") or ""

    @staticmethod
    def _rot13(text: Optional[str]) -> Optional[str]:
        if not text:
            return text
        try:
            return codecs.decode(text, "rot_13")
        except Exception:
            return text

    @staticmethod
    def _maybe_text(value) -> Optional[str]:
        if isinstance(value, bytes):
            try:
                return value.decode("utf-16-le", "ignore").replace("\x00", "").strip() or None
            except Exception:
                return value.hex()
        return value

    @staticmethod
    def _userassist_data(value) -> Optional[str]:
        if not isinstance(value, (bytes, bytearray)) or len(value) < 68:
            return str(value) if value is not None else None
        try:
            run_count = struct.unpack_from("<I", value, 4)[0]
            filetime = struct.unpack_from("<Q", value, 60)[0]
            last = canonical_utc(filetime)
            return f"run_count={run_count}; last_executed={last or 'n/a'}"
        except Exception:
            return value.hex()
