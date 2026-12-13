"""Frequency-based demotion of ubiquitous Windows system artifacts.

**This is not a maliciousness judgement.** Nothing here says an artifact is
benign, and nothing is deleted: these are artifacts that load in virtually
every Windows process, so they appear in nearly every source row and drown the
IOC list (a real case produced ~14,000 "IOCs", overwhelmingly `ntdll.dll` &
friends at 70-84 contributing rows each). They are flagged ``is_common`` so the
UI can keep them out of the *default* view behind a "show common system
artifacts" toggle -- the same volume-reduction precedent as the paged `$MFT` /
DLL views, and the same neutral-tag philosophy as the "known service port" tag:
a reference-list fact, never a severity.

A real intrusion can of course involve one of these names (a planted or
side-loaded `ntdll.dll` elsewhere on disk). That is exactly why they are
demoted rather than dropped, and why a path outside the Windows system
directories is NOT treated as common.

A static list cannot keep up with every environment (a third-party EDR or
office suite can load its own DLL into most processes), so it is only half the
mechanism. The other half lives below: :func:`module_process_frequency` +
:data:`CASE_COMMON_RATIO_THRESHOLD` measure how ubiquitous a module actually is
IN THIS CASE, needing no maintenance. An IOC can be demoted by either half, and
:func:`demotion_reason` says which.
"""

from __future__ import annotations

from typing import Iterable, Optional

__all__ = [
    "COMMON_SYSTEM_DLLS",
    "SYSTEM_DIR_MARKERS",
    "CASE_COMMON_RATIO_THRESHOLD",
    "FREQUENCY_TYPES",
    "REASON_STATIC",
    "REASON_CASE",
    "REASON_BOTH",
    "REASON_LOCATION",
    "is_common_artifact",
    "module_process_frequency",
    "module_key",
    "frequency_key",
    "is_case_common",
    "demotion_reason",
    "demotion_reasons",
    "is_standard_location",
    "STANDARD_INSTALL_PREFIXES",
    "LOCATION_NOTE",
    "case_common_phrase",
    "split_common",
]

# Modules mapped into essentially every user-mode Windows process (loader,
# CRT, COM/RPC plumbing, window manager). Kept deliberately short and static:
# every entry must be one that appears in nearly EVERY process, not merely a
# frequent Microsoft DLL.
COMMON_SYSTEM_DLLS = frozenset({
    # loader / kernel interface
    "ntdll.dll", "kernel32.dll", "kernelbase.dll", "kernel.appcore.dll",
    "win32u.dll", "wow64.dll", "wow64cpu.dll", "wow64win.dll",
    # C runtime
    "msvcrt.dll", "ucrtbase.dll", "msvcp_win.dll",
    # COM / RPC / security plumbing
    "combase.dll", "ole32.dll", "oleaut32.dll", "rpcrt4.dll", "sechost.dll",
    "advapi32.dll", "clbcatq.dll", "sspicli.dll",
    # GUI / shell core
    "user32.dll", "gdi32.dll", "gdi32full.dll", "imm32.dll", "msctf.dll",
    "shell32.dll", "shlwapi.dll", "shcore.dll", "windows.storage.dll",
    "uxtheme.dll", "comctl32.dll", "propsys.dll",
    # crypto / misc always-loaded helpers
    "bcrypt.dll", "bcryptprimitives.dll", "cryptbase.dll", "crypt32.dll",
    "msasn1.dll", "profapi.dll", "powrprof.dll", "cfgmgr32.dll", "apphelp.dll",
    "version.dll", "wldp.dll", "setupapi.dll",
    # networking stubs present in most processes
    "ws2_32.dll", "nsi.dll",

    # Second group: Windows infrastructure loaded by most SERVICE / shell
    # processes rather than literally all of them. Added after measuring a real
    # 16,341-row RAM image, where each of these appeared in 100-200 of the
    # contributing rows. Still a reference list, still frequency-only.
    "umpdc.dll", "userenv.dll", "iphlpapi.dll", "netutils.dll", "ntmarta.dll",
    "iertutil.dll", "srvcli.dll", "samcli.dll", "wkscli.dll", "netapi32.dll",
    "logoncli.dll", "dnsapi.dll", "cryptsp.dll", "rsaenh.dll", "wintrust.dll",
    "gpapi.dll", "dwmapi.dll", "oleacc.dll", "wtsapi32.dll", "winsta.dll",
    "coremessaging.dll", "coreuicomponents.dll", "textinputframework.dll",
    "urlmon.dll", "imagehlp.dll", "devobj.dll", "ntasn1.dll", "ncrypt.dll",
    "dpapi.dll", "winnsi.dll", "mswsock.dll", "edputil.dll",
})

# A path form only counts as common when it sits in a Windows system directory.
# `C:\Users\victim\Downloads\ntdll.dll` is NOT common -- that is the case the
# demotion must never hide.
SYSTEM_DIR_MARKERS = (
    r"\windows\system32" + "\\",
    r"\windows\syswow64" + "\\",
    r"\windows\winsxs" + "\\",
    r"\systemroot\system32" + "\\",
    r"\windows\servicing" + "\\",
)

_TYPES_CHECKED = ("DLL_NAME", "FILE_PATH")


def _normalised(value: Optional[str]) -> str:
    return (value or "").strip().strip('"').replace("/", "\\").lower()


def is_common_artifact(ioc_type: Optional[str], value: Optional[str]) -> bool:
    """True when this IOC is a ubiquitous Windows system artifact.

    ``DLL_NAME``: the module name is in :data:`COMMON_SYSTEM_DLLS`.
    ``FILE_PATH``: that name **and** a Windows system directory in the path (a
    bare file name with no directory counts too -- it carries no location that
    could make it interesting). Every other IOC type is never demoted.
    """
    if ioc_type not in _TYPES_CHECKED:
        return False
    text = _normalised(value)
    if not text:
        return False
    name = text.rsplit("\\", 1)[-1]
    if name not in COMMON_SYSTEM_DLLS:
        return False
    if ioc_type == "DLL_NAME":
        return True
    if "\\" not in text:                      # bare name, no location
        return True
    return any(marker in text for marker in SYSTEM_DIR_MARKERS)


def split_common(iocs: Iterable) -> tuple[list, list]:
    """``(meaningful, common)`` for objects carrying ``ioc_type`` / ``value``."""
    meaningful, common = [], []
    for i in iocs:
        (common if is_common_artifact(getattr(i, "ioc_type", None),
                                      getattr(i, "value", None)) else meaningful).append(i)
    return meaningful, common


# ---------------------------------------------------------------------------
# Case-relative frequency: "present in most processes IN THIS CASE"
# ---------------------------------------------------------------------------
# A purely statistical statement about THIS evidence, computed at correlation
# build time and recomputed on every rebuild. It says nothing about whether an
# artifact is benign -- a DLL injected into most processes on the box would
# also land here, which is exactly why these rows are demoted behind a toggle
# (labelled with the measured ratio) instead of being dropped.
#
# THRESHOLD. "Common" is read as "present in a large fraction of the processes
# that were module-enumerated". 40% is well above anything a targeted implant
# reaches while still catching genuine infrastructure. Measured on the real
# 30,166-row RAM image, moving it changes very little: >=50% and >=40% add
# nothing the static list had not already demoted, >=30% adds 2 names
# (svchost.exe at 194/512, wintypes.dll at 178/512) and >=20% adds 9. It is one
# constant so a different environment can be tuned without touching logic.
CASE_COMMON_RATIO_THRESHOLD = 0.40

# Only these two IOC types are frequency-demoted -- they are the ones with a
# process population to measure against, and the ones driving the volume.
FREQUENCY_TYPES = ("DLL_NAME", "FILE_PATH")

REASON_STATIC = "STATIC"    # on the reference list above
REASON_CASE = "CASE"        # measured common in this case
REASON_BOTH = "BOTH"


def module_key(dll_name: Optional[str], dll_path: Optional[str] = None) -> str:
    """The identity a module is counted under: its lower-cased file name.

    Verified against the real image: of the 27,784 ``RAM_Dlls`` rows carrying
    both fields, ``dll_name`` equalled ``basename(dll_path)`` in every one, so
    a case-insensitive base-name match is safe here (0 mismatches).
    """
    name = (dll_name or "").strip().replace("/", "\\").lower()
    if name:
        return name.rsplit("\\", 1)[-1]
    return _normalised(dll_path).rsplit("\\", 1)[-1]


def frequency_key(ioc_type: Optional[str], value: Optional[str]) -> str:
    """The key an IOC is counted under.

    ``DLL_NAME`` is counted by module name, but ``FILE_PATH`` is counted by its
    FULL path -- never by base name. Counting a path by base name would let a
    planted copy of ntdll.dll sitting in a user's Downloads folder, loaded in a
    single process, inherit the real one's 512/512 ratio and be demoted with
    it. For a path, the location is the artifact.
    """
    if ioc_type == "FILE_PATH":
        return _normalised(value)
    return module_key(value)


def module_process_frequency(dll_rows: Iterable) -> tuple[dict, int]:
    """``({key: distinct process count}, processes enumerated)``.

    Keys are module names AND full module paths, so a ``FILE_PATH`` IOC is
    measured by the exact path that was loaded (see :func:`frequency_key`).

    DENOMINATOR. The population is the processes whose modules were actually
    enumerated -- ``DISTINCT (evidence_id, pid)`` in ``RAM_Dlls`` -- not the
    process list. On the real image that is 512 processes, while
    ``RAM_Processes`` holds 834: 322 processes were listed but never
    module-enumerated (terminated, protected, or unreadable). Dividing by 834
    would scale every ratio by 0.61, so a module in literally every process
    would read 61% and the threshold would measure plugin coverage instead of
    the artifact. Every module row's pid was present in ``RAM_Processes``, so
    this population is a strict subset -- no row is counted against a process
    that was not seen.

    A process is ``(evidence_id, pid)``: pids are only unique within one memory
    image, so two images in a case both have a pid 4.
    """
    per_key: dict = {}
    processes = set()
    for row in dll_rows:
        pid = getattr(row, "pid", None)
        if pid is None:
            continue
        process = (getattr(row, "evidence_id", None), pid)
        processes.add(process)
        path = getattr(row, "dll_path", None)
        for key in (module_key(getattr(row, "dll_name", None), path),
                    _normalised(path)):
            if key:
                per_key.setdefault(key, set()).add(process)
    return ({k: len(v) for k, v in per_key.items()}, len(processes))


def is_case_common(seen: Optional[int], total: Optional[int],
                   threshold: float = CASE_COMMON_RATIO_THRESHOLD) -> bool:
    """True when the artifact was seen in at least ``threshold`` of the
    module-enumerated processes. Inclusive at the boundary."""
    if not seen or not total:
        return False
    return (seen / total) >= threshold


def demotion_reason(is_static: bool, case_common: bool) -> Optional[str]:
    """Which mechanism demoted this IOC -- never a black box in the UI."""
    if is_static and case_common:
        return REASON_BOTH
    if is_static:
        return REASON_STATIC
    if case_common:
        return REASON_CASE
    return None


def case_common_phrase(seen: Optional[int], total: Optional[int]) -> str:
    """The wording shown to the investigator: a measurement, not a verdict."""
    if not seen or not total:
        return "Common in this case"
    return f"Common in this case (appears in {seen:,}/{total:,} processes)"


# ---------------------------------------------------------------------------
# Third mechanism: ordinary install LOCATION
# ---------------------------------------------------------------------------
# "This file sits where Windows and installed software normally put files."
#
# READ THIS BEFORE CHANGING ANYTHING HERE. Unlike the two frequency mechanisms,
# a location is one step closer to a judgement, so the bar is higher: this
# describes WHERE a file is and nothing else. It is NOT a safety assessment.
# Malicious files can and do live in these directories -- DLL side-loading into
# a Program Files application, a service binary dropped into System32 by an
# admin-level implant, and a hijacked WinSxS component all look exactly like
# this. Every UI surface that shows this demotion MUST say so; LOCATION_NOTE
# below is that wording and is quoted verbatim in the panel.
#
# The prefixes were taken from the real 4,873 FILE_PATH/DLL_NAME values in the
# test case rather than guessed. What that data showed:
#   * case is all over the place -- C:\WINDOWS\SYSTEM32, c:\windows\system32 and
#     C:\Windows\System32 all occur, so matching is case-insensitive;
#   * 2,793 values are drive-letter paths, 13 are rooted with no drive
#     (\SystemRoot\System32\...), 10 carry an NT \??\ prefix, and 2,067 are bare
#     module names with no directory at all;
#   * 8.3 short names appear for real (C:\PROGRA~2\...), so they are listed.
#
# Deliberately NOT included, with reasons:
#   * \ProgramData\ -- a DATA directory that ordinary user-level code can write
#     to, and a well-worn malware staging area. 30 values in the real case.
#   * \Users\... , C:\Python314\, D:\DFIR\ -- user profiles and third-party or
#     operator-chosen install roots. Not standard OS locations.
STANDARD_INSTALL_PREFIXES = (
    "\\windows\\",
    "\\winnt\\",
    "\\program files\\",
    "\\program files (x86)\\",
    "\\progra~1\\",              # 8.3 alias of Program Files (seen in real data)
    "\\progra~2\\",              # 8.3 alias of Program Files (x86)
    "\\systemroot\\",            # the rooted, drive-less form
)

LOCATION_NOTE = (
    "Resides in a standard Windows/Program Files directory - this describes "
    "its location only, not a safety assessment. Malicious files can and do "
    "hide in these locations."
)

REASON_LOCATION = "LOCATION"


def _strip_path_prefixes(text: str) -> str:
    r"""Reduce a path to a leading-separator form a prefix can be matched on.

    Handles every shape the real evidence actually contained:

      * ``\??\C:\...``  -- the NT object-namespace form;
      * ``\\?\C:\...``  -- the Win32 extended-length form (this one was found
        only by running the mechanism against the real case: 10 System32 and
        Windows\UUS paths were being left in the default view because the
        prefix was not stripped);
      * ``C:\...``      -- a plain drive letter;
      * ``\SystemRoot\...`` -- already rooted, no drive;
      * ``WINDOWS\system32\...`` -- volume-relative, which is the shape every
        ``$MFT`` entry uses (no drive, no leading separator). Found by running
        the mechanism against the real Jean E01 image, where all 12,168
        FILE_PATH IOCs are of this shape and none were being seen.

    A device path (``\\?\GlobalRoot\Device\HarddiskVolume3\...``) is
    deliberately NOT resolved to a volume, so it is never demoted by location.
    Mapping a device to a drive is guesswork from a memory image, and leaving
    such a path in the default view is the safe direction.
    """
    for nt_prefix in ("\\??\\", "\\\\?\\"):
        if text.startswith(nt_prefix):
            text = text[len(nt_prefix):]
            break
    if len(text) >= 2 and text[1] == ":" and text[0].isalpha():
        text = text[2:]
    # A $MFT path is volume-relative and therefore already rooted at the volume:
    # "WINDOWS\\system32\\cmd.exe" means <volume>\\WINDOWS\\system32\\cmd.exe.
    # Give it the leading separator the prefixes are written against.
    if text and not text.startswith("\\"):
        text = "\\" + text
    return text


def is_standard_location(ioc_type, value) -> bool:
    """True when this FILE_PATH sits under a standard OS / vendor install root.

    A LOCATION fact only -- see LOCATION_NOTE. ``DLL_NAME`` is never decided
    here: a bare module name carries no location. The correlator rolls a name
    up from the paths it was actually loaded from in the case, which is a
    statement about observed paths rather than about the name.
    """
    if ioc_type != "FILE_PATH":
        return False
    text = _strip_path_prefixes(_normalised(value))
    if not text.startswith("\\"):
        return False
    return any(text.startswith(prefix) for prefix in STANDARD_INSTALL_PREFIXES)


def demotion_reasons(*, static: bool = False, case_common: bool = False,
                     standard_location: bool = False) -> tuple:
    """Every mechanism that demoted this row, as separate codes.

    Returned as a tuple, never collapsed into one combined label: an
    investigator has to be able to see which of the three (or which
    combination) hid a row, and "ordinary install location" means something
    entirely different from "loaded by most processes".
    """
    reasons = []
    if static:
        reasons.append(REASON_STATIC)
    if case_common:
        reasons.append(REASON_CASE)
    if standard_location:
        reasons.append(REASON_LOCATION)
    return tuple(reasons)
