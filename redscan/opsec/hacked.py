"""When something is wrong now: what to do first, and what to keep before it's gone."""

from __future__ import annotations

import json
import os
import time
from datetime import datetime
from pathlib import Path

from . import checkup, connections, seal
from .base import Check, on_windows, powershell, signatures

ASK = r"""
[ordered]@{
  processes = @(Get-CimInstance Win32_Process | ForEach-Object {
    @{ id = [int]$_.ProcessId; parent = [int]$_.ParentProcessId; name = $_.Name
       path = $_.ExecutablePath; command = $_.CommandLine; started = "$($_.CreationDate)" } })
  names_looked_up = @(Get-DnsClientCache | ForEach-Object { $_.Entry } | Sort-Object -Unique)
  antivirus_found = @(Get-MpThreatDetection | ForEach-Object {
    @{ when = "$($_.InitialDetectionTime)"; what = @($_.Resources); program = $_.ProcessName } })
} | ConvertTo-Json -Depth 4 -Compress
"""
STEPS = (
    "Cut it off: turn off Wi-Fi and pull the network cable. Leave the computer on.",
    "Money: if a card or bank login was used, call the number on the card now.",
    "From another device you trust, change your email password, then your bank's, then the rest. "
    "Sign out everywhere, and turn on two-step sign-in.",
    "Check your email account for forwarding rules and recovery addresses that aren't yours.",
    "Scan with Microsoft Defender Offline (Windows Security > Virus & threat protection > Scan "
    "options), or your own antivirus.",
    "If a check here is marked bad or dangerous, or you ran something you shouldn't have: copy "
    "your documents out, but no programs, and reinstall. Cleaning up is guesswork.",
    "Report it. In the US: ic3.gov, and identitytheft.gov if they have your details. Elsewhere: "
    "the police. Keep the evidence for them.",
)
# What a double click starts. Elsewhere than among downloads, .js and .dll are parts of programs,
# and installers leave a .lnk in the Start menu.
_STARTS = {".exe", ".scr", ".msi", ".com", ".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".jse", ".wsf",
           ".hta", ".jar", ".iso"}
_PARTS = {".js", ".dll", ".lnk"}
_SIGNED = {".exe", ".dll", ".scr", ".msi", ".ps1"}


def places() -> list[Path]:
    """Where something that got in without an administrator can put itself."""
    home = Path.home()
    named = [os.environ.get(name) for name in ("TEMP", "APPDATA", "LOCALAPPDATA", "PUBLIC",
                                               "ProgramData")]
    return [home / "Downloads", home / "Desktop", *(Path(name) for name in named if name)]


def recent(folders: list[Path], days: float, seconds: float = 30.0) -> tuple[list[Path], bool]:
    """Programs and scripts that appeared in the last ``days``, newest first, and whether every
    folder was read before time ran out."""
    since, stop = time.time() - days * 86400, time.monotonic() + seconds
    found: dict[Path, float] = {}
    waiting = list(folders)[::-1]                          # the first is read first
    while waiting:
        if time.monotonic() > stop:
            return sorted(found, key=found.__getitem__, reverse=True), False
        try:
            entries = list(os.scandir(waiting.pop()))
        except OSError:
            continue
        for entry in entries:
            try:
                if entry.is_dir(follow_symlinks=False):
                    if not getattr(entry, "is_junction", bool)():       # Python 3.12 has it
                        waiting.append(Path(entry.path))
                elif (kind := Path(entry.name).suffix.lower()) in _STARTS \
                        or kind in _PARTS and "Downloads" in Path(entry.path).parts:
                    # A copied file keeps the date it was changed; when it came here is the other.
                    came = max(entry.stat(follow_symlinks=False).st_ctime,
                               entry.stat(follow_symlinks=False).st_mtime)
                    if came > since:
                        found[Path(entry.path)] = came
            except OSError:
                continue
    return sorted(found, key=found.__getitem__, reverse=True), True


def _fingerprint(path: Path) -> str:
    try:
        return seal.digest(path)
    except OSError:
        return ""


def _signed(paths: list[Path], failed: dict[str, str], seconds: float = 60.0
            ) -> tuple[dict[str, tuple[str, str]], int]:
    """Who signed them, a few hundred at a time, and how many there was time to ask about."""
    signed: dict[str, tuple[str, str]] = {}
    asked, stop = 0, time.monotonic() + seconds
    while asked < len(paths) and time.monotonic() < stop:
        some = paths[asked:asked + 300]
        try:
            signed |= signatures([str(path) for path in some if path.suffix.lower() in _SIGNED])
        except (OSError, ValueError) as error:
            failed["signatures"] = str(error)
            break
        asked += len(some)
    return signed, asked


def judge(paths: list[Path], signed: dict[str, tuple[str, str]], folders: list[Path]
          ) -> list[Check]:
    """The new programs that nobody vouches for, by the folder they came in."""
    checks, unsigned = [], {}
    for path in paths:
        status, by = signed.get(str(path), ("", ""))
        if status == "HashMismatch":
            checks.append(Check("bad", path.name, f"changed since {by} signed it: {path}"))
        elif status != "Valid":
            place = next((folder for folder in folders if folder in path.parents), path.parent)
            inside = path.relative_to(place).parts
            unsigned.setdefault(place / inside[0] if len(inside) > 1 else place, []).append(path)
    for folder, some in unsigned.items():
        names = ", ".join(dict.fromkeys(path.name for path in some[:4]))
        more = f" and {len(some) - 4} more" if len(some) > 4 else ""
        checks.append(Check("look", str(folder), f"{len(some)} new, and nothing proves who made "
                            f"{'them' if len(some) > 1 else 'it'}: {names}{more}"))
    return checks


def collect(days: float) -> tuple[list[Check], dict]:
    """What stands out, and everything worth keeping."""
    found, failed = checkup.look()
    kept: dict = {"when": f"{datetime.now():%Y-%m-%d %H:%M:%S}", "checkup": checkup.saved(
        found, failed)}
    folders = places()
    paths, all_read = recent(folders, days)
    signed, judged = {}, len(paths)
    if on_windows():
        for name, ask in (("connections", lambda: connections.look()[1]),
                          ("windows", lambda: powershell(ASK))):
            try:
                kept[name] = ask()
            except (OSError, ValueError) as error:
                failed[name] = str(error)
        signed, judged = _signed(paths, failed)
    if not all_read:
        failed["new programs"] = "there wasn't time to look in every folder"
    elif judged < len(paths):
        failed["new programs"] = f"only the newest {judged} of {len(paths)} were judged"
    new = judge(paths[:judged], signed, folders)
    kept["programs"] = [{"path": str(path), "sha256": _fingerprint(path),
                         "signed": signed.get(str(path), ("", ""))} for path in paths]
    kept["programs_all_read"] = all_read and judged == len(paths)
    kept["failed"] = failed
    checks = [check for part in found.values() for check in part if check.state == "bad"]
    return checks + new, kept


def new_folder(where: Path) -> Path:
    """For the evidence. Made before the search, so a full or missing stick shows right away."""
    folder = where.resolve() / f"hacked-{datetime.now():%Y%m%d-%H%M%S}"
    folder.mkdir()
    return folder


def keep(kept: dict, folder: Path) -> str:
    """Write it all there, sealed so that a later change shows. Its code comes back."""
    (folder / "evidence.json").write_text(json.dumps(kept, indent=2), "utf-8")
    (folder / "steps.txt").write_text(
        "\n".join(f"{number}. {step}" for number, step in enumerate(STEPS, 1)) + "\n", "utf-8")
    return seal.write(folder, seal.read(folder)[0])
