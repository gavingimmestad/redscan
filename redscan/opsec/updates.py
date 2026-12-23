"""Which programs are out of date. winget, Windows' own package manager, knows the newest ones."""

from __future__ import annotations

import re
import subprocess
import unicodedata
from typing import NamedTuple

from ..net import program
from .base import NO_WINDOW, Check


class Update(NamedTuple):
    name: str
    id: str
    here: str
    newest: str


# What opens pages, files or connections from strangers, by the start of its winget id. A known hole
# in one of these can be used from afar.
_EXPOSED = re.compile("(?i)" + "|".join(map(re.escape, (
    "Google.Chrome", "Mozilla.", "Microsoft.Edge", "Brave.", "Opera.", "Vivaldi.", "TorProject.",
    "Adobe.Acrobat", "Foxit.", "SumatraPDF.", "TrackerSoftware.", "RARLab.", "7zip.",
    "Corel.WinZip", "Giorgiotani.", "TheDocumentFoundation.", "Apache.OpenOffice",
    "Microsoft.Office", "ONLYOFFICE.", "Microsoft.Outlook", "Microsoft.Teams", "Zoom.",
    "SlackTechnologies.", "Discord.", "Telegram.", "OpenWhisperSystems.", "WhatsApp.",
    "VideoLAN.", "GIMP.", "Inkscape.", "ImageMagick.", "TeamViewer.", "AnyDesk", "RustDesk.",
    "RealVNC.", "GlavSoft.", "PuTTY.", "WinSCP.", "TimKosse.", "Mobatek.", "Oracle.JavaRuntime",
    "Notepad++.", "Git.Git", "WiresharkFoundation.", "OpenVPNTechnologies.", "WireGuard.",
    "NordSecurity.", "Fortinet.", "Cisco.", "qBittorrent.", "Transmission."))))
# winget's errors for "none of your programs" and "none that applies here".
_NONE = (0x8a150014, 0x8a15002b)
ID = re.compile(r"[A-Za-z0-9][\w.+-]{0,200}", re.ASCII)


def _lines(text: str) -> list[str]:
    """What the terminal would show: a spinner overwrites itself with carriage returns."""
    return [line.rpartition("\r")[2] for line in text.replace("\r\n", "\n").split("\n")]


def read(text: str) -> list[Update]:
    """The rows of winget's tables. It has no other format, and translates the headings."""
    # A wide character takes two columns of the terminal, but one place in the text.
    lines = ["".join(c + "\0" if unicodedata.east_asian_width(c) in "WF" else c for c in line)
             for line in _lines(text)]
    found, at = [], []
    for number, line in enumerate(lines):
        if number and re.fullmatch(r"-{20,}", line.strip()):
            at = [word.start() for word in re.finditer(r"\S+", lines[number - 1])]
        elif len(at) >= 4:
            ends = [*at[1:4], at[4] if len(at) > 4 else None]
            row = Update(*(line[start:end].replace("\0", "").strip()
                           for start, end in zip(at, ends)))
            if ID.fullmatch(row.id) and row.newest:
                found.append(row)
    return found


def judge(updates: list[Update]) -> list[Check]:
    checks = []
    for one in updates:
        if one.here[:1] in "<>" or not re.search(r"\d", one.here):
            checks.append(Check("info", one.name, f"{one.newest} is out. It doesn't say which "
                                                  "version is here"))
            continue
        exposed = _EXPOSED.match(one.id)
        checks.append(Check(
            "fix" if exposed else "info", one.name,
            f"{one.here} is here, {one.newest} is out" + (
                ", and it opens things from the internet" if exposed else ""),
            f"winget upgrade --id {one.id} --exact"))
    return sorted(checks, key=lambda check: (check.state != "fix", check.name.lower()))


def look() -> list[Check]:
    try:
        winget = program("winget")
    except FileNotFoundError:
        raise OSError("this Windows has no winget. App Installer in the Microsoft Store brings "
                      "it") from None
    try:
        done = subprocess.run(
            [winget, "upgrade", "--include-unknown", "--source", "winget",
             "--disable-interactivity"],
            stdin=subprocess.DEVNULL, capture_output=True, timeout=180, creationflags=NO_WINDOW)
    except subprocess.TimeoutExpired:
        raise OSError("winget took too long to answer") from None
    said = done.stdout.decode("utf-8", "replace")
    found = read(said)
    if done.returncode and not found and done.returncode & 0xffffffff not in _NONE:
        why = [line.strip() for line in _lines(said) if line.strip()]
        raise OSError(f"winget: {why[-1] if why else hex(done.returncode & 0xffffffff)}")
    if not found and re.search(r"(?m)^-{20,}", said):
        raise OSError("winget has a list, in a form that redscan doesn't know")
    return judge(found)


def ids(checks: list[dict]) -> set[str]:
    """The programs that these findings, as --json gives them, have an update for."""
    return {check["fix"].split()[3] for check in checks if check["fix"]}


def summary(checks: list[Check]) -> list[Check]:
    """One line for the hub, or a dozen programs would push everything else down."""
    names = [check.name for check in checks if check.state == "fix"]
    if not names:
        return []
    more = f" and {len(names) - 3} more" if len(names) > 3 else ""
    return [Check("fix", "Outdated programs", f"{len(names)} that open things from the internet: "
                  f"{', '.join(names[:3])}{more}", "Update them, or let each one update itself.")]


def install(which: object) -> None:
    """Update one program in a terminal of its own, where you see and answer what it asks."""
    if not isinstance(which, str) or not ID.fullmatch(which):
        raise ValueError("that isn't a program's id")
    subprocess.Popen([program("cmd"), "/k", "winget", "upgrade", "--id", which, "--exact",
                      "--source", "winget"],
                     creationflags=getattr(subprocess, "CREATE_NEW_CONSOLE", 0))
