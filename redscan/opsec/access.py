"""Which programs used the camera, the microphone or the location, and when."""

from __future__ import annotations

import ntpath
import re
from datetime import datetime, timedelta, timezone

from .base import Check, powershell

_NAMES = {"webcam": "Camera", "microphone": "Microphone", "location": "Location"}
ASK = r"""
$found = @()
foreach ($hive in 'HKCU', 'HKLM') {
  foreach ($what in 'webcam', 'microphone', 'location') {
    $at = "${hive}:\Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\$what"
    foreach ($key in Get-ChildItem $at -Recurse) {
      $start = $key.GetValue('LastUsedTimeStart')
      if ($start) { $found += @{ what = $what; app = $key.PSChildName; start = [long]$start
                                 stop = [long]$key.GetValue('LastUsedTimeStop') } }
    }
  }
}
ConvertTo-Json -Compress @{ used = @($found); known = (Test-Path ('HKCU:\Software\Microsoft\Windows' +
  '\CurrentVersion\CapabilityAccessManager\ConsentStore')) }
"""


def when(ticks: int) -> datetime:
    """Windows counts tenths of a microsecond since 1601."""
    return datetime(1601, 1, 1, tzinfo=timezone.utc) + timedelta(microseconds=ticks // 10)


def judge(used: list[dict], now: datetime, days: int) -> tuple[list[Check], int]:
    """The last use by each program, newest first, and how many are older than ``days``."""
    latest: dict[tuple[str, str], tuple] = {}
    for use in used:
        path = use["app"].replace("#", "\\")
        packaged = "\\" not in path
        # An app from the Store is Name_publisher; a program is its path, and updates move it.
        name = path.partition("_")[0] if packaged else ntpath.splitext(ntpath.basename(path))[0]
        live = not use["stop"]
        key = (use["what"], name.lower())
        latest[key] = max(latest.get(key, (False, 0, "", "")), (live, use["start"], name, path))
    checks, older = [], 0
    for (what, _), (live, start, name, path) in sorted(
            latest.items(), key=lambda item: item[1][:2], reverse=True):
        at = when(start)
        if not live and now - at > timedelta(days=days):
            older += 1
            continue
        odd = re.search(r"(?i)\\(?:temp|tmp|downloads)\\", path)
        since = f"{at.astimezone(now.tzinfo):%Y-%m-%d %H:%M}"
        said = f"{name}, right now, since {since}" if live else f"{name}, {since}"
        checks.append(Check("look" if live or odd else "info", _NAMES[what],
                            f"{said} ({path})" if path != name else said,
                            "It runs from a folder where downloads land. If you don't know it, "
                            "scan it." if odd else ""))
    return checks, older


def look(days: int) -> tuple[list[Check], int]:
    said = powershell(ASK)
    if not said["known"]:
        raise OSError("this Windows keeps no record of it")
    return judge(said["used"], datetime.now().astimezone(), days)
