"""Every check of this computer in one go, and what is new since an earlier one."""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from pathlib import Path

from . import access, backup, connections, extensions, hijack, pc, sites, startup, store, wifi
from .base import Check, on_windows

Found = dict[str, list[Check]]
_COME_AND_GO = ("access", "connections")


def listeners(said: dict) -> list[Check]:
    """What takes connections. Above 49151 Windows hands ports out anew each time."""
    checks = []
    for name, ports in pc.listening(said):
        known = ", ".join(str(port) for port in ports if port < 49152)
        checks.append(Check("info", f"{name} listens on {known or 'ports that change'}",
                            "beyond this PC, as far as the firewall lets it"))
    return checks


def _pc() -> list[Check]:
    checks, said = pc.look()
    return checks + listeners(said)


def parts() -> dict[str, Callable[[], list[Check]]]:
    """Each part by the name of the command that shows it in full."""
    found = {"pc": _pc, "extensions": lambda: extensions.look()[0], "sites": sites.look}
    if on_windows():
        found |= {"startup": lambda: startup.look()[0], "hijack": hijack.look,
                  "access": lambda: access.look(90)[0], "wifi": wifi.look,
                  "backup": backup.look,
                  # The rest come and go all day, so they would always be new.
                  "connections": lambda: [check for check in connections.look()[0]
                                          if check.state in ("bad", "look")]}
    return found


def look() -> tuple[Found, dict[str, str]]:
    """What each part found, and why a part found nothing out."""
    found, failed = {}, {}
    with ThreadPoolExecutor() as pool:
        running = {name: pool.submit(part) for name, part in parts().items()}
        for name, part in running.items():
            try:
                found[name] = part.result()
            except OSError as error:
                failed[name] = str(error)
            except Exception as error:           # an odd answer costs its part, not the checkup
                failed[name] = f"an answer that makes no sense ({type(error).__name__})"
    return found, failed


def _same(part: str, check: Check) -> tuple[str, str, str, str]:
    """What makes a finding the one that was there before. Days and dates in it may move on."""
    return part, check.state, check.name, re.sub(r"\b\d+\b", "#", check.said)


def saved(found: Found, failed: dict[str, str]) -> dict:
    """A checkup as JSON keeps it."""
    return {"when": f"{datetime.now():%Y-%m-%d %H:%M}", "parts": list(found), "failed": failed,
            "checks": [{"part": part, **check._asdict()}
                       for part, checks in found.items() for check in checks]}


def _read(said: dict) -> tuple[Found, str]:
    found: Found = {name: [] for name in said["parts"]}
    for check in said["checks"]:
        found[check["part"]].append(Check(*(str(check[field]) for field in Check._fields)))
    return found, str(said["when"])


def load(path: Path) -> tuple[Found, str]:
    """A saved checkup, and when it was made."""
    try:
        said = json.loads(path.read_text("utf-8"))
        if said["command"] != "checkup":
            raise ValueError
        return _read(said)
    except (ValueError, KeyError, TypeError):
        raise ValueError(f"{path} isn't a checkup saved with --json") from None


def recall(name: str) -> tuple[Found, str]:
    """The checkup that redscan kept under this name, or an empty one."""
    try:
        return _read(store.load(name))
    except (KeyError, TypeError):
        return {}, ""


def keep(name: str, before: Found, found: Found, failed: dict[str, str]) -> None:
    """Remember this one under a name, with what would otherwise be news again next time: a part
    that failed, and programs that come and go. A dangerous one that comes back is news."""
    kept = dict(found)
    for part, checks in before.items():
        if part in failed:
            kept[part] = checks
        elif part in _COME_AND_GO and part in found:
            now = {_same(part, check) for check in found[part]}
            kept[part] = found[part] + [check for check in checks if check.state != "bad"
                                        and _same(part, check) not in now]
    store.save(name, saved(kept, failed))


def compare(before: Found, now: Found) -> tuple[Found, Found]:
    """What is new, and what is gone. A part that failed either time is left out."""
    both = before.keys() & now.keys()

    def missing(some: Found, other: Found) -> Found:
        known = {_same(part, check) for part in both for check in other[part]}
        return {part: [check for check in checks if _same(part, check) not in known]
                for part, checks in some.items() if part in both}

    return missing(now, before), missing(before, now)
