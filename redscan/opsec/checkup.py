"""Every check of this computer in one go, and what is new since an earlier one."""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from . import access, extensions, hijack, pc, startup, wifi
from .base import Check, on_windows

Found = dict[str, list[Check]]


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
    found = {"pc": _pc, "extensions": lambda: extensions.look()[0]}
    if on_windows():
        found |= {"startup": lambda: startup.look()[0], "hijack": hijack.look,
                  "access": lambda: access.look(90)[0], "wifi": wifi.look}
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


def load(path: Path) -> tuple[Found, str]:
    """A saved checkup, and when it was made."""
    try:
        said = json.loads(path.read_text("utf-8"))
        if said["command"] != "checkup":
            raise ValueError
        found: Found = {name: [] for name in said["parts"]}
        for check in said["checks"]:
            found[check["part"]].append(Check(*(str(check[field]) for field in Check._fields)))
        return found, str(said["when"])
    except (ValueError, KeyError, TypeError):
        raise ValueError(f"{path} isn't a checkup saved with --json") from None


def compare(before: Found, now: Found) -> tuple[Found, Found]:
    """What is new, and what is gone. A part that failed either time is left out."""
    both = before.keys() & now.keys()

    def missing(some: Found, other: Found) -> Found:
        known = {_same(part, check) for part in both for check in other[part]}
        return {part: [check for check in checks if _same(part, check) not in known]
                for part, checks in some.items() if part in both}

    return missing(now, before), missing(before, now)
