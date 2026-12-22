"""Where you stand: every area at once, what is new, and what to fix first."""

from __future__ import annotations

import contextlib
from datetime import datetime
from typing import NamedTuple

from . import checkup, guard, store
from .base import Check, on_windows


class Area(NamedTuple):
    title: str
    days: int           # after which it is worth looking again
    command: str


AREAS = {"connections": Area("Talking to the internet", 7, "redscan connections"),
         "updates": Area("Out of date programs", 14, "redscan updates"),
         "devices": Area("Your network", 30, "redscan devices"),
         "exposed": Area("Seen from the internet", 30, "redscan exposed"),
         "logins": Area("Your passwords", 90, "redscan logins EXPORT.csv"),
         "review": Area("Accounts and phone", 180, "redscan review")}
_WORST = ("bad", "fix", "look", "unknown")


def remember(name: str, checks: list[Check]) -> None:
    """Keep the result of one area, for the hub to show later."""
    kept = store.load("hub")
    kept[name] = {"when": f"{datetime.now():%Y-%m-%d %H:%M}",
                  "checks": [check._asdict() for check in checks if check.state in _WORST]}
    with contextlib.suppress(OSError):          # a full disk must not cost you the answer itself
        store.save("hub", kept)


def _tally(checks: list[Check]) -> tuple[str, str]:
    """The state of an area, and how to say it."""
    fix = sum(check.state in ("bad", "fix") for check in checks)
    ask = sum(check.state in ("look", "unknown") for check in checks)
    said = ", ".join([f"{fix} to fix"] * bool(fix) + [f"{ask} to look at"] * bool(ask))
    return "fix" if fix else "look" if ask else "ok", said or "nothing wrong"


def _ago(when: str, now: datetime) -> tuple[int, str]:
    days = (now.date() - datetime.strptime(when, "%Y-%m-%d %H:%M").date()).days
    return days, "today" if days < 1 else "yesterday" if days == 1 else f"{days} days ago"


def build(found: checkup.Found, failed: dict[str, str], before: checkup.Found, since: str,
          kept: dict, watching: bool | None, now: datetime) -> dict:
    """All the hub shows, for the terminal, the app and --json alike."""
    here = [check for checks in found.values() for check in checks]
    state, said = _tally(here)
    if failed:
        state = "look" if state == "ok" else state
        said += f", {len(failed)} not read"
    areas = [{"name": "checkup", "title": "This computer", "state": state, "said": said,
              "when": "just now", "command": "redscan checkup"}]
    todo = [("checkup", check) for check in here]
    for name, area in AREAS.items():
        if name in ("connections", "updates") and not on_windows():
            continue
        row = {"name": name, "title": area.title, "command": area.command}
        try:
            checks = [Check(**check) for check in kept[name]["checks"]]
            days, ago = _ago(kept[name]["when"], now)
        except (KeyError, TypeError, ValueError):
            areas.append(row | {"state": "never", "said": "never looked", "when": ""})
            continue
        state, said = _tally(checks)
        stale = days > area.days
        areas.append(row | {"state": "look" if stale and state == "ok" else state, "said": said,
                            "when": f"{ago}, time to look again" if stale else ago})
        if name != "connections":                   # the checkup has those already, and fresher
            todo += [(name, check) for check in checks]
    if watching is not None:
        areas.append({"name": "guard", "title": "Daily watch", "state": "ok" if watching else
                      "never", "said": "on" if watching else "off", "when": "",
                      "command": f"redscan guard {'off' if watching else 'on'}"})
    todo = sorted((pair for pair in todo if pair[1].state in ("bad", "fix")),
                  key=lambda pair: _WORST.index(pair[1].state))
    new = checkup.compare(before, found)[0] if before else {}
    return {"when": f"{now:%Y-%m-%d %H:%M}", "areas": areas, "since": since, "failed": failed,
            "new": [{"part": part, **check._asdict()} for part, some in new.items()
                    for check in some],
            "todo": [{"part": part, **check._asdict()} for part, check in todo]}


def look() -> dict:
    before, since = checkup.recall("checkup")
    found, failed = checkup.look()
    with contextlib.suppress(OSError):
        checkup.keep("checkup", before, found, failed)
    return build(found, failed, before, since, store.load("hub"),
                 guard.is_on() if on_windows() else None, datetime.now())
