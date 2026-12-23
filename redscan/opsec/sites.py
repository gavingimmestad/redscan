"""Which websites may notify you, or use your camera, microphone or location."""

from __future__ import annotations

import json
import sqlite3
from contextlib import closing
from pathlib import Path

from .base import Check
from .extensions import BROWSERS

# What Chromium and Firefox call each permission, and what it lets a site do.
_NOTIFY = "send you notifications"
_CAN = {"notifications": _NOTIFY, "media_stream_camera": "use your camera",
        "media_stream_mic": "use your microphone", "geolocation": "see where you are",
        "clipboard": "read what you copy", "desktop-notification": _NOTIFY,
        "camera": "use your camera", "microphone": "use your microphone",
        "geo": "see where you are"}
_ALLOWED = 1


def _site(pattern: str) -> str:
    """``https://[*.]example.com:443,*`` is example.com to you and me."""
    host = pattern.partition(",")[0].partition("^")[0].replace("[*.]", "")
    return host.removeprefix("https://").removesuffix(":443")


def _chromium(path: Path) -> tuple[dict[str, set[str]], bool]:
    """What each site may do, and whether the browser's own warnings are turned off."""
    said = json.loads(path.read_text("utf-8"))
    found: dict[str, set[str]] = {}
    rules = ((said.get("profile") or {}).get("content_settings") or {}).get("exceptions") or {}
    for kind in _CAN.keys() & rules.keys():
        for pattern, rule in rules[kind].items():
            if rule.get("setting") == _ALLOWED:
                found.setdefault(_site(pattern), set()).add(_CAN[kind])
    return found, any((said.get(name) or {}).get("enabled") is False
                      for name in ("safebrowsing", "smartscreen"))


def _firefox(path: Path) -> dict[str, set[str]]:
    found: dict[str, set[str]] = {}
    # immutable: read it beside a running Firefox, and leave nothing next to it
    with closing(sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro&immutable=1",
                                 uri=True)) as base:
        for origin, kind in base.execute("SELECT origin, type FROM moz_perms WHERE permission = ?",
                                         (_ALLOWED,)):
            if kind in _CAN:
                found.setdefault(_site(origin), set()).add(_CAN[kind])
    return found


def look(browsers: dict[str, Path] = BROWSERS) -> list[Check]:
    """Each site that was allowed something, once a browser. Your history isn't read."""
    checks = []
    for browser, root in browsers.items():
        allowed: dict[str, set[str]] = {}
        blind = unread = False
        for path in [*root.glob("Preferences"), *root.glob("*/Preferences"),
                     *root.glob("*/permissions.sqlite")]:
            try:
                found, off = (_firefox(path), False) if path.suffix else _chromium(path)
            except (OSError, ValueError, AttributeError, sqlite3.Error):
                unread = True
                continue
            blind = blind or off
            for site, can in found.items():
                allowed.setdefault(site, set()).update(can)
        if unread:
            checks.append(Check("unknown", f"What sites may do ({browser})",
                                "a profile of it couldn't be read"))
        if blind:
            checks.append(Check("fix", f"Warnings about dangerous sites ({browser})", "turned off",
                                f"{browser}'s settings > Privacy and security: turn on Safe "
                                "Browsing, or SmartScreen in Edge."))
        for site, can in sorted(allowed.items()):
            why = "Fake virus warnings come as notifications. " if can == {_NOTIFY} else ""
            checks.append(Check(
                "look", f"{site} ({browser})", f"can {', '.join(sorted(can))}",
                f"{why}If you don't need it, block it: {browser}'s settings > Privacy and security "
                "> Site settings."))
    return checks
