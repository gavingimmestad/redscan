"""What the extensions in your browsers can see and do."""

from __future__ import annotations

import json
import os
import re
from pathlib import Path

from .base import Check

_LOCAL, _ROAMING = Path(os.environ.get("LOCALAPPDATA", "")), Path(os.environ.get("APPDATA", ""))
BROWSERS = {"Chrome": _LOCAL / "Google/Chrome/User Data",
            "Edge": _LOCAL / "Microsoft/Edge/User Data",
            "Brave": _LOCAL / "BraveSoftware/Brave-Browser/User Data",
            "Vivaldi": _LOCAL / "Vivaldi/User Data",
            "Opera": _ROAMING / "Opera Software/Opera Stable",
            "Opera GX": _ROAMING / "Opera Software/Opera GX Stable"}
_POWERS = {"debugger": "control any tab", "nativeMessaging": "talk to programs on this PC",
           "proxy": "reroute your traffic", "history": "see your history",
           "cookies": "read cookies", "clipboardRead": "read the clipboard",
           "management": "manage your other extensions"}
_EVERYWHERE = re.compile(r"<all_urls>|(?:\*|https?)://\*/.*")
_PART_OF_THE_BROWSER = {5, 10}       # Chromium's numbers for where an extension came from
_FROM_A_FOLDER = {4, 8}


def _name(profile: Path, entry: dict) -> str:
    """Its name, which is often a pointer into its translations."""
    folder = profile / "Extensions" / str(entry.get("path", ""))      # an absolute path wins
    try:
        manifest = entry.get("manifest") \
            or json.loads((folder / "manifest.json").read_text("utf-8-sig"))
        name = str(manifest["name"])
        if name.startswith("__MSG_"):
            language = str(manifest.get("default_locale", "en"))
            words = json.loads((folder / "_locales" / language / "messages.json")
                               .read_text("utf-8-sig"))
            key = name[6:].removesuffix("__").lower()
            name = next(str(word["message"]) for said, word in words.items() if said.lower() == key)
        return name
    except (OSError, ValueError, StopIteration, KeyError, TypeError):
        return "unnamed"


def _judge(browser: str, profile: Path, entry: dict) -> Check:
    allowed = entry.get("active_permissions") or {}
    hosts = [*(allowed.get("explicit_host") or []), *(allowed.get("scriptable_host") or [])]
    can = ["read and change every site you visit"] if any(map(_EVERYWHERE.fullmatch, hosts)) else []
    can += [said for power, said in _POWERS.items() if power in (allowed.get("api") or [])]
    name = f"{_name(profile, entry)} ({browser})"
    if entry.get("location") in _FROM_A_FOLDER:
        return Check("look", name, "loaded from a folder, not a store"
                     + (f"; it can {', '.join(can)}" if can else ""),
                     "Remove it unless you put it there.")
    return Check("look", name, f"can {', '.join(can)}") if can \
        else Check("ok", name, "no far-reaching access")


def look(browsers: dict[str, Path] = BROWSERS) -> tuple[list[Check], int]:
    """Each extension that is on, once a browser, and how many are off.

    Only the browsers' extension settings are read: no history, passwords or cookies.
    shortcut: Chromium browsers only; Firefox keeps an extensions.json of its own.
    """
    found: dict[tuple[str, str], Check] = {}
    off = set()
    for browser, root in browsers.items():
        for file in ("Preferences", "Secure Preferences"):
            for path in [*root.glob(file), *root.glob(f"*/{file}")]:
                try:
                    entries = json.loads(path.read_text("utf-8"))["extensions"]["settings"]
                except (OSError, ValueError, KeyError, TypeError):
                    continue
                for key, entry in entries.items():
                    if not isinstance(entry, dict) or not entry.get("path") \
                            or entry.get("location") in _PART_OF_THE_BROWSER:
                        continue
                    if entry.get("disable_reasons") or entry.get("state") == 0:
                        off.add((browser, key))
                    else:
                        new = _judge(browser, path.parent, entry)
                        # Profiles differ in what they allow it: the most is what counts.
                        found[browser, key] = max(found.get((browser, key), new), new, key=lambda
                                                  check: (check.state != "ok", len(check.said)))
    checks = sorted(found.values(), key=lambda check: (check.state, check.name.lower()))
    return checks, len(off - found.keys())
