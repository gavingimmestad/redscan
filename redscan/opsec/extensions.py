"""What the extensions in your browsers can see and do."""

from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path

from .base import Check

if os.name == "nt":
    _LOCAL = Path(os.environ.get("LOCALAPPDATA", ""))
    _ROAMING = Path(os.environ.get("APPDATA", ""))
    BROWSERS = {"Chrome": _LOCAL / "Google/Chrome/User Data",
                "Edge": _LOCAL / "Microsoft/Edge/User Data",
                "Brave": _LOCAL / "BraveSoftware/Brave-Browser/User Data",
                "Vivaldi": _LOCAL / "Vivaldi/User Data",
                "Opera": _ROAMING / "Opera Software/Opera Stable",
                "Opera GX": _ROAMING / "Opera Software/Opera GX Stable",
                "Firefox": _ROAMING / "Mozilla/Firefox/Profiles"}
elif sys.platform == "darwin":
    _LOCAL = Path.home() / "Library/Application Support"
    BROWSERS = {"Chrome": _LOCAL / "Google/Chrome", "Edge": _LOCAL / "Microsoft Edge",
                "Brave": _LOCAL / "BraveSoftware/Brave-Browser", "Vivaldi": _LOCAL / "Vivaldi",
                "Firefox": _LOCAL / "Firefox/Profiles"}
else:
    _LOCAL = Path.home() / ".config"
    BROWSERS = {"Chrome": _LOCAL / "google-chrome", "Chromium": _LOCAL / "chromium",
                "Edge": _LOCAL / "microsoft-edge", "Vivaldi": _LOCAL / "vivaldi",
                "Brave": _LOCAL / "BraveSoftware/Brave-Browser",
                "Firefox": Path.home() / ".mozilla/firefox"}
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


def _judge(name: str, hosts: list[str], powers: list[str], origin: str = "") -> Check:
    """What it can do. ``origin`` is what is odd about where it came from, if anything is."""
    can = ["read and change every site you visit"] if any(map(_EVERYWHERE.fullmatch, hosts)) else []
    can += [said for power, said in _POWERS.items() if power in powers]
    if origin:
        return Check("look", name, origin + (f"; it can {', '.join(can)}" if can else ""),
                     "Remove it unless you put it there.")
    return Check("look", name, f"can {', '.join(can)}") if can \
        else Check("ok", name, "no far-reaching access")


def _chromium(browser: str, profile: Path, entry: dict) -> Check:
    allowed = entry.get("active_permissions") or {}
    return _judge(f"{_name(profile, entry)} ({browser})",
                  [*(allowed.get("explicit_host") or []), *(allowed.get("scriptable_host") or [])],
                  allowed.get("api") or [], "loaded from a folder, not a store"
                  if entry.get("location") in _FROM_A_FOLDER else "")


def _firefox(browser: str, entry: dict) -> Check:
    allowed = entry.get("userPermissions") or {}
    signed = entry.get("signedState")
    return _judge(f"{(entry.get('defaultLocale') or {}).get('name') or 'unnamed'} ({browser})",
                  allowed.get("origins") or [], allowed.get("permissions") or [],
                  "put there by another program, not by you" if entry.get("foreignInstall")
                  else "not signed by Mozilla" if signed is not None and signed < 1 else "")


def look(browsers: dict[str, Path] = BROWSERS) -> tuple[list[Check], int]:
    """Each extension that is on, once a browser, and how many are off.

    Only the browsers' extension settings are read: no history, passwords or cookies.
    """
    found: dict[tuple[str, str], Check] = {}
    off = set()

    def add(browser: str, key: str, new: Check) -> None:
        # Profiles differ in what they allow it: the most is what counts.
        found[browser, key] = max(found.get((browser, key), new), new,
                                  key=lambda check: (check.state != "ok", len(check.said)))

    for browser, root in browsers.items():
        for path in root.glob("*/extensions.json"):
            try:
                entries = json.loads(path.read_text("utf-8"))["addons"]
            except (OSError, ValueError, KeyError, TypeError):
                continue
            for entry in entries:
                where = entry.get("location") or "app-builtin"
                if entry.get("type") != "extension" \
                        or where.startswith(("app-builtin", "app-system-")):
                    continue
                if entry.get("active"):
                    add(browser, entry["id"], _firefox(browser, entry))
                else:
                    off.add((browser, entry["id"]))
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
                        add(browser, key, _chromium(browser, path.parent, entry))
    checks = sorted(found.values(), key=lambda check: (check.state, check.name.lower()))
    return checks, len(off - found.keys())
