"""Which of the Wi-Fi networks this PC remembers are a risk."""

from __future__ import annotations

import subprocess
import tempfile
import xml.etree.ElementTree as ElementTree
from pathlib import Path

from ..net import program
from .base import NO_WINDOW, Check

FORGET = "Settings > Network & internet > Wi-Fi > Manage known networks: forget it."
_YOURS = "If it is yours, set the router to WPA2 or WPA3."


def judge(profile: str) -> Check:
    """One saved network, from the XML Windows exports for it."""
    said: dict[str, str] = {}
    for item in ElementTree.fromstring(profile).iter():
        said.setdefault(item.tag.rpartition("}")[2], (item.text or "").strip())
    name = said.get("name", "unnamed")
    lock, cipher = said.get("authentication", ""), said.get("encryption", "")
    if cipher == "WEP" or lock == "shared":
        return Check("fix", name, "uses WEP, which can be broken in minutes", _YOURS)
    if lock == "open" and said.get("connectionMode") == "auto":
        return Check("fix", name, "has no password and is joined by itself, so anyone can set up "
                                  "a network with that name and catch this PC", FORGET)
    if lock == "open":
        return Check("look", name, "has no password; this PC joins it only when you say so")
    if said.get("nonBroadcast") == "true":
        return Check("look", name, "is hidden, so this PC calls out its name wherever you go",
                     "If it is yours, let the router show its name.")
    if cipher == "TKIP" or lock in ("WPA", "WPAPSK"):
        return Check("look", name, "uses the first WPA, which is out of date", _YOURS)
    return Check("ok", name, lock or "secured")


def look() -> list[Check]:
    """Every saved network. The passwords stay encrypted: they are never asked for."""
    with tempfile.TemporaryDirectory() as folder:
        try:
            done = subprocess.run([program("netsh"), "wlan", "export", "profile", f"folder={folder}"],
                                  capture_output=True, stdin=subprocess.DEVNULL, timeout=60,
                                  creationflags=NO_WINDOW)
        except subprocess.TimeoutExpired:
            raise OSError("Windows took too long to answer") from None
        checks = [judge(path.read_text("utf-8-sig")) for path in Path(folder).glob("*.xml")]
    if done.returncode and not checks:
        raise OSError(done.stdout.decode(errors="replace").strip() or "Windows didn't say")
    order = ("fix", "look", "ok")
    return sorted(checks, key=lambda check: (order.index(check.state), check.name.lower()))
