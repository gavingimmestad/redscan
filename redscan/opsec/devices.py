"""What is on your network, and what wasn't there last time."""

from __future__ import annotations

import contextlib
import ipaddress
import re
import subprocess
from datetime import date
from pathlib import Path
from typing import NamedTuple

from .. import net
from . import store
from .base import NO_WINDOW, Check


class Device(NamedTuple):
    mac: str
    addresses: list[str]
    name: str = ""


def _table() -> str:
    """Which hardware address answers for each IP address, as this system lists it."""
    linux = Path("/proc/net/arp")
    if linux.exists():
        return linux.read_text()
    try:
        return subprocess.run([net.program("arp"), "-a"], capture_output=True, timeout=30, text=True,
                              errors="replace", stdin=subprocess.DEVNULL,
                              creationflags=NO_WINDOW).stdout
    except subprocess.TimeoutExpired:
        raise OSError("arp took too long to answer") from None


def neighbours(text: str, network: ipaddress.IPv4Network) -> dict[str, list[str]]:
    """The addresses of each piece of hardware in the network."""
    found: dict[str, list[str]] = {}
    for line in text.splitlines():
        pair = re.search(r"(\d+\.\d+\.\d+\.\d+)\b.*?\b((?:[0-9a-fA-F]{1,2}[:-]){5}"
                         r"[0-9a-fA-F]{1,2})\b", line)
        if not pair:
            continue
        mac = ":".join(part.zfill(2) for part in re.split("[:-]", pair[2].lower()))
        shared = int(mac[:2], 16) & 1                       # one that a group listens to
        if not shared and mac != "00:00:00:00:00:00" and ipaddress.ip_address(pair[1]) in network:
            found.setdefault(mac, []).append(pair[1])
    return found


def sweep() -> list[Device]:
    """Everything that answers on this network. Even what ignores a ping has to say who it is."""
    mine = net.local_ip() or ""
    if not mine or not ipaddress.ip_address(mine).is_private or mine.startswith("127."):
        raise OSError("this computer isn't on a home network")
    network = ipaddress.IPv4Network(f"{mine}/24", strict=False)
    names = {host.ip: host.name or "" for host in net.discover_hosts(map(str, network.hosts()), 800)
             if host.pong.alive}
    return [Device(mac, at, next((names[ip] for ip in at if names.get(ip)), ""))
            for mac, at in neighbours(_table(), network).items() if mine not in at]


def judge(seen: list[Device], known: dict[str, dict]) -> tuple[list[Check], list[Device]]:
    """A line for each device, and the new ones. On a network never seen before, none are."""
    first = not any(device.mac in known for device in seen)
    checks, new = [], []
    for device in seen:
        before = known.get(device.mac)
        name = (before or {}).get("name") or device.name or "No name"
        said = f"{', '.join(device.addresses)}, {device.mac}"
        if int(device.mac[:2], 16) & 2:
            said += ", an address it made up, as phones do"
        if before:
            checks.append(Check("ok", name, f"{said}, here since {before['first']}"))
        elif first:
            checks.append(Check("info", name, said))
        else:
            new.append(device)
            checks.append(Check("look", name, f"new: {said}", "If nobody at home knows it, change "
                                              "the Wi-Fi password."))
    return sorted(checks, key=lambda check: ("look", "info", "ok").index(check.state)), new


def look() -> tuple[list[Check], int]:
    """Every device, and how many are new. From now on it knows them all."""
    known, seen, today = store.load("devices"), sweep(), f"{date.today()}"
    checks, new = judge(seen, known)
    for device in seen:
        before = known.get(device.mac, {"name": "", "first": today})
        known[device.mac] = {**before, "last": today}
    with contextlib.suppress(OSError):          # as in hub.remember
        store.save("devices", known)
    return checks, len(new)


def rename(mac: str, name: str) -> None:
    known, mac = store.load("devices"), mac.lower().replace("-", ":")
    if mac not in known:
        raise ValueError(f"no device with the address {mac}: run redscan devices to list them")
    known[mac]["name"] = name
    store.save("devices", known)
