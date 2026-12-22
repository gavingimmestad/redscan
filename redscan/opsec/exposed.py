"""What the whole internet can see of your address, from someone who has already looked."""

from __future__ import annotations

import http.client
import ipaddress
import json
import re
import urllib.error
import urllib.request

from ..net import service_name
from .base import Check

WHO_AM_I = "https://1.1.1.1/cdn-cgi/trace"
SEEN = "https://internetdb.shodan.io/"
# Nobody means to offer these to strangers.
_NEVER = {21, 23, 135, 139, 445, 1433, 2375, 3306, 3389, 5432, 5900, 6379, 9200, 11211, 27017}
_TAGS = {"compromised": "it looks broken into", "malware": "it has been seen spreading malware",
         "doublepulsar": "it has a known back door"}
_CLOSE = "If you didn't mean that, take the port forwarding out of your router and turn UPnP off."


def _get(url: str) -> bytes | None:
    """The answer, or None when there is nothing there."""
    request = urllib.request.Request(url, headers={"User-Agent": "redscan"})
    try:
        with urllib.request.urlopen(request, timeout=15) as reply:
            return reply.read(1_000_000)
    except urllib.error.HTTPError as error:
        if error.code == 404:
            return None
        raise OSError(f"{url.split('/')[2]} answered {error.code}") from None
    except http.client.HTTPException as error:
        raise OSError(f"the answer was cut short ({type(error).__name__})") from None


def my_address() -> str:
    """The address your connection shows to every site you visit."""
    found = re.search(rb"(?m)^ip=(\S+)$", _get(WHO_AM_I) or b"")
    if not found:
        raise OSError("couldn't find out your address")
    return found[1].decode("ascii", "replace")


def judge(said: dict | None) -> list[Check]:
    if said is None:
        return [Check("ok", "Open ports", "Shodan has found none")]
    checks = [Check("bad", "Warning", _TAGS[tag], "Disconnect what answers there and look into it.")
              for tag in said["tags"] if tag in _TAGS]
    for port in sorted(int(port) for port in said["ports"]):
        known = service_name(port)
        name = f"Port {port}" + (f" ({known})" if known != "unknown" else "")
        checks.append(Check("fix" if port in _NEVER else "look", name,
                            "open to the whole internet", _CLOSE))
    holes = [str(hole) for hole in said["vulns"]]
    if holes:
        more = f" and {len(holes) - 4} more" if len(holes) > 4 else ""
        checks.append(Check("fix", "Known holes", "going by the versions it saw: "
                            f"{', '.join(sorted(holes, reverse=True)[:4])}{more}",
                            "Update what answers on those ports, or close them."))
    return checks or [Check("ok", "Open ports", "Shodan has found none")]


def look(address: str | None = None) -> tuple[list[Check], str]:
    """What Shodan knows about the address, and which one that is."""
    address = address or my_address()
    if not ipaddress.ip_address(address).is_global:
        raise ValueError(f"{address} is an address inside a network, and nobody outside can see it")
    data = _get(SEEN + address)
    try:
        return judge(None if data is None else json.loads(data)), address
    except (KeyError, TypeError, ValueError):
        raise OSError("Shodan gave an answer that makes no sense") from None
