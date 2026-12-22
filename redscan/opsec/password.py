"""Whether a password is in a known breach, without sending it anywhere."""

from __future__ import annotations

import hashlib
import http.client
import re
import urllib.request

RANGE = "https://api.pwnedpasswords.com/range/"


def times_leaked(password: str, timeout: float = 10.0) -> int:
    """How often Have I Been Pwned has seen the password in breaches.

    Only the first 5 of its SHA-1's 40 characters are sent, which hundreds of other passwords
    share; the match is made here. Raises OSError when the site can't be
    reached or makes no sense.
    """
    digest = hashlib.sha1(password.encode("utf-8"), usedforsecurity=False).hexdigest().upper()
    request = urllib.request.Request(RANGE + digest[:5],
                                     headers={"User-Agent": "redscan", "Add-Padding": "true"})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as reply:
            said = reply.read().decode("ascii", "replace")
    except http.client.HTTPException as error:
        raise OSError(f"the answer was cut short ({type(error).__name__})") from None
    counts = dict(re.findall(r"(?m)^([0-9A-F]{35}):(\d+)\s*$", said))
    if not counts:              # never the case for a real answer, so it isn't good news
        raise OSError("it gave an answer that makes no sense")
    return int(counts.get(digest[5:], 0))
