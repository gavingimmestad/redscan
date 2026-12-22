"""Where a link really goes, worked out from its text. Nothing is opened."""

from __future__ import annotations

import re
import unicodedata
from urllib.parse import SplitResult, parse_qsl, unquote, urlsplit

from .base import Check
from .download import RUNS

_SHORTENERS = {"bit.ly", "t.co", "tinyurl.com", "goo.gl", "ow.ly", "is.gd", "cutt.ly", "rb.gy",
               "lnkd.in", "buff.ly", "rebrand.ly", "shorturl.at", "t.ly", "tiny.cc", "s.id"}
_TRACKERS = re.compile(r"(?i)utm_\w+|fbclid|gclid|dclid|msclkid|mc_[ce]id|igsh(?:id)?|mkt_tok"
                       r"|_hsenc|_hsmi|yclid|twclid|ttclid|vero_id|oly_\w+_id")
# Names worth faking, and domains of theirs that aren't simply name.com or name.<country>.
BRANDS = {brand: others.split() for brand, others in {
    "paypal": "paypal.me paypalobjects.com paypal-community.com",
    "google": "googleapis.com googleusercontent.com googlegroups.com googleadservices.com "
              "googletagmanager.com google-analytics.com googlesyndication.com googlevideo.com "
              "googleblog.com google.com.co",
    "microsoft": "microsoftonline.com microsoft365.com",
    "apple": "apple.news", "netflix": "netflix.net netflixtechblog.com",
    "amazon": "amazonaws.com amazonses.com media-amazon.com ssl-images-amazon.com amazontrust.com "
              "amazon.jobs amazon.dev",
    "facebook": "facebookmail.com facebook.net", "instagram": "cdninstagram.com",
    "whatsapp": "whatsapp.net",
    "github": "githubusercontent.com githubassets.com githubstatus.com githubcopilot.com github.io "
              "github.dev github.blog",
    "discord": "discordapp.com discordapp.net discord.gg discord.gift discord.media "
               "discordstatus.com",
    "steam": "steampowered.com steamcommunity.com steamstatic.com steamusercontent.com "
             "steamcontent.com steamgames.com",
    "roblox": "", "coinbase": "", "venmo": "", "chase": "", "wellsfargo": "wellsfargoadvisors.com",
    "bankofamerica": "", "capitalone": "", "usps": "", "fedex": "", "docusign": "docusign.net",
    "dropbox": "dropboxusercontent.com dropboxstatic.com dropboxmail.com "
               "dropboxforum.com", "linkedin": "",
    "outlook": "live.com office.com office365.com cloud.microsoft",
    "icloud": "icloud-content.com apple.com"}.items()}
# Ordinary words too, so these need more than the name: a word that baits, beside it.
_EVERYDAY = {"apple", "chase", "steam", "outlook", "discord"}
_BAIT = (r"(?:(?:secure|security|login|signin|verify|verification|support|account|update|billing"
         r"|bank|track(?:ing)?|help|alert|auth|wallet|id|online|pay|store|gift|nitro|free|team"
         r"|customer|commun+ity|trade|post|service|delivery|unlock|www|my|the)s?|\d|-)")
# Country endings sold to anyone, for little or nothing.
_FOR_SALE = set("cc cf co ga gq me ml pw tk to tv ws".split())
# Letters from other alphabets that look Latin, then the digits that do. 1 can be an l or an i.
_LOOKALIKES = str.maketrans("асеорхуіјѕԁԛԝһӏαοερνικτı" + "03457",
                            "aceopxyijsdqwhlaoepvikti" + "oeast")


def domain(host: str) -> str:
    """The part of a host someone had to register.

    shortcut: a rule of thumb, not the Public Suffix List; ship the list if a country's odd
    endings start to matter.
    """
    labels = host.split(".")
    second_level = len(labels) > 2 and len(labels[-1]) == 2 and labels[-2] in {
        "co", "com", "org", "net", "gov", "ac", "edu"}
    return ".".join(labels[-3 if second_level else -2:])


def _owns(brand: str, registered: str) -> bool:
    name, _, ending = registered.partition(".")
    return registered in BRANDS[brand] or ending == brand or (name == brand and (
        ending == "com" or (ending.rpartition(".")[2] not in _FOR_SALE
                            and bool(re.fullmatch(r"(?:com?\.)?[a-z]{2}", ending)))))


def _uses(brand: str, name: str) -> bool:
    if brand not in _EVERYDAY and (brand in re.split(r"[.-]", name) or (
            len(brand) > 5 and brand in name.replace("-", ""))):
        return True
    labels = name.split(".")
    for at, label in enumerate(labels):
        if label == brand:
            others = labels[:at] + labels[at + 1:]
            if domain(name).split(".")[0] == brand or labels[at + 1:at + 2] == ["com"] \
                    or any(re.fullmatch(f"{_BAIT}+", other) for other in others):
                return True
        elif re.fullmatch(f"{_BAIT}*{brand}{_BAIT}*", label):
            return True
    return False


def borrowed(name: str, registered: str) -> str | None:
    """A well-known name used or imitated in a name whose owner registered another domain."""
    alike = name.translate(_LOOKALIKES).replace("rn", "m").replace("vv", "w")
    readings = {name, alike.replace("1", "l"), alike.replace("1", "i")}
    return next((brand for brand in BRANDS if not _owns(brand, registered)
                 and any(_uses(brand, reading) for reading in readings)), None)


def impersonates(host: str) -> str | None:
    """A well-known name the host uses or imitates without being that company's."""
    account = host.removesuffix(".github.io")       # only the company can have that one
    return None if account in BRANDS and account != host else borrowed(host, domain(host))


def _host(netloc: str) -> tuple[str, bool]:
    """The host as people read it, and whether it has letters from outside plain English."""
    host = unquote(netloc.rpartition("@")[2])
    host = host.partition("]")[0] + "]" if host.startswith("[") else host.partition(":")[0]
    host = unicodedata.normalize("NFKC", host).lower().replace("\u3002", ".").rstrip(".")
    labels = []
    for label in host.split("."):
        if label.startswith("xn--"):
            try:
                label = label.encode("ascii").decode("idna")
            except UnicodeError:
                pass
        labels.append(label)
    host = ".".join(labels)
    return host, not host.isascii()


def _looked_up(host: str) -> str:
    """The host in the plain letters a browser asks for, so a fake can't look like the real one."""
    if host.isascii():
        return host
    try:                    # Python still turns \u00df into ss, which browsers no longer do
        return ".".join("xn--" + label.encode("punycode").decode()
                        if re.search("[\u00df\u03c2]", label) else label.encode("idna").decode()
                        for label in host.split("."))
    except UnicodeError:
        return ascii(host)


def _unwrapped(host: str, parts: SplitResult) -> str | None:
    """The link inside one that a mail filter or Google wrapped."""
    given = dict(parse_qsl(parts.query))
    if host.endswith(".safelinks.protection.outlook.com"):
        return given.get("url")
    if host == "urldefense.com":
        found = re.match(r"/v3/__(.+?)__;", parts.path + ("?" + parts.query if parts.query else ""))
        return found[1] if found else None
    if host == "urldefense.proofpoint.com":
        return unquote(given.get("u", "").replace("-", "%").replace("_", "/")) or None
    if re.fullmatch(r"(?:www\.)?google\.[a-z.]{2,6}", host):
        if parts.path.startswith("/amp/s/"):
            return "https://" + parts.path[7:]
        if parts.path == "/url":
            return given.get("q") or given.get("url")
    return None


def destination(url: str) -> str:
    """The site a link leads to, past any mail filter it is wrapped in. Empty when it has none."""
    try:
        parts = urlsplit(tidy(url))
    except ValueError:
        return ""
    host = _host(parts.netloc)[0]
    inner = _unwrapped(host, parts)
    return destination(inner) if inner else domain(_looked_up(host))


def tidy(url: str) -> str:
    """The link the way a browser reads it: these tricks fool people and simple checkers alike."""
    url = re.sub(r"[\t\r\n]", "", url.strip())
    if not re.match(r"(?i)[a-z][a-z0-9+-]*:(?!\d)", url):
        url = "https://" + url.lstrip("/")
    if re.match(r"(?i)https?:", url):
        head, rest = re.match(r"([^?#]*)(.*)", url, re.DOTALL).groups()
        url = re.sub(r"(?i)^(https?):/*", r"\1://", head.replace("\\", "/")) + rest
    return url


def look(url: str, depth: int = 3) -> list[Check]:
    """Everything worth knowing about a link, the real destination first."""
    url = tidy(url)
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError:
        return [Check("bad", "Address", "it isn't a valid web address")]
    if parts.scheme.lower() not in ("http", "https"):
        risky = parts.scheme.lower() in ("javascript", "data", "vbscript", "file", "ms-msdt",
                                         "search-ms")
        return [Check("bad" if risky else "look", "Not a web link",
                      f"it hands something to {parts.scheme}: on this computer")]
    host, foreign = _host(parts.netloc)
    shown = _looked_up(host)
    if not host:
        return [Check("bad", "Address", "it has no site in it")]
    number = re.fullmatch(r"(?:0x[0-9a-f]+|\d+)(?:\.(?:0x[0-9a-f]+|\d+)){0,3}|\[.*\]", host)
    checks = [Check("info", "Goes to", host if number else
                    domain(shown) + (f" (as {shown})" if shown != domain(shown) else ""))]
    if number:
        checks.append(Check("bad", "Address", "a bare number instead of a name"))
    if "@" in parts.netloc:
        checks.append(Check("bad", "Address", f"what comes before the @ is decoration: "
                                              f"{unquote(parts.netloc.rpartition('@')[0])[:80]}"))
    brand = None if number else impersonates(host)
    if brand:
        checks.append(Check("bad", "Name", f"it uses the name {brand}, but {domain(shown)} "
                                           f"isn't {brand}'s"))
    elif foreign:
        checks.append(Check("look", "Letters", "some aren't plain English letters, which can pass "
                                               "for ones that are"))
    if domain(host) in _SHORTENERS:
        checks.append(Check("look", "Shortened",
                            "it hides the real destination until it is opened"))
    if parts.scheme.lower() == "http":
        checks.append(Check("look", "Not encrypted", "anyone in between can read or change it"))
    if port not in (None, 80, 443):
        checks.append(Check("look", "Port", f"it uses port {port}, which ordinary sites don't"))
    ending = re.search(r"\.(\w{2,10})$", unquote(parts.path))
    if ending and ending[1].lower() in RUNS - {"com"}:
        checks.append(Check("look", "Download",
                            f"it is a .{ending[1].lower()}, which can run code"))
    inner = _unwrapped(host, parts)
    onward = [inner] if inner else [
        value for _, value in parse_qsl(parts.query) if re.match(r"(?i)https?:[/\\]", value)
        and destination(value) != domain(shown)]
    for value in onward if depth else []:
        checks.append(Check("info", "Passes you on to", value[:200]))
        checks += look(value, depth - 1)
    query = parts.query.split("&")
    kept = [part for part in query if not _TRACKERS.fullmatch(part.partition("=")[0])]
    if len(kept) < len(query):
        checks.append(Check("info", "Without tracking",
                            parts._replace(query="&".join(kept)).geturl()))
    return checks
