"""Whether anyone can send email that looks like it comes from a domain, and what else guards it."""

from __future__ import annotations

import base64
import http.client
import json
import re
import urllib.request
from concurrent.futures import ThreadPoolExecutor

from .base import Check
from .links import domain as registered

ASK = "https://dns.google/resolve"
_NAME = re.compile(r"(?=.{4,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}")


def _records(name: str, kind: str, timeout: float = 10.0) -> list[str] | None:
    """A name's DNS records, or None when there is no such name. Raises OSError without an answer.

    Python can't ask for these itself, so Google's public DNS is asked, over HTTPS.
    """
    request = urllib.request.Request(f"{ASK}?name={name}&type={kind}",
                                     headers={"User-Agent": "redscan"})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as reply:
            said = json.loads(reply.read())
        status = said["Status"]
        number = {"TXT": 16, "MX": 15, "DS": 43, "CAA": 257}[kind]
        found = [row["data"] for row in said.get("Answer", []) if row["type"] == number]
    except (http.client.HTTPException, ValueError, KeyError, TypeError) as error:
        raise OSError(f"DNS gave an answer that makes no sense ({type(error).__name__})") from None
    if status not in (0, 3):
        raise OSError(f"DNS couldn't look up {name} (code {status})")
    # A long record comes as "one" "two", to be read as onetwo.
    return None if status == 3 else [
        "".join(re.findall(r'"((?:[^"\\]|\\.)*)"', data)) if data.startswith('"') else data
        for data in found]


def _host(typed: str) -> str:
    """The domain in an address, a link or a bare name."""
    name = re.sub(r"^[a-z][a-z0-9+.-]*://", "", typed.strip().lower())
    name = re.split(r"[/?#]", name, maxsplit=1)[0].rpartition("@")[2]
    name = re.sub(r":\d+$", "", name).rstrip(".").removeprefix("www.")
    try:
        name = name if name.isascii() else name.encode("idna").decode()
    except UnicodeError:
        name = ""
    if not _NAME.fullmatch(name):
        raise ValueError(f"not a domain: {typed!r}")
    return name


def _dmarc(name: str, parent: str) -> Check:
    """What a mail server is told to do with a message that fails the sender checks."""
    holder = name
    found = [text for text in _records(f"_dmarc.{name}", "TXT") or [] if _is(text, "v=DMARC1")]
    if not found and parent != name:
        found = [text for text in _records(f"_dmarc.{parent}", "TXT") or []
                 if _is(text, "v=DMARC1")]
        holder = parent if found else name
    anyone = f"anyone can send email that looks like it comes from {name}"
    fix = (f"If it's yours: add a DNS TXT record at _dmarc.{holder} that says "
           "v=DMARC1; p=quarantine, after checking your real mail passes.")
    if not found:
        return Check("fix", "Fakes", f"{anyone}: it has no DMARC policy", fix)
    if len(found) > 1:
        return Check("fix", "Fakes", f"{anyone}: it has {len(found)} DMARC policies, so none "
                                     "counts", "If it's yours: keep one.")
    tags = {key.strip().lower(): value.strip().lower() for key, _, value in
            (part.partition("=") for part in found[0].split(";"))}
    policy = tags.get("p", "")
    if holder != name:
        policy = tags.get("sp", policy)
    if policy not in ("quarantine", "reject"):
        return Check("fix", "Fakes", f"{anyone}: its DMARC policy asks for nothing to be done "
                                     f"about fakes (p={policy or 'missing'})", fix)
    what = "refused" if policy == "reject" else "sent to spam"
    if tags.get("pct", "100") != "100":
        return Check("look", "Fakes", f"only {tags['pct']}% are {what}, by its DMARC policy",
                     "If it's yours: take pct out once your real mail passes.")
    if holder == name and tags.get("sp") == "none":
        return Check("look", "Fakes", f"{what}, by its DMARC policy, except from a subdomain, "
                                      f"such as billing.{name} (sp=none)",
                     "If it's yours: take sp out once your subdomains' mail passes.")
    return Check("ok", "Fakes", f"{what}, by its DMARC policy (p={policy})")


def _is(record: str, version: str) -> bool:
    return bool(re.match(rf"(?i){version}\s*(?:[;\s]|$)", record))


def _spf(records: list[str]) -> Check:
    """The list of servers allowed to send for the domain, by how it ends."""
    name = "Sender list (SPF)"
    found = [text for text in records if _is(text, "v=spf1")]
    if not found:
        return Check("look", name, "there isn't one, so mail servers can't tell who may send",
                     "If it's yours and it sends no mail, add the TXT record v=spf1 -all.")
    if len(found) > 1:
        return Check("fix", name, f"there are {len(found)}, so mail servers ignore them all",
                     "If it's yours: merge them into one.")
    terms = found[0].lower().split()[1:]
    ending = next((term for term in terms if re.fullmatch(r"[+?~-]?all", term)), "")
    if ending in ("+all", "all"):
        return Check("fix", name, f"it lets every server in the world send ({ending})",
                     "If it's yours: end it with -all.")
    if ending in ("-all", "~all"):
        return Check("ok", name, f"servers that aren't on it fail ({ending})")
    if any(term.startswith("redirect=") for term in terms):
        return Check("ok", name, "it uses another domain's list")
    return Check("look", name, "it doesn't say what to do with servers that aren't on it",
                 "If it's yours: end it with -all.")


# The names mail services sign under. A domain picks its own, and DNS won't list them.
_SELECTORS = ("google", "selector1", "selector2", "k1", "k2", "k3", "s1", "s2", "default", "dkim",
              "mail", "protonmail", "fm1", "zoho", "mandrill", "smtp")


def _dkim(records: dict[str, list[str] | None]) -> Check:
    """The keys the domain signs its mail with, as far as they are under a usual name."""
    name, keys, short = "Signatures (DKIM)", [], []
    for selector, found in records.items():
        tags = {key.strip(): value.strip() for text in found or [] for key, _, value in
                (part.partition("=") for part in text.split(";"))}
        try:
            size = len(base64.b64decode("".join(tags.get("p", "").split()), validate=True))
        except ValueError:
            continue
        if size:
            keys.append(selector)
            if tags.get("k", "rsa") == "rsa" and size < 260:        # 2048 bits take 270 or 294
                short.append(selector)
    if short:
        return Check("look", name, "it signs its mail, but with keys shorter than the usual 2048 "
                                   f"bits: {', '.join(short)}",
                     "If it's yours: have your mail service make new ones.")
    return Check("ok", name, f"it signs its mail (keys: {', '.join(keys)})") if keys \
        else Check("info", name, "no key under the usual names. It may use another")


def _certificates(records: list[str]) -> Check:
    """Which authorities may make certificates for the domain."""
    named = {found[1] for found in (re.match(r'\d+ issue(?:wild)? "?\s*([^\s;"]*)', row)
                                    for row in records) if found}
    if not named:
        return Check("info", "Certificates (CAA)", "any authority may make one for it")
    return Check("ok", "Certificates (CAA)", "only from " + ", ".join(sorted(named - {""}))
                 if named - {""} else "nobody may make one for it")


def look(typed: str) -> list[Check]:
    """Whether email from a domain can be faked. Raises OSError when DNS can't be asked."""
    name = _host(typed)
    parent = registered(name)
    texts, mail = _records(name, "TXT"), _records(name, "MX")
    if texts is None and mail is None:
        raise ValueError(f"no such domain: {name}")
    servers = [row.split()[-1].rstrip(".") for row in mail or [] if row.split()]
    servers = [server for server in servers if server]          # "0 ." means it takes none
    with ThreadPoolExecutor(8) as pool:
        dmarc = pool.submit(_dmarc, name, parent)
        strict = pool.submit(_records, f"_mta-sts.{name}", "TXT")
        signed = pool.submit(_records, parent, "DS")
        makers = pool.submit(lambda: _records(name, "CAA") or _records(parent, "CAA") or [])
        keys = dict(zip(_SELECTORS, pool.map(
            lambda selector: _records(f"{selector}._domainkey.{name}", "TXT"), _SELECTORS)))
        return [
            dmarc.result(), _spf(texts or []), _dkim(keys),
            Check("info", "Receives mail", f"at {', '.join(servers[:3])}" if servers else "no"),
            Check("ok", "Mail on its way (MTA-STS)", "senders are told to insist on encryption")
            if any(_is(text, "v=STSv1") for text in strict.result() or [])
            else Check("info", "Mail on its way (MTA-STS)", "senders aren't told to insist on "
                                                            "encryption"),
            Check("ok", "DNS answers (DNSSEC)", "signed, so they can't be changed on the way")
            if signed.result() else Check("info", "DNS answers (DNSSEC)", "not signed"),
            _certificates(makers.result())]
