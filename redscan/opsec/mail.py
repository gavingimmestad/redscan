"""Whether a saved email (.eml) is what it claims. Nothing in it is opened or fetched."""

from __future__ import annotations

import contextlib
import email
import email.policy
import io
import re
from email.message import EmailMessage
from html.parser import HTMLParser

from . import links
from .base import Check
from .download import DOCUMENTS, RUNS, ending_of
from .download import look as look_at_file


class _Links(HTMLParser):
    """Every link with the text it wears, and whether the email asks for typing."""

    def __init__(self) -> None:
        super().__init__()
        self.found: list[tuple[str, str]] = []
        self.has_form = False
        self._open: str | None = None
        self._text = ""

    def handle_starttag(self, tag: str, attrs: list) -> None:
        given = dict(attrs)
        if tag in ("a", "area") and given.get("href"):
            self._finish()
            self._open = given["href"]
        elif tag in ("form", "input"):
            self.has_form = True

    def handle_data(self, data: str) -> None:
        self._text += data

    def handle_endtag(self, tag: str) -> None:
        if tag == "a":
            self._finish()

    def _finish(self) -> None:
        if self._open:
            self.found.append((self._open, " ".join(self._text.split())))
        self._open, self._text = None, ""

    def close(self) -> None:
        super().close()
        self._finish()


def _header(message: EmailMessage, name: str) -> str:
    try:
        return str(message.get(name, ""))
    except Exception:           # the library trips over some broken headers: take the raw text
        return next((str(value) for key, value in message.raw_items()
                     if key.lower() == name.lower()), "")


def _address(message: EmailMessage, header: str) -> tuple[str, str]:
    """The name and the address in a header, both empty when there is none."""
    try:
        first = message[header].addresses[0]
        return first.display_name, first.addr_spec
    except Exception:
        found = re.search(r"([^<>\s]+@[^<>\s]+)", _header(message, header))
        return "", found[1] if found else ""


def _site(address: str) -> str:
    return links.domain(address.rpartition("@")[2].lower())


def _borrowed_name(name: str, address: str) -> str | None:
    """A company the sender's name or address uses without writing from its domain."""
    return links.borrowed("-".join(re.findall(r"\w+", name.lower())), _site(address)) \
        or links.impersonates(address.rpartition("@")[2].lower())


def _sender(message: EmailMessage) -> list[Check]:
    name, address = _address(message, "From")
    checks = [Check("info", "From", f"{name} <{address}>" if name else address or "nobody"),
              Check("info", "Subject", _header(message, "Subject")[:200])]
    if not address:
        return [*checks, Check("bad", "Sender", "it doesn't say who it is from")]
    site = _site(address)
    # Only the topmost result was added by your own mail server; ones below came with the email.
    said = _header(message, "Authentication-Results")
    # What is in quotes or brackets is the sender's own text, not a verdict. The first one counts.
    bare = re.sub(r'"(?:[^"\\]|\\.)*"|\([^()]*\)', "", said.lower())
    results = dict(reversed(re.findall(r"(?:^|;)\s*(dmarc|dkim|spf)=(\w+)", bare)))
    judge = said.split(";")[0].strip()[:60]
    if results.get("dmarc") == "pass":
        checks.append(Check("ok", "Sender", f"{judge} confirmed it came from {site}"))
    elif results.get("dmarc") == "fail":
        checks.append(Check("bad", "Sender", f"{judge} says it did not come from {site}"))
    elif results:
        found = ", ".join(f"{test} {result}" for test, result in results.items())
        checks.append(Check("look", "Sender", f"not confirmed as {site} ({found})"))
    else:
        checks.append(Check("look", "Sender", "no mail server says it checked the address, so "
                                              "anyone could have written it"))
    inside = re.search(r"[\w.+-]+@(?:[\w-]+\.)+\w{2,}", name)
    brand = _borrowed_name(name, address)
    if inside and _site(inside[0]) != site:
        checks.append(Check("bad", "Sender", f"the name shows {inside[0]}, but it is {address}"))
    elif brand:
        checks.append(Check("bad", "Sender", f"it uses the name {brand}, but writes from {site}"))
    reply = _address(message, "Reply-To")[1]
    if reply and _site(reply) != site:
        checks.append(Check("look", "Replies", f"go to {_site(reply)}, not {site}"))
    return checks


def _readable(message: EmailMessage) -> tuple[list[EmailMessage], bool]:
    """The parts with headers that make sense, and whether any don't."""
    parts, broken = [], False
    for part in message.walk():
        try:
            part.get_content_type(), part.get_content_disposition(), part.get_filename()
            parts.append(part)
        except Exception:               # the library trips over some headers itself
            broken = True
    return parts, broken


def _find_links(parts: list[EmailMessage]) -> tuple[list[tuple[str, str]], bool]:
    found: list[tuple[str, str]] = []
    has_form = False
    for part in parts:
        kind = part.get_content_type()
        if kind not in ("text/html", "text/plain") \
                or part.get_content_disposition() == "attachment":
            continue
        try:
            text = part.get_content()
        except (LookupError, ValueError):              # an alphabet Python has no name for
            text = (part.get_payload(decode=True) or b"").decode("latin-1")
        if kind == "text/html":
            page = _Links()
            page.feed(text)
            page.close()
            found += page.found
            has_form |= page.has_form
        else:
            found += [(url, "") for url in re.findall(r"(?:https?://|\bwww\.)[^\s<>\"')\]]+",
                                                         text)]
    return list(dict.fromkeys(found)), has_form


_ADDRESS = re.compile(r"(?:https?://)?(?:[\w-]+\.)+([a-z]{2,})(?::\d+)?(?:[/?#]\S*)?", re.I)
_IN_WORDS = re.compile(r"(?<![\w.@-])(?:[\w-]+\.)+(?:com|net|org|edu|gov|io|co)\b(?!\.\w|[\w.-]*@)",
                       re.I)


def _site_in(text: str) -> str:
    """The web address a link's text shows, if it shows one."""
    whole = _ADDRESS.fullmatch(text)
    if whole and whole[1].lower() not in (RUNS | DOCUMENTS) - {"com"}:       # Node.js, a.pdf
        return whole[0]
    found = _IN_WORDS.search(text)
    return found[0] if found else ""


def _check_links(found: list[tuple[str, str]]) -> list[Check]:
    checks, sites, told = [], {}, set()
    for url, text in found:
        if re.match(r"(?i)(?:mailto|tel|cid):|#", url):
            continue
        seen = links.look(url)
        site = seen[0].said if seen[0].name == "Goes to" else url[:60]
        sites[site] = None
        shown = _site_in(text)
        if shown and links.destination(shown) != links.destination(url):
            seen.append(Check("look", "Text", f"it reads {shown[:80]}"))
        for check in seen:
            # Newsletters are full of odd links: each problem is told once a site.
            if check.state in ("bad", "look") and (site, check.name) not in told:
                told.add((site, check.name))
                checks.append(check._replace(name=f"Link to {site}: {check.name.lower()}"))
    if sites:
        more = f" and {len(sites) - 15} more" if len(sites) > 15 else ""
        checks.append(Check("info", "Links go to", ", ".join(list(sites)[:15]) + more))
    return checks


def look(data: bytes) -> list[Check]:
    message = email.message_from_bytes(data, policy=email.policy.default)
    for name, value in message.raw_items():
        if name.lower() in ("from", "subject", "reply-to") and not value.isascii():
            # Raw UTF-8, which mail programs show and the library would blot out.
            value = value.encode("ascii", "surrogateescape").decode("utf-8", "replace")
            with contextlib.suppress(Exception):            # too broken to read: leave it as it was
                message.replace_header(name, re.sub(r"[\r\n]+", "", value))
    if not _header(message, "From") and not _header(message, "Received"):
        raise ValueError("this isn't a saved email: it has no headers")
    checks = _sender(message)
    parts, broken = _readable(message)
    if broken:
        checks.append(Check("look", "Broken part", "some of it can't be read, so this check is "
                                                   "not complete"))
    found, has_form = _find_links(parts)
    if has_form:
        checks.append(Check("bad", "Form", "it asks you to type into the email itself"))
    checks += _check_links(found)
    for part in parts:
        name = part.get_filename() or ""
        if part.is_multipart() or not (name or part.get_content_disposition() == "attachment"):
            continue
        name = name or "(no name)"
        body = io.BytesIO(part.get_payload(decode=True) or b"")
        seen = [check for check in look_at_file(name, body)
                if check.state in ("bad", "look")]
        if ending_of(name) in RUNS and not any(check.state == "bad" for check in seen):
            seen.append(Check("bad", "Program", f"a .{ending_of(name)} runs code when opened, and "
                                                "honest senders seldom mail those"))
        if re.search(r"(?i)\.(?:s?html?|svg)$", name):
            seen.append(Check("bad", "Page", "a web page sent as a file is a common way to fake "
                                             "a sign-in"))
        checks += [check._replace(name=f"Attachment {name}") for check in seen] \
            or [Check("info", "Attachment", name)]
    return checks
