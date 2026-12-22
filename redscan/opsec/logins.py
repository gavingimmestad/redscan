"""A password manager's export: which passwords have leaked, are shared, or are easy to guess."""

from __future__ import annotations

import csv
import io
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import NamedTuple
from urllib.parse import urlsplit

from .base import Check
from .links import domain
from .password import times_leaked

# What Chrome, Edge, Firefox, Safari, Bitwarden, 1Password, LastPass, Dashlane, Proton Pass and
# KeePass call each column.
_COLUMNS = {"url": ("url", "login_uri", "website", "web site", "login url"),
            "title": ("name", "title", "account"),
            "user": ("username", "login_username", "login name", "user name", "email"),
            "password": ("password", "login_password")}


class Login(NamedTuple):
    site: str
    user: str
    password: str
    owner: str = ""             # the domain behind it, which an app and its website share
    plain: bool = False         # signs in over http, so anyone in between can read it


def _site(url: str, title: str) -> tuple[str, str]:
    """What to call it, and the domain behind it."""
    first = url.split(",")[0].strip()                       # Bitwarden puts several in one
    if first.startswith("android://"):
        app = first.rpartition("@")[2].strip("/")           # com.shop.app is by shop.com
        return app, domain(".".join(reversed(app.split("."))))
    try:
        host = urlsplit(first if "://" in first else f"//{first}").hostname or ""
    except ValueError:
        host = ""
    name = host.removeprefix("www.") or title or "a login without a name"
    return name, domain(name)


def read(path: Path) -> list[Login]:
    data = path.read_bytes()
    try:
        text = data.decode("utf-16" if data[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8-sig")
    except UnicodeDecodeError:
        text = data.decode("cp1252", "replace")
    head = text.partition("\n")[0]
    csv.field_size_limit(max(len(text), 131072))            # notes can be long
    try:
        rows = csv.DictReader(io.StringIO(text, newline=""),
                              delimiter=";" if head.count(";") > head.count(",") else ",")
        names = {(name or "").strip().lower(): name for name in rows.fieldnames or ()}
        where = {what: [names[name] for name in known if name in names]
                 for what, known in _COLUMNS.items()}
        if not where["password"]:
            raise ValueError(f"{path} has no password column. Export your passwords as CSV, "
                             "without a password on the file")
        logins = []
        for row in rows:
            got = {what: next((row[name].strip() if what != "password" else row[name]
                               for name in columns if row[name]), "")
                   for what, columns in where.items()}
            if got["password"]:                             # a passkey or a note has none
                site, owner = _site(got["url"], got["title"])
                logins.append(Login(site, got["user"], got["password"], owner,
                                    got["url"].lower().startswith("http://")))
    except csv.Error as error:
        raise ValueError(f"{path} isn't a CSV file ({error})") from None
    return logins


def ask(passwords: list[str]) -> tuple[dict[str, int], str]:
    """How often each was in a breach, and why some couldn't be asked about."""
    seen: dict[str, int] = {}
    why: list[str] = []

    def one(password: str) -> None:
        if why:                             # one refusal is enough: hundreds more would take ages
            return
        try:
            seen[password] = times_leaked(password)
        except (OSError, ValueError) as error:
            why.append(str(error))

    with ThreadPoolExecutor(8) as pool:
        list(pool.map(one, passwords))
    return seen, "".join(why[:1])


def judge(logins: list[Login], seen: dict[str, int]) -> list[Check]:
    """One line for each password to change, and never the password itself."""
    uses: dict[str, list[Login]] = {}
    for login in logins:
        uses.setdefault(login.password, []).append(login)
    ranked = []
    for password, used in uses.items():
        names = dict.fromkeys(f"{login.site} ({login.user})" if login.user else login.site
                              for login in used)
        sites = {login.owner for login in used}
        leaked = seen.get(password, 0)
        change = f"Change it on {'each of them' if len(names) > 1 else 'that site'}, and let " \
                 "your password manager make the new one."
        if leaked:
            said = f"in breaches {leaked:,} time{'s' if leaked != 1 else ''}, so it will be tried"
            rank, state = (0, -leaked), "fix"
        elif len(sites) > 1:
            said = f"one password for {len(sites)} sites, so a leak at one opens the others"
            rank, state = (1, -len(sites)), "fix"
        elif len(password) < 8:
            said, rank, state = "shorter than 8 characters", (2, 0), "fix"
        elif len(password) < 12:
            said, rank, state = "shorter than 12 characters", (3, 0), "look"
        else:
            continue
        ranked.append((rank, Check(state, ", ".join(names), said, change)))
    checks = [check for _, check in sorted(ranked, key=lambda pair: (pair[0], pair[1].name))]
    plain = dict.fromkeys(login.site for login in logins if login.plain)
    if plain:
        checks.append(Check("look", ", ".join(plain), "saved with an address that isn't encrypted",
                            "Open the site with https:// and save that address instead."))
    return checks


def look(path: Path, offline: bool = False) -> tuple[list[Check], int]:
    """What to change, and how many logins there are."""
    logins = read(path)
    passwords = list(dict.fromkeys(login.password for login in logins))
    seen, why = ({}, "") if offline else ask(passwords)
    checks = judge(logins, seen)
    if why:
        checks.append(Check("unknown", "Breaches", f"couldn't ask about {len(passwords) - len(seen)}"
                            f" of {len(passwords)} passwords: {why}"))
    return checks, len(logins)
