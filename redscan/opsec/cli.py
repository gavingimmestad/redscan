"""The commands that look at files, links and this computer: ``redscan check`` and the rest."""

from __future__ import annotations

import argparse
import contextlib
import getpass
import json
import os
import re
import sys
from datetime import datetime
from pathlib import Path
from typing import NamedTuple

from .. import __version__
from ..cli import Parser, build_console, build_parser
from ..exports import _save
from . import (COMMANDS, access, checkup, code, domain, download, extensions, hijack, links, mail,
               pc, seal, startup, wifi)
from .base import Check, on_windows
from .leaks import check
from .metadata import CannotClean, cleaned, inspect
from .password import times_leaked

WORDS = Path.home() / ".opsec-words"
_COLOURS = {"red": 31, "green": 32, "yellow": 33, "bold": 1, "dim": 2}


def say(text: str = "", colour: str = "") -> None:
    # File names and commit authors are other people's text: they get no control characters,
    # so none can move the cursor, recolour the terminal or add a line of its own.
    text = re.sub(r"[\x00-\x1f\x7f-\x9f\u2028\u2029\u202a-\u202e\u2066-\u2069]", "?", text)
    if colour and sys.stdout.isatty() and "NO_COLOR" not in os.environ:
        text = f"\x1b[{_COLOURS[colour]}m{text}\x1b[0m"
    print(text)


def read_words(path: Path) -> list[str]:
    """One private word or phrase a line; # starts a comment."""
    data = path.read_bytes()            # PowerShell still writes UTF-16
    utf16 = data[:2] in (b"\xff\xfe", b"\xfe\xff")
    lines = data.decode("utf-16" if utf16 else "utf-8-sig").splitlines()
    return [line.strip() for line in lines if line.strip() and not line.startswith("#")]


class Answer(NamedTuple):
    """How a command ends: its exit code, and what --json saves."""

    code: int
    data: dict = {}


_HEADINGS = (("secret", "Secrets: replace these, then remove them", "red"),
             ("hidden", "Hidden in files: redscan clean makes a copy without it", "yellow"),
             ("personal", "Personal: fine if you mean to share it", "yellow"))


def do_check(path: Path, words_file: Path | None) -> Answer:
    if not path.exists():
        say(f"redscan: no such file or folder: {path}", "red")
        return Answer(2)
    try:
        words = read_words(words_file or WORDS) if words_file or WORDS.exists() else []
    except (OSError, UnicodeDecodeError) as error:
        say(f"redscan: can't read the word list: {error}", "red")
        return Answer(2)
    leaks, looked = check(path.resolve(), words)
    for kind, heading, colour in _HEADINGS:
        rows = [(leak, count) for leak, count in leaks if leak.kind == kind]
        if rows:
            say(heading, colour)
            for leak, count in rows:
                more = f" and {count - 1} more" if count > 1 else ""
                say(f"  {leak.what}  ({leak.where}{more})")
            say()
    for where, why in looked["unread"]:
        say(f"Not fully read: {where}: {why}", "yellow")
    files = f"{looked['files']:,} file{'s' if looked['files'] != 1 else ''}"
    say(f"Looked at {files}{' and every commit' if looked['history'] else ''}: "
        f"{len(leaks) or 'nothing'} found.", "bold")
    if not words:
        say(f"To look for your name, school or street too, list them in {WORDS}, one a line.",
            "dim")
    # 0 is for a full look that found none, never for one that couldn't be had.
    code = 1 if any(leak.kind == "secret" for leak, _ in leaks) else 2 if looked["unread"] else 0
    return Answer(code, {
        "leaks": [{"kind": leak.kind, "what": leak.what, "where": leak.where, "times": count}
                  for leak, count in leaks],
        "files": looked["files"], "history": looked["history"],
        "unread": [{"where": where, "why": why} for where, why in looked["unread"]]})


def do_code(folder: Path) -> Answer:
    if not folder.is_dir():
        say(f"redscan: no such folder: {folder}", "red")
        return Answer(2)
    checks = code.look(folder.resolve())
    if not checks:
        say("Nothing to check: no lock file, requirements.txt or GitHub workflow here.", "yellow")
        return Answer(2)
    result = show(checks)
    return result._replace(code=result.code or
                           (2 if any(check.state == "unknown" for check in checks) else 0))


def do_clean(paths: list[Path]) -> int:
    failed = 0
    for path in paths:
        out = path.with_name(f"{path.stem}.clean{path.suffix}")
        try:
            had = inspect(path)
            data = cleaned(path)
            try:
                with out.open("xb") as file:                # never over a file that is there
                    file.write(data)
            except FileExistsError:
                raise
            except OSError:
                out.unlink(missing_ok=True)                 # half a copy, on a full disk
                raise
            say(f"{out}  (removed {', '.join(had) if had else 'nothing telling'})", "green")
        except FileExistsError:
            say(f"{path}: {out.name} is already there", "red")
            failed = 1
        except CannotClean as why:
            say(f"{path}: not cleaned: {why}", "red")
            failed = 1
        except OSError as error:
            say(f"{path}: {error.strerror or error}", "red")
            failed = 1
        except Exception as error:                          # a damaged file costs only itself
            say(f"{path}: not cleaned: damaged ({type(error).__name__})", "red")
            failed = 1
    return failed


_MARKS = {"ok": ("ok ", "green"), "look": (" ? ", "yellow"), "unknown": (" ? ", "yellow"),
          "fix": ("FIX", "red"), "bad": ("BAD", "red"), "info": ("   ", "")}


def show(checks: list[Check]) -> Answer:
    """Print the findings: 1 when something is wrong, 0 when nothing is."""
    for item in checks:
        mark, colour = _MARKS[item.state]
        say(f"{mark}  {item.name}: {item.said}", colour)
        if item.fix:
            say(f"       {item.fix}")
    return Answer(1 if any(item.state in ("fix", "bad") for item in checks) else 0,
                  {"checks": [item._asdict() for item in checks]})


def do_link(url: str | None) -> Answer:
    # Asking for it saves quoting: an & in a link means something to every shell.
    url = url or input("Paste the link: ")
    return show(links.look(url)) if url.strip() else Answer(2)


def do_startup() -> Answer:
    checks, off = startup.look()
    result = show([check for check in checks if check.state != "ok"])
    result.data["checks"] = [check._asdict() for check in checks]
    makers: dict[str, list[str]] = {}
    for check in checks:
        if check.state == "ok":
            makers.setdefault(check.said, []).append(check.name)
    for maker, names in sorted(makers.items()):
        say(f"ok   Signed by {maker}: {', '.join(names)}", "green")
    say(f"{len(checks)} things start by themselves, and {off} more are turned off. Windows' own "
        "tasks and shared services are left out.", "bold")
    return result


def do_extensions() -> Answer:
    checks, off = extensions.look()
    result = show(checks)
    say(f"{len(checks)} extensions are on, and {off} more are off. One that reads every site can "
        "see what you type there, so keep only those you use.", "bold")
    return result


def do_wifi() -> Answer:
    checks = wifi.look()
    result = show(checks)
    say(f"{len(checks)} saved networks.", "bold")
    return result


def do_access(days: int) -> Answer:
    checks, older = access.look(days)
    result = show(checks)
    say(f"{len(checks)} programs used your camera, microphone or location in the last {days} days, "
        f"and {older} more before that. Turn them off in Settings > Privacy & security.", "bold")
    return result


def do_seal(folder: Path, renew: bool) -> int:
    folder = folder.resolve()
    if not folder.is_dir() or not folder.name:
        say(f"redscan: not a folder that can be sealed: {folder}", "red")
        return 2
    saved = None if renew or not seal.place(folder).exists() else seal.load(folder)
    prints, unread = seal.read(folder)
    for where, why in unread:
        say(f"Not read: {where}: {why}", "yellow")
    if not saved:
        if unread:
            say("Not sealed, since the seal would leave those out.", "red")
            return 2
        say(f"Sealed {len(prints):,} files in {seal.place(folder)}", "green")
        say(f"Seal code: {seal.write(folder, prints)}", "bold")
        say("Note the code somewhere else: if it is ever different, the seal itself was changed.")
        return 0
    before, code = saved
    missed = tuple(f"{where}/" for where, _ in unread)       # a folder hides all that is in it
    found = seal.compare({name: value for name, value in before.items()
                          if not f"{name}/".startswith(missed)}, prints)
    for word, names in (("Changed", found.changed),
                        ("Moved", [f"{old} is now {new}" for old, new in found.moved]),
                        ("New", found.new), ("Gone", found.gone)):
        for name in names:
            say(f"{word}: {name}", "yellow")
    if not any(found) and not unread:
        say(f"Nothing has changed in {len(prints):,} files.", "green")
    elif any(found):
        say(f"{len(found.changed)} changed, {len(found.moved)} moved, {len(found.new)} new and "
            f"{len(found.gone)} gone. If you meant all that, seal it again with --renew.", "bold")
    say(f"Seal code: {code}  (as when you sealed it?)")
    return 1 if any(found) else 2 if unread else 0


def do_pc() -> Answer:
    if not on_windows():
        say("Only SSH, keys and saved logins are checked here; the rest is for Windows.", "yellow")
    checks, said = pc.look()
    unread = on_windows() and not said
    result = show(checks)
    programs = pc.listening(said)
    if programs:
        say()
        say("Listening beyond this PC, as far as the firewall lets them:", "bold")
        for name, ports in programs:
            say(f"  {name}: {', '.join(map(str, ports))}")
        known = sorted({port for _, ports in programs for port in ports if port < 49152})
        if known:                       # above that, Windows hands them out anew each time
            say(f"To audit them: redscan 127.0.0.1 -p {','.join(map(str, known))}")
    result.data["listening"] = [{"program": name, "ports": ports} for name, ports in programs]
    return result._replace(code=result.code or (2 if unread else 0))


def do_checkup(since: Path | None) -> Answer:
    before, when = checkup.load(since) if since else ({}, "")
    found, failed = checkup.look()
    data = {"when": f"{datetime.now():%Y-%m-%d %H:%M}", "parts": list(found), "failed": failed,
            "checks": [{"part": part, **check._asdict()}
                       for part, checks in found.items() for check in checks]}
    for part, why in failed.items():
        say(f" ?   {part}: {why}", "yellow")
    if since:
        new, gone = ([check for checks in some.values() for check in checks]
                     for some in checkup.compare(before, found))
        gone = [check for check in gone if check.state in ("bad", "fix", "look")]
        if new:
            say(f"New since {when}:", "bold")
            show(new)
        if gone:
            say(f"Gone since {when}:", "bold")
            for check in gone:
                say(f"     {check.name}: {check.said}")
        for part in found.keys() - before.keys():
            say(f" ?   {part}: it wasn't read then, so there is nothing to compare", "yellow")
        if not new:
            say(f"Nothing new since {when}.", "green")
        return Answer(1 if new else 2 if failed else 0, data)
    counts = {"to fix": 0, "to look at": 0, "fine": 0}
    for part, checks in found.items():
        wrong = sorted((check for check in checks if check.state not in ("ok", "info")),
                       key=lambda check: ("bad", "fix", "look", "unknown").index(check.state))
        fix = sum(check.state in ("bad", "fix") for check in wrong)
        for name, count in zip(counts, (fix, len(wrong) - fix, len(checks) - len(wrong))):
            counts[name] += count
        if wrong:
            what = COMMANDS[part].partition(";")[0]
            say(f"{what[0].upper()}{what[1:]}  (redscan {part})", "bold")
            show(wrong)
            say()
    say(", ".join(f"{count} {name}" for name, count in counts.items()) + ".", "bold")
    return Answer(1 if counts["to fix"] else 2 if failed else 0, data)


def do_password() -> int:
    password = getpass.getpass("Password (not shown, not sent): ")
    if not password:
        return 2
    try:
        count = times_leaked(password)
    except (OSError, ValueError) as error:
        say(f"Couldn't ask Have I Been Pwned: {error}", "red")
        return 2
    if count:
        say(f"Leaked: seen {count:,} times in breaches. Change it everywhere you use it.", "red")
        return 1
    say("Not in any breach Have I Been Pwned knows of. That doesn't make it a strong one.", "green")
    return 0


def _parser(name: str) -> argparse.ArgumentParser:
    parser = Parser(prog=f"redscan {name}",
                    description=f"{COMMANDS[name][0].upper()}{COMMANDS[name][1:]}.")
    add = parser.add_argument
    if name == "check":
        add("path", nargs="?", type=Path, default=Path("."), help="default: this folder")
        add("--words", type=Path, metavar="FILE",
            help=f"your private words, one a line (default {WORDS})")
    elif name == "code":
        add("path", nargs="?", type=Path, default=Path("."), metavar="FOLDER",
            help="default: this one")
        parser.epilog = "It asks osv.dev about the name and version of each package."
    elif name == "clean":
        add("files", nargs="+", type=Path, metavar="FILE")
    elif name == "file":
        add("path", type=Path, metavar="FILE")
        add("--sha256", metavar="SUM", help="the checksum its site gives, to compare")
    elif name == "link":
        add("url", nargs="?", help="leave it out to paste it when asked")
    elif name == "mail":
        add("path", type=Path, metavar="FILE")
    elif name == "domain":
        add("name", metavar="DOMAIN", help="a domain or an email address")
    elif name == "seal":
        add("path", type=Path, metavar="FOLDER")
        add("--renew", action="store_true", help="seal it again as it is now")
    elif name == "checkup":
        add("--since", type=Path, metavar="FILE",
            help="only what is new since a checkup saved with --json; exits 1 if anything is")
    elif name == "access":
        add("--days", type=int, default=90, help="how far back to list (default 90)")
    if name not in ("clean", "seal", "password"):
        add("--json", metavar="FILE", help="write what it found to JSON; - is standard output")
    return parser


def _run(name: str, args: argparse.Namespace) -> Answer:
    if name in ("startup", "wifi", "access", "hijack") and not on_windows():
        say(f"redscan: {name} only works on Windows", "red")
        return Answer(2)
    return {
        "check": lambda: do_check(args.path, args.words),
        "code": lambda: do_code(args.path),
        "clean": lambda: Answer(do_clean(args.files)),
        "file": lambda: show(download.inspect_file(args.path, args.sha256)),
        "link": lambda: do_link(args.url),
        "mail": lambda: show(mail.look(args.path.read_bytes())),
        "domain": lambda: show(domain.look(args.name)),
        "seal": lambda: Answer(do_seal(args.path, args.renew)),
        "access": lambda: do_access(args.days), "hijack": lambda: show(hijack.look()),
        "startup": do_startup, "extensions": do_extensions, "wifi": do_wifi, "pc": do_pc,
        "checkup": lambda: do_checkup(args.since),
        "password": lambda: Answer(do_password())}[name]()


def main(argv: list[str]) -> int:
    """Run one command. ``argv`` starts with its name."""
    name, *rest = argv
    parser = _parser(name)
    # A machine can be called mail or file too, and `redscan mail -p 25` used to scan it.
    ours, scans = ({option for action in some._actions for option in action.option_strings}
                   for some in (parser, build_parser()))
    if any(word.split("=")[0] in scans - ours for word in rest):
        parser.error(f"{name} is a command here. To scan a machine with that name, put it last: "
                     f"redscan {' '.join([*rest, name])}")
    args = parser.parse_args(rest)
    where = getattr(args, "json", None)
    console = build_console(stderr=where == "-")
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")
    try:
        with contextlib.redirect_stdout(sys.stderr) if where == "-" else contextlib.nullcontext():
            code, data = _run(name, args)
    except EOFError:                                          # asked, and got no answer
        return 2
    except KeyboardInterrupt:
        say("stopped", "yellow")
        return 130
    except (OSError, ValueError, SyntaxError, RecursionError) as error:    # Syntax: broken XML
        say(f"redscan: {error}", "red")
        return 2
    if where and data:
        payload = json.dumps({"redscan": __version__, "command": name, **data}, indent=2)
        return code if _save(console, "json", where, payload) else 2
    return code
