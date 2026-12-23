"""What publishing a folder or a git repository would give away."""

from __future__ import annotations

import os
import re
import subprocess
import tarfile
import zipfile
from bisect import bisect_left
from collections.abc import Iterable, Iterator
from pathlib import Path
from typing import NamedTuple

from ..net import program
from .base import NO_WINDOW
from .metadata import KNOWN, CannotClean, _facts, inspect

MAX_TEXT = 5 * 1024 * 1024
MAX_UNPACKED = 256 * 1024 * 1024        # of one archive, whatever its own list of sizes claims
_ZIPS = {".zip", ".jar", ".whl", ".vsix", ".nupkg", ".apk", ".xpi"}
_TAR = re.compile(r"(?i)\.(?:tar(?:\.(?:gz|bz2|xz))?|tgz|tbz2|txz)$")
_CLOSED = {".7z", ".rar"}
SKIPPED_FOLDERS = {".git", "node_modules", ".venv", "venv", "__pycache__", ".pytest_cache"}


class Leak(NamedTuple):
    kind: str       # "secret", "personal" or "hidden"
    where: str
    what: str       # safe to print: secrets are masked
    key: str        # the thing itself, to tell two apart; never printed


_SECRETS = tuple((name, re.compile(pattern)) for name, pattern in (
    ("private key", r"-----BEGIN (?:[A-Z]{2,9} ){0,2}PRIVATE KEY(?: BLOCK)?-----"
                    r"(?:\\[nr]|\s){1,8}(?:(?:Version|Comment|Hash): [^\r\n]{1,100}\s{1,8}){0,4}"
                    r"[A-Za-z0-9+/:=, -]{20,}"),
    ("AWS key", r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    ("GitHub token", r"\bgh[pousr]_[A-Za-z0-9]{36,255}\b|\bgithub_pat_\w{60,255}\b"),
    ("GitLab token", r"\bglpat-[\w-]{20,}"),
    ("Slack token", r"\bxox[abeoprs]-[\w-]{10,}|\bxapp-[\w-]{20,}"
                    r"|hooks\.slack\.com/services/T\w+/B\w+/\w+"),
    ("Discord webhook", r"discord(?:app)?\.com/api/(?:v\d+/)?webhooks/\d{15,}/[\w-]{50,}"),
    ("Discord bot token", r"\b[MNO][\w-]{23,27}\.[\w-]{6}\.[\w-]{27,45}(?![\w-])"),
    ("Google API key", r"\bAIza[\w-]{35}"),
    ("Stripe key", r"\b[sr]k_live_[A-Za-z0-9]{16,}"),
    ("Anthropic key", r"\bsk-ant-[\w-]{20,}"),
    ("OpenAI key", r"\bsk-(?:proj|svcacct|admin)-[\w-]{20,}|\bsk-[A-Za-z0-9]{32,}"),
    ("npm token", r"\bnpm_[A-Za-z0-9]{36}\b"),
    ("PyPI token", r"\bpypi-[\w-]{50,}"),
    ("Hugging Face token", r"\bhf_[A-Za-z0-9]{30,}"),
    ("DigitalOcean token", r"\bdo[opr]_v1_[a-f0-9]{64}\b"),
    ("SendGrid key", r"\bSG\.[\w-]{20,24}\.[\w-]{39,50}(?![\w-])"),
    ("Telegram bot token", r"\b\d{8,10}:AA[\w-]{33}(?![\w-])"),
    ("Google OAuth secret", r"\bGOCSPX-[\w-]{28}(?![\w-])"),
    ("Azure storage key", r"\bAccountKey=[A-Za-z0-9+/]{86}=="),
    ("Shopify token", r"\bshp(?:at|ca|pa|ss)_[a-fA-F0-9]{32}\b"),
    ("Vault token", r"\bhvs\.[\w-]{24,}"),
    ("Tailscale key", r"\btskey-(?:auth|api|client|webhook)-[A-Za-z0-9]+-[A-Za-z0-9]{20,}"),
    ("Docker Hub token", r"\bdckr_pat_[\w-]{27}(?![\w-])"),
    ("Groq key", r"\bgsk_[A-Za-z0-9]{52}\b"),
    ("age private key", r"\bAGE-SECRET-KEY-1[A-Z0-9]{58}\b"),
    ("Databricks token", r"\bdapi[a-f0-9]{32}\b"),
    ("login token (JWT)", r"\beyJ[\w-]{10,}\.eyJ[\w-]{10,}\.[\w-]{10,}"),
))
# These go by what is around the secret, so what they catch has to look like one.
_LIKELY = tuple((name, re.compile(pattern)) for name, pattern in (
    ("login in a web address", r"\b[a-z][a-z0-9+.-]{1,20}://[^\s:/@\"'<>]{0,64}:"
                               r"([^\s/@\"'<>]{3,128})@"),
    ("password or key in the code",
     r"(?i)(?:passw(?:or)?d|secret(?:[_-]?key)?|api[_-]?key|access[_-]?token|auth[_-]?token)"
     r"[\"']?\s{0,4}[:=]\s{0,4}[\"'](?=[^\"'\s]{0,199}\d)([^\"'\s]{8,200})[\"']"),
    ("AWS secret key", r"(?i)aws_secret_access_key[\"']?\s{0,4}[:=]\s{0,4}[\"']?"
                       r"([a-z0-9/+]{40})(?![a-z0-9/+=])"),
    # KEY=value or key: value, alone on its line and not a.name.in.code or a /path.
    ("password or key in the settings",
     r"(?im)^[ \t]*(?:-[ \t]+|export[ \t]+)?[\w.-]{0,40}(?:passw(?:or)?d|secret(?:[_-]?key)?"
     r"|api[_-]?key|[_-]token)(?:=|:[ \t]{1,8})(?=\S{0,199}\d)(?=\S{0,199}[a-z])"
     r"(?![/~]|[a-z_]\w*(?:\.[a-z_]\w*)+[ \t]*\r?$)"
     r"([^\s\"'()\[\]{},;<>]{8,200})[ \t]*\r?$"),
))
# Words that say it isn't real, then the ways templates leave a gap: ${A} $(a) $A {a} <a> %(a)s %A%.
_PLACEHOLDER = re.compile(r"(?i)example|placeholder|change.?me|(?<![a-z])your|x{4}|\*{3}|dummy|fake"
                          r"|sample|\btest|\$\(|^\$\w+$|\{[^{}]*\}|<[^<>]*>|%\(\w+\)s|^%\w+%$"
                          r"|^(?:%s)+$|^pass(?:word|wd)?$")
_LOGIN = re.compile(r"(?i)\b[a-z][a-z0-9+.-]{1,20}://[^\s/\"'<>]{0,300}@")
_SECRET_FILE = re.compile(r"(?i)\.env(?:\.(?!example|sample|template|dist)[\w.-]+)?"
                          r"|id_(?:rsa|dsa|ecdsa|ed25519)|.+\.(?:pfx|p12|kdbx|jks|ppk)"
                          r"|\.netrc|\.git-credentials|\.pypirc")

_EMAIL = re.compile(r"(?<![\w.+/-])[\w.%+-]{1,64}@(?:[A-Za-z0-9-]{1,63}\.){1,4}[A-Za-z]{2,24}\b")
_NOBODY = re.compile(r"(?i)no-?reply|@(?:.*\.)?example\.|\.(?:example|invalid|test|local|png|jpe?g"
                     r"|webp|svg|gif|css|js)$|@(?:openssh\.com|libssh\.org)$|^git@"
                     r"|^(?:user|you|name|someone|root|admin)@")
_HOME = re.compile(r"\b[A-Za-z]:[\\/]{1,4}[Uu]sers[\\/]{1,4}([\w.-]{2,40})"
                   r"|(?<![\w.:-])/(?:(?:mnt/)?[a-z]/)?(?:home|Users)/([\w.-]{2,40})(?=/)")
_ANYONE = {"public", "default", "user", "username", "you", "name", "me", "runner", "ubuntu", "app",
           "vagrant", "node", "yourname", "your-name", "runneradmin", "all", "alice", "bob"}


def _masked(secret: str) -> str:
    return f"{secret[:4 if len(secret) >= 20 else 1]}... ({len(secret)} characters)"


def scan_text(text: str, where: str, words: Iterable[str] = ()) -> Iterator[Leak]:
    """Every leak in a text. ``where`` gets the line number added."""
    newlines = [found.start() for found in re.finditer("\n", text)]
    told = set()

    def at(position: int) -> str:
        return f"{where}:{bisect_left(newlines, position) + 1}"

    for name, pattern in _SECRETS:
        for found in pattern.finditer(text):
            if not re.search(r"(?i)example|x{6}", found[0]):
                shown = name if name == "private key" else f"{name} {_masked(found[0])}"
                told.add(found[0])
                yield Leak("secret", at(found.start()), shown, "".join(found[0].split()))
    for name, pattern in _LIKELY:
        for found in pattern.finditer(text):
            if found[1] not in told and not _PLACEHOLDER.search(found[1]):
                yield Leak("secret", at(found.start()), f"{name} {_masked(found[1])}", found[1])
    # In https://jo:password@site, what comes before the @ is no address, and must not be shown.
    for found in _EMAIL.finditer(_LOGIN.sub(lambda login: " " * len(login[0]), text)):
        if not _NOBODY.search(found[0]):
            yield Leak("personal", at(found.start()), f"email {found[0]}", found[0].lower())
    for found in _HOME.finditer(text):
        name = found[1] or found[2]
        if name.lower() not in _ANYONE:
            yield Leak("personal", at(found.start()), f"account name in a path: {name}",
                       f"home {name.lower()}")
    for word in words:
        pattern = rf"(?i)(?<![^\W\d_]){re.escape(word)}(?![^\W\d_])"
        for found in re.finditer(pattern, text):
            yield Leak("personal", at(found.start()), f"your word: {word}", f"word {word.lower()}")


def _decoded(data: bytes) -> str | None:
    """The file as text, or None for a binary. PowerShell still writes UTF-16."""
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return data.decode("utf-16", "replace")
    return None if b"\0" in data[:8192] else data.decode("utf-8", "replace")


def _is_pack(name: str) -> bool:
    return Path(name).suffix.lower() in _ZIPS | _CLOSED or bool(_TAR.search(name))


def _unpacked(path: Path) -> Iterator[tuple[str, bytes]]:
    """Each file in an archive. Nothing is written to disk."""
    left = MAX_UNPACKED

    def read(file) -> bytes:
        nonlocal left
        data = file.read(left + 1)
        left -= len(data)
        if left < 0:
            raise CannotClean("only read in part: it unpacks to too much")
        return data

    if _TAR.search(path.name):
        with tarfile.open(path) as pack:
            for entry in pack:
                if entry.isfile():
                    yield entry.name, read(pack.extractfile(entry))
        return
    with zipfile.ZipFile(path) as pack:
        for entry in pack.infolist():
            if entry.flag_bits & 1:
                raise CannotClean("it has a password")
            if not entry.is_dir():
                yield entry.filename, read(pack.open(entry))


def _scan_pack(path: Path, where: str, words: Iterable[str]) -> Iterator[Leak]:
    if path.suffix.lower() in _CLOSED:
        raise CannotClean("this kind of archive can't be opened here")
    closed = []
    for name, data in _unpacked(path):
        inside, kind = f"{where}/{name}", Path(name).suffix.lower()
        if _SECRET_FILE.fullmatch(Path(name).name):
            yield Leak("secret", inside, "a file that usually holds secrets", f"file {inside}")
        if _is_pack(name):
            closed.append(name)
        elif kind in KNOWN and data:
            for fact in _facts(kind, data):
                yield Leak("hidden", inside, fact, f"{inside} {fact}")
        yield from scan_text(_decoded(data[:MAX_TEXT]) or "", inside, words)
    if closed:
        raise CannotClean(f"an archive inside it wasn't opened: {', '.join(closed[:3])}")


def scan_file(path: Path, where: str, words: Iterable[str] = ()) -> tuple[list[Leak], str | None]:
    """The leaks in one file, and why part of it went unread, if part did."""
    leaks, unread = [], None
    if _SECRET_FILE.fullmatch(path.name):
        leaks.append(Leak("secret", where, "a file that usually holds secrets", f"file {where}"))
    try:
        if _is_pack(path.name):
            leaks.extend(_scan_pack(path, where, words))
        else:
            leaks += [Leak("hidden", where, fact, f"{where} {fact}") for fact in inspect(path)]
    except CannotClean as why:
        unread = str(why)
    except OSError as why:
        return leaks, why.strerror or str(why)
    except Exception as why:             # a damaged file costs itself, not the whole check
        unread = f"damaged ({type(why).__name__})"
    with path.open("rb") as file:
        data = file.read(MAX_TEXT + 1)
    text = _decoded(data)
    if text is not None:
        if len(data) > MAX_TEXT:
            unread = "only the first 5 MB were read"
        leaks += scan_text(text, where, words)
    return leaks, unread


# --- git -----------------------------------------------------------------------------

def _git(root: Path, *args: str) -> list[str]:
    # fsmonitor is a program the repository's own config can name; it must not run here.
    return [program("git"), "-c", "core.fsmonitor=false", "-c", "core.quotepath=off", "-C", str(root), *args]


def _alone() -> dict[str, str]:
    """The environment for git. A repository can say that a part of it is elsewhere, and which
    program git has to run to fetch it. It may talk to nobody."""
    return os.environ | {"GIT_ALLOW_PROTOCOL": "none", "GIT_NO_LAZY_FETCH": "1"}


def _git_text(root: Path, *args: str) -> str | None:
    try:
        done = subprocess.run(_git(root, *args), capture_output=True, stdin=subprocess.DEVNULL,
                              env=_alone(), creationflags=NO_WINDOW)
    except OSError:
        return None
    return done.stdout.decode("utf-8", "replace") if done.returncode == 0 else None


def _commit_names(root: Path) -> Iterator[Leak]:
    counts: dict[str, int] = {}
    for commit in (_git_text(root, "log", "--all", "--format=%an <%ae>%x00%cn <%ce>") or "") \
            .splitlines():
        for person in set(commit.split("\0")):
            counts[person] = counts.get(person, 0) + 1
    for person, count in sorted(counts.items(), key=lambda item: -item[1]):
        name, _, email = person.rpartition("<")
        email = email.rstrip(">")
        # Behind a no-reply address there can still be a real name; a user name is public anyway.
        named = re.search(r"(?i)no-?reply|\.local$", email) and " " in name.strip() \
            and "[bot]" not in name
        if "@" in email and (named or not _NOBODY.search(email)):
            yield Leak("personal", "commit history",
                       f"{person} on {count} commit{'s' if count != 1 else ''}", f"author {person}")


def _history(root: Path, words: Iterable[str]) -> Iterator[Leak]:
    """Leaks in commit messages, in lines any commit ever added, deleted since or not, and in
    what is staged.

    shortcut: text only, not what a merge commit itself changed, and UTF-16 only as first added;
    read every blob with git cat-file if photos deleted from a repository start to matter.
    """
    changes = ("-p", "-U0", "--text", "--no-color", "--no-ext-diff", "--no-textconv",
               "--no-renames", "--submodule=short", "--src-prefix=a/", "--dst-prefix=b/")
    yield from _added(_git(root, "log", "--all", *changes, "--no-show-signature",
                           "--format=%x00%h%n%B", "--", "."), words)
    yield from _added(_git(root, "diff", "--cached", *changes, "--", "."), words)


def _added(command: list[str], words: Iterable[str]) -> Iterator[Leak]:
    commit = name = ""
    added: list[bytes] = []
    reading = "header"          # or "message" or "lines"

    def found() -> Iterator[Leak]:
        where = f"{name} in commit {commit}" if commit else f"{name}, staged"
        for leak in scan_text(_decoded(b"".join(added)) or "", "", words):
            yield leak._replace(where=where)
        added.clear()

    with subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                          stdin=subprocess.DEVNULL, env=_alone(),
                          creationflags=NO_WINDOW) as git:
        for raw in git.stdout:
            if raw.startswith(b"\0"):
                yield from found()
                commit, name, reading = raw[1:].decode().strip(), "the message", "message"
            elif raw.startswith(b"diff --git "):
                yield from found()
                reading = "header"
            elif reading == "message":
                added.append(raw)
            elif raw.startswith(b"@@"):
                reading = "lines"
            elif reading == "lines" and raw.startswith(b"+"):
                added.append(raw[1:])
            elif reading == "header" and raw.startswith(b"+++ b/"):
                name = raw[6:].decode("utf-8", "replace").strip()
        yield from found()
    if git.returncode:
        raise OSError("git could not read it all")


def files_in(root: Path) -> tuple[list[Path], str | None, list[tuple[str, str]]]:
    """The files git would publish, or all of them outside git. Then what git listed, None
    outside it, and what couldn't be read, and why."""
    unread: list[tuple[str, str]] = []
    if root.is_file():
        return [root], None, unread
    listed = _git_text(root, "ls-files", "-z", "--cached", "--others", "--exclude-standard")
    if listed is None and any(os.path.exists(folder / ".git") for folder in (root, *root.parents)):
        unread.append((".git", "git couldn't open this repository, so its history wasn't read"))
    if listed:                           # it lists nothing in a folder it ignores: walk that
        return ([root / name for name in dict.fromkeys(listed.split("\0")) if name], listed,
                unread)
    files: list[Path] = []

    def closed(error: OSError) -> None:
        unread.append((os.path.relpath(error.filename, root), error.strerror))

    for folder, folders, names in os.walk(root, onerror=closed):
        folders[:] = set(folders) - SKIPPED_FOLDERS
        files += [Path(folder, name) for name in names]
    return files, listed, unread


def check(root: Path, words: Iterable[str] = ()) -> tuple[list[tuple[Leak, int]], dict]:
    """Each different leak once, with how many times it turned up, and what was looked at."""
    words, count = list(words), 0
    files, listed, unread = files_in(root)
    seen: dict[tuple[str, str], tuple[Leak, int]] = {}

    def add(leaks: Iterable[Leak]) -> None:
        for leak in leaks:
            first, count = seen.get((leak.kind, leak.key), (leak, 0))
            seen[leak.kind, leak.key] = first, count + 1

    for path in sorted(files):
        where = path.name if path == root else path.relative_to(root).as_posix()
        # Not path.is_file(): before Python 3.14 that raises when a name is too long.
        if os.path.islink(path):
            continue
        if not os.path.isfile(path):
            # git still lists a file deleted since. One too long for Windows looks the same.
            if not listed or len(str(path)) >= 260:
                unread.append((where, "can't be opened"))
            continue
        try:
            leaks, why = scan_file(path, where, words)
        except OSError as error:
            leaks, why = [], error.strerror or str(error)
        count += 1
        add(leaks)
        if why:
            unread.append((where, why))
    if listed is not None:
        now = set(seen)
        add(_commit_names(root))
        try:
            add(leak for leak in _history(root, words) if (leak.kind, leak.key) not in now)
        except OSError as error:
            unread.append(("commit history", str(error)))
    return list(seen.values()), {"files": count, "history": listed is not None, "unread": unread}
