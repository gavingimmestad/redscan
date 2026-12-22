"""Known holes in what a project depends on, and mistakes in its GitHub workflows."""

from __future__ import annotations

import http.client
import json
import os
import re
import urllib.request
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from .base import Check
from .leaks import files_in

OSV = "https://api.osv.dev/v1/"
Package = tuple[str, str, str]          # ecosystem as osv.dev spells it, name, version


# --- Lock files. Each reader gives (name, version), and leaves the project itself out ----------

def _npm(text: str) -> Iterator[tuple[str, str]]:
    lock = json.loads(text)
    for path, entry in (lock.get("packages") or {}).items():
        if "node_modules/" in path and "version" in entry:
            yield entry.get("name") or path.rpartition("node_modules/")[2], entry["version"]

    def older(entries: dict) -> Iterator[tuple[str, str]]:           # npm 6 and before
        for name, entry in entries.items():
            yield name, entry.get("version", "")
            yield from older(entry.get("dependencies") or {})
    if "packages" not in lock:
        yield from older(lock.get("dependencies") or {})


def _yarn(text: str) -> Iterator[tuple[str, str]]:
    for found in re.finditer(r'(?m)^"?(@?[^@"\s,]+)@([^\n]*):\n(?: {2}[^\n]*\n)*? {2}version:? '
                             r'"?([\w.+-]+)', text):
        if "workspace:" not in found[2]:
            yield found[1], found[3]


def _pnpm(text: str) -> Iterator[tuple[str, str]]:
    for found in re.finditer(r"(?m)^ {2}'?/?((?:@[^/\s]+/)?[^/@\s'(]+)[@/](\d[^\s:'(_]*)", text):
        yield found[1], found[2]


def _toml(text: str) -> Iterator[tuple[str, str]]:
    """poetry.lock, uv.lock and pdm.lock. Python 3.10 has no TOML reader."""
    for block in text.split("[[package]]")[1:]:
        found = re.match(r'\s*name = "([^"]+)"\s+version = "([^"]+)"', block)
        if found and not re.search(r"(?m)^source = \{ (?:editable|virtual|directory|path)", block):
            yield found[1], found[2]


def _cargo(text: str) -> Iterator[tuple[str, str]]:
    for block in text.split("[[package]]")[1:]:
        found = re.match(r'\s*name = "([^"]+)"\s+version = "([^"]+)"\s+source = ', block)
        if found:                                       # the project's own have no source
            yield found[1], found[2]


def _pipfile(text: str) -> Iterator[tuple[str, str]]:
    lock = json.loads(text)
    for group in ("default", "develop"):
        for name, entry in (lock.get(group) or {}).items():
            yield name, entry.get("version", "").removeprefix("==")


def _go(text: str) -> Iterator[tuple[str, str]]:
    for found in re.finditer(r"(?m)^[ \t]*(?:require[ \t]+)?([\w.~/-]+)[ \t]+v([\w.+-]+)", text):
        if "." in found[1]:
            yield found[1], found[2]


def _gem(text: str) -> Iterator[tuple[str, str]]:
    for section in re.split(r"(?m)^(?=[A-Z])", text):
        if section.startswith("GEM"):
            yield from re.findall(r"(?m)^ {4}([\w.-]+) \(([\w.]+)(?:-[\w-]+)?\)$", section)


def _composer(text: str) -> Iterator[tuple[str, str]]:
    lock = json.loads(text)
    for entry in [*(lock.get("packages") or []), *(lock.get("packages-dev") or [])]:
        yield entry["name"], entry["version"].removeprefix("v")


def _requirements(text: str) -> Iterator[tuple[str, str]]:
    """Without a version when it isn't pinned to one."""
    for line in text.splitlines():
        found = re.match(r"\s*([A-Za-z0-9][\w.-]*)\s*(?:\[[^\]]*\])?\s*(?:$|[;#]|==\s*([\w.!+-]+)"
                         r"(?=\s|;|$)|[=<>!~])", line)
        if found:
            yield found[1], found[2] or ""


_LOCKS = {"package-lock.json": ("npm", _npm), "npm-shrinkwrap.json": ("npm", _npm),
          "yarn.lock": ("npm", _yarn), "pnpm-lock.yaml": ("npm", _pnpm),
          "poetry.lock": ("PyPI", _toml), "uv.lock": ("PyPI", _toml), "pdm.lock": ("PyPI", _toml),
          "Pipfile.lock": ("PyPI", _pipfile), "Cargo.lock": ("crates.io", _cargo),
          "go.mod": ("Go", _go), "Gemfile.lock": ("RubyGems", _gem),
          "composer.lock": ("Packagist", _composer)}


def _reader(path: Path):
    if re.fullmatch(r"(?:.*[-_.])?requirements.*\.txt|constraints\.txt", path.name) \
            or path.parent.name == "requirements" and path.suffix == ".txt":
        return "PyPI", _requirements
    return _LOCKS.get(path.name)


def _plain(ecosystem: str, name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower() if ecosystem == "PyPI" else name


# --- osv.dev --------------------------------------------------------------------------

def _ask(path: str, question: dict | None = None) -> dict:
    request = urllib.request.Request(
        OSV + path, None if question is None else json.dumps(question).encode(),
        {"User-Agent": "redscan", "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(request, timeout=30) as reply:
            return json.loads(reply.read())
    except (http.client.HTTPException, ValueError) as error:
        raise OSError(f"osv.dev gave an answer that makes no sense ({type(error).__name__})") \
            from None


def _holes(packages: list[Package]) -> dict[Package, list[dict]]:
    """The known holes in each package that has some. Raises OSError without an answer.

    shortcut: the first page of holes only, which osv.dev fills with up to 1,000 a package;
    follow next_page_token if a package ever has more.
    """
    found: dict[Package, list[str]] = {}
    for start in range(0, len(packages), 1000):
        some = packages[start:start + 1000]
        said = _ask("querybatch", {"queries": [
            {"package": {"ecosystem": ecosystem, "name": name}, "version": version}
            for ecosystem, name, version in some]})
        for package, result in zip(some, said["results"], strict=True):
            if result.get("vulns"):
                found[package] = [hole["id"] for hole in result["vulns"]]
    ids = sorted({id_ for each in found.values() for id_ in each})
    with ThreadPoolExecutor(8) as pool:
        records = dict(zip(ids, pool.map(lambda id_: _ask(f"vulns/{id_}"), ids)))
    return {package: [records[id_] for id_ in each] for package, each in found.items()}


def _key(version: str) -> tuple[list[int], bool, list[tuple[bool, int, str]]]:
    """To put versions in order. 4.1a1, 4.1-rc.1 and 4.1.dev2 come before 4.1, which is 4.1.0."""
    found = re.match(r"\D*(\d+(?:\.\d+)*)(.*)", version)
    numbers, rest = [int(number) for number in (found[1] if found else "0").split(".")], ""
    while numbers and not numbers[-1]:
        numbers.pop()
    if found:
        rest = found[2].partition("+")[0]
    early = re.match(r"(?i)[-._]?(?:a|b|c|rc|pre|dev)|-\d", rest)
    return numbers, not early, [(False, int(part), "") if part.isdigit() else (True, 0, part)
                                for part in re.findall(r"\d+|[a-z]+", rest.lower())]


def _closed_in(record: dict, package: Package) -> str | None:
    """The version that closes a hole for whoever is on this one."""
    ecosystem, name, version = package
    fixes = []
    for affected in record.get("affected", []):
        about = affected.get("package", {})
        if about.get("ecosystem") != ecosystem or _plain(ecosystem, about.get("name", "")) != name:
            continue
        for span in affected.get("ranges", []):
            since = None
            for event in span["events"] if span.get("type") != "GIT" else []:
                since = event.get("introduced", since)
                fixed = event.get("fixed")
                if fixed and since is not None and _key(version) < _key(fixed) \
                        and (since == "0" or _key(since) <= _key(version)):
                    fixes.append(fixed)
    return min(fixes, key=_key, default=None)


_SEVERITIES = ("low", "medium", "high", "critical")


def _judge(package: Package, records: list[dict], where: list[str]) -> Check:
    name, files = " ".join(package[1:]), ", ".join(where)
    if any(record["id"].startswith("MAL-") for record in records):
        return Check("bad", name, "known malware, not just a hole",
                     f"Remove it ({files}). Treat every password and key on a computer that "
                     "installed it as stolen.")

    def severity(record: dict) -> str:
        said = str((record.get("database_specific") or {}).get("severity", "")).lower()
        return "medium" if said == "moderate" else said if said in _SEVERITIES else ""

    # GitHub's records say how bad it is. Python's and Rust's own repeat them under another number.
    holes, seen = [], set()
    for record in sorted(records, key=lambda record: not record["id"].startswith("GHSA-")):
        numbers = {record["id"], *(record.get("aliases") or [])}
        if not numbers & seen:
            holes.append(record)
        seen |= numbers
    holes.sort(key=lambda record: -_SEVERITIES.index(severity(record))
               if severity(record) else -len(_SEVERITIES))
    worst = severity(holes[0])
    names = [next((alias for alias in record.get("aliases") or [] if alias.startswith("CVE-")),
                  record["id"]) for record in holes]
    fixes = [_closed_in(record, package) for record in holes]
    known = [fix for fix in fixes if fix]
    advice = f"Update it to {max(known, key=_key)} or later" if known else "There is no fix yet"
    if known and len(known) < len(fixes):
        left = len(fixes) - len(known)
        advice += f", but {left} {'has' if left == 1 else 'have'} no fix yet"
    many = f"{len(holes)} known hole{'s' if len(holes) != 1 else ''}"
    level = f", {'the worst ' if len(holes) > 1 else ''}{worst}" if worst else ""
    more = f" and {len(names) - 4} more" if len(names) > 4 else ""
    return Check("look" if worst in ("low", "medium") else "fix", name,
                 f"{many}{level}: {', '.join(names[:4])}{more}", f"{advice} ({files}).")


def _dependencies(root: Path, files: list[Path]) -> list[Check]:
    checks: list[Check] = []
    lists: dict[str, tuple[set[Package], list[str]]] = {}
    for path in files:
        reader = _reader(path)
        if not reader:
            continue
        where, (ecosystem, read) = path.relative_to(root).as_posix(), reader
        try:
            found = [(_plain(ecosystem, name), version)
                     for name, version in read(path.read_text("utf-8-sig", "replace"))]
        except (OSError, ValueError, KeyError, TypeError, AttributeError) as error:
            checks.append(Check("unknown", where, f"can't be read ({type(error).__name__})"))
            continue
        # Versions that are links or paths aren't from the registry osv.dev knows.
        lists[where] = ({(ecosystem, name, version) for name, version in found
                         if version[:1].isdigit()},
                        list(dict.fromkeys(name for name, version in found if not version)))
    packages = sorted(set().union(*(pinned for pinned, _ in lists.values())))
    try:
        holes, why = _holes(packages) if packages else {}, ""
    except (OSError, KeyError, TypeError, ValueError) as error:
        holes, why = {}, str(error)
    for where, (pinned, loose) in lists.items():
        bad = len(pinned & holes.keys())
        many = f"{len(pinned)} package{'s' if len(pinned) != 1 else ''}"
        if pinned and why:
            checks.append(Check("unknown", where, f"{many}, not checked: {why}"))
        elif loose:
            checks.append(Check("look", where, f"{len(loose)} without an exact version, so not "
                                f"checked, and free to change: {', '.join(loose)}",
                                "Pin each one with ==. pip freeze lists what you have."))
        else:
            checks.append(Check("info", where, f"{many}, {bad} with known holes") if bad else
                          Check("ok", where, f"{many}, none with a known hole"))
    found = [_judge(package, records, [where for where, (pinned, _) in lists.items()
                                       if package in pinned])
             for package, records in holes.items()]
    return checks + sorted(found, key=lambda check: ("bad", "fix", "look").index(check.state))


# --- GitHub workflows -------------------------------------------------------------------

# What anyone can write: a title, a comment, a branch name or a commit message.
_STRANGERS = re.compile(
    r"\$\{\{[^}]*?\b(github\.(?:head_ref|event\.(?:"
    r"(?:issue|pull_request|discussion)\.(?:title|body)|(?:comment|review|review_comment)\.body"
    r"|pull_request\.head\.(?:ref|label|repo\.default_branch)|pages\S*\.page_name"
    r"|workflow_run\.(?:head_branch|display_title)"
    r"|(?:workflow_run\.)?(?:head_commit|commits\S*?)\.(?:message|author\.(?:name|email)))))\b")
_THEIR_CODE = re.compile(r"^\s*ref:.*(?:pull_request\.head\.|head_ref|refs/pull/"
                         r"|workflow_run\.head_)|\bgh pr checkout\b")
_USES = re.compile(r"^\s*(?:-\s+)?uses:\s*[\"']?([\w.-]+)(/[\w./-]+@)([^\s\"'#]+)")


def _shell(lines: list[str]) -> Iterator[tuple[int, str]]:
    """The numbered lines that a workflow hands to a shell, or to github-script."""
    inside = None
    for number, line in enumerate(lines, 1):
        indent = len(line) - len(line.lstrip())
        if inside is not None and (not line.strip() or indent > inside):
            yield number, line
            continue
        inside = None
        found = re.match(r"\s*(?:-\s+)?(?=(?:run|script):)", line)
        if found:
            inside = found.end()
            yield number, line


def _workflow(where: str, text: str) -> list[Check]:
    """shortcut: read line by line, as Python has no YAML reader; aliases and odd styles pass."""
    lines = ["" if line.lstrip().startswith("#") else line for line in text.splitlines()]
    checks = []
    for number, line in _shell(lines):
        for found in _STRANGERS.finditer(line):
            checks.append(Check("fix", where, f"line {number} puts {found[1]} in a command, and "
                                "whoever writes that can run their own",
                                'Put it in env: as NAME, and use "$NAME" in the command.'))
    # These two run with the repository's secrets, even for a stranger's pull request.
    if any(re.search(r"\bpull_request_target\b|\bworkflow_run\s*:", line) for line in lines):
        for number, line in enumerate(lines, 1):
            if _THEIR_CODE.search(line):
                checks.append(Check("fix", where, f"line {number} fetches a stranger's code into a "
                                    "job that has the repository's secrets",
                                    "Run it on pull_request, which has none."))
    if any(re.match(r"\s*permissions:\s*[\"']?write-all", line) for line in lines):
        checks.append(Check("fix", where, "its token may change everything in the repository",
                            "Replace permissions: write-all with the few it needs."))
    used = [found for found in map(_USES.match, lines) if found]
    loose = dict.fromkeys("".join(found.groups()) for found in used
                          if found[1].lower() not in ("actions", "github")
                          and not re.fullmatch(r"[0-9a-f]{40}", found[3]))
    if loose:
        checks.append(Check("look", where, "it runs other people's actions by a name they can "
                            f"point at new code: {', '.join(loose)}",
                            "Use the full commit instead, as in name@<40 characters>  # v2."))
    return checks or [Check("ok", where, "none of the usual mistakes")]


def look(root: Path) -> list[Check]:
    """Every lock file and workflow in a folder. Asks osv.dev about the packages in them."""
    files, _, _ = files_in(root)
    files = sorted(path for path in files if os.path.isfile(path) and not os.path.islink(path))
    checks = _dependencies(root, files)
    for path in files:
        where = path.relative_to(root).as_posix()
        if re.search(r"(?:^|/)\.github/workflows/[^/]+\.ya?ml$", where):
            checks += _workflow(where, path.read_text("utf-8-sig", "replace"))
    return checks
