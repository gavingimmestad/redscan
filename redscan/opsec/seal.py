"""A folder's fingerprints, to tell later what changed."""

from __future__ import annotations

import hashlib
import os
import re
from pathlib import Path
from typing import NamedTuple


class Change(NamedTuple):
    changed: list[str]
    moved: list[tuple[str, str]]
    new: list[str]
    gone: list[str]


def digest(path: Path) -> str:
    with path.open("rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest() if hasattr(hashlib, "file_digest") \
            else _digest(file)


def _digest(file) -> str:                       # Python 3.10
    total = hashlib.sha256()
    while piece := file.read(1 << 20):
        total.update(piece)
    return total.hexdigest()


def read(folder: Path) -> tuple[dict[str, str], list[tuple[str, str]]]:
    """Each file's SHA-256 by its path in the folder, then what couldn't be read, and why.
    Links aren't followed."""
    prints, unread = {}, []

    def stuck(error: OSError) -> None:
        unread.append((Path(error.filename).relative_to(folder).as_posix(),
                       error.strerror or str(error)))

    for at, folders, files in os.walk(folder, onerror=stuck):
        folders.sort()
        for name in files:
            path = Path(at, name)
            inside = path.relative_to(folder).as_posix()
            if path.is_symlink():
                continue
            try:
                if re.search(r"[\r\n\\]", inside):
                    raise OSError(22, "its name can't be written in a list")
                prints[inside] = digest(path)
            except OSError as error:
                unread.append((inside, error.strerror or str(error)))
    return dict(sorted(prints.items())), unread


def place(folder: Path) -> Path:
    return folder.with_name(f"{folder.name}.sha256")


def write(folder: Path, prints: dict[str, str]) -> str:
    """Save the seal beside the folder, the way sha256sum -c reads it. Returns its code."""
    data = "".join(f"{print_}  {folder.name}/{name}\n" for name, print_ in prints.items())
    half = place(folder).with_suffix(".sha256.part")
    half.write_bytes(data.encode("utf-8", "surrogateescape"))
    half.replace(place(folder))                 # all of the new one or all of the old one
    return code(place(folder).read_bytes())


def code(data: bytes) -> str:
    return "-".join(re.findall("....", hashlib.sha256(data).hexdigest()[:16]))


def load(folder: Path) -> tuple[dict[str, str], str]:
    """The saved fingerprints, and the seal's own code. Raises ValueError when it isn't a seal."""
    data = place(folder).read_bytes()
    prints = {}
    for line in data.decode("utf-8", "surrogateescape").splitlines():
        found = re.fullmatch(rf"([0-9a-f]{{64}})  {re.escape(folder.name)}/(.+)", line)
        if not found:
            raise ValueError(f"{place(folder)} isn't a seal of this folder")
        prints[found[2]] = found[1]
    return prints, code(data)


def compare(before: dict[str, str], now: dict[str, str]) -> Change:
    new = [name for name in now if name not in before]
    gone = [name for name in before if name not in now]
    moved = []
    for name in list(gone):
        to = next((other for other in new if now[other] == before[name]), None)
        if to:
            moved.append((name, to))
            new.remove(to)
            gone.remove(name)
    return Change([name for name in now if name in before and now[name] != before[name]],
                  moved, new, gone)
