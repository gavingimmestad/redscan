"""What redscan remembers between runs, in ``~/.redscan``. Nobody else needs to read it."""

from __future__ import annotations

import json
import os
from pathlib import Path

HOME = Path.home() / ".redscan"


def save(name: str, data: dict) -> None:
    HOME.mkdir(mode=0o700, parents=True, exist_ok=True)
    path = HOME / f"{name}.json"
    fresh = path.with_suffix(".new")                    # so a crash never leaves half a file
    with open(os.open(fresh, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w",
              encoding="utf-8") as file:
        json.dump(data, file, indent=1)
    fresh.replace(path)


def load(name: str) -> dict:
    """What was saved, or nothing when there is none or it is damaged."""
    try:
        said = json.loads((HOME / f"{name}.json").read_text("utf-8"))
    except (OSError, ValueError):
        return {}
    return said if isinstance(said, dict) else {}
