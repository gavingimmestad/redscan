"""Every style the code asks for has to exist, or Rich raises mid-scan."""

from __future__ import annotations

import re
from pathlib import Path

from rich.style import Style

from redscan.theme import STYLES, THEME

SOURCE = Path(__file__).resolve().parent.parent / "redscan"


def test_every_style_used_in_the_code_is_in_the_theme():
    used = set()
    for path in SOURCE.glob("*.py"):
        used |= set(re.findall(r"(?<![\w.])rs\.[a-z]+(?:\.[a-z]+)?", path.read_text(encoding="utf-8")))
    severities = {"rs.sev.critical", "rs.sev.high", "rs.sev.medium", "rs.sev.low", "rs.sev.info"}
    missing = {name for name in used if name not in STYLES and name != "rs.sev"}
    assert not missing, missing
    assert severities <= set(STYLES)


def test_every_style_parses():
    for name in STYLES:
        assert isinstance(THEME.styles[name], Style)


def test_only_named_colours_so_the_terminal_scheme_decides():
    assert not any("#" in style for style in STYLES.values())
