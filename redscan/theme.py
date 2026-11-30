"""Styles for RedScan's output.

Named ANSI colours only, so the output follows whatever scheme the terminal uses.
Red is the accent because of the name; everything else gets its usual meaning.
Rich already honours NO_COLOR.
"""

from __future__ import annotations

from rich.theme import Theme

STYLES = {
    "rs.accent": "bold red",
    "rs.head": "bold",
    "rs.muted": "dim",
    "rs.value": "none",
    "rs.key": "bold",
    "rs.open": "green",
    "rs.closed": "dim",
    "rs.filtered": "dim",
    "rs.good": "green",
    "rs.bad": "red",
    "rs.warn": "yellow",
    "rs.bar.back": "bright_black",
    "rs.bar.done": "red",
    "rs.bar.finished": "green",
    "rs.sev.critical": "bold white on red",
    "rs.sev.high": "bold red",
    "rs.sev.medium": "yellow",
    "rs.sev.low": "cyan",
    "rs.sev.info": "dim",
}

THEME = Theme(STYLES)
