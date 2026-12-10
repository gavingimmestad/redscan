"""Web servers that hand out the application's .env file."""

from __future__ import annotations

import json
from dataclasses import asdict

import pytest
from test_git_exposed import HOME, LAN, WAN, inspected, site

from redscan import audit

DOTENV = b"""# Laravel
APP_NAME=Shop
APP_ENV=production
APP_KEY=base64:c2VjcmV0c2VjcmV0c2VjcmV0c2VjcmV0c2VjcmV0MTI=

DB_HOST=127.0.0.1
DB_PASSWORD="hunter2 hunter2"
export MAIL_PASSWORD=swordfish
APP_NAME=Shop again
"""


@pytest.mark.parametrize("tls", [False, True])
def test_a_dotenv_file_is_flagged_by_its_names_alone(request, tls):
    port = site(request, {"/": (200, HOME, b""), "/.env": (200, DOTENV, b"")}, tls=tls)
    result = inspected(port)
    assert result.http["dotenv"] == ["APP_NAME", "APP_ENV", "APP_KEY", "DB_HOST",
                                     "DB_PASSWORD", "MAIL_PASSWORD"]
    saved = json.dumps(asdict(result))
    assert "hunter2" not in saved and "swordfish" not in saved and "base64:" not in saved


def test_a_chunked_dotenv_file_counts_too(request):
    body = b"%x\r\n%s\r\n0\r\n\r\n" % (len(DOTENV), DOTENV)
    port = site(request, {"/": (200, HOME, b""),
                          "/.env": (200, body, b"Transfer-Encoding: chunked\r\n")})
    assert inspected(port).http["dotenv"][:2] == ["APP_NAME", "APP_ENV"]


@pytest.mark.parametrize("pages, fallback", [
    ({}, (200, HOME, b"")),                                       # every path is the home page
    ({"/.env": (200, b"Hello there\nA=1\nB=2\n", b"")}, None),    # prose first
    ({"/.env": (200, b'{"APP_KEY": "x", "B": 1}', b"")}, None),   # JSON
    ({"/.env": (200, b"PATH=/usr/bin\n", b"")}, None),            # one setting
    ({"/.env": (200, b"A=1\nB=2\n<p>\n<p>\n<p>\n", b"")}, None),  # mostly not settings
    ({"/.env": (403, b"A=1\nB=2\n", b"")}, None),                 # refused
])
def test_anything_that_is_not_settings_is_left_alone(request, pages, fallback):
    port = site(request, {"/": (200, HOME, b""), **pages}, fallback)
    assert "dotenv" not in inspected(port).http


def ids(target, http: dict) -> dict[str, tuple[str, str]]:
    result = audit.PortResult(80, "open", "http", http={"status": 200, "headers": {}, **http})
    return {f.id: (f.severity, f.detail) for f in audit.analyze(target, [result])}


def test_the_finding_names_what_was_set():
    names = ["APP_NAME", "APP_ENV", "APP_KEY", "DB_HOST", "DB_PASSWORD", "MAIL_PASSWORD"]
    severity, detail = ids(LAN, {"dotenv": names})["http-dotenv-exposed"]
    assert severity == "high" and detail.startswith(
        "GET /.env answered with settings for APP_NAME, APP_ENV, APP_KEY, DB_HOST, "
        "DB_PASSWORD and 1 more. It holds")
    assert ids(WAN, {"dotenv": names})["http-dotenv-exposed"][0] == "critical"
    assert "http-dotenv-exposed" not in ids(LAN, {})
