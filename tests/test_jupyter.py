"""Jupyter servers that run code for anyone, with no token."""

from __future__ import annotations

import pytest
from test_git_exposed import HOME, LAN, WAN, inspected, site

from redscan import audit, net

TORNADO = b"Server: TornadoServer/6.4.1\r\nLocation: /lab\r\nContent-Length: 0\r\n"
KERNELS = (200, b'[{"id": "5e1d", "name": "python3"}]', b"")
FORBIDDEN = (403, b'{"message": "Forbidden", "reason": null}', b"")


@pytest.mark.parametrize("tls", [False, True])
def test_a_server_with_no_token_is_flagged(request, tls):
    port = site(request, {"/": (302, b"", TORNADO), "/api/kernels": KERNELS}, tls=tls)
    assert inspected(port).http["jupyter"] == {"open": True}


def test_a_server_that_wants_a_token_is_not(request):
    port = site(request, {"/": (302, b"", TORNADO), "/api/kernels": FORBIDDEN})
    assert inspected(port).http["jupyter"] == {"open": False}


@pytest.mark.parametrize("front", [
    (302, b"", b"Server: nginx\r\nLocation: http://lab.example.test:8888/tree?\r\n"
               b"Content-Length: 0\r\n"),
    (200, b"<html><title>JupyterLab</title></html>", b""),
])
def test_a_proxied_server_is_known_by_its_redirect_or_title(request, front):
    port = site(request, {"/": front, "/api/kernels": KERNELS})
    assert inspected(port).http["jupyter"] == {"open": True}


@pytest.mark.parametrize("pages", [
    {"/": (200, HOME, b""), "/api/kernels": KERNELS},             # doesn't look like Jupyter
    {"/": (302, b"", TORNADO)},                                    # Tornado, but no kernels
    {"/": (302, b"", TORNADO), "/api/kernels": (200, HOME, b"")},  # a page, not a list
])
def test_anything_else_is_left_alone(request, pages):
    assert "jupyter" not in inspected(site(request, pages)).http


def test_a_chunked_list_counts(request):
    port = site(request, {"/": (302, b"", TORNADO),
                          "/api/kernels": (200, b"2\r\n[]\r\n0\r\n\r\n",
                                           b"Transfer-Encoding: chunked\r\n")})
    assert inspected(port).http["jupyter"] == {"open": True}


def test_the_gate():
    assert net._jupyter_like({"headers": {"location": "/user/ana/lab?"}})
    assert not net._jupyter_like({"headers": {"location": "/login?next=%2Ftree"},
                                  "title": "Sign in"})
    assert not net._jupyter_like({"headers": {}, "title": None})


def findings(target, jupyter: dict | None) -> dict[str, str]:
    http = {"status": 302, "headers": {}, **({"jupyter": jupyter} if jupyter else {})}
    result = net.PortResult(8888, "open", "http", http=http)
    return {f.id: f.severity for f in audit.analyze(target, [result])}


def test_the_finding():
    assert findings(LAN, {"open": True})["jupyter-no-token"] == "high"
    assert findings(WAN, {"open": True})["jupyter-no-token"] == "critical"
    assert "jupyter-no-token" not in findings(LAN, {"open": False})
    assert "jupyter-no-token" not in findings(LAN, None)
