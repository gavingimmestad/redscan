"""Web servers that hand out their git repository at /.git/."""

from __future__ import annotations

import contextlib
import re
import socketserver
import ssl
import threading
from pathlib import Path

import pytest

from redscan import audit, net
from redscan.net import PortResult, Target

LAN = Target(raw="127.0.0.1", ip="127.0.0.1")
WAN = Target(raw="8.8.8.8", ip="8.8.8.8")
CERT = Path(__file__).with_name("selfsigned.pem")
HOME = b"<html><title>Home</title></html>"


def site(request, pages: dict, fallback: tuple | None = None, tls: bool = False,
         hosts: list | None = None) -> int:
    """A web server on loopback: ``pages`` maps a path to (status, body, extra headers).

    A POST is looked up as ``"POST /path"``.
    """
    class Handler(socketserver.BaseRequestHandler):
        def handle(self):
            with contextlib.suppress(OSError):
                asked = self.request.recv(4096)
                line = re.match(rb"(GET|POST) (\S+) HTTP/1\.1\r\n", asked)
                if not line:
                    return
                if hosts is not None:
                    hosts.append(re.search(rb"\r\nHost: ([^\r]*)", asked)[1].decode())
                path = line[2].decode() if line[1] == b"GET" else f"POST {line[2].decode()}"
                status, body, extra = pages.get(path, fallback) or (404, b"not found", b"")
                first = b"HTTP/1.1 %d X" % status if isinstance(status, int) else status
                self.request.sendall(first + b"\r\nContent-Type: text/html\r\n"
                                     + (extra or b"Content-Length: %d\r\n" % len(body))
                                     + b"\r\n" + body)

    server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), Handler)
    server.daemon_threads = True
    if tls:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(CERT)
        server.socket = context.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True).start()
    request.addfinalizer(server.server_close)
    request.addfinalizer(server.shutdown)
    return server.server_address[1]


def inspected(port: int, hostname: str | None = None) -> PortResult:
    result = PortResult(port, "open", "unknown")
    net.inspect_port("127.0.0.1", result, hostname, timeout=10.0)
    return result


@pytest.mark.parametrize("tls", [False, True])
def test_a_served_repository_is_found_over_http_and_https(request, tls):
    port = site(request, {"/": (200, HOME, b""),
                          "/.git/HEAD": (200, b"ref: refs/heads/main\n", b"")}, tls=tls)
    result = inspected(port)
    assert result.http["git_head"] == "ref: refs/heads/main"
    assert result.service == ("https" if tls else "http")


def test_the_question_goes_to_the_same_site_as_the_front_page(request):
    hosts = []
    port = site(request, {"/": (200, HOME, b""), "/.git/HEAD": (200, b"ref: refs/heads/x\n", b"")},
                hosts=hosts)
    inspected(port, "shop.example.test")
    assert hosts == ["shop.example.test"] * 4        # GET /, /.git/HEAD, /.env, /actuator


@pytest.mark.parametrize("head, body, extra", [
    ("0123456789abcdef0123456789abcdef01234567", b"0123456789abcdef0123456789abcdef01234567\n",
     b""),                                                    # a detached HEAD
    ("ref: refs/heads/main", b"15\r\nref: refs/heads/main\n\r\n0\r\n\r\n",
     b"Transfer-Encoding: chunked\r\n"),
])
def test_other_shapes_of_head_count_too(request, head, body, extra):
    port = site(request, {"/": (200, HOME, b""), "/.git/HEAD": (200, body, extra)})
    assert inspected(port).http["git_head"] == head


def test_a_status_line_with_no_reason_phrase_still_counts(request):
    port = site(request, {"/": (200, HOME, b""),
                          "/.git/HEAD": (b"HTTP/1.1 200", b"ref: refs/heads/dev\n", b"")})
    assert inspected(port).http["git_head"] == "ref: refs/heads/dev"


@pytest.mark.parametrize("pages, fallback", [
    ({"/": (200, HOME, b"")}, None),                                   # 404
    ({"/": (200, HOME, b"")}, (200, HOME, b"")),                       # every path is home
    ({"/": (200, HOME, b""), "/.git/HEAD": (403, b"ref: refs/heads/main\n", b"")}, None),
    ({"/": (200, HOME, b""), "/.git/HEAD": (200, b"<p>ref: refs/heads/main</p>", b"")}, None),
    ({"/": (200, HOME, b"")},                     # a page that shows a commit id on a line
     (200, b"<pre>build\n0123456789abcdef0123456789abcdef01234567\n</pre>", b"")),
])
def test_anything_that_is_not_a_head_is_not_a_repository(request, pages, fallback):
    result = inspected(site(request, pages, fallback))
    assert result.http["status"] == 200 and "git_head" not in result.http


def test_a_port_that_is_not_a_web_server_is_not_asked(request, monkeypatch):
    asked = []
    monkeypatch.setattr(net, "git_head", lambda *args, **kwargs: asked.append(args))
    result = PortResult(1, "open", "unknown")       # nothing listens on port 1
    net.inspect_port("127.0.0.1", result, timeout=0.5)
    assert result.http is None and asked == []


def test_the_audit_flags_it():
    result = PortResult(8080, "open", "http", http={
        "status": 200, "headers": {}, "title": "Home", "git_head": "ref: refs/heads/main"})
    lan = {f.id: f for f in audit.analyze(LAN, [result])}["http-git-exposed"]
    wan = {f.id: f for f in audit.analyze(WAN, [result])}["http-git-exposed"]
    assert (lan.severity, wan.severity) == ("medium", "high")
    assert lan.detail.startswith('GET /.git/HEAD answered "ref: refs/heads/main". Anyone can')
