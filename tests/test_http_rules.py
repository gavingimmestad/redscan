"""HTTP rules that read the response itself: password prompts and directory listings."""

from __future__ import annotations

import contextlib
import socketserver
import threading

import pytest

from redscan import audit, net
from redscan.net import PortResult, Target

LAN = Target(raw="127.0.0.1", ip="127.0.0.1")
WAN = Target(raw="8.8.8.8", ip="8.8.8.8")


def web(status: int, headers: dict | None = None, title: str | None = None,
        tls: dict | None = None) -> PortResult:
    return PortResult(8080, "open", "http", tls=tls,
                      http={"status": status, "headers": headers or {}, "title": title})


def ids(result: PortResult, target: Target = LAN) -> set[str]:
    return {finding.id for finding in audit.analyze(target, [result])}


TLS = {"version": "TLSv1.3", "cipher": "TLS_AES_256_GCM_SHA384", "bits": 256,
       "subject": "example.test", "issuer": "Some CA", "expires": "2030-01-01",
       "days_left": 900, "trusted": True, "trust_error": None, "verify_code": None,
       "legacy": None}


@pytest.mark.parametrize("challenge", ['Basic realm="router"', "basic realm=x",
                                       'Bearer, Basic realm="api"'])
def test_a_basic_password_prompt_over_plain_http_is_flagged(challenge):
    result = web(401, {"www-authenticate": challenge})
    assert "http-basic-auth-cleartext" in ids(result)
    severity = {f.id: f.severity for f in audit.analyze(WAN, [result])}
    assert severity["http-basic-auth-cleartext"] == "high"


@pytest.mark.parametrize("result", [
    web(401, {"www-authenticate": 'Basic realm="x"'}, tls=TLS),       # over TLS
    web(401, {"www-authenticate": 'Digest realm="x", qop="auth"'}),   # not Basic
    web(401, {"www-authenticate": 'Bearer realm="basically"'}),       # the word, not the scheme
    web(200, {"www-authenticate": 'Basic realm="x"'}),                # not a prompt
])
def test_other_prompts_are_left_alone(result):
    assert "http-basic-auth-cleartext" not in ids(result)


@pytest.mark.parametrize("title", ["Index of /", "Index of /backups", "Directory listing for /",
                                   "Directory Listing For /"])
def test_a_directory_listing_is_flagged_with_its_title(title):
    findings = {f.id: f for f in audit.analyze(LAN, [web(200, title=title)])}
    assert findings["http-directory-listing"].detail.startswith(f'The page at / is titled "{title}"')


@pytest.mark.parametrize("title,status", [("Index of /", 404), ("Home", 200),
                                          ("The index of / in our docs", 200), (None, 200)])
def test_pages_that_only_look_like_listings_are_not(title, status):
    assert "http-directory-listing" not in ids(web(status, title=title))


def test_the_prompt_header_is_kept_from_a_real_response():
    reply = (b"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"nas\"\r\n"
             b"Content-Length: 0\r\n\r\n")

    class Handler(socketserver.BaseRequestHandler):
        def handle(self):
            with contextlib.suppress(OSError):
                self.request.recv(4096)
                self.request.sendall(reply)

    server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), Handler)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True).start()
    try:
        result = PortResult(server.server_address[1], "open", "unknown")
        net.inspect_port("127.0.0.1", result, timeout=2.0)
    finally:
        server.shutdown()
        server.server_close()
    assert result.http["headers"]["www-authenticate"] == 'Basic realm="nas"'
    assert "http-basic-auth-cleartext" in ids(result)


def test_both_rules_are_listed():
    assert {"http-basic-auth-cleartext", "http-directory-listing"} <= set(audit.RULES)
    assert len(audit.RULES) == 77
