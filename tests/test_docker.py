"""Asking a Docker API on 2375 for its version, with no credentials."""

from __future__ import annotations

import contextlib
import socketserver
import ssl
import threading

import pytest
from test_git_exposed import CERT, site

from redscan import audit, net
from redscan.net import PortResult, Target

LAN = Target(raw="127.0.0.1", ip="127.0.0.1")
WAN = Target(raw="8.8.8.8", ip="8.8.8.8")

# What Docker Engine 27.3.1 answers to GET /version, cut short
VERSION = (b'{"Platform":{"Name":"Docker Engine - Community"},"Components":[{"Name":"Engine",'
           b'"Version":"27.3.1","Details":{"ApiVersion":"1.47","Os":"linux"}},'
           b'{"Name":"containerd","Version":"1.7.22"}],"Version":"27.3.1","ApiVersion":"1.47",'
           b'"MinAPIVersion":"1.24","GoVersion":"go1.22.7","Os":"linux"}\n')


def docker(request, status: bytes, body: bytes = b"", heard: list | None = None) -> int:
    """A Docker daemon on loopback, answering GET /version with ``status`` and ``body``."""
    class Handler(socketserver.BaseRequestHandler):
        def handle(self):
            with contextlib.suppress(OSError):
                asked = self.request.recv(4096)
                if heard is not None:
                    heard.append(asked)
                if asked.startswith(b"GET /version "):
                    self.request.sendall(
                        b"HTTP/1.1 " + status + b"\r\nContent-Type: application/json\r\n"
                        b"Content-Length: " + str(len(body)).encode() + b"\r\n\r\n" + body)

    server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), Handler)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True).start()
    request.addfinalizer(server.server_close)
    request.addfinalizer(server.shutdown)
    return server.server_address[1]


def test_a_docker_api_that_answers_is_open_and_tells_its_version(request):
    heard = []
    port = docker(request, b"200 OK", VERSION, heard)
    assert net.docker_api("127.0.0.1", port, timeout=1.0) == {
        "open": True, "api": "1.47", "version": "Docker 27.3.1"}
    asked = [h for h in heard if h.startswith(b"GET /version ")]
    assert asked and b"authorization" not in asked[0].lower()      # no credentials sent


def test_podman_is_named_for_what_it_is(request):
    body = VERSION.replace(b'"Name":"Engine"', b'"Name":"Podman Engine"') \
                  .replace(b"27.3.1", b"5.2.2")
    port = docker(request, b"200 OK", body)
    assert net.docker_api("127.0.0.1", port, timeout=1.0)["version"] == "Podman 5.2.2"


@pytest.mark.parametrize("status", [b"401 Unauthorized", b"403 Forbidden"])
def test_one_that_wants_a_login_is_not_open(request, status):
    port = docker(request, status, b'{"message":"authorization denied"}')
    assert net.docker_api("127.0.0.1", port, timeout=1.0) == {"open": False}


@pytest.mark.parametrize("status, body", [(b"200 OK", b'{"status":"ok"}'),
                                          (b"404 Not Found", b'{"message":"page not found"}')])
def test_anything_else_settles_nothing(request, status, body):
    port = docker(request, status, body)
    assert net.docker_api("127.0.0.1", port, timeout=1.0) is None


def test_tls_without_tlsverify_answers_anyone_and_says_so(request):
    assert {2375, 2376} <= net.DOCKER_PORTS
    port = site(request, {"/version": (200, VERSION, None)}, tls=True)
    assert net.docker_api("127.0.0.1", port, timeout=1.0) == {
        "open": True, "api": "1.47", "version": "Docker 27.3.1", "tls": True}


def test_tls_that_wants_a_client_certificate_settles_nothing(request):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(CERT)
    context.load_verify_locations(CERT)
    context.verify_mode = ssl.CERT_REQUIRED                     # dockerd --tlsverify

    class Handler(socketserver.BaseRequestHandler):
        def handle(self):
            with contextlib.suppress(OSError):
                with context.wrap_socket(self.request, server_side=True) as tls:
                    tls.recv(4096)
                    tls.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n%s"
                                % (len(VERSION), VERSION))

    server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), Handler)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True).start()
    request.addfinalizer(server.server_close)
    request.addfinalizer(server.shutdown)
    assert net.docker_api("127.0.0.1", server.server_address[1], timeout=1.0) is None


def test_inspection_asks_the_docker_port(request, monkeypatch):
    port = docker(request, b"200 OK", VERSION)
    monkeypatch.setattr(net, "DOCKER_PORTS", {port})
    monkeypatch.setattr(net, "unrecognised", lambda result: False)   # no TLS or HTTP guessing
    result = PortResult(port, "open", "docker")
    net.inspect_ports(LAN, [result], timeout=1.0)
    assert result.docker["open"] is True and result.version == "Docker 27.3.1"


# --- The audit ------------------------------------------------------------------

def findings(target: Target, facts: dict | None) -> list:
    return audit.analyze(target, [PortResult(2375, "open", "docker", docker=facts)])


def test_an_answer_backs_the_port_rule_with_what_the_daemon_said():
    facts = {"open": True, "api": "1.47", "version": "Docker 27.3.1"}
    [lan], [wan] = findings(LAN, facts), findings(WAN, facts)
    assert (lan.id, lan.severity, wan.severity) == ("exposed-docker-api", "high", "critical")
    assert lan.detail.startswith("It answered GET /version with no credentials "
                                 "(Docker 27.3.1, API 1.47). Whoever reaches this port")
    [bare] = findings(LAN, {"open": True, "api": "1.41"})
    assert bare.detail.startswith("It answered GET /version with no credentials (API 1.41).")


def test_tls_that_takes_any_client_is_its_own_finding():
    facts = {"open": True, "api": "1.47", "version": "Docker 27.3.1", "tls": True}
    [lan] = audit.analyze(LAN, [PortResult(2376, "open", "docker-s", docker=facts)])
    [wan] = audit.analyze(WAN, [PortResult(2376, "open", "docker-s", docker=facts)])
    assert (lan.id, lan.severity, wan.severity) == ("docker-api-no-client-cert", "high",
                                                    "critical")
    assert lan.detail.startswith("It answered GET /version over TLS with no client "
                                 "certificate (Docker 27.3.1, API 1.47). TLS without")


@pytest.mark.parametrize("facts", [None, {"open": False}])
def test_otherwise_the_port_rule_stands_as_it_was(facts):
    [finding] = findings(LAN, facts)
    assert finding.id == "exposed-docker-api"
    assert finding.detail == audit.RULES["exposed-docker-api"].why
