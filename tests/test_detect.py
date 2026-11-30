"""Naming the ports RedScan has no name for, by asking whether they speak TLS or HTTP."""

from __future__ import annotations

import contextlib
import socket
import socketserver
import ssl
import threading
import time
from pathlib import Path

import pytest

from redscan import audit, net
from redscan.net import PortResult, Target

CERT = Path(__file__).with_name("selfsigned.pem")
LAN = Target(raw="127.0.0.1", ip="127.0.0.1")
PAGE = (b"HTTP/1.1 200 OK\r\nServer: gunicorn/23.0\r\nContent-Type: text/html\r\n"
        b"Content-Length: 30\r\n\r\n<title>Grafana</title>........")


def serve(request, handle, tls: bool = False) -> int:
    """A threaded loopback server on a free high port, for the length of one test."""
    class Handler(socketserver.BaseRequestHandler):
        def handle(self):
            with contextlib.suppress(OSError):
                handle(self.request)

    server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), Handler)
    server.daemon_threads = True
    if tls:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(CERT)
        server.socket = context.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True).start()
    request.addfinalizer(server.server_close)
    request.addfinalizer(server.shutdown)
    port = server.server_address[1]
    assert port not in net.SERVICES
    return port


def web(conn: socket.socket) -> None:
    if conn.recv(4096).startswith(b"GET "):
        conn.sendall(PAGE)


def silent(conn: socket.socket) -> None:
    conn.settimeout(5)
    with contextlib.suppress(OSError):
        conn.recv(4096)
        time.sleep(5)


def tls_only(conn: socket.socket) -> None:
    conn.settimeout(3)
    conn.recv(4096)          # whatever is said, the reply is nothing


def unknown(port: int) -> PortResult:
    return PortResult(port, "open", "unknown")


def test_a_web_server_on_an_unlisted_port_is_found_and_audited(request):
    result = unknown(serve(request, web))
    net.inspect_ports(LAN, [result])
    assert result.service == "http" and result.tls is None
    assert result.http["title"] == "Grafana" and result.version == "gunicorn 23.0"
    assert "http-cleartext" in {finding.id for finding in audit.analyze(LAN, [result])}


def test_https_on_an_unlisted_port_is_found_with_its_certificate(request):
    result = unknown(serve(request, web, tls=True))
    net.inspect_ports(LAN, [result])
    assert result.service == "https" and result.http["title"] == "Grafana"
    assert result.tls["subject"] == "redscan.test" and not result.tls["trusted"]
    assert "tls-self-signed" in {finding.id for finding in audit.analyze(LAN, [result])}


def test_tls_that_does_not_speak_http_is_called_tls(request):
    result = unknown(serve(request, tls_only, tls=True))
    net.inspect_ports(LAN, [result])
    assert result.service == "tls" and result.tls and result.http is None


def test_a_silent_service_keeps_its_name_and_costs_two_timeouts_at_most(request, monkeypatch):
    monkeypatch.setattr(net, "GUESS_TIMEOUT", 0.5)
    result = PortResult(serve(request, silent), "open", "something-from-the-os")
    started = time.perf_counter()
    net.inspect_ports(LAN, [result])
    assert time.perf_counter() - started < 2 * 0.5 + 0.8
    assert result.service == "something-from-the-os"
    assert result.tls is None and result.http is None


@pytest.mark.parametrize("result,why", [
    (PortResult(41000, "open", "unknown"), None),
    (PortResult(41000, "open", "unknown", banner="d6:method"), "it sent a banner"),
    (PortResult(6379, "open", "redis"), "the port has a name"),
    (PortResult(9100, "open", "unknown"), "a raw print port"),
    (PortResult(9107, "open", "unknown"), "a raw print port"),
    (PortResult(515, "open", "printer"), "a print port with a name"),
    (PortResult(41000, "closed", "unknown"), "it is closed"),
    (PortResult(41000, "open", "unknown", proto="udp"), "it is UDP"),
])
def test_only_silent_ports_without_a_name_are_asked(result, why):
    assert net.unrecognised(result) is (why is None)


def test_nothing_is_ever_sent_to_a_raw_print_port(monkeypatch):
    asked: list[int] = []
    monkeypatch.setattr(net, "inspect_port", lambda ip, result, *a, **k: asked.append(result.port))
    net.inspect_ports(LAN, [PortResult(9100, "open", "unknown"),
                            PortResult(41000, "open", "unknown")])
    assert asked == [41000]


def test_a_named_port_is_not_renamed_by_what_it_speaks(request, monkeypatch):
    port = serve(request, web)
    monkeypatch.setitem(net.SERVICES, port, "kibana")
    monkeypatch.setattr(net, "HTTP_PORTS", net.HTTP_PORTS | {port})
    result = PortResult(port, "open", "kibana", banner="HTTP/1.1 200 OK")
    net.inspect_ports(LAN, [result])
    assert result.service == "kibana" and result.http["title"] == "Grafana"
