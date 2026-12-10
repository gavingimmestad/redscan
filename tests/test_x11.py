"""Asking an X server whether it takes a client that brings no credentials."""

from __future__ import annotations

import contextlib
import socket
import socketserver
import struct
import threading

import pytest

from redscan import audit, net
from redscan.net import PortResult, Target

LAN = Target(raw="127.0.0.1", ip="127.0.0.1")
WAN = Target(raw="8.8.8.8", ip="8.8.8.8")


def x_server(request, reply: bytes, heard: list | None = None) -> int:
    """Reads the 12-byte connection setup and answers ``reply``."""
    def handle(conn: socket.socket) -> None:
        setup = conn.recv(12)
        if heard is not None:
            heard.append(setup)
        conn.sendall(reply)

    class Handler(socketserver.BaseRequestHandler):
        def handle(self):
            with contextlib.suppress(OSError):
                handle(self.request)

    server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), Handler)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True).start()
    request.addfinalizer(server.server_close)
    request.addfinalizer(server.shutdown)
    return server.server_address[1]


REFUSAL = b"Authorization required, but no authorization protocol specified\n\x00\x00\x00"
SUCCESS = b"\x01\x00" + struct.pack("<HHH", 11, 0, 8) + bytes(32)
FAILED = bytes([0, 64]) + struct.pack("<HHH", 11, 0, len(REFUSAL) // 4) + REFUSAL
AUTHENTICATE = b"\x02" + bytes(5) + struct.pack("<H", 4) + b"krb5" + bytes(12)


@pytest.mark.parametrize("reply, accepted", [
    (SUCCESS, True),                     # xhost +
    (FAILED, False),
    (AUTHENTICATE, False),
    (b"\x01\x00" + struct.pack("<HHH", 3, 0, 0), None),    # not X11
    (b"HTTP/1.1 400 Bad Request\r\n\r\n", None),
    (b"", None),
])
def test_what_the_x_server_answers(request, reply, accepted):
    assert net.x11_open("127.0.0.1", x_server(request, reply), timeout=1.0) is accepted


def test_the_setup_brings_no_credentials(request):
    heard: list[bytes] = []
    net.x11_open("127.0.0.1", x_server(request, FAILED, heard), timeout=1.0)
    assert heard == [b"l\x00" + struct.pack("<HHHH", 11, 0, 0, 0) + b"\x00\x00"]


def test_inspection_asks_the_x11_port(request, monkeypatch):
    port = x_server(request, SUCCESS)
    monkeypatch.setattr(net, "X11_PORTS", {port})
    monkeypatch.setattr(net, "unrecognised", lambda result: False)   # no TLS or HTTP guessing
    result = PortResult(port, "open", "x11")
    net.inspect_ports(LAN, [result])
    assert result.x11 == {"open": True}


def ids(target: Target, x11: dict | None) -> dict[str, str]:
    result = PortResult(6000, "open", "x11", x11=x11)
    return {finding.id: finding.severity for finding in audit.analyze(target, [result])}


def test_an_x_server_that_takes_anyone_is_flagged_in_place_of_the_port_rule():
    assert ids(LAN, {"open": True}) == {"x11-no-auth": "high"}
    assert ids(WAN, {"open": True}) == {"x11-no-auth": "critical"}


@pytest.mark.parametrize("x11", [{"open": False}, None])
def test_one_that_wants_credentials_or_said_nothing_keeps_the_port_rule(x11):
    assert ids(LAN, x11) == {"exposed-x11": "medium"}
