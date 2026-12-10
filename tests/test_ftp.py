"""Asking an FTP server whether anonymous may log in, and nothing more."""

from __future__ import annotations

import contextlib
import socket
import socketserver
import threading
import time

import pytest

from redscan import audit, net
from redscan.net import PortResult, Target

LAN = Target(raw="127.0.0.1", ip="127.0.0.1")
WAN = Target(raw="8.8.8.8", ip="8.8.8.8")


def ftp_server(request, greeting: bytes, replies: dict[bytes, bytes],
               heard: list | None = None) -> int:
    """Greets, then answers each command by its first word, until QUIT or a hang-up."""
    class Handler(socketserver.StreamRequestHandler):
        def handle(self):
            with contextlib.suppress(OSError):
                self.wfile.write(greeting)
                for line in self.rfile:
                    verb = line.split()[0] if line.split() else b""
                    if heard is not None:
                        heard.append(verb)
                    if verb == b"QUIT":
                        self.wfile.write(b"221 Goodbye.\r\n")
                        return
                    self.wfile.write(replies.get(verb, b"500 Unknown command.\r\n"))

    server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), Handler)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True).start()
    request.addfinalizer(server.server_close)
    request.addfinalizer(server.shutdown)
    return server.server_address[1]


READY = b"220 (vsFTPd 3.0.5)\r\n"


@pytest.mark.parametrize("greeting, replies, anonymous", [
    (READY, {b"USER": b"331 Please specify the password.\r\n",
             b"PASS": b"230 Login successful.\r\n"}, True),
    (READY, {b"USER": b"230 Anonymous access granted, restrictions apply\r\n"}, True),
    (b"220-Welcome to the archive\r\n220-Mirrors are listed below\r\n220 Ready\r\n",
     {b"USER": b"331 Any password will do.\r\n", b"PASS": b"230 Logged in.\r\n"}, True),
    (READY, {b"USER": b"331 Please specify the password.\r\n",
             b"PASS": b"530 Login incorrect.\r\n"}, False),
    (READY, {b"USER": b"530 This FTP server does not allow anonymous logins.\r\n"}, False),
    (b"421 Too many connections, try later.\r\n", {}, None),
    (READY, {b"USER": b"421 Timeout.\r\n"}, None),
])
def test_anonymous_is_asked_to_log_in_and_nothing_more(request, greeting, replies, anonymous):
    heard: list[bytes] = []
    port = ftp_server(request, greeting, replies, heard)
    assert net.ftp_anonymous("127.0.0.1", port, timeout=1.0) is anonymous
    time.sleep(0.05)                     # let the server read the QUIT
    assert set(heard) <= {b"USER", b"PASS", b"QUIT"}


def test_a_silent_port_settles_nothing_within_the_timeout(request):
    def handle(conn: socket.socket) -> None:
        conn.settimeout(3)
        conn.recv(1)

    class Handler(socketserver.BaseRequestHandler):
        def handle(self):
            with contextlib.suppress(OSError):
                handle(self.request)

    server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), Handler)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True).start()
    request.addfinalizer(server.server_close)
    request.addfinalizer(server.shutdown)
    started = time.monotonic()
    assert net.ftp_anonymous("127.0.0.1", server.server_address[1], timeout=0.5) is None
    assert time.monotonic() - started < 1.5


def test_inspection_asks_every_port_that_speaks_ftp(request, monkeypatch):
    port = ftp_server(request, READY, {b"USER": b"230 Welcome.\r\n"})
    monkeypatch.setattr(net, "inspect_port", lambda *args: None)     # no STARTTLS here
    result = PortResult(port, "open", "ftp", banner="220 (vsFTPd 3.0.5)")
    net.inspect_ports(LAN, [result])
    assert result.ftp == {"anonymous": True}


# --- The audit ------------------------------------------------------------------

def ids(target: Target, ftp: dict | None) -> dict[str, str]:
    result = PortResult(21, "open", "ftp", ftp=ftp)
    return {finding.id: finding.severity for finding in audit.analyze(target, [result])}


def test_anonymous_ftp_is_flagged_beside_the_cleartext_one():
    assert ids(LAN, {"anonymous": True}) == {"exposed-ftp": "medium", "ftp-anonymous": "medium"}
    assert ids(WAN, {"anonymous": True}) == {"exposed-ftp": "high", "ftp-anonymous": "high"}


@pytest.mark.parametrize("ftp", [{"anonymous": False}, None])
def test_a_refusal_or_no_answer_leaves_the_port_rule(ftp):
    assert ids(LAN, ftp) == {"exposed-ftp": "medium"}
