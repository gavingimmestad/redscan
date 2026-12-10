"""Reading which security types a VNC server offers, without trying any of them."""

from __future__ import annotations

import contextlib
import socket
import socketserver
import struct
import threading
import time

import pytest

from redscan import audit, net
from redscan.net import PortResult, Target

LAN = Target(raw="127.0.0.1", ip="127.0.0.1")
WAN = Target(raw="8.8.8.8", ip="8.8.8.8")


def serve(request, handle) -> int:
    """A threaded loopback server on a free port, for the length of one test."""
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


def rfb_server(request, version: bytes, offer: bytes, said: list | None = None) -> int:
    """Introduces itself as ``version``, then sends ``offer`` once the viewer answers."""
    def handle(conn: socket.socket) -> None:
        conn.sendall(version)
        answer = conn.recv(12)
        if said is not None:
            said.append(answer)
        conn.sendall(offer)
        conn.settimeout(3)
        conn.recv(1)                 # until the viewer hangs up, without picking a type
    return serve(request, handle)


@pytest.mark.parametrize("version, answer, offer, security", [
    (b"RFB 003.008\n", b"RFB 003.008\n", b"\x02\x01\x02", [1, 2]),
    (b"RFB 003.889\n", b"RFB 003.008\n", b"\x01\x1e", [30]),       # macOS Screen Sharing
    (b"RFB 005.000\n", b"RFB 003.008\n", b"\x01\x02", [2]),        # RealVNC
    (b"RFB 003.007\n", b"RFB 003.007\n", b"\x01\x02", [2]),
    (b"RFB 003.003\n", b"RFB 003.003\n", struct.pack(">I", 1), [1]),   # the server picks
])
def test_the_viewer_answers_in_a_version_the_server_speaks(request, version, answer,
                                                           offer, security):
    said: list[bytes] = []
    port = rfb_server(request, version, offer, said)
    assert net.vnc_security("127.0.0.1", port, timeout=1.0) == security
    assert said == [answer]


@pytest.mark.parametrize("version, offer", [
    (b"RFB 003.008\n", b"\x00" + struct.pack(">I", 9) + b"Too many "),
    (b"RFB 003.003\n", struct.pack(">I", 0) + struct.pack(">I", 4) + b"busy"),
    (b"SSH-2.0-Op\r\n", b""),
])
def test_a_refusal_or_another_protocol_settles_nothing(request, version, offer):
    port = rfb_server(request, version, offer)
    assert net.vnc_security("127.0.0.1", port, timeout=1.0) is None


def test_a_silent_port_settles_nothing_within_the_timeout(request):
    def handle(conn: socket.socket) -> None:
        conn.settimeout(3)
        conn.recv(1)
    port = serve(request, handle)
    started = time.monotonic()
    assert net.vnc_security("127.0.0.1", port, timeout=0.5) is None
    assert time.monotonic() - started < 1.5


@pytest.mark.parametrize("result, asked", [
    (PortResult(5901, "open", "vnc-1", banner="RFB 003.008"), True),
    (PortResult(5900, "open", "vnc"), True),                        # --no-banner
    (PortResult(5900, "open", "vnc", banner="SSH-2.0-OpenSSH_9.6"), False),
    (PortResult(5900, "closed", "vnc"), False),
])
def test_which_ports_get_asked(result, asked):
    assert net.speaks_vnc(result) is asked


def test_inspection_asks_a_port_that_introduced_itself_as_rfb(request, monkeypatch):
    port = rfb_server(request, b"RFB 003.008\n", b"\x01\x01")
    monkeypatch.setattr(net, "unrecognised", lambda result: False)   # no TLS or HTTP guessing
    result = PortResult(port, "open", "vnc", banner="RFB 003.008")
    net.inspect_ports(LAN, [result])
    assert result.vnc == {"security": [1]}


# --- The audit ------------------------------------------------------------------

def ids(target: Target, port: int, security: list[int] | None) -> dict[str, str]:
    result = PortResult(port, "open", "vnc", banner="RFB 003.008",
                        vnc={"security": security} if security else None)
    return {finding.id: finding.severity for finding in audit.analyze(target, [result])}


def test_a_vnc_server_that_asks_for_nothing_is_flagged_in_place_of_the_port_rule():
    assert ids(LAN, 5900, [1, 2]) == {"vnc-no-password": "high"}
    assert ids(WAN, 5900, [1, 2]) == {"vnc-no-password": "critical"}
    assert ids(LAN, 5901, [1]) == {"vnc-no-password": "high"}
    finding, = audit.analyze(LAN, [PortResult(5900, "open", "vnc", vnc={"security": [1]})])
    assert "security type None" in finding.detail and finding.cwe == "CWE-306"


@pytest.mark.parametrize("security", [[2], [16], None])
def test_a_password_or_a_type_with_its_own_choices_leaves_the_port_rule(security):
    # Tight (16) may still let a viewer in with no password, but only past a second
    # round that RedScan does not go into, so it proves nothing either way.
    assert ids(LAN, 5900, security) == {"exposed-vnc": "medium"}
