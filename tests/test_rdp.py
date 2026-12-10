"""Offering a Remote Desktop server TLS without NLA, to see whether it insists on NLA."""

from __future__ import annotations

import contextlib
import socketserver
import struct
import threading

import pytest

from redscan import audit, net
from redscan.net import PortResult, Target

LAN = Target(raw="127.0.0.1", ip="127.0.0.1")
WAN = Target(raw="8.8.8.8", ip="8.8.8.8")


def confirm(kind: int | None = None, value: int = 0) -> bytes:
    """An X.224 Connection Confirm, with an RDP_NEG_RSP (2) or RDP_NEG_FAILURE (3) in it."""
    negotiation = b"" if kind is None else struct.pack("<BBHI", kind, 0, 8, value)
    x224 = bytes([6 + len(negotiation), 0xD0, 0, 0, 0x12, 0x34, 0]) + negotiation
    return struct.pack(">BBH", 3, 0, 4 + len(x224)) + x224


def rdp_server(request, reply: bytes, heard: list | None = None) -> int:
    """A Remote Desktop server on loopback that answers a connection request with ``reply``."""
    class Handler(socketserver.BaseRequestHandler):
        def handle(self):
            with contextlib.suppress(OSError):
                asked = self.request.recv(64)
                if heard is not None:
                    heard.append(asked)
                self.request.sendall(reply)

    server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), Handler)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True).start()
    request.addfinalizer(server.server_close)
    request.addfinalizer(server.shutdown)
    return server.server_address[1]


def test_the_request_offers_tls_and_nothing_else():
    ask = net._RDP_ASK
    assert struct.unpack(">BBH", ask[:4]) == (3, 0, len(ask)) == (3, 0, 19)   # TPKT
    assert ask[4] == len(ask) - 5 and ask[5] == 0xE0                         # X.224 CR
    assert struct.unpack("<BBHI", ask[11:]) == (1, 0, 8, 1)     # RDP_NEG_REQ, PROTOCOL_SSL


@pytest.mark.parametrize("reply, required", [
    (confirm(3, 5), True),        # HYBRID_REQUIRED_BY_SERVER
    (confirm(3, 6), True),        # SSL_WITH_USER_AUTH_REQUIRED_BY_SERVER
    (confirm(2, 1), False),       # took TLS
    (confirm(3, 2), False),       # SSL_NOT_ALLOWED_BY_SERVER: the old RDP security only
    (confirm(3, 3), False),       # SSL_CERT_NOT_ON_SERVER
    (confirm(), False),           # no negotiation at all
    (confirm(3, 4), None),        # INCONSISTENT_FLAGS says nothing about NLA
    (b"SSH-2.0-OpenSSH_9.6\r\n", None),
    (confirm(2, 1)[:9], None),
    (confirm(3, 5)[:15], None),   # cut off before the answer: not the same as no answer
])
def test_what_the_server_answers(request, reply, required):
    heard = []
    assert net.rdp_nla("127.0.0.1", rdp_server(request, reply, heard), timeout=1.0) is required
    assert heard == [net._RDP_ASK]


def test_inspection_asks_the_rdp_port(request, monkeypatch):
    port = rdp_server(request, confirm(3, 5))
    monkeypatch.setattr(net, "RDP_PORTS", {port})
    monkeypatch.setattr(net, "unrecognised", lambda result: False)   # no TLS or HTTP guessing
    result = PortResult(port, "open", "ms-wbt-server")
    net.inspect_ports(LAN, [result], timeout=1.0)
    assert result.rdp == {"nla": True}


# --- The audit ------------------------------------------------------------------

def findings(target: Target, rdp: dict | None) -> dict:
    result = PortResult(3389, "open", "ms-wbt-server", rdp=rdp)
    return {finding.id: finding for finding in audit.analyze(target, [result])}


def test_no_nla_is_flagged_beside_the_port_rule():
    lan, wan = findings(LAN, {"nla": False}), findings(WAN, {"nla": False})
    assert {i: f.severity for i, f in lan.items()} == {"rdp-no-nla": "medium", "exposed-rdp": "low"}
    assert {i: f.severity for i, f in wan.items()} == {"rdp-no-nla": "high", "exposed-rdp": "high"}
    assert lan["rdp-no-nla"].detail.startswith("Offered TLS without NLA, it went ahead.")


def test_nla_required_is_noted_in_the_port_rule():
    found = findings(LAN, {"nla": True})
    assert list(found) == ["exposed-rdp"]
    assert found["exposed-rdp"].detail.endswith("This one requires NLA, so only a valid "
                                                "login gets a session.")
    assert findings(LAN, None)["exposed-rdp"].detail == audit.RULES["exposed-rdp"].why
