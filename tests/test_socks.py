"""Greeting a SOCKS5 proxy on 1080 with an offer of no login, and asking for nothing more."""

from __future__ import annotations

import contextlib
import socketserver
import threading

import pytest

from redscan import audit, net
from redscan.net import PortResult, Target

LAN = Target(raw="127.0.0.1", ip="127.0.0.1")
WAN = Target(raw="8.8.8.8", ip="8.8.8.8")


def proxy(request, reply: bytes, heard: list | None = None,
          finished: threading.Event | None = None) -> int:
    """A proxy on loopback that answers the first thing it hears with ``reply``."""
    class Handler(socketserver.BaseRequestHandler):
        def handle(self):
            with contextlib.suppress(OSError):
                said = self.request.recv(64)
                if heard is not None:
                    heard.append(said)
                self.request.sendall(reply)
                if heard is not None:
                    self.request.settimeout(0.5)
                    heard.append(self.request.recv(64))     # b"" once the client hangs up
            if finished:
                finished.set()

    server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), Handler)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True).start()
    request.addfinalizer(server.server_close)
    request.addfinalizer(server.shutdown)
    return server.server_address[1]


@pytest.mark.parametrize("reply, accepted", [
    (b"\x05\x00", True),                  # no authentication, as offered
    (b"\x05\xff", False),                 # none of the methods offered
    (b"\x05\x02", False),                 # user name and password, though not offered
    (b"\x04\x5a", None),                  # not SOCKS5
    (b"HTTP/1.1 400 Bad Request\r\n\r\n", None),
    (b"\x05", None),
])
def test_what_the_proxy_answers(request, reply, accepted):
    assert net.socks_open("127.0.0.1", proxy(request, reply), timeout=1.0) is accepted


def test_only_the_greeting_is_sent_and_nothing_is_relayed(request):
    heard, finished = [], threading.Event()
    net.socks_open("127.0.0.1", proxy(request, b"\x05\x00", heard, finished), timeout=1.0)
    assert finished.wait(2.0)
    assert heard == [b"\x05\x01\x00", b""]          # one method, no authentication; then gone


def test_inspection_asks_the_socks_port(request, monkeypatch):
    port = proxy(request, b"\x05\x00")
    monkeypatch.setattr(net, "SOCKS_PORTS", {port})
    monkeypatch.setattr(net, "unrecognised", lambda result: False)   # no TLS or HTTP guessing
    result = PortResult(port, "open", "socks")
    net.inspect_ports(LAN, [result], timeout=1.0)
    assert result.socks == {"open": True}


# --- The audit ------------------------------------------------------------------

def ids(target: Target, socks: dict | None) -> dict[str, str]:
    result = PortResult(1080, "open", "socks", socks=socks)
    return {finding.id: finding.severity for finding in audit.analyze(target, [result])}


def test_an_open_proxy_is_flagged_in_place_of_the_port_rule():
    assert ids(LAN, {"open": True}) == {"socks-no-auth": "medium"}
    assert ids(WAN, {"open": True}) == {"socks-no-auth": "critical"}
    finding = audit.analyze(LAN, [PortResult(1080, "open", "socks", socks={"open": True})])[0]
    assert finding.detail.startswith("It took a SOCKS5 greeting that offered no login.")


@pytest.mark.parametrize("socks", [None, {"open": False}])
def test_one_that_wants_a_login_or_said_nothing_keeps_the_port_rule(socks):
    assert ids(LAN, socks) == {"exposed-proxy": "low"}
