"""Asking adbd whether it wants a key, without opening a shell or sending one."""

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
CNXN, AUTH, STLS = 0x4E584E43, 0x48545541, 0x534C5453


def message(command: int, arg0: int, arg1: int, payload: bytes = b"",
            magic: int | None = None) -> bytes:
    return struct.pack("<6I", command, arg0, arg1, len(payload), sum(payload),
                       command ^ 0xFFFFFFFF if magic is None else magic) + payload


def adbd(request, reply: bytes, heard: list | None = None) -> int:
    """Reads one message, keeps it in ``heard``, and answers ``reply``."""
    def handle(conn: socket.socket) -> None:
        head = conn.recv(24)
        payload = conn.recv(struct.unpack_from("<I", head, 12)[0])
        if heard is not None:
            heard.append((struct.unpack("<6I", head), payload))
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


@pytest.mark.parametrize("reply, auth", [
    (message(CNXN, 0x01000000, 4096, b"device::ro.product.name=tv;ro.product.model=Box;"), False),
    (message(AUTH, 1, 0, bytes(20)), True),                  # a token to sign: wants a key
    (message(STLS, 0x01000000, 0), True),                    # wireless debugging: TLS first
    (message(CNXN, 0x01000000, 4096, magic=0), None),        # not what adbd would send
    (b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n", None),
    (b"", None),
])
def test_what_adbd_answers_a_connect_with(request, reply, auth):
    assert net.adb_auth("127.0.0.1", adbd(request, reply), timeout=1.0) is auth


def test_the_connect_is_what_the_adb_client_sends(request):
    heard: list = []
    port = adbd(request, message(AUTH, 1, 0, bytes(20)), heard)
    net.adb_auth("127.0.0.1", port, timeout=1.0)
    (command, version, maxdata, length, check, magic), payload = heard[0]
    assert (command, magic) == (CNXN, CNXN ^ 0xFFFFFFFF)
    assert (version, maxdata, payload) == (0x01000000, 4096, b"host::\x00")
    assert (length, check) == (len(payload), sum(payload))
    assert len(heard) == 1               # hung up after the answer: no key, no shell


def test_inspection_asks_the_adb_port(request, monkeypatch):
    port = adbd(request, message(CNXN, 0x01000000, 4096, b"device::"))
    monkeypatch.setattr(net, "ADB_PORTS", {port})
    monkeypatch.setattr(net, "unrecognised", lambda result: False)   # no TLS or HTTP guessing
    result = PortResult(port, "open", "adb")
    net.inspect_ports(LAN, [result])
    assert result.adb == {"auth": False}


# --- The audit ------------------------------------------------------------------

def ids(target: Target, adb: dict | None) -> dict[str, str]:
    result = PortResult(5555, "open", "adb", adb=adb)
    return {finding.id: finding.severity for finding in audit.analyze(target, [result])}


def test_adb_with_no_key_is_flagged_in_place_of_the_port_rule():
    assert ids(LAN, {"auth": False}) == {"adb-no-auth": "high"}
    assert ids(WAN, {"auth": False}) == {"adb-no-auth": "critical"}


@pytest.mark.parametrize("adb", [{"auth": True}, None])
def test_adb_that_wants_a_key_or_said_nothing_keeps_the_port_rule(adb):
    assert ids(LAN, adb) == {"exposed-adb": "medium"}
