"""Confirming whether Redis, Memcached and MongoDB want a login."""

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


def line_server(request, monkeypatch, asked: str, reply: bytes) -> int:
    """Redis or Memcached: answers ``reply`` to exactly ``asked``."""
    def handle(conn: socket.socket) -> None:
        if conn.recv(64) == asked.encode() + b"\r\n":
            conn.sendall(reply)
    port = serve(request, handle)
    monkeypatch.setitem(net._ASKED, port, asked)
    return port


def bson(*elements: bytes) -> bytes:
    body = b"".join(elements)
    return struct.pack("<i", len(body) + 5) + body + b"\x00"


def double(name: bytes, value: float) -> bytes:
    return b"\x01" + name + b"\x00" + struct.pack("<d", value)


def string(name: bytes, value: bytes) -> bytes:
    return b"\x02" + name + b"\x00" + struct.pack("<i", len(value) + 1) + value + b"\x00"


def mongo_server(request, monkeypatch, document: bytes) -> int:
    """MongoDB: answers a listDatabases OP_MSG with ``document``, in two pieces."""
    def handle(conn: socket.socket) -> None:
        head = conn.recv(16)
        length, _, _, opcode = struct.unpack("<iiii", head)
        body = conn.recv(length - 16)
        if opcode != 2013 or b"listDatabases" not in body:
            return
        msg = struct.pack("<I", 0) + b"\x00" + document
        reply = struct.pack("<iiii", 16 + len(msg), 9, 1, 2013) + msg
        conn.sendall(reply[:10])
        time.sleep(0.05)
        conn.sendall(reply[10:])
    port = serve(request, handle)
    monkeypatch.setattr(net, "_MONGO_PORTS", {port})
    return port


@pytest.mark.parametrize("reply, open_", [
    (b"+PONG\r\n", True),
    (b"-NOAUTH Authentication required.\r\n", False),
    (b"-DENIED Redis is running in protected mode because protected mode is enabled\r\n",
     False),
    (b"-ERR operation not permitted\r\n", False),
    (b"HTTP/1.1 400 Bad Request\r\n", None),
])
def test_redis_is_asked_for_a_ping(request, monkeypatch, reply, open_):
    port = line_server(request, monkeypatch, "PING", reply)
    facts = net.datastore_login("127.0.0.1", port, timeout=1.0)
    assert (facts or {}).get("open") is open_
    if facts:
        assert facts["asked"] == "PING" and facts["reply"] == reply.decode().strip()


def test_memcached_that_tells_its_version_needs_no_login_and_gets_a_version(request,
                                                                             monkeypatch):
    port = line_server(request, monkeypatch, "version", b"VERSION 1.6.21\r\n")
    result = PortResult(port, "open", "memcached")
    net.inspect_datastore("127.0.0.1", result, timeout=1.0)
    assert result.datastore["open"] is True and result.version == "memcached 1.6.21"


def test_memcached_with_a_login_says_unauthenticated(request, monkeypatch):
    port = line_server(request, monkeypatch, "version", b"CLIENT_ERROR unauthenticated\r\n")
    assert net.datastore_login("127.0.0.1", port, timeout=1.0)["open"] is False


def test_mongodb_that_lists_its_databases_needs_no_login(request, monkeypatch):
    names = b"\x04databases\x00" + bson(b"\x030\x00" + bson(string(b"name", b"admin")))
    port = mongo_server(request, monkeypatch, bson(names, double(b"ok", 1.0)))
    facts = net.datastore_login("127.0.0.1", port, timeout=1.0)
    assert facts == {"open": True, "asked": "listDatabases", "reply": "ok"}   # no names kept


def test_mongodb_that_refuses_wants_a_login(request, monkeypatch):
    port = mongo_server(request, monkeypatch, bson(
        double(b"ok", 0.0), string(b"errmsg", b"command listDatabases requires authentication"),
        b"\x10code\x00" + struct.pack("<i", 13), string(b"codeName", b"Unauthorized")))
    assert net.datastore_login("127.0.0.1", port, timeout=1.0)["open"] is False


def test_mongodb_that_fails_for_another_reason_settles_nothing(request, monkeypatch):
    port = mongo_server(request, monkeypatch, bson(double(b"ok", 0.0),
                                                   string(b"errmsg", b"something else")))
    assert net.datastore_login("127.0.0.1", port, timeout=1.0) is None


def test_a_silent_port_settles_nothing_within_the_timeout(request, monkeypatch):
    port = line_server(request, monkeypatch, "PING", b"")
    started = time.monotonic()
    assert net.datastore_login("127.0.0.1", port, timeout=0.5) is None
    assert time.monotonic() - started < 1.5


def test_what_the_far_end_says_is_cleaned_before_it_is_kept(request, monkeypatch):
    port = line_server(request, monkeypatch, "PING",
                       b"-NOAUTH \x1b]0;owned\x07Authentication required.\r\n")
    facts = net.datastore_login("127.0.0.1", port, timeout=1.0)
    assert facts["open"] is False and "\x1b" not in facts["reply"] and "\x07" not in facts["reply"]


def test_inspection_asks_the_data_store_ports(request, monkeypatch):
    port = line_server(request, monkeypatch, "PING", b"+PONG\r\n")
    monkeypatch.setattr(net, "DATASTORE_PORTS", {port})
    monkeypatch.setattr(net, "unrecognised", lambda result: False)   # no TLS or HTTP guessing
    result = PortResult(port, "open", "redis")
    net.inspect_ports(LAN, [result])
    assert result.datastore["open"] is True


# --- The audit ------------------------------------------------------------------

def ids(target: Target, datastore: dict | None) -> dict[str, str]:
    result = PortResult(6379, "open", "redis", datastore=datastore)
    return {finding.id: finding.severity for finding in audit.analyze(target, [result])}


def test_a_data_store_with_no_login_is_confirmed_not_guessed():
    facts = {"open": True, "asked": "PING", "reply": "+PONG"}
    assert ids(LAN, facts) == {"datastore-no-login": "high"}
    assert ids(WAN, facts) == {"datastore-no-login": "critical"}
    finding = audit.analyze(LAN, [PortResult(6379, "open", "redis", datastore=facts)])[0]
    assert "PING with +PONG without a login" in finding.detail


def test_a_data_store_that_wants_a_login_is_only_an_exposed_database():
    facts = {"open": False, "asked": "PING", "reply": "-NOAUTH Authentication required."}
    assert ids(LAN, facts) == {"exposed-database": "low"}
    assert ids(WAN, facts) == {"exposed-database": "high"}


def test_without_an_answer_the_port_rule_stands():
    assert ids(LAN, None) == {"unauthenticated-datastore": "medium"}


def test_the_rule_is_listed():
    assert audit.RULES["datastore-no-login"].cwe == "CWE-306"
