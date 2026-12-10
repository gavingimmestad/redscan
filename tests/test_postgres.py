"""PostgreSQL: whether it asks postgres for a password, and its version when it doesn't."""

from __future__ import annotations

import contextlib
import socketserver
import struct
import threading
import time
from datetime import date

import pytest

from redscan import audit, net
from redscan.net import PortResult, Target

LAN = Target(raw="10.0.0.5", ip="10.0.0.5")
WAN = Target(raw="8.8.8.8", ip="8.8.8.8")


def message(kind: bytes, body: bytes) -> bytes:
    return kind + struct.pack(">I", 4 + len(body)) + body


def auth(code: int, extra: bytes = b"") -> bytes:
    return message(b"R", struct.pack(">I", code) + extra)


def parameter(name: str, value: str) -> bytes:
    return message(b"S", name.encode() + b"\x00" + value.encode() + b"\x00")


def error(code: str, text: str) -> bytes:
    return message(b"E", b"SFATAL\x00C" + code.encode() + b"\x00M" + text.encode() + b"\x00\x00")


READY = message(b"K", struct.pack(">II", 4242, 7)) + message(b"Z", b"I")
TRUST = (auth(0) + parameter("application_name", "RedScan")
         + parameter("server_version", "16.2 (Debian 16.2-1.pgdg120+2)") + READY)
SCRAM = auth(10, b"SCRAM-SHA-256\x00\x00")
MD5 = auth(5, b"\x01\x02\x03\x04")
NO_ENTRY = error("28000", 'no pg_hba.conf entry for host "127.0.0.1", user "postgres", '
                          'database "postgres", no encryption')
NO_ROLE = auth(0) + error("28000", 'role "postgres" does not exist')


def postgres(request, reply: bytes, heard: list | None = None, pieces: int = 1) -> int:
    """A PostgreSQL server on loopback that answers a startup message with ``reply``."""
    class Handler(socketserver.BaseRequestHandler):
        def handle(self):
            with contextlib.suppress(OSError):
                data = b""
                while len(data) < 4 or len(data) < struct.unpack(">I", data[:4])[0]:
                    chunk = self.request.recv(4096)
                    if not chunk:
                        return
                    data += chunk
                if heard is not None:
                    heard.append(data)
                size = -(-len(reply) // pieces)
                for at in range(0, len(reply), size):
                    self.request.sendall(reply[at:at + size])
                    time.sleep(0.02)
                self.request.recv(4096)              # stay until the client hangs up

    server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), Handler)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True).start()
    request.addfinalizer(server.server_close)
    request.addfinalizer(server.shutdown)
    return server.server_address[1]


@pytest.mark.parametrize("pieces", [1, 4])
def test_trust_lets_postgres_in_and_gives_the_version(request, pieces):
    port = postgres(request, TRUST, pieces=pieces)
    assert net.postgres_login("127.0.0.1", port, timeout=1.0) == {
        "open": True, "asked": "a startup message for postgres", "reply": "AuthenticationOk",
        "version": "PostgreSQL 16.2"}


@pytest.mark.parametrize("reply, said", [(SCRAM, "AuthenticationSASL"),
                                         (MD5, "AuthenticationMD5Password")])
def test_a_password_request_means_it_wants_a_login(request, reply, said):
    port = postgres(request, reply)
    assert net.postgres_login("127.0.0.1", port, timeout=1.0) == {
        "open": False, "asked": "a startup message for postgres", "reply": said}


def test_trust_is_open_even_when_the_role_is_missing(request):
    port = postgres(request, NO_ROLE)
    facts = net.postgres_login("127.0.0.1", port, timeout=1.0)
    assert facts["open"] is True and "version" not in facts


@pytest.mark.parametrize("reply", [NO_ENTRY, auth(99), b"HTTP/1.1 400 Bad Request\r\n\r\n"])
def test_a_refusal_or_another_service_settles_nothing(request, reply):
    assert net.postgres_login("127.0.0.1", postgres(request, reply), timeout=1.0) is None


def test_the_startup_message_carries_no_password(request):
    heard = []
    net.postgres_login("127.0.0.1", postgres(request, SCRAM, heard), timeout=1.0)
    (startup,) = heard
    assert struct.unpack(">II", startup[:8]) == (len(startup), 0x30000)   # protocol 3.0
    assert startup[8:].split(b"\x00")[:4] == [b"user", b"postgres", b"database", b"postgres"]
    assert b"password" not in startup


def test_it_stops_reading_once_the_answer_is_in():
    assert not net._pg_settled(auth(0) + parameter("server_version", "16.2"))
    assert net._pg_settled(TRUST) and net._pg_settled(SCRAM) and net._pg_settled(NO_ENTRY)
    assert not net._pg_settled(SCRAM[:6])                 # half a message


def test_inspection_asks_the_postgres_port(request, monkeypatch):
    port = postgres(request, TRUST)
    monkeypatch.setattr(net, "_POSTGRES_PORTS", {port})
    result = PortResult(port, "open", "postgresql")
    net.inspect_datastore("127.0.0.1", result, timeout=1.0)
    assert result.datastore["open"] is True and result.version == "PostgreSQL 16.2"
    assert 5432 in net.DATASTORE_PORTS


# --- The audit ------------------------------------------------------------------

def findings(target: Target, **facts) -> dict[str, tuple[str, str]]:
    result = PortResult(5432, "open", "postgresql", **facts)
    return {f.id: (f.severity, f.detail) for f in audit.analyze(target, [result])}


def test_trust_takes_the_place_of_the_port_rule():
    facts = {"open": True, "asked": "a startup message for postgres", "reply": "AuthenticationOk"}
    assert findings(LAN, datastore=facts)["datastore-no-login"][0] == "high"
    severity, detail = findings(WAN, datastore=facts)["datastore-no-login"]
    assert severity == "critical" and detail.startswith(
        "It answered a startup message for postgres with AuthenticationOk without a login.")
    assert "exposed-database" not in findings(WAN, datastore=facts)


def test_a_password_request_confirms_the_port_rule():
    facts = {"open": False, "asked": "a startup message for postgres",
             "reply": "AuthenticationSASL"}
    assert findings(LAN, datastore=facts) == {"exposed-database": (
        "low", "It answered a startup message for postgres with AuthenticationSASL, so it "
               "wants a login. " + audit.RULES["exposed-database"].why)}


@pytest.mark.parametrize("version, ended", [
    ("PostgreSQL 9.6.24", "PostgreSQL 9.6.24 (the 9.6 branch ended 2021-11-11)"),
    ("PostgreSQL 14.15", "PostgreSQL 14.15 (the 14 branch ended 2026-11-12)"),
    ("PostgreSQL 16.2", None),
])
def test_an_ended_branch_is_flagged(monkeypatch, version, ended):
    monkeypatch.setattr(audit, "_today", lambda: date(2026, 12, 9))
    found = findings(LAN, version=version).get("eol-software")
    assert (found[1] if found else None) == (
        f"It announces {ended}. Distributions often backport fixes without changing the "
        "number, so check the package." if ended else None)
