"""Confirming whether Redis, Memcached, MongoDB, Elasticsearch and MQTT want a login."""

from __future__ import annotations

import contextlib
import io
import json
import socket
import socketserver
import ssl
import struct
import threading
import time
from pathlib import Path

import pytest
from rich.console import Console

from redscan import audit, exports, net, ui
from redscan.net import PortResult, Target
from redscan.theme import THEME

CERT = Path(__file__).with_name("selfsigned.pem")
LAN = Target(raw="127.0.0.1", ip="127.0.0.1")
WAN = Target(raw="8.8.8.8", ip="8.8.8.8")


def serve(request, handle, tls: bool = False) -> int:
    """A threaded loopback server on a free port, for the length of one test."""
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


def mqtt_server(request, monkeypatch, code: int, seen: list | None = None) -> int:
    """An MQTT broker: answers a CONNECT with a CONNACK carrying ``code``."""
    def handle(conn: socket.socket) -> None:
        packet = conn.recv(256)
        if seen is not None:
            seen.append(packet)
        if packet[:1] == b"\x10":
            conn.sendall(bytes([0x20, 0x02, 0x00, code]))
    port = serve(request, handle)
    monkeypatch.setattr(net, "_MQTT_PORTS", {port})
    return port


@pytest.mark.parametrize("code, open_", [(0, True), (5, False), (4, False), (2, None)])
def test_an_mqtt_broker_is_offered_a_connect_with_no_login(request, monkeypatch, code, open_):
    port = mqtt_server(request, monkeypatch, code)
    facts = net.datastore_login("127.0.0.1", port, timeout=1.0)
    assert (facts or {}).get("open") is open_
    if facts:
        assert facts["asked"] == "CONNECT" and facts["reply"].startswith(f"CONNACK {code} (")


def test_the_mqtt_connect_carries_no_credentials_and_a_fresh_id(request, monkeypatch):
    seen: list[bytes] = []
    port = mqtt_server(request, monkeypatch, 0, seen)
    net.datastore_login("127.0.0.1", port, timeout=1.0)
    net.datastore_login("127.0.0.1", port, timeout=1.0)
    first, second = seen
    assert first[0] == 0x10 and first[1] == len(first) - 2
    # MQTT 3.1.1, and flags 0x02: a clean session with no user name, password or will.
    assert first[2:10] == b"\x00\x04MQTT\x04\x02"
    size = struct.unpack(">H", first[12:14])[0]
    assert first[14:14 + size].isalnum() and 1 <= size <= 23 and len(first) == 14 + size
    assert first[14:] != second[14:]        # a real client's id is never claimed


ROOT = (b'{\n  "name" : "node-1",\n  "cluster_name" : "prod",\n  "version" : {\n'
        b'    "number" : "8.15.0",\n    "build_flavor" : "default"\n  },\n'
        b'  "tagline" : "You Know, for Search"\n}\n')


def elastic_server(request, monkeypatch, status: bytes, body: bytes = b"",
                   tls: bool = False) -> int:
    """Elasticsearch: answers GET / with ``status`` and ``body``."""
    def handle(conn: socket.socket) -> None:
        if conn.recv(4096).startswith(b"GET / "):
            conn.sendall(b"HTTP/1.1 " + status + b"\r\ncontent-type: application/json\r\n"
                         b"content-length: " + str(len(body)).encode() + b"\r\n\r\n" + body)
    port = serve(request, handle, tls)
    monkeypatch.setattr(net, "_ELASTIC_PORTS", {port})
    return port


@pytest.mark.parametrize("tls", [False, True])
def test_elasticsearch_that_shows_its_cluster_needs_no_login(request, monkeypatch, tls):
    port = elastic_server(request, monkeypatch, b"200 OK", ROOT, tls)
    result = PortResult(port, "open", "elasticsearch")
    net.inspect_datastore("127.0.0.1", result, timeout=1.0)
    assert result.datastore == {"open": True, "asked": "GET /", "reply": "its cluster details",
                                "version": "Elasticsearch 8.15.0"}      # no cluster name kept
    assert result.version == "Elasticsearch 8.15.0"


def test_opensearch_is_named_for_what_it_is(request, monkeypatch):
    body = ROOT.replace(b'"build_flavor" : "default"', b'"distribution" : "opensearch"') \
               .replace(b"8.15.0", b"2.11.0")
    port = elastic_server(request, monkeypatch, b"200 OK", body)
    assert net.datastore_login("127.0.0.1", port, timeout=1.0)["version"] == "OpenSearch 2.11.0"


def test_elasticsearch_that_asks_for_a_login_wants_one(request, monkeypatch):
    port = elastic_server(request, monkeypatch, b"401 Unauthorized",
                          b'{"error":{"type":"security_exception"},"status":401}', tls=True)
    assert net.datastore_login("127.0.0.1", port, timeout=1.0) == {
        "open": False, "asked": "GET /", "reply": "HTTP 401"}


def test_some_other_web_app_on_9200_settles_nothing(request, monkeypatch):
    port = elastic_server(request, monkeypatch, b"200 OK", b'{"status": "ok"}')
    assert net.datastore_login("127.0.0.1", port, timeout=1.0) is None


def test_elasticsearch_and_mqtt_are_data_store_ports():
    assert {1883, 9200} <= net.DATASTORE_PORTS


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


def test_an_mqtt_broker_that_wants_a_login_is_only_exposed():
    facts = {"open": False, "asked": "CONNECT", "reply": "CONNACK 5 (not authorized)"}
    result = PortResult(1883, "open", "mqtt", datastore=facts)
    assert {f.id: f.severity for f in audit.analyze(LAN, [result])} == {"exposed-mqtt": "low"}
    assert {f.id: f.severity for f in audit.analyze(WAN, [result])} == {"exposed-mqtt": "high"}


def test_an_mqtt_broker_that_takes_anyone_has_no_login():
    facts = {"open": True, "asked": "CONNECT", "reply": "CONNACK 0 (accepted)"}
    finding, = audit.analyze(WAN, [PortResult(1883, "open", "mqtt", datastore=facts)])
    assert (finding.id, finding.severity) == ("datastore-no-login", "critical")
    assert "CONNECT with CONNACK 0 (accepted) without a login" in finding.detail


STORE_FIXES = [
    (6379, "requirepass", "MongoDB"), (27017, "authorization", "Redis"), (27018, "MongoDB", "Redis"),
    (11211, "SASL", "Redis"), (1883, "allow_anonymous", "Redis"), (9200, "xpack.security", "Redis"),
    (5432, "pg_hba.conf", "Redis"), (8086, "auth-enabled", "Redis"), (5601, "Kibana", "Redis"),
    (9090, "basic_auth_users", "Redis"), (2181, "enforce.auth", "Redis"), (5984, "local.ini", "Redis"),
    (2379, "etcdctl", "Redis"),
]


def test_no_store_is_left_without_a_fix_of_its_own():
    assert {port for port, *_ in STORE_FIXES} == net.DATASTORE_PORTS


@pytest.mark.parametrize("port, says, not_this", STORE_FIXES)
def test_the_fix_is_for_the_store_that_answered_and_no_other(port, says, not_this):
    result = PortResult(port, "open", "x", datastore={"open": True, "asked": "a", "reply": "b"})
    finding = next(f for f in audit.analyze(LAN, [result]) if f.id == "datastore-no-login")
    assert says in finding.fix and not_this not in finding.fix
    assert finding.fix.endswith(", then bind it to a private interface.")


def test_what_is_said_of_the_rule_itself_covers_every_store(tmp_path):
    stores = [PortResult(port, "open", "x", datastore={"open": True, "asked": "a", "reply": "b"})
              for port in (6379, 27017)]
    scans = [exports.HostScan(target, ui.ScanView(target, 0), audit.analyze(target, [store]))
             for target, store in zip((LAN, Target("10.0.0.9", "10.0.0.9")), stores)]
    whole = audit.RULES["datastore-no-login"].fix
    rule, = exports.sarif_logs(scans)["runs"][0]["tool"]["driver"]["rules"]
    assert rule["help"]["text"] == whole
    assert whole in exports.markdown_page(scans, audited=True).partition("## Shared problems")[2]
    path = tmp_path / "run.json"
    exports.export_scans(Console(file=io.StringIO(), theme=THEME), scans, str(path), audited=True)
    assert json.loads(path.read_text(encoding="utf-8"))["shared_findings"][0]["fix"] == whole


def test_without_an_answer_the_port_rule_stands():
    assert ids(LAN, None) == {"unauthenticated-datastore": "medium"}


def test_the_rule_is_listed():
    assert audit.RULES["datastore-no-login"].cwe == "CWE-306"
