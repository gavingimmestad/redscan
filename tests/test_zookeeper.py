"""ZooKeeper: whether a session with no login may list the children of /, and its version."""

from __future__ import annotations

import contextlib
import socketserver
import struct
import threading
import time

import pytest
from test_git_exposed import LAN, WAN

from redscan import audit, net
from redscan.net import PortResult

SRVR = (b"Zookeeper version: 3.8.4-9316c2a7a97e1666d8f4593f34dd6fc36ecc436c, built on "
        b"2024-02-12 22:16 UTC\nLatency min/avg/max: 0/0.0/0\nReceived: 2\nSent: 1\n"
        b"Connections: 1\nOutstanding: 0\nZxid: 0x0\nMode: standalone\nNode count: 5\n")


def frame(payload: bytes) -> bytes:
    return struct.pack(">i", len(payload)) + payload


CONNECTED = frame(struct.pack(">iiqi16s?", 0, 10000, 0x1000083D6A40000, 16, b"k" * 16, False))
CLOSED = frame(struct.pack(">iqi", 2, 0x26, 0))


def children(*names: str, err: int = 0, xid: int = 1) -> bytes:
    listed = b"" if err else struct.pack(">i", len(names)) + b"".join(
        struct.pack(">i", len(name)) + name.encode() for name in names)
    return frame(struct.pack(">iqi", xid, 0x25, err) + listed)


OPEN = CONNECTED + children("zookeeper", "brokers", "admin") + CLOSED


def ensemble(request, session: bytes, srvr: bytes = SRVR, heard: list | None = None,
             piece: int = 0) -> int:
    """Answers ``srvr`` to srvr, and ``session``, ``piece`` bytes at a time, to the rest."""
    class Handler(socketserver.BaseRequestHandler):
        def handle(self):
            with contextlib.suppress(OSError):
                asked = b""
                while len(asked) < len(net._ZK_ASK) and not asked.startswith(b"srvr"):
                    chunk = self.request.recv(4096)
                    if not chunk:
                        break
                    asked += chunk
                if heard is not None:
                    heard.append(asked)
                reply = srvr if asked.startswith(b"srvr") else session
                for at in range(0, len(reply), piece or len(reply) or 1):
                    self.request.sendall(reply[at:at + (piece or len(reply))])
                    time.sleep(0.005 if piece else 0)

    server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), Handler)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True).start()
    request.addfinalizer(server.server_close)
    request.addfinalizer(server.shutdown)
    return server.server_address[1]


def test_a_session_with_no_login_lists_the_root(request):
    heard: list = []
    assert net.zookeeper_login("127.0.0.1", ensemble(request, OPEN, heard=heard), 1.0) == {
        "open": True, "asked": "getChildren /", "reply": "its root's children",
        "version": "ZooKeeper 3.8.4"}
    connect = bytes.fromhex("0000002d" "00000000" "0000000000000000" "00002710"
                            "0000000000000000" "00000010") + bytes(16) + b"\x00"
    get_children = bytes.fromhex("0000000e" "00000001" "00000008" "00000001") + b"/\x00"
    close_session = bytes.fromhex("00000008" "00000002" "fffffff5")
    assert heard == [connect + get_children + close_session, b"srvr"]


def test_replies_in_pieces_are_put_together(request):
    port = ensemble(request, OPEN, piece=7)
    assert net.zookeeper_login("127.0.0.1", port, 1.0)["open"] is True


@pytest.mark.parametrize("err, name", [
    (-102, "NoAuth"),                            # an ACL on / leaves out world:anyone
    (-115, "AuthFailed"),
    (-124, "SessionClosedRequireSaslAuth"),      # enforce.auth.enabled
])
def test_a_refusal_says_it_wants_a_login(request, err, name):
    port = ensemble(request, CONNECTED + children(err=err))
    assert net.zookeeper_login("127.0.0.1", port, 1.0) == {
        "open": False, "asked": "getChildren /", "reply": name, "version": "ZooKeeper 3.8.4"}


def test_srvr_left_off_the_whitelist_only_costs_the_version(request):
    port = ensemble(request, OPEN, srvr=b"srvr is not executed because it is not in the "
                                        b"whitelist.\n")
    assert "version" not in net.zookeeper_login("127.0.0.1", port, 1.0)


@pytest.mark.parametrize("session", [
    CONNECTED,                                   # no answer to getChildren
    CONNECTED + children("zookeeper", xid=5),    # an answer to something else
    CONNECTED + children(err=-101),              # NoNode, which settles nothing
    b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n",
    b"",
])
def test_anything_else_settles_nothing(request, session):
    assert net.zookeeper_login("127.0.0.1", ensemble(request, session), 0.3) is None


def test_inspection_asks_the_zookeeper_port(request, monkeypatch):
    assert 2181 in net.DATASTORE_PORTS and 2181 in net.TOP_PORTS
    port = ensemble(request, OPEN)
    monkeypatch.setattr(net, "_ZOOKEEPER_PORTS", {port})
    monkeypatch.setattr(net, "DATASTORE_PORTS", {port})
    monkeypatch.setattr(net, "unrecognised", lambda result: False)   # no TLS or HTTP guessing
    result = PortResult(port, "open", "zookeeper")
    net.inspect_ports(LAN, [result])
    assert result.datastore["open"] is True and result.version == "ZooKeeper 3.8.4"


def test_the_audit_reads_the_answer():
    def zookeeper(**facts) -> PortResult:
        return PortResult(2181, "open", "zookeeper", datastore={"asked": "getChildren /",
                                                                **facts})

    finding, = audit.analyze(WAN, [zookeeper(open=True, reply="its root's children")])
    assert (finding.id, finding.severity) == ("datastore-no-login", "critical")
    assert finding.detail.startswith(
        "It answered getChildren / with its root's children without a login.")
    finding, = audit.analyze(LAN, [zookeeper(open=False, reply="NoAuth")])
    assert finding.id == "exposed-database"
    assert finding.detail.startswith("It answered getChildren / with NoAuth, so it wants a login.")


@pytest.mark.parametrize("version, ended", [
    ("ZooKeeper 3.6.3", "the 3.6 branch ended 2022-12-30"),
    ("ZooKeeper 3.4.14", "the 3.4 branch ended 2020-06-01"),
    ("ZooKeeper 3.9.2", None),
])
def test_zookeeper_past_its_end_of_life_is_flagged(version, ended):
    result = PortResult(2181, "open", "zookeeper", version=version)
    found = [f.detail for f in audit.analyze(LAN, [result]) if f.id == "eol-software"]
    assert found == ([f"It announces {version} ({ended}). Distributions often backport "
                      "fixes without changing the number, so check the package."]
                     if ended else [])
