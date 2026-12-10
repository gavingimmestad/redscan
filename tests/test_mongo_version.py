"""MongoDB's version, from buildInfo, which it answers before any login."""

from __future__ import annotations

import contextlib
import socketserver
import struct
import threading
from datetime import date

import pytest

from redscan import audit, net
from redscan.net import PortResult, Target

LAN = Target(raw="10.0.0.5", ip="10.0.0.5")


def bson(*elements: bytes) -> bytes:
    body = b"".join(elements)
    return struct.pack("<i", len(body) + 5) + body + b"\x00"


def string(name: bytes, value: bytes) -> bytes:
    return b"\x02" + name + b"\x00" + struct.pack("<i", len(value) + 1) + value + b"\x00"


def double(name: bytes, value: float) -> bytes:
    return b"\x01" + name + b"\x00" + struct.pack("<d", value)


def op_msg(document: bytes) -> bytes:
    msg = struct.pack("<I", 0) + b"\x00" + document
    return struct.pack("<iiii", 16 + len(msg), 7, 1, 2013) + msg


BUILD_INFO = op_msg(bson(string(b"version", b"4.4.29"),
                         string(b"gitVersion", b"f4dda329a99811c707eb06d05ad023599f9be263"),
                         double(b"ok", 1.0)))
UNAUTHORIZED = op_msg(bson(double(b"ok", 0.0), string(b"errmsg", b"command listDatabases "
                                                      b"requires authentication"),
                           string(b"codeName", b"Unauthorized")))


def mongod(request, build_info: bytes = BUILD_INFO) -> int:
    """A mongod that wants a login for everything but buildInfo."""
    class Handler(socketserver.BaseRequestHandler):
        def handle(self):
            with contextlib.suppress(OSError):
                asked = self.request.recv(4096)
                self.request.sendall(build_info if b"buildInfo" in asked else UNAUTHORIZED)

    server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), Handler)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True).start()
    request.addfinalizer(server.server_close)
    request.addfinalizer(server.shutdown)
    return server.server_address[1]


def test_the_version_comes_from_build_info(request):
    assert net.mongo_version("127.0.0.1", mongod(request), timeout=1.0) == "MongoDB 4.4.29"


def test_a_server_that_wants_a_login_still_gives_its_version(request, monkeypatch):
    port = mongod(request)
    monkeypatch.setattr(net, "_MONGO_PORTS", {port})
    result = PortResult(port, "open", "mongodb")
    net.inspect_datastore("127.0.0.1", result, timeout=1.0)
    assert result.datastore["open"] is False and result.version == "MongoDB 4.4.29"


def test_a_reply_without_a_version_gives_none(request):
    port = mongod(request, op_msg(bson(double(b"ok", 1.0))))
    assert net.mongo_version("127.0.0.1", port, timeout=1.0) is None


@pytest.fixture
def today(monkeypatch):
    monkeypatch.setattr(audit, "_today", lambda: date(2026, 12, 9))


@pytest.mark.usefixtures("today")
@pytest.mark.parametrize("version, ended", [
    ("MongoDB 4.4.29", "MongoDB 4.4.29 (the 4.4 branch ended 2024-02-29)"),
    ("MongoDB 6.0.19", "MongoDB 6.0.19 (the 6.0 branch ended 2025-07-31)"),
    ("MongoDB 7.0.12", None),
    ("MongoDB 8.0.4", None),
])
def test_an_ended_branch_is_flagged(version, ended):
    result = PortResult(27017, "open", "mongodb", version=version)
    found = [f.detail for f in audit.analyze(LAN, [result]) if f.id == "eol-software"]
    assert found == ([f"It announces {ended}. Distributions often backport fixes without "
                      "changing the number, so check the package."] if ended else [])
