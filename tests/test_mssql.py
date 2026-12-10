"""SQL Server: its version, from the reply to a PRELOGIN, and whether its release ended."""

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


def prelogin_reply(major: int, minor: int, build: int, version_first: bool = True) -> bytes:
    """A server's PRELOGIN answer: its VERSION, ENCRYPTION and MARS options."""
    options = [(0, struct.pack(">BBHH", major, minor, build, 0)), (1, b"\x00"), (4, b"\x00")]
    if not version_first:
        options.reverse()
    head, data, start = b"", b"", 5 * len(options) + 1
    for token, value in options:
        head += struct.pack(">BHH", token, start + len(data), len(value))
        data += value
    payload = head + b"\xff" + data
    return struct.pack(">BBHHBB", 0x04, 0x01, 8 + len(payload), 0, 1, 0) + payload


def sql_server(request, reply: bytes, heard: list | None = None, pieces: int = 1) -> int:
    """A SQL Server on loopback that answers a PRELOGIN with ``reply``."""
    class Handler(socketserver.BaseRequestHandler):
        def handle(self):
            with contextlib.suppress(OSError):
                asked = self.request.recv(4096)
                if heard is not None:
                    heard.append(asked)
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


@pytest.mark.parametrize("version, named", [
    ((15, 0, 2000), "SQL Server 2019 15.0.2000"),
    ((13, 0, 5026), "SQL Server 2016 13.0.5026"),
    ((10, 50, 6000), "SQL Server 2008 R2 10.50.6000"),
    ((12, 0, 2000), "SQL Server 12.0.2000"),          # Azure SQL, whatever it really runs
    ((18, 0, 100), "SQL Server 18.0.100"),            # a release this table doesn't know
])
def test_the_version_comes_from_prelogin(request, version, named):
    assert net.mssql_version("127.0.0.1", sql_server(request, prelogin_reply(*version)),
                             timeout=1.0) == named


@pytest.mark.parametrize("version_first, pieces", [(False, 1), (True, 3)])
def test_option_order_and_split_replies_do_not_matter(request, version_first, pieces):
    port = sql_server(request, prelogin_reply(16, 0, 1000, version_first), pieces=pieces)
    assert net.mssql_version("127.0.0.1", port, timeout=1.0) == "SQL Server 2022 16.0.1000"


@pytest.mark.parametrize("reply", [b"HTTP/1.1 400 Bad Request\r\n\r\n",
                                   prelogin_reply(15, 0, 2000)[:20],
                                   b"\x04\x01\x00\x09\x00\x00\x01\x00\xff"])
def test_anything_else_gives_no_version(request, reply):
    assert net.mssql_version("127.0.0.1", sql_server(request, reply), timeout=1.0) is None


def test_the_prelogin_is_all_zeros_and_no_login(request):
    heard = []
    net.mssql_version("127.0.0.1", sql_server(request, prelogin_reply(15, 0, 2000), heard),
                      timeout=1.0)
    assert heard == [net._PRELOGIN]
    assert net._PRELOGIN[0] == 0x12 and int.from_bytes(net._PRELOGIN[2:4], "big") == 47


def test_inspection_asks_the_sql_server_port(request, monkeypatch):
    assert 1433 in net.MSSQL_PORTS
    port = sql_server(request, prelogin_reply(14, 0, 3456))
    monkeypatch.setattr(net, "MSSQL_PORTS", {port})
    monkeypatch.setattr(net, "unrecognised", lambda result: False)
    result = PortResult(port, "open", "ms-sql-s")
    net.inspect_ports(Target(raw="127.0.0.1", ip="127.0.0.1"), [result], timeout=1.0)
    assert result.version == "SQL Server 2017 14.0.3456"


@pytest.mark.parametrize("version, ended", [
    ("SQL Server 2016 13.0.5026", "SQL Server 2016 (the 2016 branch ended 2026-07-14)"),
    ("SQL Server 2008 R2 10.50.6000", "SQL Server 2008 (the 2008 branch ended 2019-07-09)"),
    ("SQL Server 2019 15.0.2000", None),
    ("SQL Server 12.0.2000", None),
])
def test_an_ended_release_is_flagged(monkeypatch, version, ended):
    monkeypatch.setattr(audit, "_today", lambda: date(2026, 12, 9))
    result = PortResult(1433, "open", "ms-sql-s", version=version)
    found = [f.detail for f in audit.analyze(LAN, [result]) if f.id == "eol-software"]
    assert found == ([f"It announces {ended}. Distributions often backport fixes without "
                      "changing the number, so check the package."] if ended else [])
