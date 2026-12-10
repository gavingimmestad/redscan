"""MySQL and MariaDB: the version in their binary greeting, and whether its branch ended."""

from __future__ import annotations

import contextlib
import socketserver
import threading
from datetime import date

import pytest

from redscan import audit, net
from redscan.net import PortResult, Target

LAN = Target(raw="10.0.0.5", ip="10.0.0.5")


def greeting(version: bytes) -> bytes:
    """A protocol 10 handshake packet, as far as the version and the start of the rest."""
    payload = b"\x0a" + version + b"\x00" + b"\x08\x00\x00\x00" + b"abcdefgh\x00\xff\xf7"
    return len(payload).to_bytes(3, "little") + b"\x00" + payload


def server(request, hello: bytes) -> int:
    class Handler(socketserver.BaseRequestHandler):
        def handle(self):
            with contextlib.suppress(OSError):
                self.request.sendall(hello)
                self.request.recv(64)

    tcp = socketserver.ThreadingTCPServer(("127.0.0.1", 0), Handler)
    tcp.daemon_threads = True
    threading.Thread(target=tcp.serve_forever, args=(0.01,), daemon=True).start()
    request.addfinalizer(tcp.server_close)
    request.addfinalizer(tcp.shutdown)
    return tcp.server_address[1]


@pytest.mark.parametrize("version, banner, product", [
    (b"8.0.36-0ubuntu0.22.04.1", "MySQL 8.0.36-0ubuntu0.22.04.1", "MySQL 8.0.36"),
    (b"5.5.5-10.11.6-MariaDB-0+deb12u1", "MySQL 5.5.5-10.11.6-MariaDB-0+deb12u1",
     "MariaDB 10.11.6"),
    (b"11.4.2-MariaDB-ubu2404", "MySQL 11.4.2-MariaDB-ubu2404", "MariaDB 11.4.2"),
])
def test_the_greeting_gives_the_version_and_the_name_on_any_port(request, version, banner,
                                                                  product):
    result = net.probe_port("127.0.0.1", server(request, greeting(version)), timeout=1.0)
    assert (result.banner, result.version) == (banner, product)
    assert result.service == "mysql"                     # not on 3306, but it said so


def test_a_refusal_is_not_taken_for_a_greeting(request):
    refused = b"I\x00\x00\x00\xffj\x04Host '10.0.0.9' is not allowed to connect to this server"
    result = net.probe_port("127.0.0.1", server(request, refused), timeout=1.0)
    assert result.version is None and not (result.banner or "").startswith("MySQL")


# --- End of life ----------------------------------------------------------------

@pytest.fixture
def today(monkeypatch):
    monkeypatch.setattr(audit, "_today", lambda: date(2026, 12, 9))


def eol(version: str, http: dict | None = None) -> list[str]:
    result = PortResult(3306, "open", "mysql", version=version, http=http)
    return [f.detail for f in audit.analyze(LAN, [result]) if f.id == "eol-software"]


@pytest.mark.usefixtures("today")
@pytest.mark.parametrize("version, ended", [
    ("MySQL 5.7.44", "MySQL 5.7.44 (the 5.7 branch ended 2023-10-31)"),
    ("MySQL 8.0.36", "MySQL 8.0.36 (the 8.0 branch ended 2026-04-30)"),
    ("MariaDB 10.5.27", "MariaDB 10.5.27 (the 10.5 branch ended 2025-06-24)"),
    ("MariaDB 10.1.48", "MariaDB 10.1.48 (the 10.1 branch ended 2020-10-17)"),
])
def test_an_ended_branch_read_from_the_greeting_is_flagged(version, ended):
    [detail] = eol(version)
    assert detail.startswith(f"It announces {ended}.")


@pytest.mark.usefixtures("today")
@pytest.mark.parametrize("version", ["MySQL 8.4.3", "MariaDB 10.11.6", "MariaDB 11.4.2",
                                     "OpenSSH 9.6p1"])
def test_a_supported_branch_or_another_product_is_not(version):
    assert eol(version) == []


@pytest.mark.usefixtures("today")
def test_a_web_server_named_twice_is_named_once():
    [detail] = eol("nginx 1.18.0", {"status": 200, "headers": {"server": "nginx/1.18.0"}})
    assert detail.count("nginx 1.18.0") == 1
