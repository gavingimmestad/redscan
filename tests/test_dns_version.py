"""DNS servers: what they run, from version.bind, and dnsmasq releases with known flaws."""

from __future__ import annotations

import contextlib
import socketserver
import struct
import threading

import pytest

from redscan import audit, net
from redscan.net import PortResult, Target

LAN = Target(raw="192.168.1.1", ip="192.168.1.1")
WAN = Target(raw="8.8.8.8", ip="8.8.8.8")
QUESTION = b"\x07version\x04bind\x00\x00\x10\x00\x03"


def answer(txid: int, text: bytes, rcode: int = 0, pointer: bool = True) -> bytes:
    """A reply to version.bind TXT CH that says ``text``."""
    name = b"\xc0\x0c" if pointer else b"\x07version\x04bind\x00"
    record = (name + struct.pack(">HHIH", 16, 3, 0, len(text) + 1) + bytes([len(text)])
              + text)
    return struct.pack(">6H", txid, 0x8400 | rcode, 1, 0 if rcode else 1, 0, 0) + QUESTION \
        + (b"" if rcode else record)


def dns_server(request, reply, heard: list | None = None) -> int:
    """A DNS server over TCP on loopback: ``reply(txid)`` gives the message to send."""
    class Handler(socketserver.BaseRequestHandler):
        def handle(self):
            with contextlib.suppress(OSError):
                data = b""
                while len(data) < 2 or len(data) < 2 + int.from_bytes(data[:2], "big"):
                    chunk = self.request.recv(4096)
                    if not chunk:
                        return
                    data += chunk
                if heard is not None:
                    heard.append(data[2:])
                message = reply(int.from_bytes(data[2:4], "big"))
                self.request.sendall(struct.pack(">H", len(message)) + message)

    server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), Handler)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True).start()
    request.addfinalizer(server.server_close)
    request.addfinalizer(server.shutdown)
    return server.server_address[1]


@pytest.mark.parametrize("said, named", [
    (b"9.18.24-1-Debian", "BIND 9.18.24-1-Debian"),
    (b"dnsmasq-2.80", "dnsmasq 2.80"),
    (b"dnsmasq-pi-hole-v2.90", "dnsmasq 2.90"),
    (b"unbound 1.17.1", "unbound 1.17.1"),
    (b"none", None),
    (b"Go away!", None),
])
def test_the_version_comes_from_version_bind(request, said, named):
    port = dns_server(request, lambda txid: answer(txid, said))
    assert net.dns_version("127.0.0.1", port, timeout=1.0) == named


def test_a_name_written_out_in_full_reads_the_same(request):
    port = dns_server(request, lambda txid: answer(txid, b"dnsmasq-2.86", pointer=False))
    assert net.dns_version("127.0.0.1", port, timeout=1.0) == "dnsmasq 2.86"


@pytest.mark.parametrize("reply", [
    lambda txid: answer(txid, b"", rcode=5),                     # refused
    lambda txid: answer(txid ^ 1, b"dnsmasq-2.80"),              # someone else's answer
    lambda txid: answer(txid, b"dnsmasq-2.80")[:30],             # cut short
    lambda txid: b"HTTP/1.1 400 Bad Request\r\n\r\n",
])
def test_anything_else_gives_no_version(request, reply):
    assert net.dns_version("127.0.0.1", dns_server(request, reply), timeout=1.0) is None


def test_the_question_is_version_bind_without_recursion(request):
    heard = []
    port = dns_server(request, lambda txid: answer(txid, b"9.16.1"), heard)
    net.dns_version("127.0.0.1", port, timeout=1.0)
    (query,) = heard
    assert struct.unpack(">5H", query[2:12]) == (0, 1, 0, 0, 0)   # no flags, one question
    assert query[12:] == QUESTION


def test_inspection_asks_the_dns_port(request, monkeypatch):
    assert 53 in net.DNS_PORTS
    port = dns_server(request, lambda txid: answer(txid, b"dnsmasq-2.89"))
    monkeypatch.setattr(net, "DNS_PORTS", {port})
    monkeypatch.setattr(net, "unrecognised", lambda result: False)
    result = PortResult(port, "open", "domain")
    net.inspect_ports(Target(raw="127.0.0.1", ip="127.0.0.1"), [result], timeout=1.0)
    assert result.version == "dnsmasq 2.89"


# --- The audit ------------------------------------------------------------------

def flagged(target: Target, version: str) -> tuple[str, str] | None:
    result = PortResult(53, "open", "domain", version=version)
    return next(((f.severity, f.detail) for f in audit.analyze(target, [result])
                 if f.id == "dnsmasq-vulnerable"), None)


def test_dnsmasq_before_2_83_has_dnspooq():
    severity, detail = flagged(LAN, "dnsmasq 2.80")
    assert severity == "medium" and detail.startswith(
        "It announces dnsmasq 2.80, so it has DNSpooq (CVE-2020-25681 to 25687)")
    assert "CVE-2017-14491" not in detail
    assert flagged(WAN, "dnsmasq 2.82")[0] == "high"


def test_dnsmasq_before_2_78_has_worse():
    assert "so it has CVE-2017-14491, a heap overflow" in flagged(LAN, "dnsmasq 2.76")[1]


@pytest.mark.parametrize("version", ["dnsmasq 2.83", "dnsmasq 2.90", "BIND 9.16.1",
                                     "unbound 1.17.1"])
def test_fixed_releases_and_other_servers_are_not_flagged(version):
    assert flagged(LAN, version) is None
