"""rsync daemons: the modules they list, and which they open without a password."""

from __future__ import annotations

import contextlib
import socketserver
import threading

import pytest

from redscan import audit, net
from redscan.net import PortResult, Target

LAN = Target(raw="127.0.0.1", ip="127.0.0.1")
WAN = Target(raw="8.8.8.8", ip="8.8.8.8")


def daemon(request, open_: tuple = ("pub",), locked: tuple = ("backup",),
           hidden: tuple = ("secret",), heard: list | None = None,
           greeting: bytes = b"@RSYNCD: 31.0 sha512 sha256 sha1 md5 md4\n") -> int:
    """An rsync daemon on loopback. Hidden modules work but are left out of the list."""
    class Handler(socketserver.BaseRequestHandler):
        def handle(self):
            with contextlib.suppress(OSError):
                self.request.sendall(greeting)
                said = b""
                while said.count(b"\n") < 2:
                    chunk = self.request.recv(256)
                    if not chunk:
                        return
                    said += chunk
                hello, asked = said.split(b"\n")[:2]
                if heard is not None:
                    heard.append((hello, asked))
                if asked == b"#list":
                    reply = b"Welcome to the archive\n" + b"".join(
                        name.encode().ljust(15) + b"\tsome files\n" for name in open_ + locked)
                    reply += b"@RSYNCD: EXIT\n"
                elif asked.decode() in open_ + hidden:
                    reply = b"@RSYNCD: OK\n"
                elif asked.decode() in locked:
                    reply = b"@RSYNCD: AUTHREQD Kx9fL2pQ0aZ\n"
                else:
                    reply = b"@ERROR: Unknown module '" + asked + b"'\n"
                self.request.sendall(reply)

    server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), Handler)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True).start()
    request.addfinalizer(server.server_close)
    request.addfinalizer(server.shutdown)
    return server.server_address[1]


def test_listed_modules_are_each_asked_whether_they_want_a_password(request):
    heard = []
    port = daemon(request, open_=("pub", "www"), heard=heard)
    assert net.rsync_modules("127.0.0.1", port, timeout=1.0) == {
        "modules": ["pub", "www", "backup"], "open": ["pub", "www"]}      # not the motd
    assert sorted(heard) == sorted((b"@RSYNCD: 31.0", asked)
                                   for asked in (b"#list", b"pub", b"www", b"backup"))


def test_a_daemon_that_opens_nothing_says_so(request):
    port = daemon(request, open_=())
    assert net.rsync_modules("127.0.0.1", port, timeout=1.0) == {"modules": ["backup"],
                                                                 "open": []}


def test_only_the_first_modules_are_asked_about(request):
    port = daemon(request, open_=tuple(f"m{n:02}" for n in range(15)), locked=())
    facts = net.rsync_modules("127.0.0.1", port, timeout=1.0)
    assert len(facts["modules"]) == len(facts["open"]) == net._RSYNC_MODULES_ASKED


def test_something_that_is_not_rsync_settles_nothing(request):
    port = daemon(request, greeting=b"SSH-2.0-OpenSSH_9.6\r\n")
    assert net.rsync_modules("127.0.0.1", port, timeout=1.0) is None


def test_inspection_asks_whatever_greets_like_rsync(request, monkeypatch):
    port = daemon(request)
    result = PortResult(port, "open", "unknown", banner="@RSYNCD: 31.0 sha512")
    net.inspect_ports(LAN, [result], timeout=1.0)
    assert result.rsync == {"modules": ["pub", "backup"], "open": ["pub"]}


# --- The audit ------------------------------------------------------------------

def ids(target: Target, rsync: dict | None) -> dict[str, str]:
    result = PortResult(873, "open", "rsync", rsync=rsync)
    return {finding.id: finding.severity for finding in audit.analyze(target, [result])}


def test_an_open_module_is_flagged():
    facts = {"modules": ["pub", "www", "backup"], "open": ["pub", "www"]}
    assert ids(LAN, facts) == {"rsync-no-auth": "medium"}
    assert ids(WAN, facts) == {"rsync-no-auth": "high"}
    finding = audit.analyze(LAN, [PortResult(873, "open", "rsync", rsync=facts)])[0]
    assert finding.detail.startswith("Without a password it opened pub, www. Anyone can")


@pytest.mark.parametrize("rsync", [None, {"modules": ["backup"], "open": []}])
def test_nothing_open_is_nothing_to_report(rsync):
    assert ids(LAN, rsync) == {}
