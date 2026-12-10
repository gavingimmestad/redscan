"""Asking an SMB server, before any login, about SMBv1 and signing."""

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


SMB1_TAKEN = b"\xffSMB\x72" + bytes(4) + b"\x88" + bytes(22) + b"\x11" + bytes(36)
SMB1_REFUSED = b"\xffSMB\x72" + bytes(4) + b"\x88" + bytes(22) + b"\x01\xff\xff" + bytes(2)


def smb_server(request, mode: int = 1, dialect: int = 0x0311, status: int = 0,
               smb1: bytes | None = None, seen: list | None = None) -> int:
    """Answers an SMB2 negotiate with ``mode`` and ``dialect``, and SMBv1 with ``smb1``.

    No ``smb1`` hangs up on SMBv1, as Windows does with it turned off.
    """
    def handle(conn: socket.socket) -> None:
        length = int.from_bytes(conn.recv(4)[1:4], "big")
        message = b""
        while len(message) < length:
            chunk = conn.recv(length - len(message))
            if not chunk:
                return
            message += chunk
        if seen is not None:
            seen.append(message)
        if message[:4] == b"\xfeSMB":
            header = (b"\xfeSMB" + struct.pack("<HHIHH", 64, 0, status, 0, 1)).ljust(64, b"\0")
            reply = header + struct.pack("<HHH", 65, mode, dialect) + bytes(58)
        elif message[:4] == b"\xffSMB" and smb1:
            reply = smb1
        else:
            return
        conn.sendall(struct.pack(">I", len(reply)) + reply)
    return serve(request, handle)


def test_a_server_like_windows_11_requires_signing_and_has_no_smbv1(request):
    port = smb_server(request, mode=3)
    assert net.smb_negotiate("127.0.0.1", port, timeout=1.0) == {
        "dialect": "3.1.1", "signing_required": True, "smb1": False}


def test_an_old_nas_with_signing_optional_and_smbv1_on(request):
    port = smb_server(request, mode=1, dialect=0x0302, smb1=SMB1_TAKEN)
    assert net.smb_negotiate("127.0.0.1", port, timeout=1.0) == {
        "dialect": "3.0.2", "signing_required": False, "smb1": True}


@pytest.mark.parametrize("dialect, name", [(0x0202, "2.0.2"), (0x0210, "2.1"), (0x0300, "3.0")])
def test_dialects_are_named_the_way_microsoft_writes_them(request, dialect, name):
    port = smb_server(request, dialect=dialect, smb1=SMB1_REFUSED)
    facts = net.smb_negotiate("127.0.0.1", port, timeout=1.0)
    assert facts["dialect"] == name and facts["smb1"] is False


def test_a_server_that_only_speaks_smbv1(request):
    port = smb_server(request, status=0xC00000BB, smb1=SMB1_TAKEN)    # STATUS_NOT_SUPPORTED
    assert net.smb_negotiate("127.0.0.1", port, timeout=1.0) == {
        "dialect": None, "signing_required": None, "smb1": True}


def test_a_port_that_answers_neither_settles_nothing(request):
    port = smb_server(request, status=0xC00000BB)
    assert net.smb_negotiate("127.0.0.1", port, timeout=1.0) is None

    def web(conn: socket.socket) -> None:
        conn.recv(4096)
        conn.sendall(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
    assert net.smb_negotiate("127.0.0.1", serve(request, web), timeout=1.0) is None


def test_the_negotiates_are_well_formed(request):
    seen: list[bytes] = []
    port = smb_server(request, seen=seen)
    net.smb_negotiate("127.0.0.1", port, timeout=1.0)
    smb2, smb1 = seen
    size, count, mode = struct.unpack_from("<HHH", smb2, 64)
    offset, contexts = struct.unpack_from("<IH", smb2, 64 + 28)
    assert (size, count, mode, contexts) == (36, 5, 1, 1)      # signing enabled, not required
    assert 0x0311 in struct.unpack_from("<5H", smb2, 64 + 36)
    assert offset % 8 == 0 and offset + 8 + 38 == len(smb2)
    kind, length = struct.unpack_from("<HH", smb2, offset)
    assert (kind, length) == (1, 38)                            # preauth integrity
    assert struct.unpack_from("<HHH", smb2, offset + 8) == (1, 32, 1)   # SHA-512, 32-byte salt
    assert smb1[:5] == b"\xffSMB\x72" and smb1.endswith(b"\x02NT LM 0.12\x00")


def test_inspection_asks_the_smb_port(request, monkeypatch):
    port = smb_server(request, mode=1)
    monkeypatch.setattr(net, "SMB_PORTS", {port})
    monkeypatch.setattr(net, "unrecognised", lambda result: False)   # no TLS or HTTP guessing
    result = PortResult(port, "open", "smb")
    net.inspect_ports(LAN, [result])
    assert result.smb == {"dialect": "3.1.1", "signing_required": False, "smb1": False}


# --- The audit ------------------------------------------------------------------

def ids(target: Target, facts: dict | None) -> dict[str, str]:
    result = PortResult(445, "open", "smb", smb=facts)
    return {finding.id: finding.severity for finding in audit.analyze(target, [result])}


def test_signing_required_and_no_smbv1_leaves_only_the_exposure():
    assert ids(LAN, {"dialect": "3.1.1", "signing_required": True, "smb1": False}) == {
        "exposed-smb": "low"}


def test_smbv1_and_optional_signing_are_flagged_beside_the_exposure():
    facts = {"dialect": "3.0.2", "signing_required": False, "smb1": True}
    assert ids(LAN, facts) == {"exposed-smb": "low", "smb-v1": "high",
                               "smb-signing-not-required": "medium"}
    assert ids(WAN, facts) == {"exposed-smb": "critical", "smb-v1": "critical",
                               "smb-signing-not-required": "high"}
    details = {f.id: f.detail for f in audit.analyze(LAN, [PortResult(445, "open", "smb",
                                                                       smb=facts)])}
    assert details["smb-signing-not-required"].startswith("It negotiated SMB 3.0.2 without")


def test_the_exposure_says_so_when_signing_and_smbv1_are_already_dealt_with():
    def detail(facts: dict | None) -> str:
        return audit.analyze(LAN, [PortResult(445, "open", "smb", smb=facts)])[0].detail
    done = {"dialect": "3.1.1", "signing_required": True, "smb1": False}
    assert detail(done).endswith("requires signing and refuses SMBv1, so what is left is "
                                 "who can reach it.")
    for facts in (None, {**done, "signing_required": False}, {**done, "smb1": True}):
        assert "refuses SMBv1" not in detail(facts)


def test_an_smbv1_only_server_says_nothing_about_signing():
    assert ids(LAN, {"dialect": None, "signing_required": None, "smb1": True}) == {
        "exposed-smb": "low", "smb-v1": "high"}
