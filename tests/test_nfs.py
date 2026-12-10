"""NFS: the exports mountd lists, and the ones it lists for every client."""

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


def xdr_text(value: str) -> bytes:
    data = value.encode()
    return struct.pack(">I", len(data)) + data + bytes(-len(data) % 4)


def exports(*listed: tuple[str, list[str]]) -> bytes:
    """mountd's EXPORT results."""
    out = b""
    for directory, groups in listed:
        out += struct.pack(">I", 1) + xdr_text(directory)
        out += b"".join(struct.pack(">I", 1) + xdr_text(group) for group in groups)
        out += struct.pack(">I", 0)
    return out + struct.pack(">I", 0)


def accepted(xid: int, results: bytes, verifier: bytes = b"", status: int = 0) -> bytes:
    return (struct.pack(">IIIII", xid, 1, 0, 0, len(verifier)) + verifier
            + struct.pack(">I", status) + results)


def record(message: bytes, pieces: int = 1) -> bytes:
    """``message`` as an RPC record over TCP, in ``pieces`` fragments."""
    size = -(-len(message) // pieces)
    chunks = [message[at:at + size] for at in range(0, len(message), size)]
    return b"".join(struct.pack(">I", len(chunk) | (0x80000000 if n == len(chunks) - 1 else 0))
                    + chunk for n, chunk in enumerate(chunks))


def rpc_server(request, answer, heard: list | None = None) -> int:
    """An RPC service on loopback: ``answer(xid, call)`` gives the record to send back."""
    class Handler(socketserver.BaseRequestHandler):
        def handle(self):
            with contextlib.suppress(OSError):
                data = b""
                while len(data) < 4 or len(data) < 4 + (struct.unpack(">I", data[:4])[0]
                                                        & 0x7FFFFFFF):
                    chunk = self.request.recv(4096)
                    if not chunk:
                        return
                    data += chunk
                call = data[4:]
                if heard is not None:
                    heard.append(call)
                self.request.sendall(answer(struct.unpack(">I", call[:4])[0], call))

    server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), Handler)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True).start()
    request.addfinalizer(server.server_close)
    request.addfinalizer(server.shutdown)
    return server.server_address[1]


def nfs_server(request, monkeypatch, listing: bytes, pieces: int = 1, verifier: bytes = b"",
               heard: list | None = None, mountd_status: int = 0) -> int:
    """A portmapper that points at a mountd that answers EXPORT with ``listing``."""
    mountd = rpc_server(request, lambda xid, call: record(
        accepted(xid, listing, verifier, mountd_status), pieces), heard)
    portmapper = rpc_server(request, lambda xid, call: record(
        accepted(xid, struct.pack(">I", mountd))), heard)
    monkeypatch.setattr(net, "_PORTMAPPER", portmapper)
    return portmapper


SHARES = exports(("/srv/public", ["*"]), ("/home", ["10.0.0.0/24", "backup.lan"]),
                 ("/data", []))


@pytest.mark.parametrize("pieces, verifier", [(1, b""), (3, b""), (1, b"12345678")])
def test_exports_for_every_client_are_picked_out(request, monkeypatch, pieces, verifier):
    nfs_server(request, monkeypatch, SHARES, pieces, verifier)
    assert net.nfs_exports("127.0.0.1", timeout=1.0) == {
        "exports": ["/srv/public", "/home", "/data"], "open": ["/srv/public", "/data"]}


def test_the_calls_carry_no_credentials(request, monkeypatch):
    heard = []
    nfs_server(request, monkeypatch, SHARES, heard=heard)
    net.nfs_exports("127.0.0.1", timeout=1.0)
    getport, export = sorted(heard, key=lambda call: struct.unpack(">I", call[12:16]))
    for call, program, procedure in ((getport, 100000, 3), (export, 100005, 5)):
        assert struct.unpack(">5I", call[4:24]) == (0, 2, program, 3 if program == 100005
                                                    else 2, procedure)
        assert call[24:40] == bytes(16)              # AUTH_NONE, an empty verifier
    assert export[40:] == b""                        # EXPORT takes no arguments
    assert struct.unpack(">4I", getport[40:]) == (100005, 3, 6, 0)   # mountd v3, TCP


def test_mountd_not_registered_or_not_there_settles_nothing(request, monkeypatch):
    portmapper = rpc_server(request, lambda xid, call: record(accepted(xid, bytes(4))))
    monkeypatch.setattr(net, "_PORTMAPPER", portmapper)
    assert net.nfs_exports("127.0.0.1", timeout=1.0) is None
    with socket.socket() as probe:                   # a port nothing listens on
        probe.bind(("127.0.0.1", 0))
        monkeypatch.setattr(net, "_PORTMAPPER", probe.getsockname()[1])
    assert net.nfs_exports("127.0.0.1", timeout=1.0) is None


@pytest.mark.parametrize("listing, status", [(SHARES, 1), (SHARES[:30], 0)])
def test_a_refused_or_cut_short_export_list_settles_nothing(request, monkeypatch, listing,
                                                           status):
    nfs_server(request, monkeypatch, listing, mountd_status=status)
    assert net.nfs_exports("127.0.0.1", timeout=1.0) is None


def test_inspection_asks_the_nfs_port(request, monkeypatch):
    nfs_server(request, monkeypatch, SHARES)
    monkeypatch.setattr(net, "NFS_PORTS", {2049})
    monkeypatch.setattr(net, "unrecognised", lambda result: False)
    result = PortResult(2049, "open", "nfs")
    net.inspect_ports(LAN, [result], timeout=1.0)
    assert result.nfs["open"] == ["/srv/public", "/data"]


# --- The audit ------------------------------------------------------------------

def ids(target: Target, nfs: dict | None) -> dict[str, str]:
    result = PortResult(2049, "open", "nfs", nfs=nfs)
    return {finding.id: finding.severity for finding in audit.analyze(target, [result])}


def test_an_export_for_everyone_takes_the_place_of_the_port_rule():
    facts = {"exports": ["/srv/public", "/home"], "open": ["/srv/public"]}
    assert ids(LAN, facts) == {"nfs-world-export": "high"}
    assert ids(WAN, facts) == {"nfs-world-export": "critical"}
    finding = audit.analyze(LAN, [PortResult(2049, "open", "nfs", nfs=facts)])[0]
    assert finding.detail.startswith("mountd exports /srv/public to every client.")


@pytest.mark.parametrize("nfs", [None, {"exports": ["/home"], "open": []}])
def test_named_clients_only_keep_the_port_rule(nfs):
    assert ids(LAN, nfs) == {"exposed-nfs": "low"}
