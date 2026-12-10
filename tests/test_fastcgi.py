"""FastCGI, PHP-FPM most often, asked FCGI_GET_VALUES: it has no login, so answering is enough."""

from __future__ import annotations

import contextlib
import socketserver
import struct
import threading

import pytest

from redscan import audit, net
from redscan.net import PortResult, Target

LAN = Target(raw="127.0.0.1", ip="127.0.0.1")
WAN = Target(raw="8.8.8.8", ip="8.8.8.8")


def record(kind: int, body: bytes = b"", request_id: int = 0, version: int = 1) -> bytes:
    return struct.pack(">BBHHBx", version, kind, request_id, len(body), 0) + body


def pairs(**values: str) -> bytes:
    return b"".join(bytes([len(name), len(value)]) + name.encode() + value.encode()
                    for name, value in values.items())


PHP_FPM = record(10, pairs(FCGI_MAX_CONNS="5", FCGI_MAX_REQS="5", FCGI_MPXS_CONNS="0"))


def fpm(request, reply: bytes, heard: list | None = None) -> int:
    """Reads one record, keeps it in ``heard``, answers ``reply`` and waits for the hang-up."""
    class Handler(socketserver.BaseRequestHandler):
        def handle(self):
            with contextlib.suppress(OSError, struct.error):
                head = self.request.recv(8)
                version, kind, request_id, size, padding = struct.unpack(">BBHHBx", head)
                body = self.request.recv(size + padding)
                if heard is not None:
                    heard.append(((version, kind, request_id, size, padding), body))
                self.request.sendall(reply)
                self.request.recv(4096)

    server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), Handler)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True).start()
    request.addfinalizer(server.server_close)
    request.addfinalizer(server.shutdown)
    return server.server_address[1]


def test_php_fpm_answers_with_its_limits(request):
    assert net.fastcgi_answer("127.0.0.1", fpm(request, PHP_FPM), timeout=1.0) == {
        "record": "FCGI_GET_VALUES_RESULT",
        "values": {"FCGI_MAX_CONNS": "5", "FCGI_MAX_REQS": "5", "FCGI_MPXS_CONNS": "0"}}


def test_the_question_is_one_management_record_and_runs_nothing(request):
    heard: list = []
    net.fastcgi_answer("127.0.0.1", fpm(request, PHP_FPM, heard), timeout=1.0)
    (head, body), = heard
    assert head == (1, 9, 0, len(body), 0)           # FCGI_GET_VALUES, to request 0
    assert net._fcgi_pairs(body) == {
        "FCGI_MAX_CONNS": "", "FCGI_MAX_REQS": "", "FCGI_MPXS_CONNS": ""}


def test_a_server_that_does_not_know_the_record_still_speaks_fastcgi(request):
    port = fpm(request, record(11, bytes([9]) + bytes(7)))
    assert net.fastcgi_answer("127.0.0.1", port, timeout=1.0) == {
        "record": "FCGI_UNKNOWN_TYPE", "values": {}}


@pytest.mark.parametrize("reply", [
    b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n",    # MinIO, SonarQube
    record(10, pairs(FCGI_MAX_CONNS="5"), request_id=1),          # not a management reply
    record(10, pairs(FCGI_MAX_CONNS="5"), version=2),
    record(6, b"Status: 200\r\n\r\n"),                             # FCGI_STDOUT, unasked
    PHP_FPM[:20],                                                  # cut short
    b"",
])
def test_anything_else_settles_nothing(request, reply):
    assert net.fastcgi_answer("127.0.0.1", fpm(request, reply), timeout=1.0) is None


def test_long_and_broken_pairs_are_read_as_far_as_they_go():
    wide = struct.pack(">BI", 4, 0x80000000 | 300) + b"NAME" + b"v" * 300
    assert net._fcgi_pairs(wide) == {"NAME": "v" * 40}
    assert net._fcgi_pairs(pairs(A="1") + b"\x05") == {"A": "1"}
    assert net._fcgi_pairs(b"\x80\x00") == {}


def test_inspection_asks_the_fastcgi_port(request, monkeypatch):
    assert 9000 in net.FASTCGI_PORTS and 9000 in net.TOP_PORTS
    port = fpm(request, PHP_FPM)
    monkeypatch.setattr(net, "FASTCGI_PORTS", {port})
    monkeypatch.setattr(net, "unrecognised", lambda result: False)   # no TLS or HTTP guessing
    result = PortResult(port, "open", "sonarqube")
    net.inspect_ports(LAN, [result])
    assert result.fastcgi["record"] == "FCGI_GET_VALUES_RESULT"
    assert result.service == "fastcgi"


def test_fastcgi_that_answers_is_flagged():
    facts = {"record": "FCGI_GET_VALUES_RESULT", "values": {"FCGI_MAX_CONNS": "5"}}
    finding, = [f for f in audit.analyze(WAN, [PortResult(9000, "open", "fastcgi",
                                                          fastcgi=facts)])
                if f.id == "fastcgi-exposed"]
    assert (finding.severity, finding.cwe) == ("critical", "CWE-306")
    assert finding.detail.startswith(
        "It answered FCGI_GET_VALUES with FCGI_GET_VALUES_RESULT (FCGI_MAX_CONNS 5).")
    lan = audit.analyze(LAN, [PortResult(9000, "open", "fastcgi", fastcgi=facts)])
    assert [f.severity for f in lan if f.id == "fastcgi-exposed"] == ["high"]
    assert not [f for f in audit.analyze(LAN, [PortResult(9000, "open", "sonarqube")])
                if f.id == "fastcgi-exposed"]
