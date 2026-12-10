"""RTSP cameras: whether one describes its stream to a client that brings no login."""

from __future__ import annotations

import contextlib
import socketserver
import threading
import time

import pytest
from test_git_exposed import LAN, WAN

from redscan import audit, net
from redscan.net import PortResult

SDP = (b"v=0\r\no=- 1 1 IN IP4 0.0.0.0\r\ns=Media Presentation\r\nt=0 0\r\n"
       b"m=video 0 RTP/AVP 96\r\na=rtpmap:96 H264/90000\r\na=control:trackID=1\r\n")


def answer(status: str, body: bytes = b"", headers: str = "") -> bytes:
    return (f"RTSP/1.0 {status}\r\nCSeq: 1\r\n{headers}Content-Length: {len(body)}\r\n\r\n"
            .encode() + body)


OPEN = answer("200 OK", SDP, "Server: Dahua Rtsp Server/3.0\r\nContent-Type: application/sdp\r\n")
LOCKED = answer("401 Unauthorized", b"",
                'WWW-Authenticate: Digest realm="IP Camera", nonce="4f7a1c"\r\n')


def camera(request, *replies: bytes, heard: list | None = None) -> int:
    """Answers the first request with ``replies``, a moment apart, keeping all it hears."""
    class Handler(socketserver.BaseRequestHandler):
        def handle(self):
            with contextlib.suppress(OSError):
                asked = self.request.recv(4096)
                for reply in replies:
                    self.request.sendall(reply)
                    time.sleep(0.05)
                while asked:
                    if heard is not None:
                        heard.append(asked)
                    asked = self.request.recv(4096)

    server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), Handler)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True).start()
    request.addfinalizer(server.server_close)
    request.addfinalizer(server.shutdown)
    return server.server_address[1]


def test_an_open_camera_describes_its_stream_and_nothing_more_is_asked(request):
    heard: list = []
    port = camera(request, OPEN, heard=heard)
    assert net.rtsp_open("127.0.0.1", port, timeout=1.0) == {
        "open": True, "server": "Dahua Rtsp Server/3.0"}
    time.sleep(0.1)
    assert heard == [b"DESCRIBE rtsp://127.0.0.1:%d/ RTSP/1.0\r\nCSeq: 1\r\n"
                     b"User-Agent: RedScan\r\nAccept: application/sdp\r\n\r\n" % port]


def test_a_camera_that_wants_a_login_says_401(request):
    assert net.rtsp_open("127.0.0.1", camera(request, LOCKED), timeout=1.0) == {"open": False}


def test_a_description_in_pieces_is_put_together(request):
    head, gap, body = OPEN.partition(b"\r\n\r\n")
    port = camera(request, head + gap, body[:20], body[20:])
    assert net.rtsp_open("127.0.0.1", port, timeout=1.0)["open"] is True


@pytest.mark.parametrize("reply", [
    answer("404 Not Found"),                     # it checks the path before the login
    answer("200 OK", b"<html>camera</html>"),    # no stream description
    b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n",
    b"",
])
def test_anything_else_settles_nothing(request, reply):
    assert net.rtsp_open("127.0.0.1", camera(request, reply), timeout=0.3) is None


def test_inspection_asks_the_rtsp_port_and_keeps_the_server(request, monkeypatch):
    assert 554 in net.RTSP_PORTS and 554 in net.TOP_PORTS and net.SERVICES[554] == "rtsp"
    port = camera(request, OPEN)
    monkeypatch.setattr(net, "RTSP_PORTS", {port})
    monkeypatch.setattr(net, "unrecognised", lambda result: False)   # no TLS or HTTP guessing
    result = PortResult(port, "open", "rtsp")
    net.inspect_ports(LAN, [result])
    assert result.rtsp["open"] is True and result.version == "Dahua Rtsp Server/3.0"


def rtsp(**facts) -> PortResult:
    return PortResult(554, "open", "rtsp", rtsp=facts or None)


def test_an_open_camera_takes_the_place_of_the_port_rule():
    finding, = audit.analyze(WAN, [rtsp(open=True)])
    assert (finding.id, finding.severity, finding.attack) == ("rtsp-no-auth", "high", "T1125")
    assert finding.detail.startswith("It described its stream to a DESCRIBE with no credentials.")
    assert [(f.id, f.severity) for f in audit.analyze(LAN, [rtsp(open=True)])] == \
        [("rtsp-no-auth", "medium")]


def test_a_camera_that_asks_for_a_login_keeps_the_port_rule_and_says_so():
    locked, = audit.analyze(WAN, [rtsp(open=False)])
    unknown, = audit.analyze(WAN, [rtsp()])
    assert [(f.id, f.severity) for f in (locked, unknown)] == [("exposed-rtsp", "high")] * 2
    assert locked.detail.endswith("This one asks for a login before it describes its stream.")
    assert "login before" not in unknown.detail
    assert [f.severity for f in audit.analyze(LAN, [rtsp()])] == ["info"]
