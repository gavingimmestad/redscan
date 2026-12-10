"""AMQP brokers: the product and version RabbitMQ gives in Connection.Start, before a login."""

from __future__ import annotations

import contextlib
import socketserver
import struct
import threading

import pytest

from redscan import audit, net
from redscan.net import PortResult, Target

LAN = Target(raw="127.0.0.1", ip="127.0.0.1")


def long_string(text: str) -> bytes:
    return struct.pack(">I", len(text)) + text.encode()


def connection_start(**properties: str) -> bytes:
    """The method frame a RabbitMQ broker opens with, capabilities table and all."""
    capabilities = b"\x12publisher_confirmst\x01\x0aversion_okt\x01"
    table = b"\x0ccapabilitiesF" + struct.pack(">I", len(capabilities)) + capabilities
    table += b"".join(bytes([len(name)]) + name.encode() + b"S" + long_string(value)
                      for name, value in properties.items())
    payload = (struct.pack(">HHBB", 10, 10, 0, 9) + struct.pack(">I", len(table)) + table
               + long_string("AMQPLAIN PLAIN") + long_string("en_US"))
    return struct.pack(">BHI", 1, 0, len(payload)) + payload + b"\xce"


RABBIT = connection_start(cluster_name="rabbit@mq", platform="Erlang/OTP 26.2.1",
                          product="RabbitMQ", version="3.12.4")


def broker(request, reply: bytes, heard: list | None = None) -> int:
    """Reads the protocol header, keeps it in ``heard``, answers ``reply``, waits."""
    class Handler(socketserver.BaseRequestHandler):
        def handle(self):
            with contextlib.suppress(OSError):
                asked = self.request.recv(4096)
                if heard is not None:
                    heard.append(asked)
                self.request.sendall(reply)
                while self.request.recv(4096):
                    pass

    server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), Handler)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True).start()
    request.addfinalizer(server.server_close)
    request.addfinalizer(server.shutdown)
    return server.server_address[1]


def test_rabbitmq_names_itself_and_nothing_more_is_sent(request):
    heard: list = []
    assert net.amqp_version("127.0.0.1", broker(request, RABBIT, heard), timeout=1.0) == \
        "RabbitMQ 3.12.4"
    assert heard == [b"AMQP\x00\x00\x09\x01"]              # the protocol header, no login


def test_a_frame_in_pieces_is_put_together(request):
    class Slow(socketserver.BaseRequestHandler):
        def handle(self):
            with contextlib.suppress(OSError):
                self.request.recv(4096)
                for at in range(0, len(RABBIT), 9):
                    self.request.sendall(RABBIT[at:at + 9])
                self.request.recv(4096)

    server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), Slow)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True).start()
    request.addfinalizer(server.server_close)
    request.addfinalizer(server.shutdown)
    assert net.amqp_version("127.0.0.1", server.server_address[1], timeout=1.0) == \
        "RabbitMQ 3.12.4"


@pytest.mark.parametrize("reply", [
    b"AMQP\x00\x01\x00\x00",                                   # an AMQP 1.0 broker
    connection_start(product="RabbitMQ"),                      # no version
    RABBIT[:40],                                               # cut short
    RABBIT.replace(b"\x00\x0a\x00\x0a", b"\x00\x0a\x00\x0b", 1),   # not Connection.Start
    b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n",
    b"",
])
def test_anything_else_settles_nothing(request, reply):
    assert net.amqp_version("127.0.0.1", broker(request, reply), timeout=0.3) is None


def test_inspection_asks_the_amqp_port(request, monkeypatch):
    assert 5672 in net.AMQP_PORTS and 5672 in net.TOP_PORTS
    port = broker(request, RABBIT)
    monkeypatch.setattr(net, "AMQP_PORTS", {port})
    monkeypatch.setattr(net, "unrecognised", lambda result: False)   # no TLS or HTTP guessing
    result = PortResult(port, "open", "amqp")
    net.inspect_ports(LAN, [result])
    assert result.version == "RabbitMQ 3.12.4"


@pytest.mark.parametrize("version, ended", [
    ("RabbitMQ 3.12.4", "the 3.12 branch ended 2024-02-29"),
    ("RabbitMQ 3.1.5", "the 3.1 branch ended 2014-04-30"),
    ("RabbitMQ 4.4.1", None),
])
def test_rabbitmq_past_its_end_of_life_is_flagged(version, ended):
    result = PortResult(5672, "open", "amqp", version=version)
    found = [f.detail for f in audit.analyze(LAN, [result]) if f.id == "eol-software"]
    assert found == ([f"It announces {version} ({ended}). Distributions often backport "
                      "fixes without changing the number, so check the package."]
                     if ended else [])
