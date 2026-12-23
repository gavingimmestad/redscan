"""No test may touch what redscan remembers about the computer it runs on, or fail with its luck."""

import socket
import socketserver

import pytest

from redscan import audit, net
from redscan.opsec import store


@pytest.fixture(autouse=True)
def home(monkeypatch, tmp_path_factory):
    folder = tmp_path_factory.mktemp("home") / ".redscan"
    monkeypatch.setattr(store, "HOME", folder)
    return folder


@pytest.fixture(autouse=True)
def nobodys_port(monkeypatch):
    """Some computers hand out 27017 and its like, and redscan takes those for what they're named after."""
    bind = socketserver.TCPServer.server_bind

    def named(port: int) -> bool:
        return port in audit.PORT_RULES or not net.unrecognised(net.PortResult(port, "open", "unknown"))

    def server_bind(server) -> None:
        asked = server.server_address
        bind(server)
        while asked[1] == 0 and named(server.server_address[1]):
            server.socket.close()
            server.socket, server.server_address = socket.socket(server.address_family), asked
            bind(server)

    monkeypatch.setattr(socketserver.TCPServer, "server_bind", server_bind)


@pytest.fixture(autouse=True)
def patience(monkeypatch):
    """A busy computer may take more than two seconds to answer itself."""
    monkeypatch.setattr(net, "GUESS_TIMEOUT", 10.0)
