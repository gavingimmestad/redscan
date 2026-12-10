"""LDAP: does a server show entries of its directory to a client that never bound?"""

from __future__ import annotations

import contextlib
import socketserver
import ssl
import threading
from pathlib import Path

import pytest

from redscan import audit, net
from redscan.net import PortResult, Target, _ber

LAN = Target(raw="127.0.0.1", ip="127.0.0.1")
WAN = Target(raw="8.8.8.8", ip="8.8.8.8")
BASE = b"dc=example,dc=com"


def entry(message: int, name: bytes, **attributes: list[bytes]) -> bytes:
    """A SearchResultEntry."""
    listed = b"".join(_ber(0x30, _ber(0x04, kind.encode()) + _ber(0x31, b"".join(
        _ber(0x04, value) for value in values))) for kind, values in attributes.items())
    return _ber(0x30, _ber(0x02, bytes([message])) + _ber(0x64, _ber(0x04, name)
                                                           + _ber(0x30, listed)))


def done(message: int, code: int = 0, text: bytes = b"") -> bytes:
    """A SearchResultDone."""
    return _ber(0x30, _ber(0x02, bytes([message])) + _ber(
        0x65, _ber(0x0A, bytes([code])) + _ber(0x04, b"") + _ber(0x04, text)))


ROOT_DSE = entry(1, b"", namingContexts=[BASE], supportedLDAPVersion=[b"3"]) + done(1)
AD_ROOT_DSE = entry(1, b"", namingContexts=[b"CN=Configuration,DC=corp,DC=test",
                                            b"DC=corp,DC=test"],
                    defaultNamingContext=[b"DC=corp,DC=test"]) + done(1)
PEOPLE = entry(2, BASE, objectClass=[]) + entry(2, b"ou=people," + BASE) + done(2, 4)
TOP_ONLY = entry(2, BASE) + done(2)
REFUSED = done(2, 1, b"000004DC: LdapErr: DSID-0C090A5C, comment: In order to perform "
                     b"this operation a successful bind must be completed on the connection")


def directory(request, root: bytes, search: bytes, heard: list | None = None,
              split: bool = False, tls: bool = False) -> int:
    """An LDAP server on loopback: ``root`` answers a root DSE search, ``search`` the rest."""
    class Handler(socketserver.BaseRequestHandler):
        def handle(self):
            with contextlib.suppress(OSError):
                asked = self.request.recv(4096)
                if heard is not None:
                    heard.append(asked)
                reply = root if b"\x04\x00\x0a\x01\x00" in asked else search
                if split:                    # in pieces, cut mid-message
                    for at in range(0, len(reply), 7):
                        self.request.sendall(reply[at:at + 7])
                else:
                    self.request.sendall(reply)

    server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), Handler)
    server.daemon_threads = True
    if tls:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(Path(__file__).with_name("selfsigned.pem"))
        server.socket = context.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True).start()
    request.addfinalizer(server.server_close)
    request.addfinalizer(server.shutdown)
    return server.server_address[1]


@pytest.mark.parametrize("split", [False, True])
def test_a_directory_that_shows_entries_without_a_bind_is_open(request, split):
    port = directory(request, ROOT_DSE, PEOPLE, split=split)
    assert net.ldap_anonymous("127.0.0.1", port, timeout=1.0) == {
        "base": "dc=example,dc=com", "open": True}


@pytest.mark.parametrize("search", [TOP_ONLY, REFUSED, done(2)])
def test_one_that_refuses_or_shows_only_its_top_is_not(request, search):
    port = directory(request, ROOT_DSE, search)
    assert net.ldap_anonymous("127.0.0.1", port, timeout=1.0) == {
        "base": "dc=example,dc=com", "open": False}


def test_active_directory_is_searched_at_its_default_naming_context(request):
    heard = []
    port = directory(request, AD_ROOT_DSE, REFUSED, heard)
    assert net.ldap_anonymous("127.0.0.1", port, timeout=1.0)["base"] == "DC=corp,DC=test"
    assert heard[1] == net._ldap_search(2, b"DC=corp,DC=test", 2, 2, (b"1.1",))


def test_the_searches_ask_for_two_entries_at_most_and_no_attributes(request):
    heard = []
    net.ldap_anonymous("127.0.0.1", directory(request, ROOT_DSE, PEOPLE, heard), timeout=1.0)
    assert heard[0] == bytes.fromhex(           # what ldapsearch -x -s base -b "" sends
        "304b020101634604000a01000a0100020100020100010100870b6f626a656374436c617373"
        "3026040e" + b"namingContexts".hex() + "0414" + b"defaultNamingContext".hex())
    assert heard[1].endswith(_ber(0x30, _ber(0x04, b"1.1")))            # no attributes
    assert b"\x02\x01\x02\x02\x01\x00\x01\x01\x00" in heard[1]           # size limit 2


@pytest.mark.parametrize("root", [done(1), entry(1, b"", vendorName=[b"x"]) + done(1),
                                  b"HTTP/1.1 400 Bad Request\r\n\r\n", b"\x30\x84"])
def test_a_server_that_names_no_directory_settles_nothing(request, root):
    port = directory(request, root, PEOPLE)
    assert net.ldap_anonymous("127.0.0.1", port, timeout=1.0) is None


def test_ldaps_is_asked_the_same_over_tls(request, monkeypatch):
    port = directory(request, ROOT_DSE, PEOPLE, tls=True)
    monkeypatch.setattr(net, "LDAPS_PORTS", {port})
    assert net.ldap_anonymous("127.0.0.1", port, timeout=1.0) == {
        "base": "dc=example,dc=com", "open": True}


def test_the_global_catalog_and_ldaps_are_asked_too():
    assert {389, 3268} <= net.LDAP_PORTS and {636, 3269} <= net.LDAPS_PORTS


def test_inspection_asks_the_ldap_port(request, monkeypatch):
    port = directory(request, ROOT_DSE, PEOPLE)
    monkeypatch.setattr(net, "LDAP_PORTS", {port})
    monkeypatch.setattr(net, "unrecognised", lambda result: False)   # no TLS or HTTP guessing
    result = PortResult(port, "open", "ldap")
    net.inspect_ports(LAN, [result], timeout=1.0)
    assert result.ldap == {"base": "dc=example,dc=com", "open": True}


# --- The audit ------------------------------------------------------------------

def ids(target: Target, ldap: dict | None) -> dict[str, str]:
    result = PortResult(389, "open", "ldap", ldap=ldap)
    return {finding.id: finding.severity for finding in audit.analyze(target, [result])}


def test_an_open_directory_is_flagged_beside_the_port_rule():
    facts = {"base": "dc=example,dc=com", "open": True}
    assert ids(LAN, facts) == {"ldap-anonymous-read": "medium", "exposed-ldap": "low"}
    assert ids(WAN, facts) == {"ldap-anonymous-read": "high", "exposed-ldap": "high"}
    finding = audit.analyze(LAN, [PortResult(389, "open", "ldap", ldap=facts)])[0]
    assert finding.detail.startswith("Without a bind, it showed entries under "
                                     "dc=example,dc=com. Anyone can list")


@pytest.mark.parametrize("ldap", [None, {"base": "dc=example,dc=com", "open": False}])
def test_otherwise_only_the_port_rule(ldap):
    assert ids(LAN, ldap) == {"exposed-ldap": "low"}
