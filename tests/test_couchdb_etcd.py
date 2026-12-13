"""CouchDB that makes anyone an admin, and etcd that answers reads, without a login."""

from __future__ import annotations

import pytest
from test_git_exposed import LAN, WAN, site

from redscan import audit, net
from redscan.net import PortResult

# What CouchDB 2.3.1 says to GET /_session before an admin is set up, and after
PARTY = (b'{"ok":true,"userCtx":{"name":null,"roles":["_admin"]},"info":{"authentication_db":'
         b'"_users","authentication_handlers":["cookie","default"]}}')
NOBODY = (b'{"ok":true,"userCtx":{"name":null,"roles":[]},"info":{"authentication_db":'
          b'"_users","authentication_handlers":["cookie","default"]}}')
COUCH_OPEN = {"open": True, "asked": "GET /_session", "reply": "the _admin role",
              "version": "CouchDB 2.3.1"}


def couch(status: int, body: bytes, server: bytes = b"CouchDB/2.3.1 (Erlang OTP/19)") -> tuple:
    return status, body, b"Server: %s\r\nContent-Length: %d\r\n" % (server, len(body))


def test_an_admin_party_means_open(request):
    port = site(request, {"/_session": couch(200, PARTY)})
    assert net.couchdb_login("127.0.0.1", port, timeout=1.0) == COUCH_OPEN


@pytest.mark.parametrize("page, reply", [
    (couch(200, NOBODY), "no admin rights"),
    (couch(401, b'{"error":"unauthorized","reason":"Authentication required."}'), "HTTP 401"),
])
def test_an_admin_set_up_wants_a_login(request, page, reply):
    found = net.couchdb_login("127.0.0.1", site(request, {"/_session": page}), timeout=1.0)
    assert found == {**COUCH_OPEN, "open": False, "reply": reply}


def test_a_couchdb_that_hides_its_version_is_still_asked(request):
    # CouchDB 3 with server_header_versions = false says only "Server: CouchDB"
    port = site(request, {"/_session": couch(200, NOBODY, server=b"CouchDB")})
    assert net.couchdb_login("127.0.0.1", port, timeout=1.0) == {
        "open": False, "asked": "GET /_session", "reply": "no admin rights"}


@pytest.mark.parametrize("page", [
    couch(200, PARTY, server=b"nginx/1.24.0"),          # not CouchDB, whatever it says
    couch(404, b'{"error":"not_found"}'),
    couch(200, b"<html>no session here</html>"),
])
def test_anything_else_settles_nothing(request, page):
    assert net.couchdb_login("127.0.0.1", site(request, {"/_session": page}), timeout=1.0) is None


# etcd tells anyone its version, then counts its keys only for a caller it lets read
VERSION = b'{"etcdserver":"3.5.9","etcdcluster":"3.5.0"}'
COUNTED = (b'{"header":{"cluster_id":"14841639068965178418","member_id":"10276657743932975437",'
           b'"revision":"7","raft_term":"2"},"count":"3"}')
DENIED = (b'{"error":"etcdserver: user name is empty","code":3,'
          b'"message":"etcdserver: user name is empty"}')
ETCD_OPEN = {"open": True, "asked": "POST /v3/kv/range", "reply": "a count of its keys",
             "version": "etcd 3.5.9"}


def test_etcd_that_counts_its_keys_for_anyone_is_open(request):
    port = site(request, {"/version": (200, VERSION, None),
                          "POST /v3/kv/range": (200, COUNTED, None)})
    assert net.etcd_login("127.0.0.1", port, timeout=1.0) == ETCD_OPEN
    assert b'"count_only":true' in net._ETCD_COUNT          # never the keys themselves


def test_etcd_with_auth_enabled_wants_a_login(request):
    port = site(request, {"/version": (200, VERSION, None),
                          "POST /v3/kv/range": (400, DENIED, None)})
    assert net.etcd_login("127.0.0.1", port, timeout=1.0) == {
        **ETCD_OPEN, "open": False, "reply": "etcdserver: user name is empty"}


@pytest.mark.parametrize("release, gateway", [
    ("3.4.27", "/v3"), ("3.3.25", "/v3beta"), ("3.2.32", "/v3alpha")])
def test_older_etcd_is_asked_at_its_own_gateway(request, release, gateway):
    version = b'{"etcdserver":"%s","etcdcluster":"%s"}' % (release.encode(), release.encode())
    port = site(request, {"/version": (200, version, None),
                          f"POST {gateway}/kv/range": (200, COUNTED, None)})
    assert net.etcd_login("127.0.0.1", port, timeout=1.0) == {
        **ETCD_OPEN, "asked": f"POST {gateway}/kv/range", "version": f"etcd {release}"}


@pytest.mark.parametrize("pages", [
    {"/version": (404, b"404 page not found\n", None)},
    {"/version": (200, b'{"version":"1.2.3"}', None)},                     # some other service
    {"/version": (200, VERSION, None)},                     # gateway turned off: 404 on the POST
])
def test_etcd_settles_nothing_otherwise(request, pages):
    assert net.etcd_login("127.0.0.1", site(request, pages), timeout=1.0) is None


def test_inspection_asks_both_ports_and_keeps_their_versions(request, monkeypatch):
    assert {2379, 5984} <= net.DATASTORE_PORTS and {2379, 5984} <= set(net.TOP_PORTS)
    assert (net.SERVICES[2379], net.SERVICES[5984]) == ("etcd", "couchdb")
    port = site(request, {"/_session": couch(200, PARTY)})
    monkeypatch.setattr(net, "_COUCHDB_PORTS", {port})
    result = PortResult(port, "open", "couchdb")
    net.inspect_datastore("127.0.0.1", result, timeout=1.0)
    assert (result.datastore, result.version) == (COUCH_OPEN, "CouchDB 2.3.1")


@pytest.mark.parametrize("port, facts, said", [
    (5984, COUCH_OPEN, "It answered GET /_session with the _admin role without a login."),
    (2379, ETCD_OPEN, "It answered POST /v3/kv/range with a count of its keys without a login."),
])
def test_a_confirmed_open_store_takes_the_place_of_the_port_guess(port, facts, said):
    found = {f.id: (f.severity, f.detail) for f in
             audit.analyze(WAN, [PortResult(port, "open", net.SERVICES[port], datastore=facts)])}
    assert "unauthenticated-datastore" not in found
    severity, detail = found["datastore-no-login"]
    assert severity == "critical" and detail.startswith(said)
    assert [f.id for f in audit.analyze(LAN, [PortResult(port, "open", "x")])] == [
        "unauthenticated-datastore"]
    wanted = {**facts, "open": False}
    closed = audit.analyze(LAN, [PortResult(port, "open", "x", datastore=wanted)])
    assert [f.id for f in closed] == ["exposed-database"]
