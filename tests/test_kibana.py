"""Kibana that shows its saved objects, and so Elasticsearch's data, without a login."""

from __future__ import annotations

import pytest
from test_git_exposed import LAN, WAN, site

from redscan import audit, net
from redscan.net import PortResult

ASKED = "/api/saved_objects/_find?type=index-pattern&per_page=1"
KIBANA = b"kbn-name: kibana\r\nContent-Length: %d\r\n"
FOUND = b'{"page":1,"per_page":1,"total":0,"saved_objects":[]}'
LOGIN = b'{"statusCode":401,"error":"Unauthorized","message":"Unauthorized"}'


def test_saved_objects_without_a_login_mean_open(request):
    port = site(request, {ASKED: (200, FOUND, KIBANA % len(FOUND))})
    assert net.kibana_login("127.0.0.1", port, timeout=1.0) == {
        "open": True, "asked": "GET /api/saved_objects/_find", "reply": "its saved objects"}


@pytest.mark.parametrize("page", [
    (401, LOGIN, KIBANA % len(LOGIN)),             # wants a login, as it should
    (200, FOUND, b""),                             # no kbn-name: not Kibana
    (200, b"<html></html>", KIBANA % 13),
])
def test_anything_else_settles_nothing(request, page):
    assert net.kibana_login("127.0.0.1", site(request, {ASKED: page}), timeout=1.0) is None


def test_inspection_asks_the_kibana_port(request, monkeypatch):
    assert 5601 in net.DATASTORE_PORTS
    port = site(request, {ASKED: (200, FOUND, KIBANA % len(FOUND))})
    monkeypatch.setattr(net, "_KIBANA_PORTS", {port})
    result = PortResult(port, "open", "kibana")
    net.inspect_datastore("127.0.0.1", result, timeout=1.0)
    assert result.datastore["open"] is True


def test_an_open_kibana_is_flagged():
    facts = {"open": True, "asked": "GET /api/saved_objects/_find", "reply": "its saved objects"}
    found = {f.id: (f.severity, f.detail) for f in
             audit.analyze(WAN, [PortResult(5601, "open", "kibana", datastore=facts)])}
    severity, detail = found["datastore-no-login"]
    assert severity == "critical" and detail.startswith(
        "It answered GET /api/saved_objects/_find with its saved objects without a login.")
    lan = audit.analyze(LAN, [PortResult(5601, "open", "kibana", datastore=facts)])
    assert [f.severity for f in lan if f.id == "datastore-no-login"] == ["high"]
