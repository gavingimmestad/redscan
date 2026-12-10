"""Docker registries that list, and so hand out, their images without a login."""

from __future__ import annotations

import pytest
from test_git_exposed import LAN, WAN, site

from redscan import audit, net
from redscan.net import PortResult, Target

ASKED = "/v2/_catalog?n=20"
REGISTRY = b"Docker-Distribution-Api-Version: registry/2.0\r\nContent-Length: %d\r\n"
CATALOG = b'{"repositories":["shop/api","shop/web","tools/backup"]}'


@pytest.mark.parametrize("page, facts", [
    ((200, CATALOG, REGISTRY % len(CATALOG)),
     {"open": True, "repositories": ["shop/api", "shop/web", "tools/backup"]}),
    ((200, b'{"repositories":[]}', REGISTRY % 19), {"open": True, "repositories": []}),
    ((401, b'{"errors":[]}', REGISTRY % 13), {"open": False}),
])
def test_the_catalog_settles_it(request, page, facts):
    port = site(request, {ASKED: page})
    assert net.registry_catalog("127.0.0.1", port, timeout=1.0) == facts


@pytest.mark.parametrize("page", [
    (200, CATALOG, b""),                                   # no registry header: not a registry
    (403, b"Forbidden", b""),                              # AirPlay on a Mac
    (404, b"{}", REGISTRY % 2),
])
def test_anything_else_settles_nothing(request, page):
    assert net.registry_catalog("127.0.0.1", site(request, {ASKED: page}), timeout=1.0) is None


def test_inspection_asks_the_registry_port(request, monkeypatch):
    assert 5000 in net.REGISTRY_PORTS
    port = site(request, {ASKED: (200, CATALOG, REGISTRY % len(CATALOG))})
    monkeypatch.setattr(net, "REGISTRY_PORTS", {port})
    monkeypatch.setattr(net, "unrecognised", lambda result: False)
    result = PortResult(port, "open", "upnp")
    net.inspect_ports(Target(raw="127.0.0.1", ip="127.0.0.1"), [result], timeout=1.0)
    assert result.registry["open"] is True


def findings(target, registry: dict | None) -> dict[str, tuple[str, str]]:
    result = PortResult(5000, "open", "upnp", registry=registry)
    return {f.id: (f.severity, f.detail) for f in audit.analyze(target, [result])}


def test_an_open_registry_is_flagged_with_what_it_listed():
    facts = {"open": True, "repositories": ["shop/api", "shop/web"]}
    severity, detail = findings(LAN, facts)["registry-no-auth"]
    assert severity == "high" and detail.startswith(
        "Without a login it listed repositories shop/api, shop/web. Anyone who reaches")
    assert findings(WAN, facts)["registry-no-auth"][0] == "critical"
    empty = findings(LAN, {"open": True, "repositories": []})["registry-no-auth"][1]
    assert empty.startswith("Without a login it listed an empty catalog.")


@pytest.mark.parametrize("registry", [None, {"open": False}])
def test_a_registry_that_wants_a_login_is_not(registry):
    assert "registry-no-auth" not in findings(LAN, registry)
