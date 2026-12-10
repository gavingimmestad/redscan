"""Spring Boot actuators that list endpoints handing out memory, settings or control."""

from __future__ import annotations

import json

import pytest
from test_git_exposed import HOME, LAN, WAN, inspected, site

from redscan import audit
from redscan.net import PortResult


def index(*names: str) -> bytes:
    """An /actuator index as Spring Boot 3 writes it, templated links and all."""
    links = {"self": "/actuator"}
    for name in names:
        links[name] = f"/actuator/{name}"
        links[f"{name}-path"] = f"/actuator/{name}/{{*path}}"
    return json.dumps({"_links": {key: {"href": f"http://localhost:8080{path}",
                                        "templated": "{" in path}
                                  for key, path in links.items()}}).encode()


def test_everything_exposed_is_listed_and_the_risky_ones_flagged(request):
    port = site(request, {"/": (200, HOME, b""),
                          "/actuator": (200, index("beans", "health", "env", "heapdump"), b"")})
    result = inspected(port)
    assert result.http["actuator"] == ["beans", "health", "env", "heapdump"]
    found = [(f.severity, f.detail) for f in audit.analyze(LAN, [result])
             if f.id == "spring-actuator-exposed"]
    assert len(found) == 1 and found[0][0] == "high"
    assert found[0][1].startswith("GET /actuator listed env, heapdump. Between them")
    assert [f.severity for f in audit.analyze(WAN, [result])
            if f.id == "spring-actuator-exposed"] == ["critical"]


def test_health_alone_is_how_spring_boot_ships_and_is_not_flagged(request):
    port = site(request, {"/": (200, HOME, b""), "/actuator": (200, index("health"), b"")})
    result = inspected(port)
    assert result.http["actuator"] == ["health"]
    assert "spring-actuator-exposed" not in {f.id for f in audit.analyze(WAN, [result])}


def test_a_chunked_index_is_read_too(request):
    body = index("env")
    chunked = b"%x\r\n%s\r\n0\r\n\r\n" % (len(body), body)
    port = site(request, {"/": (200, HOME, b""),
                          "/actuator": (200, chunked, b"Transfer-Encoding: chunked\r\n")})
    assert inspected(port).http["actuator"] == ["env"]


@pytest.mark.parametrize("pages, fallback", [
    ({"/": (200, HOME, b"")}, None),                                     # 404
    ({}, (200, HOME, b"")),                                              # every path, one page
    ({"/": (200, HOME, b""), "/actuator": (401, b'{"_links":{}}', b"")}, None),
    ({"/": (200, HOME, b""), "/actuator": (200, b'{"status":"UP"}', b"")}, None),
])
def test_anything_else_is_not_an_actuator(request, pages, fallback):
    assert "actuator" not in inspected(site(request, pages, fallback)).http


def test_the_finding_names_only_the_risky_endpoints():
    result = PortResult(8080, "open", "http", http={
        "status": 200, "headers": {}, "cookies": [], "title": None,
        "actuator": ["beans", "mappings", "shutdown", "metrics", "gateway"]})
    finding, = [f for f in audit.analyze(LAN, [result]) if f.id == "spring-actuator-exposed"]
    assert finding.detail.startswith("GET /actuator listed shutdown, gateway.")
    assert (finding.attack, finding.cwe) == ("T1552", "CWE-200")
