"""Grafana: its version from /api/health, its end of life, and CVE-2021-43798."""

from __future__ import annotations

from datetime import date

import pytest
from test_git_exposed import HOME, LAN, WAN, inspected, site

from redscan import audit, net
from redscan.net import PortResult

TO_LOGIN = (302, b"", b"Location: /login\r\nContent-Length: 0\r\n")


def health(version: bytes) -> tuple:
    body = b'{"commit": "03f502a94d", "database": "ok", "version": "%s"}' % version
    return 200, body, b""


@pytest.mark.parametrize("front", [
    TO_LOGIN,
    (302, b"", b"Location: https://ops.example.test/grafana/login\r\nContent-Length: 0\r\n"),
    (200, b"<html><title>Grafana</title></html>", b""),
])
def test_the_version_comes_from_the_health_check(request, front):
    result = inspected(site(request, {"/": front, "/api/health": health(b"10.4.2")}))
    assert result.http["app"] == "Grafana 10.4.2" and result.version == "Grafana 10.4.2"


def test_behind_nginx_the_version_column_keeps_nginx(request):
    front = (302, b"", b"Server: nginx/1.24.0\r\nLocation: /login\r\nContent-Length: 0\r\n")
    result = inspected(site(request, {"/": front, "/api/health": health(b"11.2.0")}))
    assert result.version == "nginx 1.24.0" and result.http["app"] == "Grafana 11.2.0"


@pytest.mark.parametrize("pages", [
    {"/": TO_LOGIN, "/api/health": (200, b'{"status": "ok", "version": "1.2.3"}', b"")},
    {"/": TO_LOGIN},
    {"/": (200, HOME, b""), "/api/health": health(b"10.4.2")},     # doesn't look like Grafana
])
def test_anything_else_is_left_alone(request, pages):
    assert "app" not in inspected(site(request, pages)).http


def findings(target, app: str) -> dict[str, tuple[str, str]]:
    result = PortResult(3000, "open", "http",
                        http={"status": 302, "headers": {}, "app": app})
    return {f.id: (f.severity, f.detail) for f in audit.analyze(target, [result])}


@pytest.mark.parametrize("app, ended", [
    ("Grafana 10.4.2", "Grafana 10.4.2 (the 10.4 branch ended 2025-06-05)"),
    ("Grafana 8.5.27", "Grafana 8.5.27 (the 8 branch ended 2023-06-09)"),
    ("Grafana 12.4.1", None),
])
def test_an_ended_branch_is_flagged(monkeypatch, app, ended):
    monkeypatch.setattr(audit, "_today", lambda: date(2026, 12, 9))
    found = findings(LAN, app).get("eol-software")
    assert (found[1] if found else None) == (
        f"It announces {ended}. Distributions often backport fixes without changing the "
        "number, so check the package." if ended else None)


@pytest.mark.parametrize("app, flagged", [
    ("Grafana 8.0.0-beta1", True), ("Grafana 8.0.6", True), ("Grafana 8.0.7", False),
    ("Grafana 8.1.7", True), ("Grafana 8.1.8", False), ("Grafana 8.2.6", True),
    ("Grafana 8.2.7", False), ("Grafana 8.3.0", True), ("Grafana 8.3.1", False),
    ("Grafana 7.5.17", False), ("Grafana 8.4.0", False), ("Grafana 18.0.1", False),
])
def test_cve_2021_43798_takes_the_fixed_releases_into_account(app, flagged):
    found = findings(LAN, app).get("grafana-file-read")
    assert bool(found) == flagged
    if flagged:
        assert found[0] == "high" and findings(WAN, app)["grafana-file-read"][0] == "critical"
        assert found[1].startswith(f"It announces {app.split('-')[0]}. A plugin URL")


@pytest.mark.parametrize("search, anonymous", [
    ((200, b'[{"id":1,"uid":"a1","title":"Plant floor","type":"dash-db"}]', b""), True),
    ((200, b"[]", b""), True),                     # anonymous on, nothing in its org yet
    ((401, b'{"message":"Unauthorized"}', b""), False),
    ((404, b"not found", b""), None),
])
def test_anonymous_access_is_asked_once_it_is_known_to_be_grafana(request, search, anonymous):
    pages = {"/": TO_LOGIN, "/api/health": health(b"10.4.2"), "/api/search?limit=1": search}
    assert inspected(site(request, pages)).http.get("grafana_anonymous") is anonymous


def test_anonymous_access_is_flagged():
    def grafana(anonymous: bool) -> PortResult:
        return PortResult(3000, "open", "dev-http", http={
            "status": 302, "headers": {"location": "/login"}, "cookies": [], "title": None,
            "app": "Grafana 10.4.2", "grafana_anonymous": anonymous})

    finding, = [f for f in audit.analyze(WAN, [grafana(True)]) if f.id == "grafana-anonymous"]
    assert (finding.severity, finding.cwe) == ("high", "CWE-306")
    assert finding.detail.startswith("GET /api/search listed dashboards without a login.")
    assert [f.severity for f in audit.analyze(LAN, [grafana(True)])
            if f.id == "grafana-anonymous"] == ["medium"]
    assert "grafana-anonymous" not in {f.id for f in audit.analyze(LAN, [grafana(False)])}
