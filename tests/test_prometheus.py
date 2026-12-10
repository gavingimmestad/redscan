"""Prometheus that answers its API, and so its metrics and targets, without a login."""

from __future__ import annotations

import pytest
from test_git_exposed import LAN, WAN, site

from redscan import audit, net
from redscan.net import PortResult

ASKED = "/api/v1/status/buildinfo"
# What Prometheus 2.45.0 answers
BUILD = (b'{"status":"success","data":{"version":"2.45.0","revision":"8ef767e396bf8445f009f945b0'
         b'162fd71827f445","branch":"HEAD","buildUser":"root@920118f645b7","buildDate":'
         b'"20230623-15:09:49","goVersion":"go1.20.5"}}')
OPEN = {"open": True, "asked": "GET /api/v1/status/buildinfo", "reply": "its build",
        "version": "Prometheus 2.45.0"}


def test_a_build_given_without_a_login_means_open(request):
    port = site(request, {ASKED: (200, BUILD, None)})
    assert net.prometheus_login("127.0.0.1", port, timeout=1.0) == OPEN


@pytest.mark.parametrize("page", [
    (401, b"Unauthorized\n", b"WWW-Authenticate: Basic\r\nContent-Length: 13\r\n"),
    (200, b"<html><title>Cockpit</title></html>", None),       # Cockpit also takes 9090
    (200, b'{"status":"error","errorType":"bad_data","error":"x"}', None),
    (404, b"404 page not found\n", None),
])
def test_anything_else_settles_nothing(request, page):
    assert net.prometheus_login("127.0.0.1", site(request, {ASKED: page}), timeout=1.0) is None


def test_inspection_asks_the_prometheus_port_and_keeps_its_version(request, monkeypatch):
    assert 9090 in net.DATASTORE_PORTS
    port = site(request, {ASKED: (200, BUILD, None)})
    monkeypatch.setattr(net, "_PROMETHEUS_PORTS", {port})
    result = PortResult(port, "open", "prometheus")
    net.inspect_datastore("127.0.0.1", result, timeout=1.0)
    assert (result.datastore, result.version) == (OPEN, "Prometheus 2.45.0")


def test_an_open_prometheus_takes_the_place_of_the_console_guess():
    found = {f.id: (f.severity, f.detail) for f in
             audit.analyze(WAN, [PortResult(9090, "open", "prometheus", datastore=OPEN)])}
    assert "exposed-admin-console" not in found
    severity, detail = found["datastore-no-login"]
    assert severity == "critical" and detail.startswith(
        "It answered GET /api/v1/status/buildinfo with its build without a login.")
    lan = audit.analyze(LAN, [PortResult(9090, "open", "prometheus", datastore=OPEN)])
    assert [f.severity for f in lan if f.id == "datastore-no-login"] == ["high"]
    assert [f.id for f in audit.analyze(LAN, [PortResult(9090, "open", "prometheus")])] == [
        "exposed-admin-console"]
