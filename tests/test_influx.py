"""InfluxDB: whether it lists its databases without a login, and its version either way."""

from __future__ import annotations

import pytest
from test_git_exposed import LAN, WAN, site

from redscan import audit, net
from redscan.net import PortResult

ASKED = "/query?q=SHOW+DATABASES"
DATABASES = (b'{"results":[{"statement_id":0,"series":[{"name":"databases","columns":["name"],'
             b'"values":[["_internal"],["home_assistant"]]}]}]}')
REFUSED = b'{"error":"unable to parse authentication credentials"}'


def influx(version: bytes) -> bytes:
    return b"X-Influxdb-Version: " + version + b"\r\nContent-Length: %d\r\n"


@pytest.mark.parametrize("page, facts", [
    ((200, DATABASES, influx(b"1.8.10") % len(DATABASES)),
     {"open": True, "reply": "its list of databases", "version": "InfluxDB 1.8.10"}),
    ((401, REFUSED, influx(b"1.8.10") % len(REFUSED)),
     {"open": False, "reply": "HTTP 401", "version": "InfluxDB 1.8.10"}),
    ((401, b"{}", influx(b"v2.7.4") % 2),
     {"open": False, "reply": "HTTP 401", "version": "InfluxDB 2.7.4"}),
])
def test_the_verdict_and_version(request, page, facts):
    port = site(request, {ASKED: page})
    assert net.influx_login("127.0.0.1", port, timeout=1.0) == {"asked": "SHOW DATABASES",
                                                                **facts}


@pytest.mark.parametrize("page", [
    (200, DATABASES, b""),                                   # not InfluxDB: no version header
    (200, b"<html></html>", influx(b"1.8.10") % 13),         # InfluxDB, but not an answer
    (500, b"{}", influx(b"1.8.10") % 2),
])
def test_anything_else_settles_nothing(request, page):
    assert net.influx_login("127.0.0.1", site(request, {ASKED: page}), timeout=1.0) is None


def test_inspection_fills_the_verdict_and_version(request, monkeypatch):
    assert 8086 in net.DATASTORE_PORTS
    port = site(request, {ASKED: (200, DATABASES, influx(b"1.8.10") % len(DATABASES))})
    monkeypatch.setattr(net, "_INFLUX_PORTS", {port})
    result = PortResult(port, "open", "influxdb")
    net.inspect_datastore("127.0.0.1", result, timeout=1.0)
    assert result.datastore["open"] is True and result.version == "InfluxDB 1.8.10"


def findings(target, facts: dict) -> dict[str, tuple[str, str]]:
    result = PortResult(8086, "open", "influxdb", datastore=facts)
    return {f.id: (f.severity, f.detail) for f in audit.analyze(target, [result])}


def test_no_login_is_flagged_and_a_login_is_an_exposed_database():
    open_ = {"open": True, "asked": "SHOW DATABASES", "reply": "its list of databases"}
    severity, detail = findings(WAN, open_)["datastore-no-login"]
    assert severity == "critical" and detail.startswith(
        "It answered SHOW DATABASES with its list of databases without a login.")
    shut = {"open": False, "asked": "SHOW DATABASES", "reply": "HTTP 401"}
    assert findings(LAN, shut)["exposed-database"][0] == "low"
