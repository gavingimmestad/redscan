"""Hadoop YARN and Apache Flink: REST APIs that run anyone's job when they need no login."""

from __future__ import annotations

import pytest
from test_git_exposed import HOME, LAN, WAN, inspected, site

from redscan import audit, net
from redscan.net import PortResult

CLUSTER_INFO = (b'{"clusterInfo":{"id":1733800000000,"startedOn":1733800000000,'
                b'"state":"STARTED","haState":"ACTIVE","resourceManagerVersion":"3.3.6",'
                b'"resourceManagerBuildVersion":"3.3.6 from 1be78238728 by ubuntu source '
                b'checksum 5652179ad55f76cb287d9c633bb53bbd","hadoopVersion":"3.3.6"}}')
FLINK_CONFIG = (b'{"refresh-interval":3000,"timezone-name":"Coordinated Universal Time",'
                b'"timezone-offset":0,"flink-version":"1.18.1","flink-revision":"a8c8b1c @ '
                b'2024-01-11T13:25:35+01:00","features":{"web-submit":true,"web-cancel":false}}')
DASHBOARD = b"<html><head><title>Apache Flink Web Dashboard</title></head></html>"


def test_yarn_on_its_port_gives_its_version(request, monkeypatch):
    port = site(request, {"/": (302, b"", b"Location: /cluster\r\nContent-Length: 0\r\n"),
                          "/ws/v1/cluster/info": (200, CLUSTER_INFO, b"")})
    monkeypatch.setattr(net, "YARN_PORTS", {port})
    result = inspected(port)
    assert result.http["job_api"] == "Hadoop YARN 3.3.6" == result.version


@pytest.mark.parametrize("on_its_port, front", [(True, HOME), (False, DASHBOARD)])
def test_flink_on_its_port_or_by_its_title_gives_its_version(request, monkeypatch, on_its_port,
                                                             front):
    port = site(request, {"/": (200, front, b""), "/config": (200, FLINK_CONFIG, b"")})
    monkeypatch.setattr(net, "FLINK_PORTS", {port} if on_its_port else set())
    assert inspected(port).http["job_api"] == "Apache Flink 1.18.1"


@pytest.mark.parametrize("pages", [
    {"/": (200, HOME, b""), "/ws/v1/cluster/info": (401, b"", b"WWW-Authenticate: Negotiate\r\n"
                                                    b"Content-Length: 0\r\n")},   # Kerberos
    {"/": (200, HOME, b""), "/ws/v1/cluster/info": (200, b'{"resourceManagerVersion":"3.3.6"}',
                                                    b"")},
    {"/": (200, HOME, b""), "/config": (200, FLINK_CONFIG, b"")},   # neither port nor title
    {"/": (200, DASHBOARD, b""), "/config": (404, b"not found", b"")},
])
def test_anything_else_is_left_alone(request, monkeypatch, pages):
    port = site(request, pages)
    if "/ws/v1/cluster/info" in pages:
        monkeypatch.setattr(net, "YARN_PORTS", {port})
    assert "job_api" not in inspected(port).http


def test_a_job_api_open_to_anyone_is_flagged():
    def cluster(jobs: str | None) -> PortResult:
        http = {"status": 200, "headers": {}, "cookies": [], "title": None}
        return PortResult(8088, "open", "http-alt", http={**http, "job_api": jobs} if jobs
                          else http)

    finding, = [f for f in audit.analyze(WAN, [cluster("Hadoop YARN 3.3.6")])
                if f.id == "job-api-no-auth"]
    assert (finding.severity, finding.attack, finding.cwe) == ("critical", "T1190", "CWE-306")
    assert finding.detail.startswith("Hadoop YARN 3.3.6 answered its REST API without a login.")
    assert [f.severity for f in audit.analyze(LAN, [cluster("Apache Flink 1.18.1")])
            if f.id == "job-api-no-auth"] == ["high"]
    assert "job-api-no-auth" not in {f.id for f in audit.analyze(LAN, [cluster(None)])}
