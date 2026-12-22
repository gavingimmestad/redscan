"""Ollama, Consul, Nomad and the kubelet: APIs that let anyone in unless told otherwise."""

from __future__ import annotations

import pytest
from test_git_exposed import HOME, LAN, WAN, inspected, site

from redscan import audit, net
from redscan.net import PortResult

CONSUL = (b'{"Config":{"Datacenter":"dc1","PrimaryDatacenter":"dc1","NodeName":"foobar",'
          b'"NodeID":"9d754d17-d864-b1d3-e758-f3fe25a9874f","Server":true,"Revision":"deadbeef",'
          b'"Version":"1.0.0"},"DebugConfig":{},"Coord":{},"Member":{},"Meta":{}}')
NOMAD_OLD = (b'{"config":{"ACL":{"Enabled":false},"BindAddr":"127.0.0.1","Version":"0.5.5",'
             b'"VersionPrerelease":"dev"},"member":{},"stats":{}}')
NOMAD_NEW = (b'{"config":{"ACL":{"Enabled":false},"Version":{"Revision":"","Version":"1.5.0",'
             b'"VersionMetadata":""}},"member":{},"stats":{}}')
PODS = (b'{"kind":"PodList","apiVersion":"v1","metadata":{},"items":[{"spec":{"containers":'
        b'[{"env":[{"name":"DB_PASSWORD","value":"hunter2"}]}]}}]}')


def asked(request, monkeypatch, port: int, page: tuple, tls: bool = False) -> PortResult:
    """What inspecting one of these services finds, moved from ``port`` to a free one."""
    service, path, answer = net.OPEN_APIS[port]
    moved = site(request, {"/": (200, HOME, b""), path: page}, tls=tls)
    monkeypatch.setattr(net, "OPEN_APIS", {moved: (service, path, answer)})
    return inspected(moved)


@pytest.mark.parametrize("port, body, version", [
    (11434, b'{"version":"0.12.6"}', "Ollama 0.12.6"),
    (8500, CONSUL, "Consul 1.0.0"),
    (4646, NOMAD_OLD, "Nomad 0.5.5"),
    (4646, NOMAD_NEW, "Nomad 1.5.0"),
])
def test_an_answer_without_a_login_gives_the_version(request, monkeypatch, port, body, version):
    result = asked(request, monkeypatch, port, (200, body, b""))
    assert result.http["open_api"]["version"] == version == result.version


@pytest.mark.parametrize("port, tls", [(10250, True), (10255, False)])
def test_a_kubelet_is_recognised_and_its_pods_are_not_kept(request, monkeypatch, port, tls):
    service = net.OPEN_APIS[port][0]
    result = asked(request, monkeypatch, port, (200, PODS, b""), tls)
    assert result.http["open_api"] == {"service": service, "asked": "/pods", "version": None}
    assert "hunter2" not in repr(result)


@pytest.mark.parametrize("port, page", [
    (10250, (401, b"Unauthorized", b"")),
    (8500, (403, CONSUL, b"")),                            # the right words, but refused
    (4646, (403, b"Permission denied", b"")),
    (11434, (200, b'{"version":"0.12.6","app":"another"}', b"")),
    (8500, (200, HOME, b"")),
])
def test_a_refusal_or_another_service_is_left_alone(request, monkeypatch, port, page):
    assert "open_api" not in asked(request, monkeypatch, port, page).http


def test_another_port_is_not_asked(request):
    port = site(request, {"/": (200, HOME, b""), "/v1/agent/self": (200, CONSUL, b"")})
    assert "open_api" not in inspected(port).http


@pytest.mark.parametrize("port, rule, lan, wan", [
    (11434, "model-server-no-auth", "medium", "high"),
    (10250, "kubelet-no-auth", "high", "critical"),
    (10255, "kubelet-read-only", "medium", "high"),
    (8500, "cluster-api-no-acl", "high", "critical"),
    (4646, "cluster-api-no-acl", "high", "critical"),
])
def test_each_gets_its_own_finding(port, rule, lan, wan):
    service, path, _ = net.OPEN_APIS[port]
    http = {"status": 200, "headers": {}, "cookies": [], "title": None,
            "open_api": {"service": service, "asked": path, "version": None}}
    for target, severity in ((LAN, lan), (WAN, wan)):
        finding, = [f for f in audit.analyze(target, [PortResult(port, "open", "x", http=http)])
                    if f.id == rule]
        assert finding.severity == severity
        assert finding.detail.startswith(f"{service} answered GET {path} without a login. ")


def test_all_of_them_are_scanned_by_default_and_inspected():
    assert net.OPEN_APIS.keys() <= set(net.TOP_PORTS)
    assert net.OPEN_APIS.keys() <= net.HTTP_PORTS | net.TLS_PORTS
    assert {service for service, *_ in net.OPEN_APIS.values()} == audit.OPEN_API_RULES.keys()
