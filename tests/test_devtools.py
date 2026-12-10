"""Node.js and Chrome debuggers anyone can reach, by what /json/version says they are."""

from __future__ import annotations

import pytest
from test_git_exposed import LAN, WAN, site

from redscan import audit, net
from redscan.net import PortResult

NODE = b'{\n  "Browser": "node.js/v24.18.0",\n  "Protocol-Version": "1.1"\n} '   # as Node 24 sends
CHROME = (b'{"Browser": "Chrome/120.0.6099.109", "Protocol-Version": "1.3", '
          b'"webSocketDebuggerUrl": "ws://127.0.0.1:9222/devtools/browser/x"}')


@pytest.mark.parametrize("body, browser, version", [
    (NODE, "node.js/v24.18.0", "Node.js 24.18.0"),
    (CHROME, "Chrome/120.0.6099.109", "Chrome 120.0.6099.109"),
])
def test_a_debugger_says_what_it_is(request, body, browser, version):
    hosts: list = []
    port = site(request, {"/json/version": (200, body, None)}, hosts=hosts)
    result = PortResult(port, "open", "node-inspector")
    net.inspect_devtools("127.0.0.1", result, "devbox.example.test", timeout=1.0)
    assert (result.devtools, result.version) == ({"browser": browser}, version)
    assert hosts == ["127.0.0.1"]           # a name in Host is turned away, against rebinding


@pytest.mark.parametrize("page", [
    (400, b"WebSockets request was expected\r\n", None),
    (200, b'{"Browser": "node.js/v24.18.0"}', None),            # no Protocol-Version
    (200, b"<html><title>Home</title></html>", None),
    (404, b"not found", None),
])
def test_anything_else_settles_nothing(request, page):
    port = site(request, {"/json/version": page})
    assert net.devtools_version("127.0.0.1", port, timeout=1.0) is None
    result = PortResult(port, "open", "node-inspector")
    net.inspect_devtools("127.0.0.1", result, timeout=1.0)
    assert (result.devtools, result.version) == (None, None)


def test_inspection_asks_the_debugger_ports(request, monkeypatch):
    assert {9222, 9229} <= net.DEVTOOLS_PORTS
    assert not net.unrecognised(PortResult(9229, "open", "x"))      # named, so never guessed at
    port = site(request, {"/json/version": (200, NODE, None)})
    monkeypatch.setattr(net, "DEVTOOLS_PORTS", {port})
    monkeypatch.setattr(net, "unrecognised", lambda result: False)   # no TLS or HTTP guessing
    result = PortResult(port, "open", "node-inspector")
    net.inspect_ports(LAN, [result])
    assert result.devtools == {"browser": "node.js/v24.18.0"}


def test_a_debugger_that_answers_is_flagged():
    result = PortResult(9229, "open", "node-inspector", version="Node.js 24.18.0",
                        devtools={"browser": "node.js/v24.18.0"})
    finding, = [f for f in audit.analyze(WAN, [result]) if f.id == "debugger-exposed"]
    assert (finding.severity, finding.cwe) == ("critical", "CWE-489")
    assert finding.detail.startswith("It answered GET /json/version as node.js/v24.18.0.")
    assert [f.severity for f in audit.analyze(LAN, [result])
            if f.id == "debugger-exposed"] == ["high"]
    assert "eol-software" not in {f.id for f in audit.analyze(LAN, [result])}


@pytest.mark.parametrize("version, ended", [
    ("Node.js 20.11.0", "the 20 branch ended 2026-04-30"),
    ("Node.js 16.20.2", "the 16 branch ended 2023-09-11"),
    ("Node.js 22.12.0", None),
    ("Node.js 2.5.0", None),                                    # io.js: not in the table
])
def test_node_past_its_end_of_life_is_flagged(version, ended):
    result = PortResult(9229, "open", "node-inspector", version=version)
    found = [f.detail for f in audit.analyze(LAN, [result]) if f.id == "eol-software"]
    assert found == ([f"It announces {version} ({ended}). Distributions often backport "
                      "fixes without changing the number, so check the package."]
                     if ended else [])
