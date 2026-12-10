"""Jenkins by its X-Jenkins header: releases whose CLI reads any file (CVE-2024-23897)."""

from __future__ import annotations

import pytest
from test_git_exposed import LAN, WAN, inspected, site

from redscan import audit
from redscan.net import PortResult

LOGIN = b"<html><head><title>Sign in [Jenkins]</title></head></html>"


def jenkins(version: str, status: int = 403) -> PortResult:
    return PortResult(8080, "open", "http-proxy", http={
        "status": status, "headers": {"x-jenkins": version, "server": "Jetty(10.0.18)"},
        "cookies": [], "title": "Sign in [Jenkins]"})


def test_the_header_is_kept_even_on_the_login_page(request):
    extra = b"X-Jenkins: 2.426.2\r\nContent-Length: %d\r\n" % len(LOGIN)
    port = site(request, {"/": (403, LOGIN, extra)})
    assert inspected(port).http["headers"]["x-jenkins"] == "2.426.2"


@pytest.mark.parametrize("version, flagged", [
    ("2.441", True), ("2.442", False), ("2.479", False),              # weekly releases
    ("2.426.2", True), ("2.426.3", False), ("2.440.1", False),        # LTS
    ("2.414.3", True), ("2.60.3", True), ("1.651.3", True),
    ("2.479.1 (CloudBees CI)", False), ("2.426.2-rc", True),
    ("", False), ("unknown", False),
])
def test_releases_before_the_fix_are_flagged(version, flagged):
    found = [f for f in audit.analyze(LAN, [jenkins(version)]) if f.id == "jenkins-file-read"]
    assert [f.severity for f in found] == (["high"] if flagged else [])


def test_the_finding_quotes_the_header():
    finding, = [f for f in audit.analyze(WAN, [jenkins("2.426.2")])
                if f.id == "jenkins-file-read"]
    assert (finding.severity, finding.cwe) == ("critical", "CWE-22")
    assert finding.detail.startswith("Its X-Jenkins header says 2.426.2. Its CLI expands")
