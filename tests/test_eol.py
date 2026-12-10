"""The end-of-life rule: release branches that no longer get security fixes."""

from __future__ import annotations

from datetime import date

import pytest

from redscan import audit
from redscan.net import PortResult, Target

LAN = Target(raw="10.0.0.5", ip="10.0.0.5")
WAN = Target(raw="8.8.8.8", ip="8.8.8.8")


@pytest.fixture(autouse=True)
def today(monkeypatch):
    monkeypatch.setattr(audit, "_today", lambda: date(2026, 12, 2))


def eol(server: str | None = None, powered: str | None = None,
        target: Target = LAN) -> list[audit.Finding]:
    headers = {key: value for key, value in (("server", server), ("x-powered-by", powered))
               if value}
    result = PortResult(80, "open", "http", http={"status": 200, "headers": headers})
    return [f for f in audit.analyze(target, [result]) if f.id == "eol-software"]


def test_every_ended_product_in_the_headers_goes_in_one_finding():
    [finding] = eol("Apache/2.2.15 (CentOS) OpenSSL/1.0.2k-fips PHP/5.4.16")
    assert finding.severity == "low" and finding.port == 80
    assert "Apache 2.2.15 (the 2.2 branch ended 2017-07-11)" in finding.detail
    assert "OpenSSL 1.0.2k-fips (the 1.0.2 branch ended 2019-12-31)" in finding.detail
    assert "PHP 5.4.16 (the 5.4 branch ended 2015-09-14)" in finding.detail
    assert "check the package" in finding.detail


def test_severity_rises_on_the_internet():
    assert eol("nginx/1.18.0 (Ubuntu)", target=WAN)[0].severity == "medium"


@pytest.mark.parametrize("server, branch", [
    ("nginx/1.20.1", "1.20"),          # not 1.2
    ("nginx/1.2.9", "1.2"),
    ("Apache/2.2.34", "2.2"),
    ("Microsoft-IIS/7.5", "7.5"),
    ("Microsoft-IIS/8.0", "8.0"),
    ("Boa/0.94.14rc21", "0.94"),      # the web server of many cameras, abandoned in 2005
])
def test_the_version_lands_in_its_own_branch(server, branch):
    assert f"the {branch} branch" in eol(server)[0].detail


def test_openssl_takes_the_longest_branch_that_fits():
    assert "the 1.1.1 branch" in eol("Apache/2.4.58 OpenSSL/1.1.1w")[0].detail


@pytest.mark.parametrize("server", [
    "nginx/1.30.0",                    # the stable branch
    "nginx/1.33.1",                    # a branch newer than the table
    "Apache/2.4.62 (Debian)",
    "Microsoft-IIS/10.0",
    "Apache-Coyote/1.1",               # Tomcat, not Apache httpd
    "openresty/1.21.4.1",
    "nginx",                           # no version, nothing to judge
])
def test_supported_unknown_and_unversioned_servers_are_left_alone(server):
    assert eol(server) == []


def test_x_powered_by_counts_and_a_future_end_waits_for_its_day(monkeypatch):
    assert eol(powered="PHP/8.4.10") == []
    monkeypatch.setattr(audit, "_today", lambda: date(2028, 12, 31))
    assert "the 8.4 branch ended 2028-12-31" in eol(powered="PHP/8.4.10")[0].detail


def test_no_headers_no_finding():
    assert eol() == []


def test_the_table_is_well_formed():
    for product, branches in audit._END_OF_LIFE.items():
        assert audit._ANNOUNCED.match(f"{product}/1.0"), product
        for branch, day in branches.items():
            assert date.fromisoformat(day) and branch[0].isdigit()


def test_the_rule_is_listed():
    assert audit.RULES["eol-software"].cwe == "CWE-1104"
