"""The web report: what is on the page, and that nothing remote can become markup."""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET

import pytest

from redscan import exports, plan
from redscan.audit import RULES, Finding
from redscan.exports import HostScan
from redscan.net import PortResult, Target
from redscan.ui import SILENT, ScanView

LAN = Target("10.0.0.5", "10.0.0.5")
VOID = {"meta", "br", "link", "img", "input", "hr"}


def finding(rule: str = "exposed-telnet", port: int = 23, severity: str = "high", **changes) -> Finding:
    values = {"title": f"Title of {rule}", "detail": "What was seen.", "fix": f"Fix for {rule}.",
              "attack": "T1040", "cwe": "CWE-319"}
    return Finding(rule, severity, port, **values | changes)


def scan(*findings: Finding, target: Target = LAN, ports: tuple[PortResult, ...] = (), **changes) -> HostScan:
    view = ScanView(target, max(1, len(ports)), finished_at=1.0, started=0.0)
    for result in ports or (PortResult(23, "open", "telnet", 1.0),):
        view.record(result)
    return HostScan(target, view, list(findings), **changes)


def page_of(*scans: HostScan, audited: bool = True) -> str:
    return exports.html_page(list(scans), audited)


def parsed(page: str) -> ET.Element:
    """The page as a tree. It is written as XML would be, but for the tags that never close."""
    page = page.removeprefix("<!DOCTYPE html>")
    return ET.fromstring(re.sub(rf"<({'|'.join(VOID)})\b([^>]*)>", r"<\1\2/>", page))


def text(page: str) -> str:
    """What a reader sees, with a space wherever a new block begins."""
    body = parsed(page).find("body")
    for node in body.iter():
        if node.tag not in ("a", "b", "code", "i", "small", "span", "strong"):
            node.text, node.tail = f" {node.text or ''}", f" {node.tail or ''}"
    return " ".join("".join(body.itertext()).split())


def test_everything_the_far_end_said_is_text_and_never_markup():
    evil = '"><img src=x onerror=alert(1)>&<script>alert(2)</script>'
    tls = {"version": evil, "legacy": evil, "cipher": evil, "subject": evil, "issuer": evil,
           "expires": evil, "days_left": 3, "trusted": False, "trust_error": evil}
    port = PortResult(443, "open", evil, 1.0, banner=evil, version=evil, tls=tls,
                      http={"title": evil})
    target = Target(evil, "10.0.0.5", reverse=evil)
    page = page_of(scan(finding(detail=evil, title=evil), target=target, ports=(port,), pci=True,
                        changes={"opened": [443], "closed": [22]}),
                   scan(finding(detail=evil, title=evil), target=target, ports=(port,)))
    tree = parsed(page)
    assert not list(tree.iter("script")) and not list(tree.iter("img"))
    assert not [name for node in tree.iter() for name in node.attrib if name.startswith("on")]
    assert text(page).count(evil) > 15


def test_the_page_may_load_nothing_and_run_nothing():
    policy, = (node for node in parsed(page_of(scan())).iter("meta")
               if node.get("http-equiv") == "Content-Security-Policy")
    assert policy.get("content").startswith("default-src 'none'; style-src 'unsafe-inline'")
    assert "src=" not in page_of(scan(finding())) and "@import" not in page_of(scan())


def test_it_opens_with_the_score_then_what_to_fix_first():
    page = page_of(scan(finding(), finding("exposed-ftp", 21, "medium"),
                        finding("exposed-vnc", 5900, "medium")))
    said = text(page)
    assert "32/100" in said and "medium risk" in said
    assert "1 high" in said and "2 medium" in said and "critical risk" not in said
    assert said.index("32/100") < said.index("Fix first") < said.index("Findings")
    steps = [node for node in parsed(page).iter("span") if node.get("class") == "risk"]
    assert ["".join(step.itertext()) for step in steps] == ["14/100", "7/100", "0/100"]


def test_a_problem_on_two_ports_is_one_entry():
    said = text(page_of(scan(finding(port=23), finding(port=2323))))
    findings = said.partition(" Findings ")[2]
    assert findings.count("Title of exposed-telnet") == findings.count("Fix for exposed-telnet.") == 1
    assert "23/tcp" in findings and "2323/tcp" in findings


def test_every_link_inside_the_page_goes_somewhere():
    page = parsed(page_of(scan(finding(), finding("exposed-ftp", 21)),
                          scan(finding(), finding("exposed-ftp", 21), target=Target("a", "10.0.0.6"))))
    ids = [node.get("id") for node in page.iter() if node.get("id")]
    links = [node.get("href")[1:] for node in page.iter("a") if node.get("href").startswith("#")]
    assert len(ids) == len(set(ids)) and links and set(links) <= set(ids)


def test_a_finding_links_to_what_it_is_an_example_of():
    links = [node.get("href") for node in parsed(page_of(scan(finding(attack="T1552.001")))).iter("a")]
    assert "https://attack.mitre.org/techniques/T1552/001/" in links
    assert "https://cwe.mitre.org/data/definitions/319.html" in links


@pytest.mark.parametrize("changes, said", [
    ({"done": 0}, "The scan was cut short, so this is only part of the picture."),
    ({"stopped": True}, "The scan was cut short, so this is only part of the picture."),
    ({"open_ports": []}, "No open ports."),
    ({"open_ports": [], "filtered": 1}, SILENT),
])
def test_what_there_is_to_say_when_there_is_no_audit(changes, said):
    host = scan(finding())
    for name, value in changes.items():
        setattr(host.view, name, value)
    page = text(page_of(host))
    assert said in page and "/100" not in page


def test_without_an_audit_there_is_no_score():
    page = text(page_of(scan(), scan(target=Target("a", "10.0.0.6")), audited=False))
    assert "/100" not in page and "worst first" not in page and "Done: 2 hosts" in page


def test_a_clean_audit_says_so():
    said = text(page_of(scan()))
    assert "0/100" in said and "Nothing here trips a rule." in said and "Fix first" not in said


def test_several_hosts_are_ranked_and_a_host_cut_short_comes_last_without_a_score():
    cut = scan(finding(), target=Target("c", "10.0.0.3"))
    cut.view.done = 0
    page = page_of(cut, scan(target=Target("a", "10.0.0.1")),
                   scan(finding(), target=Target("b", "10.0.0.2")))
    table = next(node for node in parsed(page).iter("table"))
    rows = [" ".join("".join(row.itertext()).split()) for row in table.iter("tr")][1:]
    assert [row.split()[0][:8] for row in rows] == ["10.0.0.2", "10.0.0.1", "10.0.0.3"]
    assert "18/100" in rows[0] and "0/100" in rows[1] and "cut short" in rows[2]


@pytest.mark.parametrize("fixes, said", [
    (["For Redis."] * 7, "For Redis."),
    (["For Redis."] * 6 + ["For MongoDB."], RULES["datastore-no-login"].fix),
])
def test_a_shared_problem_names_every_host_and_the_fix_that_suits_them_all(fixes, said):
    hosts = [scan(finding("datastore-no-login", 6379, fix=fix), target=Target("x", f"10.0.0.{n}"))
             for n, fix in enumerate(fixes, 1)]
    shared = text(page_of(*hosts)).partition("Shared problems")[2].partition("Scan report for")[0]
    assert said in shared and ("For Redis." in shared) is (said == "For Redis.")
    assert all(host.target.ip in shared for host in hosts)


def test_a_tls_port_shows_its_grade_and_certificate():
    tls = {"version": "TLSv1.3", "legacy": "TLSv1", "cipher": "AES", "subject": "nas", "issuer": "nas",
           "expires": "2027-01-01", "days_left": 375, "trusted": False, "trust_error": "self-signed"}
    said = text(page_of(scan(finding("tls-self-signed", 443, "low"),
                             ports=(PortResult(443, "open", "https", 1.0, tls=tls),))))
    for words in ("TLS", "TLSv1.3, also TLSv1", "nas", "2027-01-01 (375 days)", "self-signed"):
        assert words in said


def test_the_headline_matches_the_one_in_the_terminal():
    findings = [finding(f"r{n}", n, "critical") for n in range(1, 5)]
    steps = plan.fix_plan(findings)
    assert plan.plan_headline(steps, 100) == "the top 4 of 4 fixes take risk from 100/100 to 0/100 (none)"
    assert plan.plan_headline(steps, 100) in text(page_of(scan(*findings))).replace("The top", "the top")
