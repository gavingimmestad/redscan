"""The PCI DSS view: every rule is placed, and it only claims what a scan can show."""

from __future__ import annotations

import io
import json

import pytest
from rich.console import Console

from redscan import cli, exports, ui
from redscan.audit import RULES, Finding
from redscan.net import PortResult, Target
from redscan.pci import REQUIREMENTS, SCOPE, UNMAPPED, pci_gaps
from redscan.theme import THEME

LAN = Target("10.0.0.5", "10.0.0.5")
WAN = Target("8.8.8.8", "8.8.8.8")


def finding(rule: str, port: int = 80) -> Finding:
    return RULES[rule].at(port, public=False)


def view_of(target: Target, port: int = 23) -> ui.ScanView:
    view = ui.ScanView(target=target, total=1, ports=[port])
    view.record(PortResult(port, "open", "telnet", 1.0))
    return view


def ids(findings: list[Finding], public: bool) -> list[str]:
    return [req.id for req, _ in pci_gaps(findings, public)]


def test_every_rule_is_mapped_or_listed_as_unmapped():
    mapped = frozenset().union(*(req.rules for req in REQUIREMENTS))
    assert mapped | UNMAPPED == RULES.keys()
    assert not mapped & UNMAPPED


def test_requirements_are_in_the_standards_order():
    numbers = [tuple(map(int, req.id.split("."))) for req in REQUIREMENTS]
    assert numbers == sorted(set(numbers))


def test_requirements_about_untrusted_networks_need_a_public_address():
    found = [finding("exposed-database", 3306), finding("exposed-telnet", 23)]
    assert ids(found, public=False) == ["2.2.5", "2.2.7", "8.3.2"]
    assert ids(found, public=True) == ["1.4.2", "1.4.4", "2.2.5", "2.2.7", "8.3.2"]
    assert ids([finding("tls-self-signed", 443)], public=False) == []


def test_only_asked_for_reports_mention_it():
    for asked in (False, True):
        scan = exports.HostScan(LAN, view_of(LAN), [finding("exposed-telnet", 23)], pci=asked)
        assert ("pci_dss" in exports.scan_payload(scan, audited=True)) is asked
        assert ("PCI DSS" in exports.markdown_page([scan], audited=True)) is asked
        assert ("PCI&#160;DSS" in (page := exports.html_page([scan], audited=True))
                or "PCI DSS" in page) is asked


def test_json_lists_requirements_with_their_findings():
    scan = exports.HostScan(WAN, view_of(WAN), [finding("exposed-telnet", 23)], pci=True)
    pci = json.loads(json.dumps(exports.scan_payload(scan, audited=True)))["pci_dss"]
    assert pci["version"] == "4.0.1"
    assert [entry["id"] for entry in pci["requirements"]] == ["1.4.2", "2.2.5", "2.2.7", "8.3.2"]
    assert pci["requirements"][0]["findings"] == ["exposed-telnet"]


def test_no_gaps_is_never_reported_as_compliance():
    console = Console(record=True, file=io.StringIO(), width=160, theme=THEME)
    console.print(ui.audit_panel([], [finding("http-missing-headers")], pci=[]))
    out = console.export_text()
    assert "no finding here bears on a requirement" in out and SCOPE in out
    scan = exports.HostScan(LAN, view_of(LAN), [], pci=True)
    assert SCOPE in exports.markdown_page([scan], audited=True)


def test_the_command_prints_it_and_leaves_out_ignored_rules(capsys, monkeypatch):
    def fake_scan(console, target, ports, *args, **kwargs):
        return view_of(target, ports[0])

    monkeypatch.setattr(cli, "do_scan", fake_scan)
    assert cli.main(["10.0.0.5", "-n", "-p", "23", "--pci", "--color", "never"]) == 0
    assert "findings bear on 3 requirements" in capsys.readouterr().out
    assert cli.main(["10.0.0.5", "-n", "-p", "23", "--pci", "--ignore", "exposed-telnet",
                     "--color", "never"]) == 0
    assert "no finding here bears on a requirement" in capsys.readouterr().out


@pytest.mark.parametrize("argv", [["10.0.0.5", "--no-audit"], ["10.0.0.0/30"],
                                  ["10.0.0.5", "--ping-only"], ["--diff", "a.json", "b.json"]])
def test_it_needs_an_audit(argv, capsys):
    with pytest.raises(SystemExit):
        cli.main([*argv, "--pci"])
    assert "--pci" in capsys.readouterr().err.splitlines()[0]
