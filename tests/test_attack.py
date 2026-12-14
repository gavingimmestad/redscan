"""The ATT&CK view: every technique the rules cite is mapped, and the path reads in order."""

from __future__ import annotations

import io

from rich.console import Console

from redscan import ui
from redscan.attack import TACTICS, TECHNIQUES, attack_path, worst
from redscan.audit import RULES, Finding
from redscan.theme import THEME


def finding(rule: str, severity: str, attack: str | None, port: int = 80) -> Finding:
    return Finding(rule, severity, port, rule, "why", "fix", attack)


def test_every_technique_a_rule_cites_is_on_the_matrix():
    cited = {rule.attack for rule in RULES.values() if rule.attack}
    assert cited <= TECHNIQUES.keys(), sorted(cited - TECHNIQUES.keys())
    assert all(set(tactics) <= set(TACTICS) and tactics for _, tactics in TECHNIQUES.values())


def test_the_path_runs_in_intrusion_order_and_keeps_each_finding():
    found = [finding("smb", "medium", "T1021.002"), finding("rce", "critical", "T1190"),
             finding("sniff", "low", "T1040"), finding("none", "info", None)]
    path = attack_path(found)
    assert [tactic for tactic, _ in path] == [
        "Initial Access", "Credential Access", "Discovery", "Lateral Movement"]
    assert [f.id for f in dict(path)["Credential Access"]] == ["sniff"]
    assert worst(found) == "critical"
    assert attack_path([finding("none", "info", None)]) == []


def test_the_audit_ends_with_the_attack_path():
    console = Console(record=True, file=io.StringIO(), width=160, theme=THEME)
    console.print(ui.audit_panel([], [finding("rce", "high", "T1190"),
                                      finding("rce", "medium", "T1190", 8080)]))
    out = console.export_text()
    assert out.index("rce") < out.index("Attack path: 1 of 14 ATT&CK tactics, initial access")
    assert "T1190 Exploit Public-Facing Application ×2" in out and "HIGH" in out


def test_no_dns_skips_the_reverse_lookup(monkeypatch):
    from redscan import cli, net

    def no_lookups(ip):
        raise AssertionError(f"looked up {ip}")

    monkeypatch.setattr(net.socket, "gethostbyaddr", no_lookups)
    monkeypatch.setattr(net, "REVERSE_DNS", True)
    assert cli.main(["127.0.0.1", "-n", "-p", "9", "--color", "never", "-q"]) in (0, 1)
    assert net.REVERSE_DNS is False and net.resolve("127.0.0.1").reverse is None
