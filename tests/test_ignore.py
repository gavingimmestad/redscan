"""--ignore for a rule everywhere, or only on one host, one port or one host's port."""

from __future__ import annotations

import argparse
import io

import pytest
from rich.console import Console

from redscan import cli, ui
from redscan.audit import Finding
from redscan.cli import Ignore
from redscan.net import PortResult, Target
from redscan.theme import THEME

NAS = Target(raw="NAS.lan", ip="10.0.0.5", hostname="nas.lan", reverse="nas.home.arpa")


@pytest.mark.parametrize("text, wanted", [
    ("exposed-ssh", [Ignore("exposed-ssh")]),
    ("exposed-ssh@2222", [Ignore("exposed-ssh", port=2222)]),
    ("tls-self-signed@10.0.0.5", [Ignore("tls-self-signed", "10.0.0.5")]),
    ("tls-self-signed@NAS.lan:8443", [Ignore("tls-self-signed", "nas.lan", 8443)]),
    ("exposed-ssh@[::1]:22", [Ignore("exposed-ssh", "::1", 22)]),
    ("exposed-ssh@[0:0::1]", [Ignore("exposed-ssh", "::1")]),
    ("exposed-ssh@0:0::1", [Ignore("exposed-ssh", "::1")]),       # bare IPv6: no port
    ("exposed-ssh@22, exposed-telnet", [Ignore("exposed-ssh", port=22),
                                        Ignore("exposed-telnet")]),
])
def test_what_each_spelling_means(text, wanted):
    assert cli.rule_ids(text) == wanted


@pytest.mark.parametrize("text", ["nope@22", "@22", "exposed-ssh@", "exposed-ssh@host:",
                                  "exposed-ssh@0", "exposed-ssh@host:70000",
                                  "exposed-ssh@[::1]x", "exposed-ssh@:22", ""])
def test_a_scope_that_cannot_be_read_is_refused(text):
    with pytest.raises(argparse.ArgumentTypeError):
        cli.rule_ids(text)


def finding(rule: str, port: int) -> Finding:
    return Finding(rule, "low", port, "title", "detail", "fix", None, None)


@pytest.mark.parametrize("entry, covered", [
    (Ignore("tls-self-signed"), True),
    (Ignore("tls-self-signed", port=8443), True),
    (Ignore("tls-self-signed", port=443), False),
    (Ignore("tls-self-signed", "10.0.0.5", 8443), True),
    (Ignore("tls-self-signed", "nas.lan"), True),              # the name it was given
    (Ignore("tls-self-signed", "nas.home.arpa"), True),        # its PTR name
    (Ignore("tls-self-signed", "10.0.0.6"), False),
    (Ignore("tls-expired"), False),
])
def test_which_findings_an_entry_covers(entry, covered):
    assert entry.covers(finding("tls-self-signed", 8443), NAS) is covered


def audit(target: Target, ignore: list[Ignore]) -> tuple[list[str], str]:
    console = Console(file=io.StringIO(), theme=THEME, width=200, record=True)
    view = ui.ScanView(target=target, total=2)
    view.record(PortResult(23, "open", "telnet"))
    view.record(PortResult(22, "open", "ssh"))
    findings = cli.do_audit(console, target, view, ignore)
    return [f"{f.id}@{f.port}" for f in findings], console.export_text()


def test_a_scoped_ignore_leaves_the_rule_standing_elsewhere():
    other = Target(raw="10.0.0.6", ip="10.0.0.6")
    ignore = cli.rule_ids("exposed-telnet@10.0.0.5:23")
    kept, text = audit(NAS, ignore)
    assert kept == ["exposed-ssh@22"] and "1 finding ignored: exposed-telnet" in text
    assert audit(other, ignore)[0] == ["exposed-telnet@23", "exposed-ssh@22"]
