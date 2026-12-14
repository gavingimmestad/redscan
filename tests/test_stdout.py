"""An export written to standard output with -, and everything else moved off it."""

from __future__ import annotations

import json

import pytest

from redscan import cli, ui
from redscan.net import PortResult, Target

LAN = Target(raw="127.0.0.1", ip="127.0.0.1")


@pytest.fixture
def telnet(monkeypatch):
    """A scan of 127.0.0.1 that finds telnet open, without touching the network."""
    view = ui.ScanView(target=LAN, total=1, ports=[23])
    view.record(PortResult(23, "open", "telnet"))
    monkeypatch.setattr(cli, "do_scan", lambda *args, **kwargs: view)
    monkeypatch.setattr(cli, "inspect_ports", lambda *args, **kwargs: None)
    monkeypatch.setattr(cli, "resolve_or_report", lambda console, spec, ipv6=False: LAN)


def test_json_to_stdout_leaves_stdout_to_the_json(telnet, capsysbinary):
    assert cli.main(["127.0.0.1", "-p", "23", "--json", "-", "--color", "never"]) == 0
    out, err = capsysbinary.readouterr()
    payload = json.loads(out)
    assert payload["open_ports"][0]["port"] == 23
    assert [finding["id"] for finding in payload["findings"]] == ["exposed-telnet"]
    assert [step["tactic"] for step in payload["attack_path"]] == ["Credential Access", "Discovery"]
    assert b"exposed-telnet" in err and b"written to" not in err


def test_csv_to_stdout_keeps_its_crlf_rows(telnet, capsysbinary):
    assert cli.main(["127.0.0.1", "-p", "23", "--csv", "-", "--color", "never"]) == 0
    out = capsysbinary.readouterr().out
    assert out.startswith(b"host,port,proto,") and out.count(b"\r\n") == 2
    assert b"\r\r\n" not in out


@pytest.mark.parametrize("argv", [
    ["127.0.0.1", "--json", "-", "--csv", "-"],
    ["127.0.0.1", "-q", "--sarif", "-"],
    ["--json", "-"],
])
def test_standard_output_goes_to_one_thing_only(argv, capsys):
    with pytest.raises(SystemExit) as stopped:
        cli.main(argv)
    assert stopped.value.code == 2
    assert "standard output" in capsys.readouterr().err
