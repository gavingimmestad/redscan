"""Tests for --watch: the same hosts scanned again and again, changes reported as they happen."""

from __future__ import annotations

import io
import json

import pytest
from rich.console import Console

from redscan import cli, exports, ui
from redscan.net import PortResult, Target
from redscan.theme import THEME

A = Target(raw="10.0.0.1", ip="10.0.0.1")


def view_of(*open_ports: int, total: int = 10, done: int | None = None) -> ui.ScanView:
    view = ui.ScanView(target=A, total=total)
    for port in open_ports:
        view.record(PortResult(port, "open", "x", 1.0))
    for _ in range(total - len(open_ports)):
        view.record(PortResult(1, "closed", "x"))
    if done is not None:
        view.done = done
    return view


class Passes:
    """Stands in for the scanner: each pass finds the next set of open ports."""

    def __init__(self, monkeypatch, *passes, stop_after: int | None = None):
        self.passes = list(passes)
        self.calls = 0
        self.baselines_seen = []
        monkeypatch.setattr(cli, "do_scan", self.scan)
        monkeypatch.setattr(cli, "do_audit", lambda *a, **k: [])
        monkeypatch.setattr(cli.time, "sleep", self.sleep)
        self.stop_after = stop_after if stop_after is not None else len(passes)

    def scan(self, console, target, *args, **kwargs):
        ports = self.passes[self.calls]
        self.calls += 1
        view = ports if isinstance(ports, ui.ScanView) else view_of(*ports)
        console.print(ui.scan_summary(target, view))      # what the real do_scan prints
        return view

    def sleep(self, seconds):
        assert seconds == 60
        if self.calls >= self.stop_after:
            raise KeyboardInterrupt


def run(monkeypatch, argv, *passes, console=None, stop_after=None):
    console = console or Console(file=io.StringIO(), theme=THEME, width=140, record=True)
    monkeypatch.setattr(cli, "build_console", lambda *a, **k: console)
    monkeypatch.setattr(cli, "resolve_or_report", lambda c, host, ipv6=False: A)
    fake = Passes(monkeypatch, *passes, stop_after=stop_after)
    return cli.main(argv), fake, console.export_text()


def test_watch_reports_only_what_moved_between_passes(monkeypatch):
    code, fake, out = run(monkeypatch, ["10.0.0.1", "--watch", "60"], (22,), (22,), (22, 8080),
                          (8080,))
    assert code == 0 and fake.calls == 4
    assert "Scan report for 10.0.0.1" in out and out.count("Scan report for") == 1
    assert "pass 2: no changes (1 open port)" in out
    assert "10.0.0.1: 1 opened, 0 closed" in out and "8080/tcp" in out
    assert "10.0.0.1: 0 opened, 1 closed" in out
    assert "stopped after 4 passes" in out


def test_fail_on_change_ends_the_watch_on_the_first_change(monkeypatch):
    code, fake, out = run(monkeypatch, ["10.0.0.1", "--watch", "60", "--fail-on-change"],
                          (22,), (22,), (22, 3389), (22,), stop_after=99)
    assert code == 1 and fake.calls == 3 and "ports changed: exiting 1" in out


def test_the_first_pass_compares_with_a_baseline_if_given(monkeypatch, tmp_path):
    baseline = tmp_path / "known.json"
    exports.export_results(Console(file=io.StringIO()), A, view_of(22), str(baseline), None)
    code, _, out = run(monkeypatch, ["10.0.0.1", "--watch", "60", "--baseline", str(baseline),
                                     "--fail-on-change"], (22, 23), stop_after=99)
    assert code == 1 and "Changes since the baseline: 1 opened, 0 closed" in out


def test_exports_are_rewritten_every_pass(monkeypatch, tmp_path):
    path = tmp_path / "latest.json"
    seen = []
    real_export = cli.export_scans

    def export(console, scans, json_path=None, *rest, **kw):
        result = real_export(console, scans, json_path, *rest, **kw)
        seen.append([r["port"] for r in json.loads(path.read_text(encoding="utf-8"))["open_ports"]])
        return result

    monkeypatch.setattr(cli, "export_scans", export)
    run(monkeypatch, ["10.0.0.1", "--watch", "60", "--json", str(path)], (22,), (22, 80))
    assert seen == [[22], [22, 80]]


def test_an_interrupted_pass_ends_the_watch(monkeypatch):
    code, fake, out = run(monkeypatch, ["10.0.0.1", "--watch", "60"], (22,),
                          view_of(22, done=3), (22,), stop_after=99)
    assert code == 0 and fake.calls == 2 and "stopped after 2 passes" in out


def test_quiet_watch_prints_plus_and_minus_lines(monkeypatch, capsys):
    console = Console(file=io.StringIO(), theme=THEME, quiet=True)
    monkeypatch.setattr(cli, "build_console", lambda *a, **k: console)
    monkeypatch.setattr(cli, "resolve_or_report", lambda c, host, ipv6=False: A)
    Passes(monkeypatch, (22,), (22, 8080), (8080,))
    assert cli.main(["10.0.0.1", "--watch", "60", "-q"]) == 0
    assert capsys.readouterr().out == "+10.0.0.1:8080\n-10.0.0.1:22\n"


@pytest.mark.parametrize("argv", [["--watch", "60"], ["10.0.0.0/30", "--watch", "60"],
                                  ["10.0.0.1", "--ping-only", "--watch", "60"],
                                  ["10.0.0.1", "--watch", "0.5"]])
def test_watch_needs_hosts_to_scan_and_a_sane_interval(argv):
    with pytest.raises(SystemExit) as exc:
        cli.main(argv)
    assert exc.value.code == 2


def test_fail_on_change_accepts_watch():
    args = cli.build_parser().parse_args(["10.0.0.1", "--watch", "30", "--fail-on-change"])
    assert args.watch == 30.0 and args.fail_on_change
