"""Tests for runs over several hosts: targets, target files, subnets with -p, exports."""

from __future__ import annotations

import csv
import io
import json
import threading
import time
import xml.etree.ElementTree as ET

import pytest
from rich.console import Console

from redscan import cli, compare, exports, net, plan, ui
from redscan.audit import Finding
from redscan.net import Host, Pong, PortResult, Target, address_order
from redscan.theme import THEME

A = Target(raw="a.lan", ip="10.0.0.1", hostname="a.lan")
B = Target(raw="10.0.0.2", ip="10.0.0.2")


def make_console(width: int = 160) -> Console:
    return Console(file=io.StringIO(), theme=THEME, width=width, record=True)


def parse(*argv: str):
    return cli.build_parser().parse_args(list(argv))


def view_of(target: Target, *open_ports: int, total: int = 10) -> ui.ScanView:
    view = ui.ScanView(target=target, total=total)
    for port in open_ports:
        view.record(PortResult(port, "open", "x", 1.0))
    for _ in range(total - len(open_ports)):
        view.record(PortResult(1, "closed", "x"))
    return view


def finding(port: int, severity: str = "high", rule: str = "exposed-telnet") -> Finding:
    return Finding(rule, severity, port, "Telnet exposed", "why", "fix it", "T1040", "CWE-319")


def two_hosts() -> list[exports.HostScan]:
    return [exports.HostScan(A, view_of(A, 22, 23), [finding(23)]),
            exports.HostScan(B, view_of(B, 80), [])]


# --- Targets ------------------------------------------------------------------

def test_several_targets_parse():
    assert parse("a.lan", "10.0.0.2", "10.0.1.0/30").targets == ["a.lan", "10.0.0.2", "10.0.1.0/30"]


def test_a_target_file_takes_lines_commas_and_comments(tmp_path):
    path = tmp_path / "targets.txt"
    path.write_text("﻿# lab\n10.0.0.1, 10.0.0.2\n\n  web.lan   # the web box\n10.0.1.0/30\n",
                    encoding="utf-8")
    assert cli.read_target_file(str(path)) == ["10.0.0.1", "10.0.0.2", "web.lan", "10.0.1.0/30"]


def test_a_target_file_can_be_stdin(monkeypatch):
    monkeypatch.setattr("sys.stdin", io.StringIO("10.0.0.1\n10.0.0.2\n"))
    assert cli.read_target_file("-") == ["10.0.0.1", "10.0.0.2"]


@pytest.mark.parametrize("content, message", [(None, "could not read"), ("# nothing\n", "no targets"),
                                              (b"\x80\x00bad", "not a text file")])
def test_a_bad_target_file_is_refused_up_front(tmp_path, capsys, content, message):
    path = tmp_path / "t.txt"
    if isinstance(content, bytes):
        path.write_bytes(content)
    elif content is not None:
        path.write_text(content, encoding="utf-8")
    with pytest.raises(SystemExit) as exc:
        cli.main(["-iL", str(path)])
    assert exc.value.code == 2 and message in capsys.readouterr().err


@pytest.mark.parametrize("argv, message", [
    (["a.lan", "b.lan", "--ping-only"], "pings one host"),
    (["10.0.0.0/30", "-p", "22", "--ping-only"], "pings one host"),
    (["a.lan", "--all-hosts"], "goes with a subnet"),
    (["10.0.0.0/30", "--baseline", "x.json"], "-p with a subnet"),
])
def test_combinations_that_cannot_work_are_refused(argv, message, capsys):
    with pytest.raises(SystemExit) as exc:
        cli.main(argv)
    assert exc.value.code == 2 and message in capsys.readouterr().err


@pytest.mark.parametrize("pasted, host, port", [
    ("10.0.0.5", "10.0.0.5", None), ("nas.lan", "nas.lan", None), ("10.0.0.5:8080", "10.0.0.5", 8080),
    ("http://10.0.0.5:3001/login?next=/", "10.0.0.5", 3001), ("https://example.com", "example.com", None),
    ("HTTPS://user:pw@example.com:8443/#top", "example.com", 8443), ("example.com/", "example.com", None),
    ("example.com/a/b", "example.com", None), ("10.0.0.5/", "10.0.0.5", None), (" nas.lan ", "nas.lan", None),
    ("10.0.0.0/24", "10.0.0.0/24", None), ("fd00::/120", "fd00::/120", None),
    ("::1", "::1", None), ("[::1]", "[::1]", None), ("[::1]:22", "[::1]", 22), ("fe80::1%eth0", "fe80::1%eth0", None),
    ("http://[::1]:8080/", "[::1]", 8080),
])
def test_a_pasted_web_address_or_host_and_port_is_understood(pasted, host, port):
    assert net.split_target(pasted) == (host, port)


@pytest.mark.parametrize("pasted", ["10.0.0.5:0", "10.0.0.5:99999", "nas.lan:web", "[::1]:x", "http:///x",
                                    "file:///etc/hosts", ":22", "nas.lan:"])
def test_a_target_that_cannot_be_right_is_refused_by_name(pasted, capsys):
    with pytest.raises(SystemExit) as exc:
        cli.main([pasted])
    assert exc.value.code == 2 and repr(pasted) in capsys.readouterr().err


def ports_scanned(monkeypatch, *argv: str) -> tuple[list[str], list[int]]:
    """Which hosts and ports a command line would scan, without scanning them."""
    seen = {}
    monkeypatch.setattr(cli, "build_console", lambda *a, **k: make_console())
    monkeypatch.setattr(cli, "resolve_or_report", lambda c, host, ipv6=False: Target(host, host))

    def scan_hosts(console, targets, ports, args, baselines=None):
        seen.update(hosts=[target.ip for target in targets], ports=ports)
        return [exports.HostScan(target, view_of(target)) for target in targets]
    monkeypatch.setattr(cli, "scan_hosts", scan_hosts)
    assert cli.main(list(argv)) == 0
    return seen["hosts"], seen["ports"]


def test_targets_may_come_before_and_after_the_options(monkeypatch):
    assert ports_scanned(monkeypatch, "10.0.0.5", "-p", "22", "10.0.0.6", "-n", "10.0.0.7") == (
        ["10.0.0.5", "10.0.0.6", "10.0.0.7"], [22])


def test_a_port_in_the_target_is_the_one_scanned(monkeypatch):
    assert ports_scanned(monkeypatch, "10.0.0.5:3001") == (["10.0.0.5"], [3001])
    assert ports_scanned(monkeypatch, "http://10.0.0.5:3001/x", "10.0.0.6:22") == (
        ["10.0.0.5", "10.0.0.6"], [22, 3001])
    # with -p, or next to a host that names no port, it joins the ports asked for
    assert ports_scanned(monkeypatch, "10.0.0.5:3001", "-p", "22")[1] == [22, 3001]
    assert ports_scanned(monkeypatch, "10.0.0.5:3001", "10.0.0.6")[1] == sorted({3001, *net.TOP_PORTS})
    assert ports_scanned(monkeypatch, "https://example.com/") == (["example.com"], list(net.TOP_PORTS))


def test_a_ping_says_what_to_type_when_given_a_port(capsys):
    with pytest.raises(SystemExit):
        cli.main(["10.0.0.5:443", "--ping-only"])
    assert "--tcp-ping 443" in capsys.readouterr().err


def test_a_target_file_saved_by_powershell_is_read(tmp_path):
    path = tmp_path / "hosts.txt"
    path.write_text("10.0.0.1\r\n10.0.0.2:22\r\n", encoding="utf-16")     # what > writes in 5.1
    assert cli.read_target_file(str(path)) == ["10.0.0.1", "10.0.0.2:22"]


def args_for(*argv: str):
    return parse(*argv, "-p", "22")


def fake_resolver(monkeypatch, table: dict[str, Target]):
    def resolve(console, host, ipv6=False):
        if host not in table:
            cli.notice(console, f"could not resolve {host!r}", "rs.bad")
        return table.get(host)
    monkeypatch.setattr(cli, "resolve_or_report", resolve)


def test_gather_resolves_hosts_once_each_and_counts_failures(monkeypatch):
    fake_resolver(monkeypatch, {"a.lan": A, "10.0.0.1": A, "10.0.0.2": B})
    targets, failed, stopped = cli.gather_targets(
        make_console(), ["a.lan", "nope.invalid", "10.0.0.1", "10.0.0.2"], args_for())
    assert [t.ip for t in targets] == ["10.0.0.1", "10.0.0.2"]
    assert (failed, stopped) == (1, False)


def test_gather_sweeps_a_subnet_and_keeps_the_hosts_that_answered(monkeypatch):
    def discover(console, spec, timeout_ms, workers, announce=True):
        assert announce is False            # -q must print ports, not the sweep's addresses
        return spec, [Host("10.0.1.10", Pong(0, 1.0), "nas"), Host("10.0.1.2", Pong(0, 1.0))], True

    monkeypatch.setattr(cli, "do_discover", discover)
    targets, failed, stopped = cli.gather_targets(make_console(), ["10.0.1.0/24"], args_for())
    assert [(t.ip, t.reverse) for t in targets] == [("10.0.1.2", None), ("10.0.1.10", "nas")]


def test_gather_stops_when_a_sweep_is_interrupted(monkeypatch):
    monkeypatch.setattr(cli, "do_discover", lambda *a, **k: (a[1], [], False))
    assert cli.gather_targets(make_console(), ["10.0.1.0/24", "a.lan"], args_for())[2] is True


def test_all_hosts_skips_the_sweep(monkeypatch):
    monkeypatch.setattr(cli, "do_discover", lambda *a, **k: pytest.fail("swept"))
    targets, _, _ = cli.gather_targets(make_console(), ["10.0.1.0/30"],
                                       args_for("10.0.1.0/30", "--all-hosts"))
    assert [t.ip for t in targets] == ["10.0.1.1", "10.0.1.2"]


def test_a_bad_subnet_among_targets_is_counted_not_fatal(monkeypatch):
    fake_resolver(monkeypatch, {"a.lan": A})
    targets, failed, _ = cli.gather_targets(make_console(), ["10.0.0.0/8", "a.lan"], args_for())
    assert [t.ip for t in targets] == ["10.0.0.1"] and failed == 1


# --- The run ------------------------------------------------------------------

def run(monkeypatch, argv, views: dict[str, ui.ScanView], findings=None, table=None,
        collect=None):
    console = make_console()
    fake_resolver(monkeypatch, table or {"a.lan": A, "10.0.0.2": B})
    monkeypatch.setattr(cli, "build_console", lambda *a, **k: console)
    scanned = []

    def scan(console, target, *args, **kwargs):
        scanned.append(target.ip)
        return views[target.ip]

    def fill(view, *args):                       # the same, for hosts scanned at once
        scanned.append(view.target.ip)
        vars(view).update(vars(views[view.target.ip]))

    monkeypatch.setattr(cli, "do_scan", scan)
    monkeypatch.setattr(cli, "collect", collect or fill)
    monkeypatch.setattr(cli, "do_audit", lambda c, target, view, ignore=(), pci=False:
                        (findings or {}).get(target.ip, []))
    code = cli.main(argv)
    return code, sorted(scanned, key=address_order), console.export_text()


def test_every_host_is_scanned_and_the_run_is_summed_up(monkeypatch, tmp_path):
    views = {"10.0.0.1": view_of(A, 22, 23), "10.0.0.2": view_of(B, 80)}
    code, scanned, out = run(monkeypatch, ["a.lan", "10.0.0.2", "--fail-on", "critical"], views,
                             {"10.0.0.1": [finding(23)]})
    assert code == 0 and scanned == ["10.0.0.1", "10.0.0.2"]
    assert "Done: 2 hosts, 3 open ports, 1 finding (1 high)" in out


def test_the_summary_does_not_claim_a_clean_audit_when_none_ran():
    line = ui.run_summary([view_of(A, 22), view_of(B)], None, 1.25).plain
    assert line == "Done: 2 hosts, 1 open port, in 1.2s."
    assert "0 findings" in ui.run_summary([view_of(A)], []).plain


def test_fail_on_counts_findings_on_any_host(monkeypatch):
    views = {"10.0.0.1": view_of(A), "10.0.0.2": view_of(B, 23)}
    code, _, _ = run(monkeypatch, ["a.lan", "10.0.0.2", "--fail-on", "high"], views,
                     {"10.0.0.2": [finding(23)]})
    assert code == 1


def test_one_unresolvable_target_still_scans_the_rest_and_exits_two(monkeypatch):
    code, scanned, out = run(monkeypatch, ["a.lan", "nope.invalid"], {"10.0.0.1": view_of(A)})
    assert scanned == ["10.0.0.1"] and code == 2 and "nope.invalid" in out


def test_an_interrupted_host_ends_the_run(monkeypatch):
    views = {"10.0.0.1": view_of(A), "10.0.0.2": view_of(B)}
    views["10.0.0.1"].done = 3
    code, _, out = run(monkeypatch, ["a.lan", "10.0.0.2"], views)
    assert code == 130 and "Scan report for 10.0.0.1" in out and "10.0.0.2" not in out


def test_hosts_are_scanned_at_once_and_reported_in_order(monkeypatch):
    b_started = threading.Event()

    def fill(view, *args):
        if view.target.ip == "10.0.0.1":         # A only finishes once B has started
            assert b_started.wait(5), "the hosts were scanned one after another"
            time.sleep(0.05)                     # and after B has finished
        else:
            b_started.set()
        vars(view).update(vars(view_of(view.target, 22)))

    code, _, out = run(monkeypatch, ["a.lan", "10.0.0.2"], {}, collect=fill)
    assert code == 0 and out.index("10.0.0.1") < out.index("Scan report for 10.0.0.2")


def test_hosts_at_once_split_the_worker_and_rate_budgets(monkeypatch):
    seen = []

    def fill(view, ports, workers, timeout, grab, rate, *rest):
        seen.append((workers, rate))
        vars(view).update(vars(view_of(view.target)))

    run(monkeypatch, ["a.lan", "10.0.0.2", "-w", "300", "--rate", "50"], {}, collect=fill)
    assert seen == [(150, 25.0), (150, 25.0)]


def test_ctrl_c_stops_hosts_scanned_at_once(monkeypatch):
    def fill(view, *args):
        stop = args[-1]
        assert stop.wait(5)                      # every scan runs until it is told to stop
        view.done = 1

    real_wait, calls = cli.wait, []

    def wait(*args, **kwargs):
        calls.append(1)
        if len(calls) == 1:
            raise KeyboardInterrupt
        return real_wait(*args, **kwargs)

    monkeypatch.setattr(cli, "wait", wait)
    code, _, out = run(monkeypatch, ["a.lan", "10.0.0.2"], {}, collect=fill)
    assert code == 130 and "interrupted" in out
    assert "Stopped after 1 of" in out and "10.0.0.2" not in out


def test_pinging_first_keeps_hosts_one_at_a_time(monkeypatch):
    monkeypatch.setattr(cli, "do_ping", lambda *a, **k: None)
    monkeypatch.setattr(cli, "collect", lambda *a: pytest.fail("scanned at once"))
    code, scanned, _ = run(monkeypatch, ["a.lan", "10.0.0.2", "-P"],
                           {"10.0.0.1": view_of(A), "10.0.0.2": view_of(B)})
    assert code == 0 and scanned == ["10.0.0.1", "10.0.0.2"]


def test_a_subnet_with_ports_is_swept_then_scanned(monkeypatch):
    monkeypatch.setattr(cli, "do_discover", lambda *a, **k: (a[1], [Host("10.0.0.2", Pong(0, 1))],
                                                             True))
    code, scanned, _ = run(monkeypatch, ["10.0.0.0/29", "-p", "top"], {"10.0.0.2": view_of(B)})
    assert code == 0 and scanned == ["10.0.0.2"]


def test_a_subnet_where_nothing_answers_scans_nothing(monkeypatch):
    monkeypatch.setattr(cli, "do_discover", lambda *a, **k: (a[1], [], True))
    code, scanned, out = run(monkeypatch, ["10.0.0.0/29", "-p", "22"], {})
    assert code == 0 and scanned == [] and "nothing to scan" in out


def test_a_bare_subnet_still_only_lists_hosts(monkeypatch):
    swept = []
    monkeypatch.setattr(cli, "do_discover", lambda *a, **k: swept.append(a[1]) or (a[1], [], True))
    code, scanned, _ = run(monkeypatch, ["10.0.0.0/30", "10.0.1.0/30"], {})
    assert code == 0 and scanned == [] and swept == ["10.0.0.0/30", "10.0.1.0/30"]


def test_targets_can_come_from_a_file(monkeypatch, tmp_path):
    path = tmp_path / "t.txt"
    path.write_text("10.0.0.2\n", encoding="utf-8")
    code, scanned, _ = run(monkeypatch, ["a.lan", "-iL", str(path)],
                           {"10.0.0.1": view_of(A), "10.0.0.2": view_of(B)})
    assert code == 0 and scanned == ["10.0.0.1", "10.0.0.2"]


# --- Exports of several hosts ---------------------------------------------------

def test_json_of_several_hosts_lists_them(tmp_path):
    path = tmp_path / "run.json"
    assert exports.export_scans(make_console(), two_hosts(), json_path=str(path), audited=True)
    data = json.loads(path.read_text(encoding="utf-8"))
    assert [host["target"]["ip"] for host in data["hosts"]] == ["10.0.0.1", "10.0.0.2"]
    assert data["hosts"][0]["risk"] == {"score": 18, "level": "medium"}
    assert data["redscan"]


def test_json_of_one_host_keeps_the_single_host_shape(tmp_path):
    path = tmp_path / "one.json"
    exports.export_scans(make_console(), two_hosts()[:1], json_path=str(path))
    assert "hosts" not in json.loads(path.read_text(encoding="utf-8"))


def test_csv_of_several_hosts_has_a_host_column(tmp_path):
    path = tmp_path / "run.csv"
    exports.export_scans(make_console(), two_hosts(), csv_path=str(path))
    rows = list(csv.DictReader(path.open(encoding="utf-8")))
    assert [(row["host"], row["port"]) for row in rows] == [("10.0.0.1", "22"), ("10.0.0.1", "23"),
                                                             ("10.0.0.2", "80")]


def test_junit_of_several_hosts_is_a_suite_each():
    root = ET.fromstring(exports.junit_reports(two_hosts(), "high"))
    assert root.tag == "testsuites" and len(root) == 2
    assert (root.get("tests"), root.get("failures"), root.get("errors")) == ("3", "1", "0")


def test_sarif_of_several_hosts_is_one_run_with_every_result():
    log = exports.sarif_logs([exports.HostScan(A, view_of(A, 23), [finding(23)]),
                          exports.HostScan(B, view_of(B, 23), [finding(23)])])
    run_ = log["runs"][0]
    assert [r["id"] for r in run_["tool"]["driver"]["rules"]] == ["exposed-telnet"]
    assert [r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
            for r in run_["results"]] == ["10.0.0.1/tcp/23", "10.0.0.2/tcp/23"]


@pytest.mark.parametrize("first,second", [("low", "high"), ("high", "low")])
def test_sarif_rates_a_rule_by_the_worst_host_it_turned_up_on(first, second):
    log = exports.sarif_logs([exports.HostScan(A, view_of(A, 23), [finding(23, first)]),
                              exports.HostScan(B, view_of(B, 23), [finding(23, second)])])
    run_ = log["runs"][0]
    assert [r["properties"]["security-severity"] for r in run_["tool"]["driver"]["rules"]] == \
        ["8.0"]
    assert [r["level"] for r in run_["results"]] == [exports.SARIF_LEVEL[first],
                                                     exports.SARIF_LEVEL[second]]


def test_markdown_of_several_hosts_has_a_summary_and_a_section_each():
    text = exports.markdown_page(two_hosts(), audited=True)
    assert text.startswith("# RedScan report: 2 hosts\n")
    assert "| `10.0.0.1 (a.lan)` | 2 | 1 | 18/100 |" in text
    assert "## RedScan report: `10.0.0.1 (a.lan)`" in text and "### Open ports" in text
    assert text.count("## RedScan report:") == 2


def test_html_of_several_hosts_holds_each_report():
    page = exports.html_page(two_hosts(), audited=True)
    assert page.count("Scan report for") == 2 and "Done: 2 hosts" in page


# --- Baselines and diffs of several hosts -----------------------------------------

def write(tmp_path, name, scans):
    path = tmp_path / name
    exports.export_scans(make_console(), scans, json_path=str(path), audited=True)
    return str(path)


def test_a_multi_host_baseline_is_matched_by_address(tmp_path):
    baselines = compare.load_baseline(make_console(), write(tmp_path, "b.json", two_hosts()))
    assert baselines == [("10.0.0.1", {22, 23}, None), ("10.0.0.2", {80}, None)]
    console = make_console()
    assert compare.baseline_for(console, B, baselines, alone=False) == ("10.0.0.2", {80}, None)


def test_a_host_missing_from_the_baseline_counts_every_port_as_new(tmp_path):
    console = make_console()
    stranger = Target("10.0.0.9", "10.0.0.9")
    assert compare.baseline_for(console, stranger, [("10.0.0.1", {22}, None)], alone=False) == \
        ("10.0.0.9", set(), None)
    assert "not in the baseline" in console.export_text()


def test_one_host_against_one_host_compares_even_if_the_address_moved():
    assert compare.baseline_for(make_console(), B, [("10.0.0.1", {22}, None)], alone=True) == \
        ("10.0.0.1", {22}, None)


def test_diff_of_several_hosts_matches_them_up(tmp_path):
    old = write(tmp_path, "old.json", two_hosts())
    new = write(tmp_path, "new.json", [exports.HostScan(A, view_of(A, 22), []),
                                       exports.HostScan(Target("10.0.0.3", "10.0.0.3"),
                                                    view_of(B, 443), [])])
    console = make_console()
    diff = compare.do_diff(console, old, new)
    out = console.export_text()
    assert sorted(diff["opened"]) == [443] and sorted(diff["closed"]) == [23, 80]
    assert "only in the old scan" in out and "only in the new scan" in out
    assert "no longer found: exposed-telnet on 23" in out


def test_a_sweep_export_is_not_mistaken_for_a_scan(tmp_path):
    path = tmp_path / "sweep.json"
    path.write_text(json.dumps({"subnet": "10.0.0.0/30", "complete": True,
                                "hosts": [{"ip": "10.0.0.1", "name": None}]}), encoding="utf-8")
    console = make_console()
    assert compare.load_baseline(console, str(path)) is None
    assert "not a RedScan --json export" in console.export_text()


# --- How the hosts add up ------------------------------------------------------

C = Target(raw="10.0.0.3", ip="10.0.0.3")


def three_hosts() -> list[exports.HostScan]:
    return [exports.HostScan(A, view_of(A, 22), [finding(22, "info", "exposed-ssh")]),
            exports.HostScan(B, view_of(B, 23, 2323), [finding(23), finding(2323),
                                                       finding(22, "info", "exposed-ssh")]),
            exports.HostScan(C, view_of(C, 23, 80), [finding(23, "critical"),
                                                     finding(80, "low", "http-cleartext")])]


def test_shared_problems_need_two_hosts_and_some_risk():
    shared = plan.shared_problems((scan.target.ip, scan.findings) for scan in three_hosts())
    assert [problem.worst.id for problem in shared] == ["exposed-telnet"]     # ssh weighs nothing
    assert shared[0].hosts == ("10.0.0.2", "10.0.0.3")
    assert shared[0].worst.severity == "critical" and shared[0].points == 18 + 18 + 40
    # one host with the same problem on two ports shares it with nobody
    assert plan.shared_problems([("10.0.0.2", [finding(23), finding(2323)])]) == []


def test_the_run_ends_with_hosts_worst_first_and_what_they_share():
    console = make_console()
    console.print(ui.network_panel([(scan.view, scan.findings) for scan in three_hosts()]))
    out = console.export_text()
    assert out.index("10.0.0.3") < out.index("10.0.0.2") < out.index("10.0.0.1 (a.lan)")
    assert "Shared problems: 1 finding on two or more hosts" in out
    assert "10.0.0.3, 10.0.0.2" in out


def test_a_long_run_is_cut_short_and_says_so():
    hosts = [(view_of(Target(ip, ip), 23), [finding(23)])
             for ip in (f"10.0.0.{n}" for n in range(1, 13))]
    console = make_console()
    console.print(ui.network_panel(hosts))
    out = console.export_text()
    assert "and 2 more hosts, reported above" in out and "10.0.0.4 and 8 more" in out


def test_a_host_cut_short_is_not_ranked():
    cut = ui.ScanView(target=B, total=10)
    assert ui.network_panel([(view_of(A, 22), []), (cut, [finding(23)])]) is None
    scans = [two_hosts()[0], exports.HostScan(B, cut, [finding(23)])]
    assert "Shared problems" not in exports.markdown_page(scans, audited=True)


def test_reports_carry_what_the_hosts_share(tmp_path):
    path = tmp_path / "run.json"
    assert exports.export_scans(make_console(), three_hosts(), str(path), audited=True)
    shared = json.loads(path.read_text(encoding="utf-8"))["shared_findings"]
    assert [(entry["id"], entry["hosts"]) for entry in shared] == [
        ("exposed-telnet", ["10.0.0.2", "10.0.0.3"])]
    assert "## Shared problems" in exports.markdown_page(three_hosts(), audited=True)
    assert "worst first" in exports.html_page(three_hosts(), audited=True).replace("&#160;", " ")
    # without an audit there is nothing to add up
    assert exports.export_scans(make_console(), three_hosts(), str(path), audited=False)
    assert "shared_findings" not in json.loads(path.read_text(encoding="utf-8"))
    assert "worst first" not in exports.html_page(three_hosts()).replace("&#160;", " ")
