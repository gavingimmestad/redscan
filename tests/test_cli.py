"""Tests for argument parsing, the menu, exports and the flows main runs."""

from __future__ import annotations

import csv
import io
import json

import pytest
from rich.console import Console

from redscan import cli, compare, exports
from redscan.audit import Finding
from redscan.net import Pong, PortResult, Target
from redscan.theme import THEME
from redscan.ui import ScanView

TARGET = Target(raw="10.0.0.5", ip="10.0.0.5")


def make_console(width: int = 100) -> Console:
    return Console(file=io.StringIO(), theme=THEME, width=width,
                   force_terminal=True, record=True)


def parse(*argv: str):
    return cli.build_parser().parse_args(list(argv))


# --- Parser -------------------------------------------------------------------

def test_defaults_are_unchanged_from_1_0():
    args = parse()
    assert args.ports is None          # top, unless a subnet stands alone
    assert args.count == 4
    assert args.interval == 1.0
    assert args.workers == 400
    assert args.timeout == 0.6
    assert args.timeout_ms == 1200
    assert args.targets == [] and args.input_list is None
    assert args.color == "auto" and not args.quiet and not args.nuke


def test_existing_flags_still_parse():
    args = parse("example.test", "-p", "1-1024", "-P", "-c", "9", "-w", "64",
                 "--no-banner", "--no-anim", "--json", "out.json", "--csv", "out.csv")
    assert args.targets == ["example.test"]
    assert args.ports == "1-1024"
    assert args.ping
    assert args.count == 9
    assert args.workers == 64
    assert args.no_banner
    assert args.no_anim
    assert args.json == "out.json"
    assert args.csv == "out.csv"


def test_version_exits_cleanly():
    with pytest.raises(SystemExit) as exc:
        parse("--version")
    assert exc.value.code == 0


@pytest.mark.parametrize("typed, meant", [("--prots", "--ports"), ("--jsn=a.json", "--json"),
                                          ("--fail-onn", "--fail-on")])
def test_a_mistyped_option_gets_a_suggestion_not_a_wall_of_options(typed, meant, capsys):
    with pytest.raises(SystemExit) as stopped:
        cli.main(["10.0.0.5", typed, "80"])
    err = capsys.readouterr().err
    assert stopped.value.code == 2
    assert f"no such option: {typed.partition('=')[0]} (did you mean {meant}?)" in err
    assert len(err.splitlines()) == 2 and "redscan --help" in err


def test_an_option_like_nothing_we_have_gets_no_guess(capsys):
    with pytest.raises(SystemExit):
        cli.main(["10.0.0.5", "--zzzzzz"])
    err = capsys.readouterr().err
    assert "no such option: --zzzzzz\n" in err


def test_the_help_has_every_option_in_a_section_and_examples_that_work(capsys):
    parser = cli.build_parser()
    text = parser.format_help()
    for action in parser._actions:
        if action.help != cli.argparse.SUPPRESS:
            assert action.help and (action.option_strings or [action.metavar])[-1] in text
    assert text.startswith("usage: redscan [target ...] [options]\n")
    assert "\noptions:\n" not in text and "\npositional arguments:\n" not in text
    examples = [line.split("  ")[1].split()[1:] for line in text.partition("examples:\n")[2].splitlines()
                if line.startswith("  redscan ")]
    assert len(examples) >= 6
    for argv in examples:
        parser.parse_args(argv)


# --- main ---------------------------------------------------------------------

def test_bad_port_spec_is_reported_not_raised(monkeypatch):
    monkeypatch.setattr(cli, "build_console", lambda *a, **k: make_console(120))
    monkeypatch.setattr(cli, "resolve_or_report",
                        lambda console, host, ipv6=False: cli.Target(raw=host, ip="127.0.0.1"))
    assert cli.main(["127.0.0.1", "-p", "not-ports"]) == 2


def test_unresolvable_target_returns_two(monkeypatch):
    monkeypatch.setattr(cli, "build_console", lambda *a, **k: make_console(120))
    monkeypatch.setattr(cli, "resolve_or_report", lambda console, host, ipv6=False: None)
    assert cli.main(["nope.invalid"]) == 2


# --- Menu ---------------------------------------------------------------------

def test_show_menu_renders_every_entry():
    console = make_console(120)
    cli.show_menu(console)
    out = console.export_text()
    for _, label, _ in cli.MENU:
        assert label in out


def interrupted_scan(ip, ports, workers=0, timeout=0.0, grab=True, rate=None):
    yield PortResult(22, "open", "ssh", 1.0, "SSH-2.0-x")
    raise KeyboardInterrupt


def test_ctrl_c_during_a_scan_keeps_what_it_found(monkeypatch):
    monkeypatch.setattr(cli, "scan_ports", interrupted_scan)
    console = make_console(120)
    view = cli.do_scan(console, TARGET, [22, 80, 443], 10, 0.1, True)
    text = console.export_text()
    assert (view.done, view.total) == (1, 3)
    assert "interrupted" in text
    assert "Stopped after 1 of 3 ports" in text and "SSH-2.0-x" in text


def test_ctrl_c_with_nothing_found_does_not_claim_the_host_is_quiet(monkeypatch):
    def nothing_yet(ip, ports, workers=0, timeout=0.0, grab=True, rate=None):
        yield PortResult(80, "filtered", "http")
        raise KeyboardInterrupt

    monkeypatch.setattr(cli, "scan_ports", nothing_yet)
    console = make_console(120)
    cli.do_scan(console, TARGET, [80, 81], 10, 0.1, True)
    text = console.export_text()
    assert "No open ports so far." in text and "No open ports." not in text


def test_a_finished_scan_is_still_called_complete(monkeypatch):
    def complete(ip, ports, workers=0, timeout=0.0, grab=True, rate=None):
        yield PortResult(80, "closed", "http")

    monkeypatch.setattr(cli, "scan_ports", complete)
    console = make_console(120)
    cli.do_scan(console, TARGET, [80], 10, 0.1, True)
    assert "1 port in" in console.export_text()


def test_an_interrupted_scan_says_so_in_its_exit_code(monkeypatch):
    partial = ScanView(target=TARGET, total=3)
    partial.record(PortResult(22, "open", "ssh", 1.0))
    monkeypatch.setattr(cli, "build_console", lambda *a, **k: make_console(120))
    monkeypatch.setattr(cli, "resolve_or_report", lambda console, host, ipv6=False: TARGET)
    monkeypatch.setattr(cli, "do_scan", lambda *a, **k: partial)
    assert cli.main(["10.0.0.5", "-p", "22,80,443"]) == 130


@pytest.mark.parametrize("hook,argv", [("do_network_info", ["--net-info"]),
                                       ("detonate", ["--nuke"])])
def test_ctrl_c_in_an_animation_exits_cleanly_with_no_traceback(monkeypatch, hook, argv):
    def interrupt(*args, **kwargs):
        raise KeyboardInterrupt

    console = make_console(120)
    monkeypatch.setattr(cli, "build_console", lambda *a, **k: console)
    monkeypatch.setattr(cli, "can_play", lambda console: True)
    monkeypatch.setattr(cli, hook, interrupt)
    assert cli.main(argv) == 130
    assert "aborted" in console.export_text()


# --- The menu when input stops ------------------------------------------------

def feed(console, monkeypatch, *answers):
    """Answer prompts in turn, then behave like a closed stdin."""
    queue = iter(answers)

    def fake_input(*args, **kwargs):
        try:
            answer = next(queue)
        except StopIteration:
            raise EOFError from None
        if isinstance(answer, BaseException):
            raise answer
        return answer

    monkeypatch.setattr(console, "input", fake_input)


def test_the_menu_leaves_when_input_ends(monkeypatch):
    """It used to re-ask forever, flat out: 4 MB of menus in fifteen seconds."""
    console = make_console(120)
    feed(console, monkeypatch)
    assert cli.interactive(console, parse()) == 0


def test_ctrl_c_at_the_menu_leaves(monkeypatch):
    console = make_console(120)
    feed(console, monkeypatch, KeyboardInterrupt())
    assert cli.interactive(console, parse()) == 0


def test_enter_at_the_menu_still_means_the_default(monkeypatch):
    console = make_console(120)
    feed(console, monkeypatch, "", "")  # quick scan, then the host prompt ends input
    seen = []
    monkeypatch.setattr(cli, "resolve_or_report", lambda c, h, ipv6=False: seen.append(h) or None)
    assert cli.interactive(console, parse()) == 0
    assert seen == ["127.0.0.1"]


def test_input_ending_at_the_ports_prompt_does_not_start_a_scan(monkeypatch):
    """An empty answer parses as 'top', so this used to launch the wrong scan."""
    console = make_console(120)
    feed(console, monkeypatch, "2", "127.0.0.1")
    monkeypatch.setattr(cli, "resolve_or_report", lambda c, h, ipv6=False: TARGET)
    monkeypatch.setattr(cli, "do_scan", lambda *a, **k: pytest.fail("scanned"))
    assert cli.interactive(console, parse()) == 0


@pytest.mark.parametrize("answer", ["abc", "0", "-5", "65536", "99999"])
def test_the_menu_refuses_an_impossible_tcp_port(monkeypatch, answer):
    console = make_console(120)
    feed(console, monkeypatch, "5", "127.0.0.1", answer)
    monkeypatch.setattr(cli, "resolve_or_report", lambda c, h, ipv6=False: TARGET)
    monkeypatch.setattr(cli, "do_ping", lambda *a, **k: pytest.fail("pinged"))
    assert cli.interactive(console, parse()) == 0
    assert "not a port" in console.export_text()


def menu(monkeypatch, *answers, argv=(), known=("10.0.0.5", "10.0.0.6")):
    """Work the menu with these answers. Returns what it said, scanned and pinged."""
    console = make_console(120)
    feed(console, monkeypatch, *answers)
    did = []

    def resolve(console, host, ipv6=False):
        return Target(host, host) if host in known else cli.notice(console, f"could not find {host!r}")

    def scan_hosts(console, targets, ports, args, baselines=None):
        did.append(("scan", [target.ip for target in targets], ports, args.ping))
        return [exports.HostScan(target, finished_view("x")) for target in targets]

    def do_ping(console, target, count, interval, timeout_ms, port=None, nuke=False):
        did.append(("ping", target.ip, port, count))
        return cli.PingStats(), []

    monkeypatch.setattr(cli, "resolve_or_report", resolve)
    monkeypatch.setattr(cli, "scan_hosts", scan_hosts)
    monkeypatch.setattr(cli, "do_ping", do_ping)
    assert cli.interactive(console, parse(*argv)) == 0
    return console.export_text(), did


def test_the_menu_offers_the_host_it_was_last_given(monkeypatch):
    _, did = menu(monkeypatch, "1", "10.0.0.5", "4", "", "3", "")
    assert [(what, *rest)[:2] for what, *rest in did] == [
        ("scan", ["10.0.0.5"]), ("ping", "10.0.0.5"), ("scan", ["10.0.0.5"])]


def test_the_menu_does_not_offer_a_host_it_could_not_find(monkeypatch):
    out, did = menu(monkeypatch, "1", "10.0.0.5", "1", "nas.lna", "1", "")
    assert "could not find 'nas.lna'" in out
    assert [hosts for _, hosts, *_ in did] == [["10.0.0.5"], ["10.0.0.5"]]


def test_the_menu_takes_what_the_command_line_takes(monkeypatch):
    _, did = menu(monkeypatch, "1", "http://10.0.0.5:3001/login, 10.0.0.6", "2", "10.0.0.5:3001", "",
                  "5", "10.0.0.5:8443", "")
    (_, hosts, ports, _), (_, _, custom, _), (_, _, tcp_port, _) = did
    assert hosts == ["10.0.0.5", "10.0.0.6"] and ports == sorted({3001, *cli.TOP_PORTS})
    assert custom == [3001] and tcp_port == 8443


def test_the_menu_scans_the_hosts_it_just_found(monkeypatch):
    fake_sweep(monkeypatch, alive=("10.0.0.2", "10.0.0.3"))
    _, did = menu(monkeypatch, "8", "10.0.0.0/29", "1", "", "4", "")
    assert did[0][:2] == ("scan", ["10.0.0.2", "10.0.0.3"])
    assert len(did) == 1                    # a ping still offers 127.0.0.1, which is unknown here


@pytest.mark.parametrize("typed", ["10.0.0.0/29", "10.0.0.5 10.0.0.6", "10.0.0.5:99999", ","])
def test_the_menu_pings_one_host_and_says_so(monkeypatch, typed):
    out, did = menu(monkeypatch, "4", typed)
    assert not did and ("one host" in out or "not a port" in out or "could not find ','" in out)


def test_ping_and_scan_pings_four_times_whatever_the_count(monkeypatch):
    seen = []
    console = make_console(120)
    feed(console, monkeypatch, "6", "10.0.0.5")
    monkeypatch.setattr(cli, "resolve_or_report", lambda c, h, ipv6=False: TARGET)
    monkeypatch.setattr(cli, "do_ping", lambda c, t, count, *a, **k: seen.append(count) or (cli.PingStats(), []))
    monkeypatch.setattr(cli, "do_scan", lambda *a, **k: seen.append("scan") or finished_view("x"))
    assert cli.interactive(console, parse("-c", "0", "--no-audit")) == 0
    assert seen == [4, "scan"]


def test_the_whole_menu_is_shown_once_and_a_short_one_after_that(monkeypatch):
    out, _ = menu(monkeypatch, "7", "7", "zzz")
    blurb = cli.MENU[0][2]
    assert out.count(blurb) == 1 and out.count("Quick scan") == 4
    assert "no such choice: 'zzz'" in out


def test_the_menu_saves_the_last_scan_as_a_page_and_opens_it(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    opened = []
    monkeypatch.setattr(cli.webbrowser, "open", opened.append)
    out, _ = menu(monkeypatch, "9", "1", "10.0.0.5", "9", "", "", "9", '"mine"', "n")
    assert "no scan to save yet" in out
    named, mine = sorted(tmp_path.iterdir(), reverse=True)
    assert named.name.startswith("redscan-10.0.0.5-") and mine.name == "mine.html"
    assert "10.0.0.5" in named.read_text(encoding="utf-8")
    assert opened == [named.as_uri()]


def test_the_menu_asks_before_replacing_a_file(monkeypatch, tmp_path):
    path = tmp_path / "keep.html"
    path.write_text("precious", encoding="utf-8")
    menu(monkeypatch, "1", "10.0.0.5", "9", str(path), "", "9", str(path))
    assert path.read_text(encoding="utf-8") == "precious"
    menu(monkeypatch, "1", "10.0.0.5", "9", str(path), "y", "n")
    assert "10.0.0.5" in path.read_text(encoding="utf-8")


@pytest.mark.parametrize("count", ["-5", "abc", "1.5"])
def test_a_ping_count_that_means_nothing_is_refused(count, capsys, monkeypatch):
    monkeypatch.setattr(cli, "do_ping", lambda *a, **k: pytest.fail("it went ahead"))   # for ever
    with pytest.raises(SystemExit) as stopped:
        cli.main(["10.0.0.5", "--ping-only", f"--count={count}"])
    assert stopped.value.code == 2 and "a number of pings" in capsys.readouterr().err


def test_a_folder_given_to_save_in_gets_the_report_inside_it(monkeypatch, tmp_path):
    menu(monkeypatch, "1", "10.0.0.5", "9", str(tmp_path), "n")
    saved, = tmp_path.iterdir()
    assert saved.name.startswith("redscan-10.0.0.5-") and saved.suffix == ".html"
    menu(monkeypatch, "1", "10.0.0.5", "9", str(tmp_path / "scan-10.0.0.5"), "n")
    assert (tmp_path / "scan-10.0.0.5.html").exists()       # .5 is not a file type


def test_an_ipv6_report_gets_a_name_windows_can_store(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    menu(monkeypatch, "1", "fd00::5", "9", "", "n", known=("fd00::5",))
    saved, = tmp_path.iterdir()
    assert saved.name.startswith("redscan-fd00--5-") and saved.stat().st_size


# --- Flags that cannot mean anything ------------------------------------------

@pytest.mark.parametrize("argv", [
    ["--tcp-ping", "0"], ["--tcp-ping", "-5"], ["--tcp-ping", "65536"], ["--tcp-ping", "abc"],
    ["-i", "-1"], ["-i", "nan"], ["-i", "inf"], ["-i", "abc"],
    ["-t", "0"], ["-t", "-1"], ["-t", "nan"], ["-t", "inf"], ["-t", "1e300"],
    ["--timeout-ms", "0"], ["--timeout-ms", "-5"], ["--timeout-ms", "abc"],
    ["-w", "0"], ["-w", "-5"], ["-w", "abc"],
])
def test_impossible_flag_values_are_refused_up_front(argv, capsys):
    with pytest.raises(SystemExit) as stopped:
        parse(*argv)
    assert stopped.value.code == 2
    assert "expected" in capsys.readouterr().err or "invalid" in capsys.readouterr().err


@pytest.mark.parametrize("argv,attribute,value", [
    (["-i", "0"], "interval", 0.0),
    (["-i", "0.25"], "interval", 0.25),
    (["-t", "0.05"], "timeout", 0.05),
    (["-w", "1"], "workers", 1),
    (["--timeout-ms", "1"], "timeout_ms", 1),
    (["--tcp-ping", "65535"], "tcp_ping", 65535),
    (["--tcp-ping", "1"], "tcp_ping", 1),
])
def test_sensible_flag_values_still_work(argv, attribute, value):
    assert getattr(parse(*argv), attribute) == value


# --- Exports ------------------------------------------------------------------

def finished_view(*banners: str) -> ScanView:
    view = ScanView(target=TARGET, total=len(banners) + 1)
    for port, banner in enumerate(banners, start=1000):
        view.record(PortResult(port, "open", "x", 1.5, banner))
    view.record(PortResult(9, "closed", "discard"))
    return view


def test_exports_hold_what_the_scan_found(tmp_path):
    json_path, csv_path = tmp_path / "out.json", tmp_path / "out.csv"
    console = make_console(160)
    assert exports.export_results(console, TARGET, finished_view('smtp, "quoted"', "ssh"),
                              str(json_path), str(csv_path))
    data = json.loads(json_path.read_text(encoding="utf-8"))
    assert data["counts"] == {"open": 2, "closed": 1, "filtered": 0}
    assert (data["scanned"], data["queued"]) == (3, 3)
    assert [p["port"] for p in data["open_ports"]] == [1000, 1001]
    rows = list(csv.DictReader(csv_path.open(encoding="utf-8", newline="")))
    assert [(r["port"], r["banner"]) for r in rows] == [("1000", 'smtp, "quoted"'), ("1001", "ssh")]


@pytest.mark.parametrize("banner", ["=cmd()", "+1+1", "-2+3", "@SUM(A1)", "\tx"])
def test_a_banner_cannot_become_a_spreadsheet_formula(tmp_path, banner):
    csv_path = tmp_path / "out.csv"
    exports.export_results(make_console(160), TARGET, finished_view(banner), None, str(csv_path))
    row = next(csv.DictReader(csv_path.open(encoding="utf-8", newline="")))
    assert row["banner"] == "'" + banner


def test_the_json_keeps_a_banner_exactly_as_sent(tmp_path):
    json_path = tmp_path / "out.json"
    exports.export_results(make_console(160), TARGET, finished_view("=cmd()"), str(json_path), None)
    assert json.loads(json_path.read_text(encoding="utf-8"))["open_ports"][0]["banner"] == "=cmd()"


def test_an_unwritable_path_is_reported_not_raised(tmp_path):
    console = make_console(200)
    missing = tmp_path / "no" / "such" / "folder"
    assert not exports.export_results(console, TARGET, finished_view("x"),
                                  str(missing / "a.json"), str(tmp_path))
    text = console.export_text()
    assert text.count("could not write") == 2


def test_one_bad_export_does_not_stop_the_other(tmp_path):
    csv_path = tmp_path / "out.csv"
    console = make_console(200)
    assert not exports.export_results(console, TARGET, finished_view("x"),
                                  str(tmp_path / "no" / "a.json"), str(csv_path))
    assert csv_path.exists()


def test_a_failed_export_shows_in_the_exit_code(monkeypatch, tmp_path):
    complete = finished_view("x")
    monkeypatch.setattr(cli, "build_console", lambda *a, **k: make_console(200))
    monkeypatch.setattr(cli, "resolve_or_report", lambda console, host, ipv6=False: TARGET)
    monkeypatch.setattr(cli, "do_scan", lambda *a, **k: complete)
    assert cli.main(["10.0.0.5", "-p", "22", "--csv", str(tmp_path)]) == 1
    assert cli.main(["10.0.0.5", "-p", "22", "--csv", str(tmp_path / "ok.csv")]) == 0


# --- Excluding ports ----------------------------------------------------------

def test_exclude_takes_ports_out_of_the_list():
    assert cli.port_list("20-25", "21,23-24") == [20, 22, 25]


def test_exclude_understands_top():
    assert cli.port_list("1-1024", "top") == [p for p in range(1, 1025)
                                              if p not in cli.parse_ports("top")]


def test_no_exclude_changes_nothing():
    assert cli.port_list("top", None) == cli.parse_ports("top")


@pytest.mark.parametrize("exclude", ["22", "1-100"])
def test_excluding_everything_is_an_error_not_an_empty_scan(exclude):
    with pytest.raises(ValueError, match="no ports"):
        cli.port_list("22", exclude)


def test_main_scans_without_the_excluded_ports(monkeypatch):
    seen = []
    monkeypatch.setattr(cli, "build_console", lambda *a, **k: make_console(200))
    monkeypatch.setattr(cli, "resolve_or_report", lambda console, host, ipv6=False: TARGET)
    monkeypatch.setattr(cli, "do_scan", lambda c, t, ports, *a, **k: seen.append(ports)
                        or finished_view())
    assert cli.main(["10.0.0.5", "-p", "9100-9102", "-x", "9101", "--no-audit"]) == 0
    assert seen == [[9100, 9102]]


def test_a_bad_exclude_spec_is_reported_not_raised(monkeypatch):
    monkeypatch.setattr(cli, "build_console", lambda *a, **k: make_console(120))
    monkeypatch.setattr(cli, "resolve_or_report", lambda console, host, ipv6=False: TARGET)
    assert cli.main(["10.0.0.5", "-x", "nope"]) == 2


def test_the_menu_applies_exclude_too(monkeypatch):
    console = make_console(120)
    feed(console, monkeypatch, "2", "127.0.0.1", "80-82")
    seen = []
    monkeypatch.setattr(cli, "resolve_or_report", lambda c, h, ipv6=False: TARGET)
    monkeypatch.setattr(cli, "do_scan", lambda c, t, ports, *a, **k: seen.append(ports)
                        or finished_view())
    assert cli.interactive(console, parse("-x", "81", "--no-audit")) == 0
    assert seen == [[80, 82]]


# --- Subnet sweeps ------------------------------------------------------------

def fake_sweep(monkeypatch, alive=("10.0.0.2",)):
    from redscan import net
    monkeypatch.setattr(net, "icmp_ping", lambda ip, seq, timeout_ms: net.Pong(
        seq, 1.0 if ip in alive else None, ttl=64 if ip in alive else None))
    monkeypatch.setattr(net, "_reverse_dns", lambda ip: None)


def test_a_subnet_target_sweeps_instead_of_resolving(monkeypatch):
    console = make_console(140)
    fake_sweep(monkeypatch)
    monkeypatch.setattr(cli, "build_console", lambda *a, **k: console)
    monkeypatch.setattr(cli, "resolve_or_report", lambda *a: pytest.fail("resolved"))
    monkeypatch.setattr(cli, "do_scan", lambda *a, **k: pytest.fail("port scanned"))
    assert cli.main(["10.0.0.0/29"]) == 0
    out = console.export_text()
    assert "10.0.0.2" in out and "6 addresses pinged: 1 up." in out


def test_a_sweep_says_how_to_scan_what_it_found(monkeypatch):
    fake_sweep(monkeypatch)
    for terminal, said in ((True, True), (False, False)):       # a hint is for a person, not a pipe
        console = Console(file=io.StringIO(), theme=THEME, width=140, force_terminal=terminal)
        monkeypatch.setattr(cli, "build_console", lambda *a, **k: console)
        assert cli.main(["10.0.0.0/29"]) == 0
        assert ("redscan 10.0.0.0/29 -p top" in console.file.getvalue()) is said


def test_a_report_says_how_to_read_more_about_a_finding(monkeypatch):
    view = ScanView(target=TARGET, total=1, ports=[23])
    view.record(PortResult(23, "open", "telnet", 1.0))
    monkeypatch.setattr(cli, "resolve_or_report", lambda console, host, ipv6=False: TARGET)
    monkeypatch.setattr(cli, "do_scan", lambda *a, **k: view)
    for terminal, said in ((True, True), (False, False)):
        console = Console(file=io.StringIO(), theme=THEME, width=140, force_terminal=terminal)
        monkeypatch.setattr(cli, "build_console", lambda *a, **k: console)
        assert cli.main(["10.0.0.5", "-p", "23"]) == 0
        assert ("redscan --explain exposed-telnet" in console.file.getvalue()) is said


def test_a_bad_subnet_returns_two(monkeypatch):
    monkeypatch.setattr(cli, "build_console", lambda *a, **k: make_console(140))
    assert cli.main(["10.0.0.0/8"]) == 2


@pytest.mark.parametrize("flag", [["--sarif", "a.sarif"], ["--fail-on", "high"]])
def test_a_sweep_refuses_flags_it_cannot_honour(flag, capsys):
    with pytest.raises(SystemExit) as stopped:
        cli.main(["10.0.0.0/29", *flag])
    assert stopped.value.code == 2


def test_the_menu_sweeps_the_local_subnet_by_default(monkeypatch):
    console = make_console(140)
    feed(console, monkeypatch, "8", "")
    seen = []
    monkeypatch.setattr(cli, "local_ip", lambda: "192.168.7.42")
    monkeypatch.setattr(cli, "do_discover", lambda c, spec, *a: seen.append(spec))
    assert cli.interactive(console, parse()) == 0
    assert seen == ["192.168.7.42/24"]


# --- Baselines ----------------------------------------------------------------

def scanned(*open_ports: int, total: int = 10) -> ScanView:
    view = ScanView(target=TARGET, total=total)
    for port in open_ports:
        view.record(PortResult(port, "open", "x", 1.0))
    for _ in range(total - len(open_ports)):
        view.record(PortResult(1, "closed", "x"))
    return view


def write_baseline(tmp_path, *ports: int, ip: str = "10.0.0.5"):
    path = tmp_path / "before.json"
    exports.export_results(make_console(200), Target(raw=ip, ip=ip), scanned(*ports),
                       str(path), None)
    return str(path)


def test_a_baseline_round_trips_through_the_json_export(tmp_path):
    assert compare.load_baseline(make_console(), write_baseline(tmp_path, 22, 80)) == [
        ("10.0.0.5", {22, 80}, None)]


@pytest.mark.parametrize("content", ["not json", "[]", '{"open_ports": [{"port": 0}]}',
                                     '{"open_ports": [{"port": "x"}]}', '{"open_ports": 5}',
                                     '{"target": [], "open_ports": []}'])
def test_a_file_that_is_not_an_export_is_reported(tmp_path, content):
    path = tmp_path / "bad.json"
    path.write_text(content, encoding="utf-8")
    console = make_console(200)
    assert compare.load_baseline(console, str(path)) is None
    assert "not a RedScan --json export" in console.export_text()


def test_a_missing_baseline_is_reported(tmp_path):
    console = make_console(200)
    assert compare.load_baseline(console, str(tmp_path / "nope.json")) is None
    assert "could not read baseline" in console.export_text()


def test_compare_only_counts_ports_scanned_both_times():
    console = make_console(160)
    # 8080 was open before but is outside this scan's port list, so it is not "closed".
    changes = compare.do_compare(console, TARGET, scanned(22, 443), [22, 80, 443],
                             ("10.0.0.5", {22, 80, 8080}, None))
    assert changes == {"opened": [443], "closed": [80]}
    out = console.export_text()
    assert "1 opened, 1 closed" in out


def test_compare_with_no_changes_says_so():
    console = make_console(160)
    assert compare.do_compare(console, TARGET, scanned(22), [22], (None, {22}, None)) == {
        "opened": [], "closed": []}
    assert ": none" in console.export_text()


def test_compare_warns_when_the_baseline_was_another_host():
    console = make_console(200)
    compare.do_compare(console, TARGET, scanned(22), [22], ("10.0.0.9", {22}, None))
    assert "recorded against 10.0.0.9" in console.export_text()


def test_an_interrupted_scan_is_not_compared():
    view = scanned(22)
    view.total += 5
    assert compare.do_compare(make_console(200), TARGET, view, [22], (None, {80}, None)) is None


def test_main_compares_and_records_the_changes(monkeypatch, tmp_path):
    before = write_baseline(tmp_path, 22)
    after = tmp_path / "after.json"
    monkeypatch.setattr(cli, "build_console", lambda *a, **k: make_console(200))
    monkeypatch.setattr(cli, "resolve_or_report", lambda console, host, ipv6=False: TARGET)
    monkeypatch.setattr(cli, "do_scan", lambda *a, **k: scanned(3306))
    assert cli.main(["10.0.0.5", "-p", "22,3306", "--no-audit", "--baseline", before,
                     "--json", str(after)]) == 0
    data = json.loads(after.read_text(encoding="utf-8"))
    assert data["changes_since_baseline"] == {"opened": [3306], "closed": [22]}


def test_main_stops_before_scanning_on_a_bad_baseline(monkeypatch, tmp_path):
    monkeypatch.setattr(cli, "build_console", lambda *a, **k: make_console(200))
    monkeypatch.setattr(cli, "resolve_or_report", lambda console, host, ipv6=False: TARGET)
    monkeypatch.setattr(cli, "do_scan", lambda *a, **k: pytest.fail("scanned"))
    assert cli.main(["10.0.0.5", "--baseline", str(tmp_path / "nope.json")]) == 2


@pytest.mark.parametrize("argv", [["--baseline", "a.json"],
                                  ["10.0.0.0/29", "--baseline", "a.json"],
                                  ["10.0.0.5", "--ping-only", "--baseline", "a.json"]])
def test_baseline_needs_a_port_scan(argv, capsys):
    with pytest.raises(SystemExit) as stopped:
        cli.main(argv)
    assert stopped.value.code == 2


# --- HTML report --------------------------------------------------------------

def test_the_html_report_is_a_page_with_the_scan_on_it(tmp_path):
    path = tmp_path / "report.html"
    assert exports.export_results(make_console(200), TARGET, finished_view("OpenSSH"), None, None,
                              html_path=str(path))
    page = path.read_text(encoding="utf-8")
    assert page.startswith("<!DOCTYPE html>")
    assert "<title>RedScan report: 10.0.0.5</title>" in page
    assert "1000" in page and "Scan report for" in page
    assert "SECURITY AUDIT" not in page        # the audit did not run


def test_the_path_of_a_saved_file_is_never_broken_over_two_lines(tmp_path):
    path = tmp_path / ("long-name-" * 12 + ".html")
    console = Console(file=io.StringIO(), theme=THEME, width=60, force_terminal=False)
    assert exports.export_results(console, TARGET, finished_view("x"), None, None, html_path=str(path))
    assert console.file.getvalue() == f"html written to {path}\n"


def test_the_html_report_carries_the_audit_and_the_changes():
    from redscan.audit import Finding
    finding = Finding("exposed-telnet", "high", 1000, "Telnet exposed", "why", "fix it")
    page = exports.html_report(TARGET, finished_view("x"), [finding],
                           {"opened": [1000], "closed": [22]}, audited=True)
    assert "high risk" not in page and "medium risk" in page and "Telnet exposed" in page
    assert "Changes since the baseline" in page and "now open" in page


def test_a_banner_cannot_write_html_into_the_report():
    page = exports.html_report(TARGET, finished_view("<script>alert(1)</script>"), [])
    assert "<script>" not in page
    assert "&lt;script&gt;" in page


def test_an_unwritable_html_path_is_reported_not_raised(tmp_path):
    console = make_console(200)
    assert not exports.export_results(console, TARGET, finished_view("x"), None, None,
                                  html_path=str(tmp_path))
    assert "could not write" in console.export_text()


def test_a_sweep_refuses_html_too(capsys):
    with pytest.raises(SystemExit):
        cli.main(["10.0.0.0/29", "--html", "a.html"])


# --- Rate -----------------------------------------------------------------------

@pytest.mark.parametrize("value", ["0", "-1", "nan", "abc"])
def test_an_impossible_rate_is_refused(value, capsys):
    with pytest.raises(SystemExit):
        parse("--rate", value)


def test_the_rate_reaches_the_scanner(monkeypatch):
    seen = []
    def fake(*args, rate=None, **kwargs):
        seen.append(rate)
        yield from ()

    monkeypatch.setattr(cli, "scan_ports", fake)
    cli.do_scan(make_console(200), TARGET, [22], 10, 0.5, False, 2.5)
    assert seen == [2.5]


# --- Failing on change --------------------------------------------------------

def run_against_baseline(monkeypatch, tmp_path, baseline_ports, now_open, *flags):
    before = write_baseline(tmp_path, *baseline_ports)
    monkeypatch.setattr(cli, "build_console", lambda *a, **k: make_console(200))
    monkeypatch.setattr(cli, "resolve_or_report", lambda console, host, ipv6=False: TARGET)
    monkeypatch.setattr(cli, "do_scan", lambda *a, **k: scanned(*now_open))
    return cli.main(["10.0.0.5", "-p", "22,80", "--no-audit", "--baseline", before, *flags])


@pytest.mark.parametrize("now_open", [(22, 80), (), (80,)])
def test_fail_on_change_exits_one_when_ports_moved(monkeypatch, tmp_path, now_open):
    assert run_against_baseline(monkeypatch, tmp_path, [22], now_open, "--fail-on-change") == 1


def test_fail_on_change_passes_when_nothing_moved(monkeypatch, tmp_path):
    assert run_against_baseline(monkeypatch, tmp_path, [22], [22], "--fail-on-change") == 0


def test_without_the_flag_a_change_is_only_reported(monkeypatch, tmp_path):
    assert run_against_baseline(monkeypatch, tmp_path, [22], [22, 80]) == 0


def test_fail_on_change_needs_a_baseline(capsys):
    with pytest.raises(SystemExit) as stopped:
        cli.main(["10.0.0.5", "--fail-on-change"])
    assert stopped.value.code == 2


# --- Sweep exports --------------------------------------------------------------

def test_a_sweep_exports_its_hosts(monkeypatch, tmp_path):
    json_path, csv_path = tmp_path / "hosts.json", tmp_path / "hosts.csv"
    fake_sweep(monkeypatch, alive=("10.0.0.6", "10.0.0.2"))
    from redscan import net
    monkeypatch.setattr(net, "_reverse_dns", lambda ip: "=cmd()" if ip == "10.0.0.6" else None)
    monkeypatch.setattr(cli, "build_console", lambda *a, **k: make_console(200))
    assert cli.main(["10.0.0.0/29", "--json", str(json_path), "--csv", str(csv_path)]) == 0
    data = json.loads(json_path.read_text(encoding="utf-8"))
    assert (data["subnet"], data["complete"]) == ("10.0.0.0/29", True)
    assert [h["ip"] for h in data["hosts"]] == ["10.0.0.2", "10.0.0.6"]
    assert data["hosts"][0] == {"ip": "10.0.0.2", "name": None, "latency_ms": 1.0, "ttl": 64}
    rows = list(csv.DictReader(csv_path.open(encoding="utf-8", newline="")))
    assert [(r["ip"], r["name"]) for r in rows] == [("10.0.0.2", ""), ("10.0.0.6", "'=cmd()")]


def test_a_failed_sweep_export_shows_in_the_exit_code(monkeypatch, tmp_path):
    fake_sweep(monkeypatch)
    monkeypatch.setattr(cli, "build_console", lambda *a, **k: make_console(200))
    assert cli.main(["10.0.0.0/29", "--json", str(tmp_path)]) == 1


def test_the_menu_sweep_exports_too(monkeypatch, tmp_path):
    json_path = tmp_path / "hosts.json"
    console = make_console(140)
    feed(console, monkeypatch, "8", "10.0.0.0/30")
    fake_sweep(monkeypatch, alive=("10.0.0.1",))
    assert cli.interactive(console, parse("--json", str(json_path))) == 0
    assert json.loads(json_path.read_text(encoding="utf-8"))["hosts"][0]["ip"] == "10.0.0.1"


# --- Ping exports ---------------------------------------------------------------

def fake_pings(monkeypatch, *latencies):
    replies = iter(latencies)

    def ping(ip, *rest):
        latency = next(replies)
        return Pong(0, latency, 64) if latency is not None else Pong(0, None, error="no reply")
    monkeypatch.setattr(cli, "icmp_ping", ping)
    monkeypatch.setattr(cli, "tcp_ping", ping)
    monkeypatch.setattr(cli, "build_console", lambda *a, **k: make_console(140))
    monkeypatch.setattr(cli, "resolve_or_report", lambda console, host, ipv6=False: TARGET)


def test_a_ping_run_exports_its_replies(monkeypatch, tmp_path):
    json_path, csv_path = tmp_path / "pings.json", tmp_path / "pings.csv"
    fake_pings(monkeypatch, 10.0, None, 14.0)
    assert cli.main(["10.0.0.5", "--ping-only", "-c", "3", "-i", "0", "--json", str(json_path),
                     "--csv", str(csv_path)]) == 0
    data = json.loads(json_path.read_text(encoding="utf-8"))
    assert (data["target"]["ip"], data["port"]) == ("10.0.0.5", None)
    assert (data["sent"], data["received"], data["loss_pct"]) == (3, 2, 33.33)
    assert (data["best_ms"], data["avg_ms"], data["worst_ms"], data["jitter_ms"]) == (10, 12, 14, 4)
    rows = list(csv.DictReader(csv_path.open(encoding="utf-8", newline="")))
    assert [(r["latency_ms"], r["error"]) for r in rows] == [
        ("10.0", ""), ("", "no reply"), ("14.0", "")]


def test_a_silent_host_still_exports(monkeypatch, tmp_path):
    json_path = tmp_path / "pings.json"
    fake_pings(monkeypatch, None, None)
    assert cli.main(["10.0.0.5", "--ping-only", "--tcp-ping", "443", "-c", "2", "-i", "0",
                     "--json", str(json_path)]) == 0
    data = json.loads(json_path.read_text(encoding="utf-8"))
    assert (data["port"], data["received"], data["avg_ms"]) == (443, 0, None)


def test_a_failed_ping_export_shows_in_the_exit_code(monkeypatch, tmp_path):
    fake_pings(monkeypatch, 1.0)
    assert cli.main(["10.0.0.5", "--ping-only", "-c", "1", "--json", str(tmp_path)]) == 1


def test_the_menu_exports_a_tcp_ping(monkeypatch, tmp_path):
    json_path = tmp_path / "pings.json"
    fake_pings(monkeypatch, 1.0)
    console = make_console(140)
    feed(console, monkeypatch, "5", "10.0.0.5", "8443")
    assert cli.interactive(console, parse("-c", "1", "--json", str(json_path))) == 0
    assert json.loads(json_path.read_text(encoding="utf-8"))["port"] == 8443


@pytest.mark.parametrize("flag", [["--sarif", "a"], ["--html", "a"], ["--markdown", "a"],
                                  ["--fail-on", "high"]])
def test_ping_only_refuses_flags_it_cannot_honour(flag, capsys):
    with pytest.raises(SystemExit) as stopped:
        cli.main(["10.0.0.5", "--ping-only", *flag])
    assert stopped.value.code == 2


# --- Markdown report ------------------------------------------------------------

def finding(**changed) -> Finding:
    return Finding(**{"id": "exposed-ssh", "severity": "low", "port": 1000, "title": "SSH exposed",
                      "detail": "Reachable.", "fix": "Use keys.", "attack": "T1021.004"} | changed)


def test_the_markdown_report_holds_the_scan_the_audit_and_the_changes(tmp_path):
    path = tmp_path / "report.md"
    assert exports.export_results(make_console(200), TARGET, finished_view("OpenSSH_9.9"), None, None,
                              findings=[finding()], changes={"opened": [1000], "closed": []},
                              audited=True, markdown_path=str(path))
    text = path.read_text(encoding="utf-8")
    assert text.startswith("# RedScan report: `10.0.0.5`\n")
    assert "2 of 2 ports scanned: 1 open, 1 closed, 0 filtered." in text
    assert "| 1000 | `x` | - | 1.5 ms | - | `OpenSSH_9.9` |" in text
    assert "- **Newly open:** 1000\n- **No longer open:** none" in text
    assert "### LOW: SSH exposed (port 1000)" in text
    assert "- **Rule:** `exposed-ssh`, T1021.004" in text


def test_markdown_tells_a_problem_on_two_ports_once():
    report = exports.markdown_report(TARGET, finished_view("x"), [
        finding(port=22), finding(port=2222), finding(port=161, proto="udp", detail="Odd.")], audited=True)
    assert report.count("SSH exposed") == 1
    assert "### LOW: SSH exposed (ports 22, 2222, 161/udp)" in report.splitlines()
    assert "`22/tcp: Reachable.`" in report and "`161/udp: Odd.`" in report


@pytest.mark.parametrize("banner", ["![x](http://evil.test/t.png)", "a | b | c", "`` `@everyone` ``",
                                    "<img src=x>", "one\ntwo", "ends with a \\"])
def test_a_banner_cannot_break_out_of_its_cell(banner):
    report = exports.markdown_report(TARGET, finished_view(banner), [])
    row = next(line for line in report.splitlines() if line.startswith("| 1000 "))
    cells = row.strip("| ").split(" | ")
    assert len(cells) == 6
    assert cells[5].startswith("`") and cells[5].endswith("`") and cells[5].count("`") == 2


def test_a_finding_that_quotes_the_target_is_code_too():
    report = exports.markdown_report(TARGET, finished_view("x"), [finding(detail="Server: 1.1 `@all`")],
                                 audited=True)
    assert "`Server: 1.1 '@all'`" in report.splitlines()


def test_the_markdown_audit_matches_what_ran():
    assert "Findings" not in exports.markdown_report(TARGET, finished_view("x"), [])
    assert "Nothing here trips a rule." in exports.markdown_report(TARGET, finished_view("x"), [],
                                                               audited=True)
    partial = finished_view("x")
    partial.total = 10
    text = exports.markdown_report(TARGET, partial, [], audited=True)
    assert "cut short" in text and "Findings" not in text


def test_the_markdown_tls_table_shows_the_certificate():
    view = finished_view("x")
    view.open_ports[0].tls = {"version": "TLSv1.3", "cipher": "AES", "subject": None,
                              "issuer": "A|B", "expires": "2030-01-01", "trusted": False,
                              "trust_error": "self-signed certificate"}
    assert ("| 1000 | `TLSv1.3` | `AES` | - | `A¦B` | 2030-01-01 | `self-signed certificate` |"
            in exports.markdown_report(TARGET, view, [], audited=True))


def test_main_writes_the_markdown(monkeypatch, tmp_path):
    path = tmp_path / "report.md"
    monkeypatch.setattr(cli, "build_console", lambda *a, **k: make_console(200))
    monkeypatch.setattr(cli, "resolve_or_report", lambda console, host, ipv6=False: TARGET)
    monkeypatch.setattr(cli, "do_scan", lambda *a, **k: finished_view("x"))
    assert cli.main(["10.0.0.5", "-p", "22", "--no-audit", "--markdown", str(path)]) == 0
    assert path.read_text(encoding="utf-8").startswith("# RedScan report")


# --- JUnit export --------------------------------------------------------------

def junit(view, findings, fail_on=None):
    import xml.etree.ElementTree as ET
    return ET.fromstring(exports.junit_report(TARGET, view, findings, fail_on))


def issue(rule_id: str, severity: str, port: int, detail: str = "why") -> Finding:
    return Finding(rule_id, severity, port, rule_id.title(), detail, "fix it")


def test_junit_passes_clean_ports_and_fails_findings():
    suite = junit(scanned(22, 443), [issue("exposed-ssh", "info", 22)])
    assert (suite.get("tests"), suite.get("failures"), suite.get("errors")) == ("2", "1", "0")
    names = [case.get("name") for case in suite.iter("testcase")]
    assert names == ["443/tcp x", "exposed-ssh on 22/tcp"]
    failure = suite.find("testcase/failure")
    assert failure.get("type") == "info" and "Fix: fix it" in failure.text


def test_junit_only_fails_what_fail_on_would():
    findings = [issue("exposed-telnet", "high", 23), issue("exposed-ssh", "info", 22)]
    suite = junit(scanned(22, 23), findings, fail_on="high")
    assert suite.get("failures") == "1"
    passed = [case for case in suite.iter("testcase") if case.find("failure") is None]
    assert passed[0].find("system-out").text.startswith("INFO: ")


def test_junit_escapes_what_the_target_sent():
    detail = 'Set without it: <script>alert("x")</script> & more'
    suite = junit(scanned(80), [issue("http-cookie-no-httponly", "low", 80, detail)])
    assert detail in suite.find("testcase/failure").text       # parsed back intact


def test_junit_marks_an_interrupted_scan_as_an_error():
    view = scanned(22)
    view.total += 5
    suite = junit(view, [])
    assert suite.get("errors") == "1"
    assert "stopped after 10 of 15" in suite.find("testcase/error").get("message")


def test_junit_says_when_it_was_the_inspection_that_was_cut_short():
    view = scanned(22)
    view.stopped = True
    message = junit(view, []).find("testcase/error").get("message")
    assert message == "the scan stopped while inspecting 1 open port"


def test_junit_needs_the_audit_and_a_port_scan(capsys):
    for argv in (["10.0.0.5", "--no-audit", "--junit", "a.xml"],
                 ["10.0.0.0/24", "--junit", "a.xml"],
                 ["10.0.0.5", "--ping-only", "--junit", "a.xml"]):
        with pytest.raises(SystemExit):
            cli.main(argv)
    assert "--junit" in capsys.readouterr().err


def test_main_writes_junit(monkeypatch, tmp_path):
    out = tmp_path / "audit.xml"
    monkeypatch.setattr(cli, "build_console", lambda *a, **k: make_console(200))
    monkeypatch.setattr(cli, "resolve_or_report", lambda console, host, ipv6=False: TARGET)
    monkeypatch.setattr(cli, "do_scan", lambda *a, **k: scanned(23))
    monkeypatch.setattr(cli, "do_audit", lambda *a, **k: [issue("exposed-telnet", "high", 23)])
    assert cli.main(["10.0.0.5", "--junit", str(out), "--fail-on", "critical"]) == 0
    assert 'failures="0"' in out.read_text(encoding="utf-8")


# --- Comparing two exports ------------------------------------------------------

def export(tmp_path, name: str, *ports: int, findings=(), ip: str = "10.0.0.5", total: int = 10):
    path = tmp_path / name
    exports.export_results(make_console(200), Target(raw=ip, ip=ip), scanned(*ports, total=total),
                       str(path), None, findings=list(findings))
    return str(path)


def test_diff_reports_ports_and_findings_both_ways(tmp_path):
    old = export(tmp_path, "old.json", 22, 23, findings=[issue("exposed-telnet", "high", 23)])
    new = export(tmp_path, "new.json", 22, 3306, findings=[issue("exposed-database", "low", 3306)])
    console = make_console(200)
    diff = compare.do_diff(console, old, new)
    assert (diff["opened"], diff["closed"]) == ([3306], [23])
    assert [f.id for f in diff["new_findings"]] == ["exposed-database"]
    assert diff["resolved_findings"] == [("exposed-telnet", 23)]
    out = console.export_text()
    assert "New findings: 1" in out and "no longer found: exposed-telnet on 23" in out


def test_diff_of_identical_exports_is_quiet(tmp_path):
    old = export(tmp_path, "old.json", 22, findings=[issue("exposed-ssh", "info", 22)])
    console = make_console(200)
    diff = compare.do_diff(console, old, old)
    assert diff["opened"] == diff["closed"] == diff["new_findings"] == []
    assert ": none" in console.export_text()


def test_diff_warns_about_other_hosts_and_other_port_lists(tmp_path):
    old = export(tmp_path, "old.json", 22, ip="10.0.0.9", total=10)
    new = export(tmp_path, "new.json", 22, total=20)
    console = make_console(220)
    compare.do_diff(console, old, new)
    out = console.export_text()
    assert "two different hosts" in out and "tried 10 and 20 ports" in out


def export_of(tmp_path, name: str, queued: list[int], *open_ports: int, findings=()):
    """An export from 2.3.0 on, which says which ports it tried."""
    view = scanned(*open_ports, total=len(queued))
    view.ports = queued
    path = tmp_path / name
    exports.export_results(make_console(200), TARGET, view, str(path), None,
                           findings=list(findings))
    return str(path)


def test_an_export_says_which_ports_it_tried(tmp_path):
    path = export_of(tmp_path, "a.json", [80, 22, 23, 24], 22)
    assert json.loads((tmp_path / "a.json").read_text(encoding="utf-8"))["ports_queued"] == \
        "22-24,80"
    assert compare.load_baseline(make_console(), path) == [("10.0.0.5", {22}, {22, 23, 24, 80})]


def test_diff_leaves_out_ports_only_one_scan_tried(tmp_path):
    old = export_of(tmp_path, "old.json", list(range(1, 101)), 22, 80)
    new = export_of(tmp_path, "new.json", list(range(50, 1001)), 80, 443,
                    findings=[issue("exposed-database", "low", 443)])
    console = make_console(220)
    diff = compare.do_diff(console, old, new)
    # 22 was open before, but the new scan never tried it; 443 is the other way round.
    assert (diff["opened"], diff["closed"], diff["new_findings"]) == ([], [], [])
    out = console.export_text()
    assert "only one of the scans tried them: 22, 443" in out
    assert "ports, so a port missing" not in out      # the count warning is for old exports


def test_diff_still_reports_what_moved_where_the_scans_overlap(tmp_path):
    old = export_of(tmp_path, "old.json", list(range(1, 101)), 22)
    new = export_of(tmp_path, "new.json", list(range(1, 1001)), 22, 80, 443)
    diff = compare.do_diff(make_console(220), old, new)
    assert (diff["opened"], diff["closed"]) == ([80], [])


def test_compare_leaves_out_ports_the_baseline_never_tried():
    console = make_console(200)
    changes = compare.do_compare(console, TARGET, scanned(22, 443), [22, 80, 443],
                                 ("10.0.0.5", {22}, {22, 80}))
    assert changes == {"opened": [], "closed": []}
    assert "the baseline never tried them: 443" in console.export_text()


def test_diff_treats_the_files_as_untrusted(tmp_path):
    path = tmp_path / "evil.json"
    path.write_text(json.dumps({"target": {"ip": "10.0.0.5"}, "scanned": 1, "queued": 1,
                                "open_ports": [{"port": 80, "service": "[bold red]x\x1b[2J"}],
                                "findings": []}), encoding="utf-8")
    console = make_console(200)
    compare.do_diff(console, export(tmp_path, "old.json"), str(path))
    out = console.export_text()
    assert "[bold red]x" in out and "\x1b[2J" not in out       # shown as text, not obeyed


@pytest.mark.parametrize("finding", [{"id": "x", "severity": "apocalyptic", "port": 1},
                                     {"id": "x", "severity": "low", "port": 70000},
                                     {"severity": "low", "port": 1}])
def test_diff_refuses_a_file_with_a_broken_finding(tmp_path, finding):
    path = tmp_path / "bad.json"
    path.write_text(json.dumps({"open_ports": [], "findings": [finding]}), encoding="utf-8")
    console = make_console(200)
    assert compare.do_diff(console, str(path), str(path)) is None
    assert "not a RedScan --json export" in console.export_text()


def run_diff(monkeypatch, *argv: str) -> int:
    monkeypatch.setattr(cli, "build_console", lambda *a, **k: make_console(200))
    monkeypatch.setattr(cli, "do_scan", lambda *a, **k: pytest.fail("scanned"))
    return cli.main(list(argv))


def test_main_diff_gates_only_on_new_findings(monkeypatch, tmp_path):
    telnet = issue("exposed-telnet", "high", 23)
    old = export(tmp_path, "old.json", 23, findings=[telnet])
    same = export(tmp_path, "same.json", 23, findings=[telnet])
    worse = export(tmp_path, "worse.json", 23, 6379,
                   findings=[telnet, issue("unauthenticated-datastore", "medium", 6379)])
    assert run_diff(monkeypatch, "--diff", old, same, "--fail-on", "high") == 0   # old news
    assert run_diff(monkeypatch, "--diff", old, worse, "--fail-on", "high") == 0
    assert run_diff(monkeypatch, "--diff", old, worse, "--fail-on", "medium") == 1
    assert run_diff(monkeypatch, "--diff", old, worse) == 0
    assert run_diff(monkeypatch, "--diff", old, worse, "--fail-on-change") == 1
    assert run_diff(monkeypatch, "--diff", old, str(tmp_path / "nope.json")) == 2


@pytest.mark.parametrize("extra", [["10.0.0.5"], ["--json", "x.json"], ["--junit", "x.xml"],
                                   ["--baseline", "x.json"]])
def test_diff_refuses_flags_it_would_ignore(extra, capsys):
    with pytest.raises(SystemExit):
        cli.main(["--diff", "a.json", "b.json", *extra])
    assert "--diff" in capsys.readouterr().err


def test_exports_carry_the_risk_score(tmp_path):
    view = scanned(23)
    findings = [issue("exposed-telnet", "critical", 23)]
    exports.export_results(make_console(200), TARGET, view, str(tmp_path / "a.json"), None,
                       findings=findings, audited=True, markdown_path=str(tmp_path / "a.md"))
    data = json.loads((tmp_path / "a.json").read_text(encoding="utf-8"))
    assert data["risk"] == {"score": 40, "level": "high"}
    assert "**Risk score: 40/100, high.**" in (tmp_path / "a.md").read_text(encoding="utf-8")
    exports.export_results(make_console(200), TARGET, view, str(tmp_path / "b.json"), None)
    assert "risk" not in json.loads((tmp_path / "b.json").read_text(encoding="utf-8"))
