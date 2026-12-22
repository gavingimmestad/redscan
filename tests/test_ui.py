"""Tests for the terminal output: what each table and line says."""

from __future__ import annotations

import io

import pytest
from rich.console import Console

from redscan import ui
from redscan.audit import RULES, Finding
from redscan.net import Host, PingStats, Pong, PortResult, Target
from redscan.theme import THEME


def make_console(width: int = 100, **kw) -> Console:
    return Console(file=io.StringIO(), theme=THEME, width=width, force_terminal=True,
                   record=True, **kw)


def render(renderable, width: int = 100) -> str:
    console = make_console(width)
    console.print(renderable)
    return console.export_text()


def a_target() -> Target:
    return Target(raw="scanme.example", ip="93.184.215.14",
                  hostname="scanme.example", reverse="scanme.example")


def some_ports() -> list[PortResult]:
    return [
        PortResult(port=443, state="open", service="https", latency_ms=12.4),
        PortResult(port=22, state="open", service="ssh", latency_ms=3.2,
                   banner="SSH-2.0-OpenSSH_9.6"),
        PortResult(port=80, state="open", service="http", latency_ms=11.9),
    ]


def a_view(done: int = 100, total: int = 100, ports=None) -> ui.ScanView:
    view = ui.ScanView(target=a_target(), total=total)
    for result in ports if ports is not None else some_ports():
        view.record(result)
    view.done, view.closed = done, done - len(view.open_ports)
    view.finished_at = view.started + 1.5
    return view


def a_finding(severity: str = "high", port: int = 443, rule: str = "tls-weak-cipher") -> Finding:
    return Finding(rule, severity, port, "Weak TLS cipher negotiated",
                   "The handshake settled on DES-CBC3-SHA.", "Offer AES-GCM.", "T1557", "CWE-327")


# --- Ports --------------------------------------------------------------------

def test_port_table_lists_every_port_lowest_first():
    out = render(ui.port_table(some_ports()))
    assert out.index("22/tcp") < out.index("80/tcp") < out.index("443/tcp")
    assert "ssh" in out and "https" in out and "open" in out


def test_port_table_shows_the_info_column_only_when_something_sent_one():
    assert "INFO" in render(ui.port_table(some_ports()))
    assert "SSH-2.0-OpenSSH_9.6" in render(ui.port_table(some_ports()))
    quiet = [PortResult(80, "open", "http", 1.0)]
    assert "INFO" not in render(ui.port_table(quiet))
    assert "INFO" not in render(ui.port_table(some_ports(), show_banner=False))


def test_port_table_renders_a_missing_latency():
    row = render(ui.port_table([PortResult(80, "open", "http", None)])).splitlines()[1]
    assert row.startswith("80/tcp") and row.rstrip().endswith("-")


@pytest.mark.parametrize("value, shown", [(0.42, "0.4 ms"), (9.96, "10.0 ms"), (12.4, "12 ms"),
                                          (1234.0, "1,234 ms"), (None, "-")])
def test_latency_formatting(value, shown):
    assert ui.ms(value) == shown


@pytest.mark.parametrize("banner", [
    "220 [/oops] closing a tag nobody opened",
    "[bold red]styled by the far end[/bold red]",
    "[link=http://evil.example]click[/link]",
    "ftp [/]",
])
def test_a_banner_is_shown_literally_and_cannot_crash_the_table(banner):
    out = render(ui.port_table([PortResult(21, "open", "ftp", 1.0, banner)]), 160)
    assert banner in out


def test_scan_view_tallies_results_by_state():
    view = ui.ScanView(target=a_target(), total=3)
    for state in ("open", "closed", "filtered"):
        view.record(PortResult(80, state, "http"))
    assert (len(view.open_ports), view.closed, view.filtered, view.done) == (1, 1, 1, 3)
    assert view.complete


def test_scan_view_shows_what_answered_above_the_progress_line():
    progress = ui.make_progress()
    progress.add_task("scanning 93.184.215.14", total=100)
    out = render(a_view(done=40).render(progress))
    assert "22/tcp" in out and "scanning 93.184.215.14" in out
    assert out.index("22/tcp") < out.index("scanning")


def test_scan_view_caps_the_live_list_and_says_how_many_it_left_out():
    ports = [PortResult(p, "open", "x", 1.0) for p in range(1, ui.LIVE_ROWS + 6)]
    progress = ui.make_progress()
    out = render(a_view(ports=ports).render(progress))
    assert f"{ui.LIVE_ROWS}/tcp" in out and f"{ui.LIVE_ROWS + 1}/tcp" not in out
    assert "and 5 more" in out


def test_scan_view_elapsed_stops_when_the_scan_does():
    view = a_view()
    assert view.elapsed == pytest.approx(1.5)


def test_scan_summary_names_the_target_and_tallies_the_ports():
    out = render(ui.scan_summary(a_target(), a_view()))
    assert "Scan report for 93.184.215.14 (scanme.example), public address" in out
    assert "100 ports in 1.50s: 3 open, 97 closed, 0 filtered." in out


def test_scan_summary_with_nothing_open():
    out = render(ui.scan_summary(a_target(), a_view(ports=[])))
    assert "No open ports." in out and "PORT" not in out


def a_silent_view(*states: str, udp: tuple = ()) -> ui.ScanView:
    view = ui.ScanView(target=a_target(), total=len(states))
    for port, state in enumerate(states, 1):
        view.record(PortResult(port, state, "x"))
    view.udp = [PortResult(53, state, "dns", proto="udp") for state in udp]
    return view


def test_a_host_that_never_answers_is_told_apart_from_one_with_nothing_open():
    said = "Nothing answered, not even to refuse"
    assert said in render(ui.scan_summary(a_target(), a_silent_view("filtered", "filtered")))
    for view in (a_silent_view("filtered", "closed"), a_silent_view("filtered", udp=("closed",)),
                 a_silent_view("filtered", "open")):
        assert said not in render(ui.scan_summary(a_target(), view))


def progress_after(seconds: float, done: int, total: int = 60_000) -> str:
    """The progress line of a scan that has been going at a steady pace."""
    clock = [0.0]
    progress = ui.make_progress()
    progress.get_time = lambda: clock[0]
    task = progress.add_task("scanning", total=total)
    for step in range(1, 11):
        clock[0] = seconds * step / 10
        progress.update(task, completed=done * step // 10)
    return render(progress, 140)


def test_a_long_scan_says_how_long_is_left():
    assert "about 4 min left" in progress_after(60, 12_000)
    assert "about 30s left" in progress_after(30, 30_000)


def test_a_short_scan_does_not_bother():
    assert "left" not in progress_after(2, 12_000)            # too soon to guess
    assert "left" not in progress_after(60, 58_000)           # nearly there


def test_scan_summary_of_an_interrupted_scan_does_not_call_the_host_quiet():
    out = render(ui.scan_summary(a_target(), a_view(done=40, ports=[])))
    assert "No open ports so far." in out
    assert "Stopped after 40 of 100 ports" in out


def test_one_port_is_singular():
    assert ui.plural(1, "port") == "1 port" and ui.plural(2, "port") == "2 ports"
    assert ui.plural(2, "address", "addresses") == "2 addresses"


def test_target_line_says_where_the_target_sits():
    assert "private address" in ui.target_line(Target("x", "192.168.1.1")).plain
    assert "public address" in ui.target_line(Target("x", "8.8.8.8")).plain


# --- Audit --------------------------------------------------------------------

def test_risk_score_weighs_severity_and_caps_at_100():
    assert ui.risk_score([]) == 0
    assert ui.risk_score([a_finding("info")]) == 0
    assert ui.risk_score([a_finding("critical")]) == 40
    assert ui.risk_score([a_finding("high"), a_finding("low")]) == 20
    assert ui.risk_score([a_finding("critical")] * 5) == 100


@pytest.mark.parametrize("score, level", [(0, "none"), (1, "low"), (14, "low"), (15, "medium"),
                                          (40, "high"), (69, "high"), (70, "critical"),
                                          (100, "critical")])
def test_risk_levels(score, level):
    assert ui.risk_level(score) == level


def test_one_critical_finding_alone_reads_high():
    assert ui.risk_level(ui.risk_score([a_finding("critical")])) == "high"


def test_audit_headline_counts_by_severity_worst_first():
    line = ui.audit_headline([a_finding("low"), a_finding("high"), a_finding("low")]).plain
    assert line == "Audit: 3 findings (1 high, 2 low), risk 22/100 (medium)"


def test_audit_headline_with_nothing_found():
    assert ui.audit_headline([]).plain == "Audit: no findings, risk 0/100 (none)"


def test_findings_table_carries_the_why_the_fix_and_the_references():
    out = render(ui.findings_table([a_finding()]), 140)
    for piece in ("HIGH", "443/tcp", "Weak TLS cipher negotiated", "tls-weak-cipher",
                  "DES-CBC3-SHA", "Fix: Offer AES-GCM.", "T1557, CWE-327"):
        assert piece in out


def on_two_ports(first: str, second: str) -> list[Finding]:
    return [Finding("http-missing-headers", "low", port, "Missing HTTP security headers", detail,
                    "Set them.", None, "CWE-693") for port, detail in ((8080, first), (8443, second))]


def test_a_problem_on_two_ports_is_told_once():
    out = render(ui.findings_table(on_two_ports("Not set: CSP.", "Not set: CSP.")))
    assert out.count("Missing HTTP security headers") == out.count("Not set: CSP.") == 1
    assert out.count("Fix: Set them.") == out.count("CWE-693") == 1
    assert "8080/tcp" in out and "8443/tcp" in out


def test_what_differs_between_the_ports_is_kept_apart():
    out = render(ui.findings_table(on_two_ports("Not set: CSP.", "Not set: CSP, HSTS.")))
    assert out.count("Missing HTTP security headers") == 1
    assert "8080/tcp: Not set: CSP.\n" in out and "8443/tcp: Not set: CSP, HSTS." in out


def test_two_problems_on_one_port_stay_two():
    out = render(ui.findings_table([a_finding(rule="a"), a_finding(rule="b")]))
    assert out.count("Weak TLS cipher negotiated") == 2


def tls_result(**changes) -> PortResult:
    tls = {"version": "TLSv1.2", "cipher": "ECDHE-RSA-AES128-GCM-SHA256", "bits": 128,
           "subject": "[red]example.com[/red]", "issuer": "Example CA", "expires": "2030-01-01",
           "days_left": 1200, "trusted": True, "trust_error": None, "verify_code": None,
           "legacy": None} | changes
    return PortResult(443, "open", "https", 1.0, tls=tls)


def test_tls_table_shows_the_certificate_literally():
    out = render(ui.tls_table([tls_result()]), 160)
    assert "[red]example.com[/red]" in out and "trusted" in out and "1,200 days" in out


def test_tls_table_flags_expiry_legacy_and_trust():
    out = render(ui.tls_table([tls_result(days_left=-3, legacy="TLSv1", trusted=False,
                                          trust_error="self-signed certificate")]), 180)
    assert "expired" in out and "TLSv1.2, TLSv1" in out and "self-signed certificate" in out


def test_audit_panel_holds_the_headline_tls_and_findings():
    out = render(ui.audit_panel([tls_result()], [a_finding()]), 160)
    assert out.index("Audit:") < out.index("CIPHER") < out.index("Weak TLS cipher")


def test_rules_panel_lists_every_rule():
    out = render(ui.rules_panel(RULES.values()), 160)
    assert all(rule in out for rule in RULES)


def test_changes_panel_with_no_changes():
    assert render(ui.changes_panel([], [])).strip() == "Changes since the baseline: none"


def test_changes_panel_lists_both_directions():
    out = render(ui.changes_panel([PortResult(8080, "open", "[b]proxy[/b]")], [22],
                                  "Changes between the scans"))
    assert "Changes between the scans: 1 opened, 1 closed" in out
    assert "+  8080/tcp" in out and "[b]proxy[/b]" in out and "-  22/tcp" in out


# --- Ping ---------------------------------------------------------------------

def pongs(*latencies):
    return [Pong(i, latency) for i, latency in enumerate(latencies)]


def scope_rows(history, **kw):
    return ui.latency_scope(history, **kw).plain.split("\n")


def dots(char: str) -> int:
    return ord(char) - 0x2800


def test_ping_line_reads_like_ping():
    assert ui.ping_line("8.8.8.8", Pong(3, 12.4, ttl=117)).plain == \
        "reply from 8.8.8.8: seq=3 time=12 ms ttl=117"
    assert ui.ping_line("8.8.8.8:443", Pong(4, None, error="refused")).plain == \
        "no reply from 8.8.8.8:443: seq=4 (refused)"


def some_pings(n: int = 4) -> tuple[PingStats, list[Pong]]:
    stats = PingStats()
    history = [Pong(i + 1, None if i % 4 == 2 else 8.0 + i, ttl=56) for i in range(n)]
    for pong in history:
        stats.add(pong)
    return stats, history


def test_ping_summary_reports_counts_latency_and_ttl():
    out = render(ui.ping_summary(a_target(), *some_pings()))
    assert "--- 93.184.215.14 (scanme.example) ping statistics ---" in out
    assert "4 sent, 3 received, 25% lost" in out
    assert "min/avg/max 8.0/9.3/11.0 ms" in out and "ttl 56" in out


def test_ping_summary_draws_the_trace_only_once_there_is_one():
    assert "peak" not in render(ui.ping_summary(a_target(), *some_pings(4)))
    assert "last 12 replies, peak 19 ms" in render(ui.ping_summary(a_target(), *some_pings(12)))


def test_ping_summary_when_nothing_answered():
    stats = PingStats()
    stats.add(Pong(1, None))
    out = render(ui.ping_summary(a_target(), stats, [Pong(1, None)]))
    assert "1 sent, 0 received, 100% lost" in out and "min/avg/max" not in out


def test_scope_says_so_when_empty():
    assert ui.latency_scope([]).plain == "no replies yet"


def test_scope_packs_two_replies_per_character():
    rows = scope_rows(pongs(1.0, 2.0, 3.0), height=4)
    assert len(rows) == 4 and {len(row) for row in rows} == {2}


def test_scope_respects_its_width_budget():
    rows = scope_rows(pongs(*[float(i) for i in range(500)]), width=30, height=3)
    assert {len(row) for row in rows} == {30}


def test_scope_height_tracks_latency():
    rows = scope_rows(pongs(1.0, 1.0, 100.0, 100.0), height=4)
    assert dots(rows[-1][0]) and not dots(rows[0][0])       # fast: bottom row only
    assert dots(rows[0][1])                                  # slow: reaches the top


def test_scope_joins_a_spike_with_a_stroke():
    rows = scope_rows(pongs(1.0, 100.0), height=4)
    assert all(dots(row[0]) for row in rows)


def test_scope_marks_lost_replies():
    rows = scope_rows([Pong(0, 5.0), Pong(1, None), Pong(2, 5.0), Pong(3, 5.0)], height=3)
    assert rows[-1][0] == "×" and rows[-1][1] != "×"


def test_scope_handles_all_zero_and_all_lost():
    assert len(scope_rows(pongs(0.0, 0.0, 0.0))) == 4
    assert scope_rows([Pong(0, None), Pong(1, None)], height=2)[-1] == "×"


def test_scope_respects_an_explicit_ceiling():
    rows = scope_rows(pongs(5.0, 5.0), height=2, ceiling=1000.0)
    assert not dots(rows[0][0])


def test_scope_leaves_headroom_over_a_steady_line():
    rows = scope_rows(pongs(*[20.0] * 10), height=4)
    assert not dots(rows[0][0]) or dots(rows[0][0]) & 0x09 == 0   # not pinned to the top dot


# --- Hosts --------------------------------------------------------------------

def sweep_host(ip: str, latency: float = 2.0, name: str | None = None) -> Host:
    return Host(ip, Pong(0, latency, ttl=128), name)


def test_hosts_table_sorts_by_address_not_text():
    out = render(ui.hosts_table([sweep_host("10.0.0.10"), sweep_host("10.0.0.9")]))
    assert out.index("10.0.0.9 ") < out.index("10.0.0.10")


def test_hosts_table_does_not_read_a_ptr_name_as_markup():
    assert "[bold]pwn[/bold]" in render(ui.hosts_table([sweep_host("10.0.0.1",
                                                                   name="[bold]pwn[/bold]")]))


def test_discovery_view_caps_its_list():
    hosts = [sweep_host(f"10.0.0.{i}") for i in range(1, ui.LIVE_ROWS + 4)]
    out = render(ui.discovery_view("10.0.0.0/24", ui.make_progress(), hosts))
    assert "and 3 more" in out


def test_discovery_summary_counts():
    out = render(ui.discovery_summary("10.0.0.0/30", [sweep_host("10.0.0.1")], 2, 2))
    assert "Hosts on 10.0.0.0/30" in out and "2 addresses pinged: 1 up." in out


def test_discovery_summary_when_nobody_answers():
    out = render(ui.discovery_summary("10.0.0.0/30", [], 2, 2))
    assert "none answered" in out and "ADDRESS" not in out


def test_discovery_summary_of_an_interrupted_sweep():
    assert "Stopped after 1 of 2 addresses" in render(
        ui.discovery_summary("10.0.0.0/30", [], 1, 2))


# --- Messages -----------------------------------------------------------------

def test_notice_prints_the_message():
    console = make_console()
    ui.notice(console, "interrupted")
    assert console.export_text().strip() == "interrupted"


def test_a_quiet_console_still_reports_problems_on_stderr(capsys):
    console = make_console(quiet=True)
    ui.notice(console, "could not write x.json", "rs.bad")
    ui.notice(console, "json written to x.json", "rs.good")
    captured = capsys.readouterr()
    assert "could not write x.json" in captured.err
    assert "written" not in captured.err and captured.out == ""


def test_say_writes_a_plain_line(capsys):
    ui.say("10.0.0.5:22")
    assert capsys.readouterr().out == "10.0.0.5:22\n"


def test_no_line_of_a_table_ends_in_padding():
    findings = [Finding("exposed-smb", "low", 445, "SMB file sharing exposed", "short",
                        "Block 445.", "T1021.002", "CWE-284"),
                Finding("http-cleartext", "medium", 8080, "HTTP served without TLS",
                        "a much longer detail line than the one above it, to set the width",
                        "Redirect.", None, None)]
    ports = [PortResult(22, "open", "ssh", 0.3, "SSH-2.0-OpenSSH_9.9", version="OpenSSH 9.9"),
             PortResult(445, "open", "smb", 0.2)]
    for renderable in (ui.findings_table(findings), ui.port_table(ports),
                       ui.rules_panel(RULES.values(), 80)):
        for colour in (True, False):
            console = Console(file=io.StringIO(), theme=THEME, width=100,
                              force_terminal=colour, no_color=not colour)
            console.print(renderable)
            lines = console.file.getvalue().splitlines()
            assert lines and not [line for line in lines if line != line.rstrip()]


def test_the_rules_list_leaves_out_references_when_the_terminal_is_narrow():
    narrow, wide = render(ui.rules_panel(RULES.values(), 80), 80), \
        render(ui.rules_panel(RULES.values(), 160), 160)
    assert "REFS" not in narrow and "CWE-319" not in narrow
    assert "REFS" in wide and "CWE-319" in wide


def test_quiet_lines_get_past_a_live_display_on_a_terminal(capsys):
    # On a terminal Live swaps sys.stdout for a proxy into the console, which -q silences.
    from rich.live import Live
    with Live("scanning", console=Console(quiet=True, force_terminal=True), transient=True):
        ui.say("10.0.0.5:22")
    assert capsys.readouterr().out == "10.0.0.5:22\n"
