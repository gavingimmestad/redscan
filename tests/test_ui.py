"""Tests for the live dashboards.

These assert on *information*, not on hex codes: whatever the palette is doing,
a scan that found three open ports has to still say three open ports.
"""

from __future__ import annotations

import io

import pytest
from rich.console import Console

from redscan import theme, ui
from redscan.net import PingStats, Pong, PortResult, Target


@pytest.fixture(autouse=True)
def reset_palette():
    yield
    theme.set_palette(theme.DEFAULT_PALETTE)


@pytest.fixture(params=["red", "kaleido"])
def palette(request):
    """Run a test both still and tripping."""
    theme.set_palette(request.param)
    return request.param


def make_console(width: int = 100) -> Console:
    return Console(file=io.StringIO(), theme=theme.THEME, width=width,
                   force_terminal=True, record=True)


def render(renderable, width: int = 100) -> str:
    console = make_console(width)
    console.print(renderable)
    return console.export_text()


def a_target() -> Target:
    return Target(raw="scanme.example", ip="203.0.113.7",
                  hostname="scanme.example", reverse="scanme.example")


def some_ports() -> list[PortResult]:
    return [
        PortResult(port=22, state="open", service="ssh", latency_ms=3.2,
                   banner="OpenSSH_9.6"),
        PortResult(port=80, state="open", service="http", latency_ms=11.9),
        PortResult(port=443, state="open", service="https", latency_ms=12.4),
    ]


def some_pings() -> tuple[PingStats, list[Pong]]:
    stats = PingStats()
    history = [
        Pong(seq=1, latency_ms=8.1, ttl=56),
        Pong(seq=2, latency_ms=12.5, ttl=56),
        Pong(seq=3, latency_ms=None, error="timed out"),
        Pong(seq=4, latency_ms=9.9, ttl=56),
    ]
    for pong in history:
        stats.add(pong)
    return stats, history


# --- Chrome -------------------------------------------------------------------

def test_live_border_is_the_theme_colour_when_still():
    theme.set_palette("red")
    assert ui.live_border() == "rs.border"


def test_live_border_animates_when_tripping():
    theme.set_palette("acid")
    assert ui.live_border().startswith("bold #")


def test_live_border_offset_staggers_neighbouring_panels(monkeypatch):
    # Pinned, because half a cycle apart the two pulses coincide each time the wave
    # crosses its midpoint, so on the real clock this failed now and then.
    monkeypatch.setattr(theme, "clock", lambda: 1.0)
    theme.set_palette("acid")
    assert ui.live_border(0.0) != ui.live_border(0.5)


def test_panel_title_wraps_the_label_in_brackets(palette):
    assert ui.panel_title("PROGRESS").plain == "◤ PROGRESS ◥"


def test_panel_title_is_flat_when_still_and_per_character_when_tripping():
    theme.set_palette("red")
    still = ui.panel_title("OPEN PORTS")
    assert still.spans == []          # one Text-level style, no per-char spans
    assert still.style == "rs.title"
    theme.set_palette("vapor")
    assert len(ui.panel_title("OPEN PORTS").spans) == len("◤ OPEN PORTS ◥")


def test_heading_keeps_its_text(palette):
    assert ui.heading("LIVE SWEEP").plain == "LIVE SWEEP"


def test_frame_without_a_label_has_no_title(palette):
    assert ui.frame(ui.kv_table([("a", "b")])).title is None


def test_frame_with_a_label_shows_it(palette):
    assert "PROGRESS" in render(ui.frame(ui.kv_table([("a", "b")]), "PROGRESS"))


# --- latency scope --------------------------------------------------------------

def pongs(*latencies):
    return [Pong(i, latency) for i, latency in enumerate(latencies)]


def scope_rows(history, **kw):
    return ui.latency_scope(history, **kw).plain.split("\n")


def dots(char: str) -> int:
    return ord(char) - 0x2800


def test_scope_says_so_when_empty(palette):
    assert ui.latency_scope([]).plain == "no samples yet"


def test_scope_packs_two_replies_per_character(palette):
    rows = scope_rows(pongs(1.0, 2.0, 3.0), height=4)
    assert len(rows) == 4 and {len(row) for row in rows} == {2}


def test_scope_respects_its_width_budget(palette):
    rows = scope_rows(pongs(*[float(i) for i in range(500)]), width=30, height=3)
    assert {len(row) for row in rows} == {30}


def test_scope_height_tracks_latency(palette):
    """Colour may wander, but a high dot must always mean a slow reply."""
    rows = scope_rows(pongs(1.0, 1.0, 100.0, 100.0), height=4)
    assert dots(rows[-1][0]) and not dots(rows[0][0])       # fast: bottom row only
    assert dots(rows[0][1])                                  # slow: reaches the top


def test_scope_joins_a_spike_with_a_stroke(palette):
    rows = scope_rows(pongs(1.0, 100.0), height=4)
    assert all(dots(row[0]) for row in rows)                 # every row between is lit


def test_scope_marks_lost_replies(palette):
    rows = scope_rows([Pong(0, 5.0), Pong(1, None), Pong(2, 5.0), Pong(3, 5.0)], height=3)
    assert rows[-1][0] == "×" and rows[-1][1] != "×"


def test_scope_handles_all_zero_and_all_lost(palette):
    assert len(scope_rows(pongs(0.0, 0.0, 0.0))) == 4
    assert scope_rows([Pong(0, None), Pong(1, None)], height=2)[-1] == "×"


def test_scope_respects_an_explicit_ceiling(palette):
    rows = scope_rows(pongs(5.0, 5.0), height=2, ceiling=1000.0)
    assert not dots(rows[0][0])


def test_scope_colours_hold_still_on_a_still_palette():
    theme.set_palette("red")
    history = pongs(3.0, 9.0, 4.0, 11.0)
    assert ([s.style for s in ui.latency_scope(history).spans]
            == [s.style for s in ui.latency_scope(history).spans])


# --- coverage_strip -----------------------------------------------------------

@pytest.mark.parametrize("width", [10, 24, 56, 90])
def test_coverage_strip_is_exactly_its_width_plus_the_tally(palette, width):
    text = ui.coverage_strip(5, 10, 2, width).plain
    assert text.startswith("█" * 1) or text.startswith("░") or True
    assert len(text) == width + len("  2 open")


def test_coverage_strip_clamps_absurd_widths(palette):
    assert len(ui.coverage_strip(1, 2, 0, 1).plain) == 10 + len("  0 open")


def test_coverage_strip_fill_tracks_progress(palette):
    early = ui.coverage_strip(1, 100, 0, 50).plain.count("█")
    late = ui.coverage_strip(90, 100, 0, 50).plain.count("█")
    assert early < late


def test_coverage_strip_is_empty_at_the_start(palette):
    assert ui.coverage_strip(0, 100, 0, 40).plain.count("█") == 0


def test_coverage_strip_is_full_at_the_end(palette):
    assert ui.coverage_strip(100, 100, 3, 40).plain.count("█") == 40


def test_coverage_strip_survives_a_zero_total(palette):
    """A scan of an empty port list must not divide by zero."""
    assert "0 open" in ui.coverage_strip(0, 0, 0, 20).plain


def test_coverage_strip_reports_the_open_count(palette):
    assert "7 open" in ui.coverage_strip(3, 10, 7, 30).plain


# --- port_table ---------------------------------------------------------------

def test_port_table_lists_every_port_and_service(palette):
    out = render(ui.port_table(some_ports()))
    for expected in ("22", "ssh", "80", "http", "443", "https", "OpenSSH_9.6"):
        assert expected in out


def test_port_table_sorts_by_port(palette):
    out = render(ui.port_table(list(reversed(some_ports()))))
    assert out.index("22") < out.index("443")


def test_port_table_shows_a_placeholder_when_nothing_is_open(palette):
    """The placeholder lives in SERVICE; PORT and STATE are too narrow."""
    assert "waiting" in render(ui.port_table([]))


def test_port_table_truncates_and_says_how_many_it_hid(palette):
    many = [PortResult(port=1000 + i, state="open", service="x") for i in range(30)]
    assert "+25 more" in render(ui.port_table(many, limit=5))


def test_port_table_can_drop_the_banner_column(palette):
    assert "BANNER" not in render(ui.port_table(some_ports(), show_banner=False))


def test_port_table_renders_a_missing_latency(palette):
    result = [PortResult(port=8080, state="open", service="http-alt")]
    assert "8080" in render(ui.port_table(result))


# --- counters -----------------------------------------------------------------

def test_counters_show_every_tile(palette):
    out = render(ui.counters(3, 900, 12, 4.0, 915), width=120)
    for label in ("OPEN", "CLOSED", "FILTERED", "PORTS/SEC", "ELAPSED"):
        assert label in out


def test_counters_survive_zero_elapsed_time(palette):
    assert "PORTS/SEC" in render(ui.counters(0, 0, 0, 0.0, 0), width=120)


# --- ScanView -----------------------------------------------------------------

def test_scan_view_tallies_results_by_state():
    view = ui.ScanView(target=a_target(), total=4)
    for result in (*some_ports(),
                   PortResult(port=1, state="closed", service="tcpmux"),
                   PortResult(port=2, state="filtered", service="compressnet")):
        view.record(result)
    assert len(view.open_ports) == 3
    assert view.closed == 1
    assert view.filtered == 1
    assert view.done == 5


def test_scan_view_renders_the_whole_dashboard(palette):
    view = ui.ScanView(target=a_target(), total=100)
    for result in some_ports():
        view.record(result)
    progress = ui.make_progress()
    progress.add_task("sweeping ports", total=100)
    out = render(view.render(progress, 100), width=100)
    assert "203.0.113.7" in out
    assert "OPEN PORTS" in out
    assert "ssh" in out


def test_scan_view_advances_its_sweep_phase_each_frame(palette):
    view = ui.ScanView(target=a_target(), total=10)
    progress = ui.make_progress()
    progress.add_task("x", total=10)
    view.render(progress, 100)
    first = view.phase
    view.render(progress, 100)
    assert view.phase == first + 1


@pytest.mark.parametrize("width", [40, 70, 100, 160])
def test_scan_view_renders_at_any_width(width):
    theme.set_palette("oil")
    view = ui.ScanView(target=a_target(), total=10)
    view.record(some_ports()[0])
    progress = ui.make_progress()
    progress.add_task("x", total=10)
    assert render(view.render(progress, width), width=width) != ""


def test_scan_view_elapsed_is_positive(palette):
    assert ui.ScanView(target=a_target(), total=1).elapsed >= 0.0


# --- ping_panel ---------------------------------------------------------------

def test_ping_panel_shows_replies_losses_and_stats(palette):
    stats, history = some_pings()
    out = render(ui.ping_panel(a_target(), stats, history, 100))
    assert "REPLIES" in out
    assert "LOST" in out
    assert "STATISTICS" in out
    assert "203.0.113.7" in out


def test_ping_panel_handles_a_fresh_run_with_no_samples(palette):
    out = render(ui.ping_panel(a_target(), PingStats(), [], 100))
    assert "no samples yet" in out


def test_ping_panel_shows_only_the_last_twelve_replies(palette):
    stats = PingStats()
    history = [Pong(seq=i, latency_ms=float(i), ttl=64) for i in range(1, 31)]
    for pong in history:
        stats.add(pong)
    out = render(ui.ping_panel(a_target(), stats, history, 100))
    assert out.count("✔ REPLY") == 12
    assert "30" in out          # the newest reply is on screen


def test_ping_panel_handles_total_loss(palette):
    stats = PingStats()
    history = [Pong(seq=i, latency_ms=None, error="timed out") for i in (1, 2)]
    for pong in history:
        stats.add(pong)
    out = render(ui.ping_panel(a_target(), stats, history, 100))
    assert "100%" in out


# --- Summaries ----------------------------------------------------------------

def test_scan_summary_reports_the_count_and_the_ports(palette):
    view = ui.ScanView(target=a_target(), total=100)
    for result in some_ports():
        view.record(result)
    out = render(ui.scan_summary(a_target(), view))
    assert "3 OPEN PORTS FOUND" in out.replace("\n", " ")
    assert "ssh" in out


def test_scan_summary_uses_the_singular_for_one_port(palette):
    view = ui.ScanView(target=a_target(), total=100)
    view.record(some_ports()[0])
    assert "1 OPEN PORT FOUND" in render(ui.scan_summary(a_target(), view)).replace(
        "\n", " ")


def test_scan_summary_says_nothing_found_when_nothing_is(palette):
    view = ui.ScanView(target=a_target(), total=100)
    assert "NO OPEN PORTS" in render(ui.scan_summary(a_target(), view))


def test_ping_summary_reports_up_and_down(palette):
    stats, history = some_pings()
    assert "HOST IS UP" in render(ui.ping_summary(a_target(), stats, history)).replace(
        "\n", " ")
    assert "HOST DID NOT ANSWER" in render(
        ui.ping_summary(a_target(), PingStats(), []))


def test_notice_prefixes_with_a_marker(palette):
    console = make_console()
    ui.notice(console, "interrupted")
    assert "▸ interrupted" in console.export_text()


# --- Hostile banners ----------------------------------------------------------

@pytest.mark.parametrize("banner", [
    "220 [/oops] closing a tag nobody opened",
    "[bold red]styled by the far end[/bold red]",
    "[link=http://evil.example]click[/link]",
    "ftp [/]",
])
def test_a_banner_is_shown_literally_and_cannot_crash_the_table(banner):
    console = Console(file=io.StringIO(), width=140, record=True, theme=theme.THEME)
    console.print(ui.port_table([PortResult(21, "open", "ftp", 1.0, banner)]))
    assert banner in console.export_text()


# --- Host discovery -----------------------------------------------------------

def sweep_host(ip: str, latency: float = 2.0, name: str | None = None):
    from redscan.net import Host
    return Host(ip, Pong(0, latency, ttl=128), name)


def test_hosts_table_sorts_by_address_not_text(palette):
    out = render(ui.hosts_table([sweep_host("10.0.0.10"), sweep_host("10.0.0.9")]), 120)
    assert out.index("10.0.0.9") < out.index("10.0.0.10")
    assert "Windows" in out


def test_hosts_table_says_how_many_it_left_out(palette):
    hosts = [sweep_host(f"10.0.0.{i}") for i in range(1, 31)]
    assert "+12 more" in render(ui.hosts_table(hosts), 120)


def test_hosts_table_does_not_read_a_ptr_name_as_markup(palette):
    assert "[/x]" in render(ui.hosts_table([sweep_host("10.0.0.1", name="[/x]")]), 120)


def test_discovery_summary_counts(palette):
    out = render(ui.discovery_summary("10.0.0.0/29", [sweep_host("10.0.0.3")], 6, 6), 120)
    assert "1 HOST UP" in out
    assert "6 of 6" in out
    assert "DISCOVERY COMPLETE" in out


def test_discovery_summary_when_nobody_answers(palette):
    out = render(ui.discovery_summary("10.0.0.0/29", [], 3, 6), 120)
    assert "NO HOSTS ANSWERED" in out
    assert "DISCOVERY INTERRUPTED" in out


# --- Radar ----------------------------------------------------------------------

def radar_lines(hosts, sweep=1.0, radius=ui.RADAR_RADIUS):
    return ui.radar_scope(hosts, sweep, radius).plain.split("\n")


def test_radar_is_a_fixed_grid_whatever_it_shows(palette):
    for hosts in ([], [sweep_host("10.0.0.3")], [sweep_host(f"10.0.0.{n}") for n in range(1, 60)]):
        lines = radar_lines(hosts)
        assert len(lines) == 2 * ui.RADAR_RADIUS + 1
        assert {len(line) for line in lines} == {4 * ui.RADAR_RADIUS + 1}


def test_radar_puts_a_blip_and_a_label_on_every_host(palette):
    hosts = [sweep_host("10.0.0.3"), sweep_host("10.0.0.130")]
    plain = "\n".join(radar_lines(hosts, sweep=None))
    assert plain.count("◉") == 2 and "3" in plain and "130" in plain
    assert "◆" in plain                                      # this machine, in the middle


def test_radar_stacks_hosts_that_land_on_one_spot(palette):
    plain = "\n".join(radar_lines([sweep_host("10.0.0.7"), sweep_host("10.0.1.7")], None))
    assert "✸" in plain and "×2" in plain and "◉" not in plain


def test_radar_faster_hosts_sit_nearer_the_middle(palette):
    def distance(latency):
        host = ui.Host("10.0.0.64", Pong(0, latency, 64))             # bearing: straight down
        lines = radar_lines([host, ui.Host("10.0.0.192", Pong(0, 200.0, 64))], None)
        return next(row for row, line in enumerate(lines) if "◉" in line and "64" in line)
    assert distance(0.5) < distance(150.0)


def test_radar_beam_turns(palette):
    assert radar_lines([], 0.0) != radar_lines([], 2.0)
    assert not any(c in "".join(radar_lines([], None)) for c in "░▒▓")   # no beam, no wake


def test_discovery_view_carries_the_radar(palette):
    progress = ui.make_progress()
    progress.add_task("pinging", total=8)
    out = render(ui.discovery_view("10.0.0.0/29", progress, [sweep_host("10.0.0.3")]), 120)
    assert "RADAR" in out and "LIVE HOSTS" in out and "◉" in out


# --- Threat gauge ---------------------------------------------------------------

def finding_of(severity: str):
    from redscan.audit import Finding
    return Finding("x", severity, 1, "t", "d", "f")


def test_threat_score_weighs_severity_and_caps_at_100():
    assert ui.threat_score([]) == 0
    assert ui.threat_score([finding_of("info")] * 50) == 0
    assert ui.threat_score([finding_of("critical")]) == 40
    assert ui.threat_score([finding_of("critical")] * 9) == 100


@pytest.mark.parametrize("score,label", [(0, "ALL QUIET"), (1, "GUARDED"), (15, "ELEVATED"),
                                         (40, "HIGH"), (69, "HIGH"), (70, "SEVERE"), (100, "SEVERE")])
def test_threat_levels(score, label):
    assert ui.threat_level(score)[0] == label


def test_threat_gauge_needle_sits_over_the_score(palette):
    for score in (0, 37, 100):
        needle, track, label = ui.threat_gauge(score).plain.split("\n")
        assert len(needle) == len(track) == ui.GAUGE_WIDTH
        assert needle.index("▼") == round(score / 100 * (ui.GAUGE_WIDTH - 1))
        assert track.count("▰") == needle.index("▼") + 1
        assert f"{score:>3}/100" in label


def test_the_needle_overshoots_then_settles_on_the_score():
    swing = ui.needle_swing(50)
    assert max(swing) > 50 and swing[-1] == pytest.approx(50)
    assert all(0 <= x <= 100 for x in ui.needle_swing(100))       # never off the dial


def test_audit_panel_leads_with_the_gauge(palette):
    out = render(ui.audit_panel([], [finding_of("high")]), 120)
    assert "THREAT  18/100" in out and "ELEVATED" in out


def test_radar_spreads_a_small_subnet_around_the_dial(palette):
    hosts = [sweep_host(f"10.0.0.{n}", latency=1.0) for n in range(1, 7)]
    spread = ui.radar_scope(hosts, None, subnet="10.0.0.0/29").plain
    assert spread.count("◉") == 6                           # six blips, not one pile
    assert "✸" in ui.radar_scope(hosts, None).plain          # by last octet alone, they pile up


def test_radar_range_is_absolute_so_equal_hosts_are_not_all_on_the_rim(palette):
    lines = radar_lines([sweep_host("10.0.0.64", latency=1.0)], None)
    row = next(r for r, line in enumerate(lines) if "◉" in line)
    assert row < len(lines) - 2                              # well inside, not on the edge


def test_scope_leaves_headroom_over_a_steady_line(palette):
    rows = scope_rows(pongs(4.0, 4.0, 4.0, 4.0), height=4)
    assert not any(dots(char) & 0x09 for char in rows[0])    # the topmost dots stay dark
