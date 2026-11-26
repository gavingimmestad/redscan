"""Everything that puts coloured pixels on the terminal.

Nothing in here names a colour. Every style either comes from the Rich theme
(``rs.*``) or is asked for by palette role, so the whole dashboard follows
whatever palette is loaded. Under a psychedelic palette the borders breathe,
the headings flow and the coverage strip is washed by a plasma field; under red
it all sits still, exactly as it did in 1.0.
"""

from __future__ import annotations

import ipaddress
import math
import time
from collections import Counter
from dataclasses import dataclass, field
from typing import Iterable

from rich import box
from rich.align import Align
from rich.columns import Columns
from rich.console import Console, Group, RenderableType
from rich.padding import Padding
from rich.panel import Panel
from rich.progress import (
    BarColumn,
    MofNCompleteColumn,
    Progress,
    SpinnerColumn,
    TaskProgressColumn,
    TextColumn,
    TimeElapsedColumn,
    TimeRemainingColumn,
)
from rich.rule import Rule
from rich.table import Table
from rich.text import Text

from .audit import SEVERITIES, Finding
from .audit import Rule as AuditRule
from .banner import sweep_bar
from .net import MAX_SWEEP, SERVICES, Host, PingStats, Pong, PortResult, Target, guess_os
from .theme import (
    cycle_color,
    flowing_text,
    gradient_text,
    heat_stops,
    is_tripping,
    phase,
    plasma,
    pulse,
    ramp_color,
    role,
)

BLOCKS = " ░▒▓█"


# --- Chrome -------------------------------------------------------------------

def live_border(offset: float = 0.0) -> str:
    """Panel border style: a slow colour breath when tripping, else the theme.

    ``offset`` staggers neighbouring panels so a row of them ripples rather
    than flashing in unison.
    """
    if not is_tripping():
        return "rs.border"
    return f"bold {cycle_color(pulse(0.22, offset))}"


def panel_title(label: str, offset: float = 0.0) -> Text:
    """A ``◤ LABEL ◥`` panel title, flowing through the palette when tripping."""
    tag = f"◤ {label} ◥"
    if not is_tripping():
        return Text(tag, style="rs.title")
    return flowing_text(tag, offset=phase(0.6, offset), wavelength=12.0)


def heading(message: str) -> Text:
    """A centred dashboard heading; scrolls its gradient when tripping."""
    if not is_tripping():
        return gradient_text(message)
    return flowing_text(message, offset=phase(0.45), wavelength=26.0)


def frame(body: RenderableType, label: str | None = None, offset: float = 0.0,
          box_style: box.Box = box.HEAVY,
          padding: tuple[int, int] = (0, 1)) -> Panel:
    """A themed panel. One place to change how every box in RedScan looks."""
    return Panel(
        body,
        title=panel_title(label, offset) if label else None,
        border_style=live_border(offset),
        box=box_style,
        padding=padding,
    )


def make_progress(description: str = "scanning") -> Progress:
    """A progress bar that looks like it is on fire."""
    return Progress(
        SpinnerColumn("dots12", style="rs.spinner"),
        TextColumn("[rs.label]{task.description}"),
        BarColumn(
            bar_width=None,
            style="rs.bar.back",
            complete_style="rs.bar.done",
            finished_style="rs.bar.finished",
            pulse_style="rs.bar.pulse",
        ),
        TaskProgressColumn(text_format="[rs.hot]{task.percentage:>5.1f}%"),
        MofNCompleteColumn(),
        TextColumn("[rs.dim]|"),
        TimeElapsedColumn(),
        TextColumn("[rs.dim]eta"),
        TimeRemainingColumn(),
        expand=True,
    )


# --- Small graphics -----------------------------------------------------------

# Which bit lights which dot in a braille cell, by [row][column] (Unicode's own order).
_BRAILLE = ((0x01, 0x08), (0x02, 0x10), (0x04, 0x20), (0x40, 0x80))


def latency_scope(history: list[Pong], width: int = 48, height: int = 4,
                  ceiling: float | None = None) -> Text:
    """Latency as an oscilloscope trace drawn in braille: two replies per character.

    Each character is a 2x4 grid of dots, so ``height`` rows give four times as many
    levels as a sparkline. Consecutive replies are joined by a vertical stroke, so a
    spike reads as a spike. A lost reply marks the bottom row with a red cross. Dot
    height always encodes latency; under a psychedelic palette only the colour moves.
    """
    window = history[-width * 2:]
    if not window:
        return Text("no samples yet", style="rs.muted")
    width = (len(window) + 1) // 2
    levels = height * 4
    alive = [p.latency_ms for p in window if p.latency_ms is not None]
    top = ceiling or max(alive, default=0.0) * 1.25 or 1.0      # headroom over the peak
    cells = [[0] * width for _ in range(height)]
    heat = [0.0] * width
    lost = [False] * width
    previous: int | None = None
    for x, pong in enumerate(window):
        col, side = divmod(x, 2)
        if pong.latency_ms is None:
            lost[col], previous = True, None
            continue
        fraction = min(pong.latency_ms / top, 1.0)
        level = levels - 1 - round(fraction * (levels - 1))     # dot row, 0 at the top
        heat[col] = max(heat[col], fraction)
        low, high = sorted((level, level if previous is None else previous))
        for dot in range(low, high + 1):
            cells[dot // 4][col] |= _BRAILLE[dot % 4][side]
        previous = level
    tripping = is_tripping()
    drift = phase(0.3) if tripping else 0.0
    stops = heat_stops()
    text = Text(no_wrap=True)
    for row in range(height):
        for col in range(width):
            if row == height - 1 and lost[col]:
                text.append("×", style="rs.bad")
                continue
            colour = (cycle_color(heat[col] * 0.6 + col / 40.0 - drift, stops) if tripping
                      else ramp_color(heat[col], stops))
            text.append(chr(0x2800 + cells[row][col]), style=f"bold {colour}")
        if row < height - 1:
            text.append("\n")
    return text


def coverage_strip(done: int, total: int, open_count: int, width: int = 56) -> Text:
    """A bar that fills as the scan burns through the port list.

    The filled region is a left-to-right ramp normally, and a live plasma wash
    when tripping - the progress it encodes is identical either way.
    """
    width = max(width, 10)
    filled = int(width * (done / total)) if total else 0
    tripping = is_tripping()
    now = phase(1.4) if tripping else 0.0
    stops = heat_stops()
    text = Text()
    for i in range(width):
        if i < filled:
            level = (plasma(i * 0.6, 0.0, now) if tripping
                     else i / max(width - 1, 1))
            text.append("█", style=cycle_color(level, stops) if tripping
                        else ramp_color(level, stops))
        elif i == filled:
            text.append("▓", style=f"bold {role('glow')}")
        else:
            text.append("░", style="rs.border.dim")
    text.append(f"  {open_count} open", style="rs.open" if open_count else "rs.muted")
    return text


def kv_table(rows: list[tuple[str, RenderableType]]) -> Table:
    """A borderless label/value grid."""
    table = Table.grid(padding=(0, 2))
    table.add_column(justify="right", style="rs.label", no_wrap=True)
    table.add_column(style="rs.value")
    for label, value in rows:
        table.add_row(label, value)
    return table


def target_panel(target: Target, extra: list[tuple[str, RenderableType]] | None = None,
                 title: str = "TARGET LOCKED") -> Panel:
    """Identity card for the host under the microscope."""
    rows: list[tuple[str, RenderableType]] = [
        ("input", Text(target.raw, style=f"bold {role('glow')}")),
        ("address", Text(target.ip, style=f"bold {role('bright')}")),
    ]
    if target.reverse:
        rows.append(("reverse dns", Text(target.reverse, style="rs.value")))
    rows.append((
        "scope",
        Text("private / LAN" if target.is_private else "public / internet",
             style="rs.hot"),
    ))
    rows.extend(extra or [])
    return frame(kv_table(rows), title, offset=0.15)


def port_table(results: list[PortResult], limit: int = 18,
               show_banner: bool = True) -> Table:
    """The open-ports table, lowest port first."""
    open_style = (f"bold {cycle_color(pulse(0.5))}" if is_tripping()
                  else "rs.open")
    table = Table(
        box=box.SIMPLE_HEAD,
        border_style="rs.border.dim",
        header_style=f"bold {role('strong')}",
        expand=True,
        pad_edge=False,
    )
    table.add_column("PORT", justify="right", style=f"bold {role('hot')}",
                     width=6, no_wrap=True)
    table.add_column("STATE", width=6, no_wrap=True)
    table.add_column("SERVICE", style="rs.value", width=15, no_wrap=True)
    table.add_column("RTT", justify="right", style="rs.muted", width=8, no_wrap=True)
    if show_banner:
        table.add_column("BANNER", style="rs.muted", overflow="ellipsis",
                         no_wrap=True, ratio=1, min_width=12)

    shown = sorted(results, key=lambda r: r.port)[:limit]
    for result in shown:
        latency = f"{result.latency_ms:.0f} ms" if result.latency_ms is not None else "-"
        row = [
            str(result.port),
            Text("OPEN", style=open_style),
            result.service,
            latency,
        ]
        if show_banner:
            # Text, not str: a Rich table parses a plain string as markup, and this
            # one came off the network. "[/x]" in a banner used to kill the whole scan.
            row.append(Text(result.banner) if result.banner else "—")
        table.add_row(*row)

    # Both of these go in SERVICE: PORT and STATE are six columns wide, which
    # silently clipped "waiting" to "waitin" and "+25 more" to "+25 mo".
    if not shown:
        filler = ["—", "—", Text("waiting", style="rs.muted"), "—"]
        if show_banner:
            filler.append("—")
        table.add_row(*filler)
    elif len(results) > limit:
        more = f"+{len(results) - limit} more"
        row = ["…", "", Text(more, style="rs.hot"), ""]
        if show_banner:
            row.append("")
        table.add_row(*row)
    return table


def counters(open_n: int, closed_n: int, filtered_n: int, elapsed: float,
             done: int) -> Columns:
    """Five little stat tiles along the bottom, borders staggered into a wave."""
    rate = done / elapsed if elapsed > 0 else 0.0
    tiles = [
        ("OPEN", str(open_n), "rs.open"),
        ("CLOSED", str(closed_n), "rs.closed"),
        ("FILTERED", str(filtered_n), "rs.filtered"),
        ("PORTS/SEC", f"{rate:,.0f}", "rs.hot"),
        ("ELAPSED", f"{elapsed:,.1f}s", "rs.value"),
    ]
    panels = [
        Panel(
            Align.center(Text(value, style=style)),
            title=Text(label, style="rs.muted"),
            border_style=(live_border(i * 0.12) if is_tripping()
                          else "rs.border.dim"),
            box=box.ROUNDED,
            padding=(0, 1),
            width=16,
        )
        for i, (label, value, style) in enumerate(tiles)
    ]
    return Columns(panels, align="center", expand=True)


# --- Live scan ----------------------------------------------------------------

@dataclass
class ScanView:
    """Mutable state behind the live scan dashboard."""

    target: Target
    total: int
    grab: bool = True
    started: float = field(default_factory=time.perf_counter)
    open_ports: list[PortResult] = field(default_factory=list)
    closed: int = 0
    filtered: int = 0
    done: int = 0
    phase: int = 0

    def record(self, result: PortResult) -> None:
        self.done += 1
        if result.is_open:
            self.open_ports.append(result)
        elif result.state == "closed":
            self.closed += 1
        else:
            self.filtered += 1

    @property
    def elapsed(self) -> float:
        return time.perf_counter() - self.started

    def render(self, progress: Progress, width: int = 80) -> RenderableType:
        self.phase += 1
        strip_width = max(min(width - 22, 64), 12)
        header_bits: list[RenderableType] = [
            Align.center(heading("R E D S C A N   ::   L I V E   S W E E P")),
            Align.center(sweep_bar(self.phase, strip_width)),
        ]
        header = frame(Group(*header_bits))
        body = frame(
            Group(
                progress,
                Text(""),
                Align.center(coverage_strip(self.done, self.total,
                                            len(self.open_ports), strip_width)),
            ),
            "PROGRESS",
            offset=0.3,
        )
        hits = frame(
            port_table(self.open_ports, show_banner=self.grab and width > 90),
            "OPEN PORTS",
            offset=0.45,
        )
        return Group(
            header,
            target_panel(self.target, [("ports queued", Text(f"{self.total:,}",
                                                             style="rs.hot"))]),
            body,
            hits,
            counters(len(self.open_ports), self.closed, self.filtered,
                     self.elapsed, self.done),
        )


# --- Live ping ----------------------------------------------------------------

def ping_panel(target: Target, stats: PingStats, history: list[Pong],
               width: int = 80) -> RenderableType:
    """Live ping dashboard: reply log, latency oscilloscope and rolling statistics."""
    tripping = is_tripping()
    table = Table(
        box=box.SIMPLE_HEAD,
        border_style="rs.border.dim",
        header_style=f"bold {role('strong')}",
        expand=True,
        pad_edge=False,
    )
    table.add_column("SEQ", justify="right", width=6, style="rs.muted")
    table.add_column("REPLY", width=10)
    table.add_column("LATENCY", justify="right", width=11, style="rs.value")
    table.add_column("TTL", justify="right", width=6, style="rs.muted")
    table.add_column("TREND", overflow="crop")

    ceiling = max(stats.samples, default=1.0) or 1.0
    drift = phase(0.4) if tripping else 0.0
    stops = heat_stops()
    for row_index, pong in enumerate(history[-12:]):
        if pong.latency_ms is None:
            table.add_row(str(pong.seq), Text("✖ LOST", style="rs.bad"),
                          Text(pong.error or "no reply", style="rs.bad"), "—", "")
            continue
        fraction = min(pong.latency_ms / ceiling, 1.0)
        bar_len = max(int(fraction * 24), 1)
        if tripping:
            # Each bar is its own little gradient, offset per row.
            bar = Text()
            for i in range(bar_len):
                bar.append("▰", style=f"bold {cycle_color(i / 20.0 + row_index / 14.0 - drift, stops)}")
        else:
            bar = Text("▰" * bar_len, style=f"bold {ramp_color(fraction, stops)}")
        table.add_row(
            str(pong.seq),
            Text("✔ REPLY", style="rs.good"),
            f"{pong.latency_ms:.1f} ms",
            str(pong.ttl or "—"),
            bar,
        )

    last_ttl = next((p.ttl for p in reversed(history) if p.ttl), None)
    stat_rows: list[tuple[str, RenderableType]] = [
        ("sent / recv", Text(f"{stats.sent} / {stats.received}", style="rs.value")),
        ("packet loss", Text(
            f"{stats.loss_pct:.0f}%",
            style="rs.bad" if stats.loss_pct > 0 else "rs.good")),
        ("best", Text(f"{stats.best:.1f} ms" if stats.best is not None else "—",
                      style="rs.good")),
        ("average", Text(f"{stats.avg:.1f} ms" if stats.avg is not None else "—",
                         style="rs.value")),
        ("worst", Text(f"{stats.worst:.1f} ms" if stats.worst is not None else "—",
                       style="rs.hot")),
        ("jitter", Text(f"{stats.jitter:.1f} ms" if stats.jitter is not None else "—",
                        style="rs.value")),
        ("os guess", Text(guess_os(last_ttl), style="rs.muted")),
    ]

    graph = frame(
        Group(
            latency_scope(history, width=max(width - 12, 20), height=3),
            Text(f"peak {ceiling:.1f} ms", style="rs.muted"),
        ),
        "LATENCY",
        offset=0.5,
    )

    return Group(
        frame(Align.center(heading("R E D S C A N   ::   P I N G   M O N I T O R"))),
        target_panel(target, title="PINGING"),
        frame(table, "REPLIES", offset=0.3),
        graph,
        frame(kv_table(stat_rows), "STATISTICS", offset=0.65),
    )


# --- Summaries ----------------------------------------------------------------

def scan_summary(target: Target, view: ScanView) -> RenderableType:
    """The after-action report."""
    open_ports = sorted(view.open_ports, key=lambda r: r.port)
    finished = view.done >= view.total
    if open_ports:
        verdict = heading(f"{len(open_ports)} OPEN PORT{'S' if len(open_ports) != 1 else ''} FOUND")
    elif finished:
        verdict = Text("NO OPEN PORTS - the host is quiet or shielded", style="rs.muted")
    else:
        verdict = Text("NO OPEN PORTS SO FAR - the scan was cut short", style="rs.warn")
    rows: list[tuple[str, RenderableType]] = [
        ("target", Text(target.label, style=f"bold {role('bright')}")),
        ("ports probed", Text(f"{view.done:,} of {view.total:,}", style="rs.value")),
        ("open", Text(str(len(open_ports)), style="rs.open")),
        ("closed", Text(f"{view.closed:,}", style="rs.closed")),
        ("filtered", Text(f"{view.filtered:,}", style="rs.filtered")),
        ("duration", Text(f"{view.elapsed:,.2f}s", style="rs.value")),
        ("throughput", Text(f"{view.done / max(view.elapsed, 0.001):,.0f} ports/sec",
                            style="rs.hot")),
    ]
    pieces: list[RenderableType] = [
        Align.center(verdict),
        Rule(style="rs.rule"),
        kv_table(rows),
    ]
    if open_ports:
        pieces.extend([
            Rule(style="rs.rule"),
            port_table(open_ports, limit=100),
        ])
    return frame(Group(*pieces), "SCAN COMPLETE" if finished else "SCAN INTERRUPTED",
                 box_style=box.DOUBLE, padding=(1, 2))


def tls_table(results: list[PortResult]) -> Table:
    """What each TLS port negotiated and which certificate it presented."""
    table = Table(box=box.SIMPLE_HEAD, border_style="rs.border.dim",
                  header_style=f"bold {role('strong')}", expand=True, pad_edge=False)
    table.add_column("PORT", justify="right", style="rs.value", width=6, no_wrap=True)
    table.add_column("PROTOCOL", ratio=3, no_wrap=True, overflow="ellipsis")
    table.add_column("CERTIFICATE", ratio=3, no_wrap=True, overflow="ellipsis")
    table.add_column("EXPIRES", width=12, no_wrap=True)
    table.add_column("TRUST", ratio=2)
    for result in sorted(results, key=lambda r: r.port):
        tls = result.tls
        protocol = Text(tls["version"], style="rs.value")
        if tls["legacy"] and tls["legacy"] != tls["version"]:
            protocol.append(f" + {tls['legacy']}", style="rs.sev.medium")
        protocol.append(f"\n{tls['cipher']}", style="rs.muted")
        # Text, not str: certificate names are remote input, same as banners.
        cert = Text(tls["subject"] or "—", style="rs.value")
        cert.append(f"\nby {tls['issuer'] or 'unknown'}", style="rs.muted")
        days = tls["days_left"]
        expires = Text(tls["expires"] or "—", style="rs.value")
        if days is not None:
            expires.append("\nexpired" if days < 0 else f"\n{days:,} days",
                           style="rs.bad" if days < 0 else "rs.muted")
        trust = (Text("trusted", style="rs.good") if tls["trusted"]
                 else Text(tls["trust_error"], style="rs.bad"))
        table.add_row(str(result.port), protocol, cert, expires, trust)
    return table


def findings_table(findings: list[Finding]) -> Table:
    """One row per finding: what, why, the fix and where it sits in ATT&CK / CWE."""
    table = Table(box=box.SIMPLE_HEAD, border_style="rs.border.dim",
                  header_style=f"bold {role('strong')}", expand=True, pad_edge=False, leading=1)
    table.add_column("SEVERITY", width=10, no_wrap=True)
    table.add_column("PORT", justify="right", style="rs.value", width=6, no_wrap=True)
    table.add_column("FINDING", ratio=1)
    table.add_column("ATT&CK / CWE", width=12, no_wrap=True)
    for finding in findings:
        body = Text.assemble(
            (finding.title, "rs.value"),
            (f"\n{finding.detail}", "rs.muted"),
            (f"\n▸ {finding.fix}", "rs.label"),
        )
        refs = "\n".join(ref for ref in (finding.attack, finding.cwe) if ref)
        table.add_row(
            Text(f" {finding.severity.upper()} ", style=f"rs.sev.{finding.severity}"),
            str(finding.port), body, Text(refs or "—", style="rs.hot"))
    return table


THREAT_WEIGHT = {"critical": 40, "high": 18, "medium": 7, "low": 2, "info": 0}
THREAT_LEVELS = ((70, "SEVERE", "critical"), (40, "HIGH", "high"), (15, "ELEVATED", "medium"),
                 (1, "GUARDED", "low"), (0, "ALL QUIET", "info"))
GAUGE_WIDTH = 50


def threat_score(findings: Iterable[Finding]) -> int:
    """One number for how bad the audit looks: severities weighted, capped at 100.

    A single critical finding lands in HIGH on its own; info findings weigh nothing.
    """
    return min(100, sum(THREAT_WEIGHT[finding.severity] for finding in findings))


def threat_level(score: int) -> tuple[str, str]:
    """The level a score falls in, and the severity style it is painted in."""
    return next((label, style) for floor_, label, style in THREAT_LEVELS if score >= floor_)


def threat_gauge(score: int, needle: float | None = None, width: int = GAUGE_WIDTH) -> Text:
    """A heat track with a needle over it and the verdict under it.

    ``needle`` lets an animation swing the needle somewhere other than the score.
    """
    width = max(width, 12)
    needle = score if needle is None else max(0.0, min(100.0, needle))
    at = round(needle / 100 * (width - 1))
    stops = heat_stops()
    tripping = is_tripping()
    drift = phase(0.5) if tripping else 0.0
    text = Text(justify="center", no_wrap=True)
    text.append(" " * at + "▼" + " " * (width - 1 - at) + "\n", style=f"bold {role('glow')}")
    for i in range(width):
        fraction = i / (width - 1)
        if i <= at:
            colour = cycle_color(fraction * 0.8 - drift, stops) if tripping else ramp_color(fraction, stops)
            text.append("▰", style=f"bold {colour}")
        else:
            text.append("▱", style="rs.border.dim")
    label, style = threat_level(score)
    text.append(f"\nTHREAT {round(needle):>3}/100", style="rs.label")
    text.append("  ·  ", style="rs.dim")
    text.append(f" {label} ", style=f"rs.sev.{style}")
    return text


def needle_swing(score: int, frames: int = 24) -> list[float]:
    """Where the needle points on each frame of its swing: past the score, then back."""
    c1 = 1.70158
    c3 = c1 + 1

    def overshoot(x: float) -> float:    # ease-out-back
        return 1 + c3 * (x - 1) ** 3 + c1 * (x - 1) ** 2

    return [max(0.0, min(100.0, score * overshoot(k / frames))) for k in range(1, frames + 1)]


def audit_panel(results: list[PortResult], findings: list[Finding]) -> RenderableType:
    """The security verdict: threat gauge, severity tally, TLS details, then every finding."""
    counts = Counter(finding.severity for finding in findings)
    verdict = Text("   ").join(
        Text(f" {counts[level]} {level.upper()} ", style=f"rs.sev.{level}")
        for level in reversed(SEVERITIES) if counts[level]
    ) if findings else Text("NO FINDINGS - nothing here trips a rule", style="rs.muted")
    pieces: list[RenderableType] = [Align.center(threat_gauge(threat_score(findings))),
                                    Text(""), Align.center(verdict)]
    with_tls = [result for result in results if result.tls]
    if with_tls:
        pieces.extend([Rule(style="rs.rule"), tls_table(with_tls)])
    if findings:
        pieces.extend([Rule(style="rs.rule"), findings_table(findings)])
    return frame(Group(*pieces), "SECURITY AUDIT", box_style=box.DOUBLE, padding=(1, 2))


def rules_panel(rules: Iterable[AuditRule]) -> RenderableType:
    """Every audit rule: its id, how it rates on a LAN and on the internet, and its tags."""
    table = Table(box=box.SIMPLE_HEAD, border_style="rs.border.dim",
                  header_style=f"bold {role('strong')}", expand=True, pad_edge=False)
    table.add_column("RULE", ratio=1)
    table.add_column("LAN", width=8, no_wrap=True)
    table.add_column("INTERNET", width=8, no_wrap=True)
    table.add_column("ATT&CK / CWE", style="rs.muted", width=12, no_wrap=True)
    for rule in rules:
        table.add_row(Text.assemble((rule.id, f"bold {role('hot')}"),
                                    (f"\n{rule.title}", "rs.value")),
                      Text(rule.lan, style=f"rs.sev.{rule.lan}"),
                      Text(rule.wan, style=f"rs.sev.{rule.wan}"),
                      "\n".join(ref for ref in (rule.attack, rule.cwe) if ref) or "—")
    return frame(table, "AUDIT RULES", padding=(1, 2))


def changes_panel(opened: list[PortResult], closed: list[int]) -> RenderableType:
    """What moved since the baseline: ports that opened, and ports that shut."""
    if not opened and not closed:
        verdict = Text("NO CHANGES - the same ports are open as last time", style="rs.good")
    else:
        verdict = Text("   ").join([Text(f" {len(opened)} NEWLY OPEN ", style="rs.sev.high"),
                                    Text(f" {len(closed)} NO LONGER OPEN ", style="rs.sev.low")])
    pieces: list[RenderableType] = [Align.center(verdict)]
    if opened or closed:
        table = Table(box=box.SIMPLE_HEAD, border_style="rs.border.dim",
                      header_style=f"bold {role('strong')}", expand=True, pad_edge=False)
        table.add_column("", width=1, no_wrap=True)
        table.add_column("PORT", justify="right", style=f"bold {role('hot')}", width=6)
        table.add_column("SERVICE", style="rs.value", width=15, no_wrap=True)
        table.add_column("CHANGE", ratio=1)
        for result in sorted(opened, key=lambda r: r.port):
            table.add_row(Text("+", style="rs.open"), str(result.port), Text(result.service),
                          Text("newly open", style="rs.open"))
        for port in closed:
            table.add_row(Text("-", style="rs.muted"), str(port), SERVICES.get(port, "unknown"),
                          Text("closed or filtered since the baseline", style="rs.muted"))
        pieces.extend([Rule(style="rs.rule"), table])
    return frame(Group(*pieces), "CHANGES SINCE BASELINE", box_style=box.DOUBLE, padding=(1, 2))


def ping_summary(target: Target, stats: PingStats, history: list[Pong]) -> RenderableType:
    """Closing statistics for a ping run."""
    alive = stats.received > 0
    verdict = (
        heading(f"HOST IS UP - {stats.received}/{stats.sent} replies")
        if alive
        else Text("HOST DID NOT ANSWER", style="rs.bad")
    )
    last_ttl = next((p.ttl for p in reversed(history) if p.ttl), None)
    rows: list[tuple[str, RenderableType]] = [
        ("target", Text(target.label, style=f"bold {role('bright')}")),
        ("transmitted", Text(str(stats.sent), style="rs.value")),
        ("received", Text(str(stats.received), style="rs.good")),
        ("lost", Text(f"{stats.lost} ({stats.loss_pct:.0f}%)",
                      style="rs.bad" if stats.lost else "rs.good")),
        ("best / avg / worst", Text(
            f"{stats.best:.1f} / {stats.avg:.1f} / {stats.worst:.1f} ms"
            if stats.samples else "—", style="rs.value")),
        ("jitter", Text(f"{stats.jitter:.1f} ms" if stats.jitter is not None else "—",
                        style="rs.value")),
        ("ttl / os guess", Text(f"{last_ttl or '—'}  ·  {guess_os(last_ttl)}",
                                style="rs.muted")),
    ]
    return frame(
        Group(
            Align.center(verdict),
            Rule(style="rs.rule"),
            kv_table(rows),
            Rule(style="rs.rule"),
            Align.center(latency_scope(history, width=60, height=5)),
        ),
        "PING COMPLETE",
        box_style=box.DOUBLE,
        padding=(1, 2),
    )


def hosts_table(hosts: list[Host], limit: int = 18) -> Table:
    """The hosts that answered a sweep, in address order."""
    table = Table(box=box.SIMPLE_HEAD, border_style="rs.border.dim",
                  header_style=f"bold {role('strong')}", expand=True, pad_edge=False)
    table.add_column("ADDRESS", style=f"bold {role('hot')}", width=15, no_wrap=True)
    table.add_column("NAME", style="rs.value", ratio=1, no_wrap=True, overflow="ellipsis")
    table.add_column("RTT", justify="right", style="rs.muted", width=8, no_wrap=True)
    table.add_column("OS GUESS", style="rs.muted", width=26, no_wrap=True)
    ordered = sorted(hosts, key=lambda h: ipaddress.ip_address(h.ip))
    for host in ordered[:limit]:
        table.add_row(host.ip, Text(host.name) if host.name else "—",
                      f"{host.pong.latency_ms:.0f} ms", guess_os(host.pong.ttl))
    if not ordered:
        table.add_row("—", Text("waiting", style="rs.muted"), "—", "—")
    elif len(ordered) > limit:
        table.add_row("…", Text(f"+{len(ordered) - limit} more", style="rs.hot"), "", "")
    return table


RADAR_RADIUS = 7         # rows from the centre to the rim; the scope is twice as wide
_TRAIL = 1.15            # radians of afterglow behind the beam


RADAR_RANGE_MS = 100.0   # the rim, unless something answers slower than this


def _bearing(ip: str, subnet: str | None) -> float:
    """Where a host sits around the scope: its place in the subnet, as a compass bearing.

    Without a subnet, its last octet. Spreading by place keeps a /29 from piling all
    eight addresses into one corner of a dial meant for 256.
    """
    address = int(ipaddress.ip_address(ip))
    if subnet:
        network = ipaddress.ip_network(subnet, strict=False)
        if ipaddress.ip_address(ip) in network:
            return math.tau * (address - int(network.network_address)) / network.num_addresses
    return math.tau * (address & 255) / 256


def radar_scope(hosts: list[Host], sweep: float | None, radius: int = RADAR_RADIUS,
                subnet: str | None = None) -> Text:
    """A radar screen: rings, a rotating beam with a fading wake, a blip per host.

    A blip's bearing is its place in ``subnet`` and its range is its round-trip time on
    a log scale out to 100 ms, so the hosts that answer fastest sit nearest the middle,
    which is this machine. A blip flares as the beam passes over it. ``sweep`` None
    draws no beam.
    """
    radius = max(radius, 3)
    height, width = 2 * radius + 1, 4 * radius + 1      # terminal cells are twice as tall
    cy, cx = radius, 2 * radius
    stops = heat_stops()
    ceiling = max([RADAR_RANGE_MS, *(h.pong.latency_ms or 0.0 for h in hosts)])
    blips: dict[tuple[int, int], list[Host]] = {}
    for host in hosts:
        bearing = _bearing(host.ip, subnet)
        reach = 0.2 + 0.72 * math.log1p(host.pong.latency_ms or 0.0) / math.log1p(ceiling)
        row = cy + round(math.sin(bearing) * reach * radius)
        col = cx + round(math.cos(bearing) * reach * radius * 2)
        blips.setdefault((row, col), []).append(host)
    labels: dict[tuple[int, int], str] = {}
    for (row, col), here in blips.items():
        tag = str(int(ipaddress.ip_address(here[0].ip)) & 255) if len(here) == 1 else f"×{len(here)}"
        for start in (col + 1, col - len(tag)):         # right of the blip, else left of it
            cells = [(row, start + k) for k in range(len(tag))]
            if all(0 <= c < width and (r, c) not in blips and (r, c) not in labels
                   and (r, c) != (cy, cx) for r, c in cells):
                labels.update(zip(cells, tag))
                break

    text = Text(no_wrap=True)
    for row in range(height):
        for col in range(width):
            dx, dy = (col - cx) / 2, row - cy
            reach = math.hypot(dx, dy) / radius
            wake = ((sweep - math.atan2(dy, dx)) % math.tau) if sweep is not None else math.inf
            if (row, col) in blips:
                lit = wake < 0.5
                many = len(blips[(row, col)]) > 1
                text.append("✸" if many else "◉",
                            style=f"bold {role('glow') if lit else role('hot')}")
            elif (row, col) in labels:
                text.append(labels[(row, col)], style="rs.muted")
            elif row == cy and col == cx:
                text.append("◆", style=f"bold {role('bright')}")
            elif reach > 1.04:
                text.append(" ")
            elif wake < _TRAIL and reach <= 1.0:
                heat = 1 - wake / _TRAIL
                text.append("▓" if heat > 0.85 else "▒" if heat > 0.45 else "░",
                            style=ramp_color(heat, stops))
            elif reach > 0.93 or abs(reach - 2 / 3) < 0.045 or abs(reach - 1 / 3) < 0.06:
                text.append("·", style="rs.border")
            elif row == cy or col == cx:
                text.append("·", style="rs.border.dim")
            else:
                text.append(" ")
        if row < height - 1:
            text.append("\n")
    return text


def discovery_view(subnet: str, progress: Progress, found: list[Host],
                   sweep: float | None = None) -> RenderableType:
    """Live host sweep: progress, the radar, then whoever has answered so far."""
    if sweep is None:
        sweep = phase(0.35) * math.tau
    scope = frame(Align.center(radar_scope(found, sweep, subnet=subnet)), "RADAR", offset=0.4)
    board = Table.grid(expand=True, padding=(0, 0))
    board.add_column(width=4 * RADAR_RADIUS + 5, no_wrap=True)
    board.add_column(ratio=1)
    board.add_row(scope, frame(hosts_table(found, limit=12), "LIVE HOSTS", offset=0.45))
    return Group(
        frame(Align.center(heading("R E D S C A N   ::   H O S T   D I S C O V E R Y"))),
        frame(Group(Align.center(Text(subnet, style=f"bold {role('glow')}")), progress),
              "SWEEPING", offset=0.3),
        board,
    )


def discovery_summary(subnet: str, found: list[Host], done: int, total: int) -> RenderableType:
    """Closing report for a host sweep."""
    finished = done >= total
    if found:
        verdict = heading(f"{len(found)} HOST{'S' if len(found) != 1 else ''} UP")
    else:
        verdict = Text("NO HOSTS ANSWERED - nothing there, or ICMP is filtered", style="rs.muted")
    rows: list[tuple[str, RenderableType]] = [
        ("subnet", Text(subnet, style=f"bold {role('bright')}")),
        ("addresses pinged", Text(f"{done:,} of {total:,}", style="rs.value")),
        ("answered", Text(str(len(found)), style="rs.open")),
    ]
    pieces: list[RenderableType] = [Align.center(verdict), Rule(style="rs.rule"), kv_table(rows)]
    if found:
        pieces.extend([Rule(style="rs.rule"), Align.center(radar_scope(found, None, subnet=subnet)),
                       Rule(style="rs.rule"), hosts_table(found, limit=MAX_SWEEP)])
    return frame(Group(*pieces), "DISCOVERY COMPLETE" if finished else "DISCOVERY INTERRUPTED",
                 box_style=box.DOUBLE, padding=(1, 2))


def notice(console: Console, message: str, style: str = "rs.warn") -> None:
    """One-line aside, indented to line up with the panels."""
    console.print(Padding(Text(f"▸ {message}", style=style), (0, 0, 0, 2)))
