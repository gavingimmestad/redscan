"""Terminal output: tables, the progress line, ping replies and the audit.

Every style comes from the ``rs.*`` theme. Anything that came off the network
(banners, certificate names, PTR records) goes in as ``Text``, never as a plain
string, because Rich parses strings as markup.
"""

from __future__ import annotations

import sys
import time
from collections import Counter
from dataclasses import dataclass, field
from typing import Iterable

from rich.console import Console, ConsoleOptions, Group, RenderableType, RenderResult
from rich.progress import (
    BarColumn,
    MofNCompleteColumn,
    Progress,
    ProgressColumn,
    Task,
    TextColumn,
    TimeElapsedColumn,
)
from rich.segment import Segment
from rich.table import Table
from rich.text import Text

from .audit import SEVERITIES, Finding
from .audit import Rule as AuditRule
from .attack import TACTICS, TECHNIQUES, attack_path, worst
from .pci import REQUIREMENTS, SCOPE, VERSION as PCI_VERSION, Requirement
from .plan import (GRADE_STYLE, RISK_LEVELS, RISK_WEIGHT, by_problem, fix_plan,  # noqa: F401
                   plan_headline, risk_level, risk_score, shared_problems, tls_grades)
from .net import SERVICES, Host, PingStats, Pong, PortResult, Target, address_order, guess_os
from .theme import THEME

LIVE_ROWS = 10           # open ports or hosts shown above the progress line while it runs


def plural(count: int, word: str, many: str | None = None) -> str:
    return f"{count:,} {word if count == 1 else many or word + 's'}"


def ms(value: float | None) -> str:
    if value is None:
        return "-"
    return f"{value:.1f} ms" if value < 10 else f"{value:,.0f} ms"


class Listing(Table):
    """A table whose lines don't end in the spaces that pad each cell to its column.

    They were invisible in a terminal, but they came along when the output was copied,
    piped or diffed, and made a short line as wide as the longest.
    """

    def __rich_console__(self, console: Console, options: ConsoleOptions) -> RenderResult:
        for line in Segment.split_lines(super().__rich_console__(console, options)):
            while line and not line[-1].control and not line[-1].text.strip():
                line.pop()
            if line and not line[-1].control:
                last = line[-1]
                line[-1] = Segment(last.text.rstrip(), last.style)
            yield from line
            yield Segment.line()


def listing(*headers: str) -> Table:
    """A borderless table with a bold header row. Every list RedScan prints is one."""
    table = Listing(box=None, header_style="rs.head", pad_edge=False, show_edge=False)
    for header in headers:
        table.add_column(header, no_wrap=True)
    return table


def one_line(value: str | None, style: str = "") -> Text:
    """Remote text for a cell that may shrink: one line, cut short with an ellipsis."""
    return Text(value or "-", style=style, no_wrap=True, overflow="ellipsis")


def kv_table(rows: list[tuple[str, RenderableType]]) -> Table:
    """Label/value pairs, labels dimmed."""
    table = Listing.grid(padding=(0, 2))
    table.add_column(style="rs.muted", no_wrap=True)
    table.add_column()
    for label, value in rows:
        table.add_row(label, value)
    return table


class TimeLeft(ProgressColumn):
    """``about 4 min left``, for a scan long enough to wonder about."""

    max_refresh = 0.5

    def render(self, task: Task) -> Text:
        left = task.time_remaining
        if left is None or left < 5 or (task.elapsed or 0) < 3:  # too soon to say, or almost done
            return Text("")
        return Text(f"about {f'{left:.0f}s' if left < 90 else f'{left / 60:.0f} min'} left",
                    style="rs.muted")


def make_progress() -> Progress:
    """One line: what is happening, a bar, how far along, how long so far and still to go."""
    return Progress(
        TextColumn("{task.description}"),
        BarColumn(bar_width=28, style="rs.bar.back", complete_style="rs.bar.done",
                  finished_style="rs.bar.finished"),
        MofNCompleteColumn(),
        TimeElapsedColumn(),
        TimeLeft(),
    )


def target_line(target: Target) -> Text:
    """``1.2.3.4 (name), public address``: who is about to be scanned or pinged."""
    text = Text(target.label, style="rs.head")
    text.append(", private address" if target.is_private else ", public address",
                style="rs.muted")
    return text


# --- Ports --------------------------------------------------------------------

def port_label(result: PortResult) -> str:
    return f"{result.port}/{result.proto}"


def port_order(result: PortResult) -> tuple[bool, int]:
    """TCP first, then UDP, each lowest port first."""
    return result.proto != "tcp", result.port


def details(result: PortResult) -> str:
    """The most telling thing a port said: a web page's title, else its banner."""
    return (result.http or {}).get("title") or result.banner or ""


def port_table(results: Iterable[PortResult], show_banner: bool = True) -> Table:
    """Open ports, lowest first. VERSION and INFO only appear when there is something in them."""
    results = list(results)
    show_version = any(result.version for result in results)
    show_banner = show_banner and any(details(result) for result in results)
    table = listing("PORT", "STATE", "SERVICE", "LATENCY")
    table.columns[3].justify = "right"
    if show_version:
        table.add_column("VERSION", no_wrap=True, overflow="ellipsis", max_width=28)
    if show_banner:
        # Wrappable, so it is the column that gives way on a narrow terminal; each cell
        # still stays on one line and ends in an ellipsis.
        table.add_column("INFO", style="rs.muted", overflow="ellipsis")
    for result in sorted(results, key=port_order):
        row: list[RenderableType] = [port_label(result), Text(result.state, style="rs.open"),
                                     Text(result.service), ms(result.latency_ms)]
        # Text, not str, for anything the far end sent: "[/x]" in a banner used to end
        # the whole scan in a markup error.
        if show_version:
            row.append(Text(result.version or ""))
        if show_banner:
            row.append(Text(details(result), no_wrap=True, overflow="ellipsis"))
        table.add_row(*row)
    return table


@dataclass
class ScanView:
    """The running tally behind a scan's progress line."""

    target: Target
    total: int
    grab: bool = True
    started: float = field(default_factory=time.perf_counter)
    open_ports: list[PortResult] = field(default_factory=list)
    closed: int = 0
    filtered: int = 0
    done: int = 0
    finished_at: float | None = None
    udp: list[PortResult] = field(default_factory=list)     # every UDP probe, open or not
    ports: list[int] = field(default_factory=list)          # the TCP ports queued, for exports
    stopped: bool = False       # Ctrl+C came after the last port, before the inspection was done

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
        return (self.finished_at or time.perf_counter()) - self.started

    @property
    def complete(self) -> bool:
        return self.done >= self.total and not self.stopped

    @property
    def udp_open(self) -> list[PortResult]:
        return [result for result in self.udp if result.is_open]

    @property
    def silent(self) -> bool:
        """Nothing came back at all. A host that is up at least refuses its closed ports."""
        return self.filtered == self.done > 0 and not any(
            result.state in ("open", "closed") for result in self.udp)

    def render(self, progress: Progress, width: int = 80) -> RenderableType:
        """What has answered so far, with the progress line under it."""
        found = sorted(self.open_ports, key=lambda r: r.port)
        pieces: list[RenderableType] = []
        if found:
            pieces.append(port_table(found[:LIVE_ROWS], show_banner=self.grab and width > 90))
            if len(found) > LIVE_ROWS:
                pieces.append(Text(f"and {len(found) - LIVE_ROWS:,} more", style="rs.muted"))
        pieces.append(progress)
        return Group(*pieces)


def scan_tally(view: ScanView) -> Text:
    """``1,024 ports in 2.3s: 3 open, 1,021 closed, 0 filtered.``"""
    head = (f"{plural(view.total, 'port')} in {view.elapsed:,.2f}s" if view.complete
            else f"Stopped while inspecting {plural(len(view.open_ports), 'open port')} "
                 f"({view.elapsed:,.2f}s)" if view.stopped
            else f"Stopped after {view.done:,} of {plural(view.total, 'port')} "
                 f"({view.elapsed:,.2f}s)")
    return Text(f"{head}: {len(view.open_ports):,} open, {view.closed:,} closed, "
                f"{view.filtered:,} filtered.", style="rs.muted" if view.complete else "rs.warn")


def udp_tally(view: ScanView) -> Text:
    """``7 UDP services probed: 2 open, 1 closed, 4 silent (open|filtered).``"""
    states = Counter(result.state for result in view.udp)
    return Text(f"{plural(len(view.udp), 'UDP service')} probed: {states['open']} open, "
                f"{states['closed']} closed, {states['open|filtered']} silent (open|filtered).",
                style="rs.muted")


CUT_SHORT = "The scan was cut short, so this is only part of the picture."
SILENT = ("Nothing answered, not even to refuse: the host may be off, "
          "or a firewall drops everything.")


def scan_summary(target: Target, view: ScanView) -> RenderableType:
    """The scan report: who, what answered, and the tally."""
    pieces: list[RenderableType] = [Text.assemble("Scan report for ", target_line(target)),
                                    Text("")]
    if view.open_ports or view.udp_open:
        pieces += [port_table(view.open_ports + view.udp_open, show_banner=view.grab), Text("")]
    elif view.complete:
        pieces += [Text("No open ports.", style="rs.muted")]
        if view.silent:
            pieces.append(Text(SILENT, style="rs.warn"))
        pieces.append(Text(""))
    else:
        pieces += [Text("No open ports so far.", style="rs.warn"), Text("")]
    pieces.append(scan_tally(view))
    if view.udp:
        pieces.append(udp_tally(view))
    return Group(*pieces)


# --- Audit --------------------------------------------------------------------

def tls_table(results: list[PortResult], grades: dict[int, str] | None = None) -> Table:
    """What each TLS port negotiated and which certificate it presented, with its grade."""
    graded = grades is not None
    table = listing("PORT", *(["GRADE"] if graded else []), "PROTOCOL", "CIPHER", "CERTIFICATE",
                    "ISSUER", "EXPIRES", "TRUST")
    for column in table.columns[2 + graded:5 + graded]:   # these give way first when narrow
        column.no_wrap, column.overflow = False, "ellipsis"
    for result in sorted(results, key=lambda r: r.port):
        tls = result.tls
        protocol = Text(tls["version"] or "-")
        if tls["legacy"] and tls["legacy"] != tls["version"]:
            protocol.append(f", {tls['legacy']}", style="rs.sev.medium")
        days = tls["days_left"]
        expires = Text(tls["expires"] or "-")
        if days is not None:
            expires.append(" (expired)" if days < 0 else f" ({plural(days, 'day')})",
                           style="rs.bad" if days < 0 else "rs.muted")
        # Text, not str: certificate names are remote input, same as banners.
        grade = [Text(grades[result.port], style=GRADE_STYLE[grades[result.port]])] if graded else []
        table.add_row(port_label(result), *grade, protocol, one_line(tls["cipher"], "rs.muted"),
                      one_line(tls["subject"]), one_line(tls["issuer"], "rs.muted"),
                      expires,
                      Text("trusted", style="rs.good") if tls["trusted"]
                      else Text(tls["trust_error"] or "untrusted", style="rs.bad"))
    return table


def severity_label(severity: str) -> Text:
    return Text(severity.upper(), style=f"rs.sev.{severity}")


def ports_and_details(group: list[Finding]) -> tuple[list[str], list[str]]:
    """For one problem: the ports that have it, and what was seen, by port where it differs."""
    ports = [f"{finding.port}/{finding.proto}" for finding in group]
    if len({finding.detail for finding in group}) == 1:
        return ports, [group[0].detail]
    return ports, [f"{port}: {finding.detail}" for port, finding in zip(ports, group)]


def findings_table(findings: list[Finding]) -> Table:
    """One block per problem: where, what, why, the fix, and its ATT&CK and CWE ids."""
    table = Listing.grid(padding=(0, 2))
    table.add_column(no_wrap=True)
    table.add_column(no_wrap=True, justify="right")
    table.add_column()
    groups = by_problem(findings)
    for index, group in enumerate(groups):
        finding = group[0]
        ports, details = ports_and_details(group)
        refs = ", ".join(ref for ref in (finding.attack, finding.cwe) if ref)
        body = Text.assemble((finding.title, "rs.head"), (f"  {finding.id}", "rs.muted"),
                             *(f"\n{detail}" for detail in details),
                             ("\nFix: ", "rs.muted"), finding.fix)
        if refs:
            body.append(f"\n{refs}", style="rs.muted")
        if index < len(groups) - 1:
            body.append("\n")
        table.add_row(severity_label(finding.severity), "\n".join(ports), body)
    return table


def audit_headline(findings: list[Finding]) -> Text:
    """``Audit: 3 findings (1 high, 2 low), risk 22/100 (medium)``"""
    score = risk_score(findings)
    text = Text("Audit: ", style="rs.head")
    if findings:
        counts = Counter(finding.severity for finding in findings)
        text.append(plural(len(findings), "finding") + " (")
        for i, level in enumerate(level for level in reversed(SEVERITIES) if counts[level]):
            text.append(", " if i else "")
            text.append(f"{counts[level]} {level}", style=f"rs.sev.{level}")
        text.append(")")
    else:
        text.append("no findings")
    text.append(f", risk {score}/100 ({risk_level(score)})", style="rs.muted")
    return text


def run_summary(views: list[ScanView], findings: list[Finding] | None,
                elapsed: float | None = None) -> Text:
    """``Done: 3 hosts, 7 open ports, 5 findings (1 high, 4 low), in 12.4s.``

    ``findings`` None means no audit ran, which is not the same as nothing found.
    """
    text = Text("Done: ", style="rs.head")
    text.append(f"{plural(len(views), 'host')}, "
                f"{plural(sum(len(view.open_ports) for view in views), 'open port')}")
    if findings is not None:
        text.append(f", {plural(len(findings), 'finding')}")
    if findings:
        counts = Counter(finding.severity for finding in findings)
        text.append(" (")
        for i, level in enumerate(level for level in reversed(SEVERITIES) if counts[level]):
            text.append(", " if i else "")
            text.append(f"{counts[level]} {level}", style=f"rs.sev.{level}")
        text.append(")")
    if elapsed is not None:
        text.append(f", in {elapsed:,.1f}s")
    text.append(".")
    return text


NETWORK_ROWS = 10


def network_panel(hosts: list[tuple[ScanView, list[Finding]]]) -> RenderableType | None:
    """How a run over several hosts adds up: the worst hosts, then what they share."""
    ranked = sorted(((view, found) for view, found in hosts if view.complete),
                    key=lambda host: (-sum(RISK_WEIGHT[f.severity] for f in host[1]),
                                      address_order(host[0].target.ip)))
    if len(ranked) < 2:
        return None
    table = listing("HOST", "OPEN", "FINDINGS", "WORST", "RISK")
    table.columns[0].no_wrap = False        # a long name gives way before the numbers do
    for view, found in ranked[:NETWORK_ROWS]:
        score = risk_score(found)
        table.add_row(one_line(view.target.label), str(len(view.open_ports)), str(len(found)),
                      severity_label(worst(found)) if found else Text("-", style="rs.muted"),
                      f"{score}/100 ({risk_level(score)})")
    pieces: list[RenderableType] = [Text("Hosts, worst first", style="rs.head"), table]
    if len(ranked) > NETWORK_ROWS:
        pieces.append(Text(f"and {plural(len(ranked) - NETWORK_ROWS, 'more host')}, reported above",
                           style="rs.muted"))
    shared = shared_problems((view.target.ip, found) for view, found in ranked)
    if shared:
        head = Text("Shared problems: ", style="rs.head")
        head.append(f"{plural(len(shared), 'finding')} on two or more hosts, most risk first")
        table = listing("WORST", "HOSTS", "WHAT", "WHERE")
        table.columns[2].no_wrap = table.columns[3].no_wrap = False
        for problem in shared[:NETWORK_ROWS]:
            where = ", ".join(problem.hosts[:4])
            if len(problem.hosts) > 4:
                where += f" and {len(problem.hosts) - 4} more"
            table.add_row(severity_label(problem.worst.severity), str(len(problem.hosts)),
                          Text.assemble(problem.worst.title,
                                        (f"  {problem.worst.id}", "rs.muted")),
                          Text(where, style="rs.muted"))
        pieces += [Text(""), head, table]
        if len(shared) > NETWORK_ROWS:
            pieces.append(Text(f"and {len(shared) - NETWORK_ROWS} more, "
                               "in the HTML, JSON and Markdown reports", style="rs.muted"))
    return Group(*pieces)


def audit_panel(results: list[PortResult], findings: list[Finding],
                pci: list[tuple[Requirement, list[Finding]]] | None = None) -> RenderableType:
    """The audit: a headline, what TLS looked like, then every finding.

    ``pci`` is what ``pci_gaps`` found, or None when nobody asked for it.
    """
    pieces: list[RenderableType] = [audit_headline(findings)]
    with_tls = [result for result in results if result.tls]
    if with_tls:
        pieces += [Text(""), tls_table(with_tls, tls_grades(with_tls, findings))]
    if findings:
        pieces += [Text(""), findings_table(findings)]
    for panel in (attack_panel(findings), None if pci is None else pci_panel(pci),
                  fix_panel(findings)):
        if panel:
            pieces += [Text(""), panel]
    return Group(*pieces)


FIX_ROWS = 8


def fix_panel(findings: list[Finding]) -> RenderableType | None:
    """What to fix first: the fixes that take the most risk off, in order."""
    steps = [step for step in fix_plan(findings) if step.points]
    if len(steps) < 2:      # one fix is not a plan: the finding already says it
        return None
    score = risk_score(findings)
    head = Text("Fix first: ", style="rs.head")
    head.append(plan_headline(steps, score))
    table = listing("#", "PORT", "WHAT TO FIX", "CLEARS", "RISK AFTER")
    table.columns[2].no_wrap = False
    for n, step in enumerate(steps[:FIX_ROWS], start=1):
        worst_ = max(step.findings, key=lambda f: SEVERITIES.index(f.severity))
        clears = severity_label(worst_.severity)
        clears.append(" " + ", ".join(f.id for f in step.findings), style="rs.muted")
        what = worst_.title + (f" (+{len(step.findings) - 1})" if len(step.findings) > 1 else "")
        # The score stops at 100, so the first fixes on a bad host may not move it yet.
        after = f"{'still ' if step.risk_after == score else ''}{step.risk_after}/100"
        table.add_row(str(n), f"{step.port}/{step.proto}", what, clears, after)
    pieces: list[RenderableType] = [head, table]
    if len(steps) > FIX_ROWS:
        pieces.append(Text(f"and {plural(len(steps) - FIX_ROWS, 'more fix', 'more fixes')}, "
                           "in the HTML, JSON and Markdown reports", style="rs.muted"))
    return Group(*pieces)


def attack_panel(findings: list[Finding]) -> RenderableType | None:
    """The findings on the ATT&CK matrix: every tactic they open, in intrusion order."""
    path = attack_path(findings)
    if not path:
        return None
    head = Text("Attack path: ", style="rs.head")
    head.append(f"{len(path)} of {len(TACTICS)} ATT&CK tactics, ")
    head.append(" → ".join(tactic.lower() for tactic, _ in path), style="rs.muted")
    table = listing("TACTIC", "WORST", "TECHNIQUES")
    table.columns[2].no_wrap = False
    for tactic, found in path:
        counts = Counter(finding.attack for finding in found)
        how = ", ".join(f"{tid} {TECHNIQUES[tid][0]}" + (f" ×{n}" if n > 1 else "")
                        for tid, n in sorted(counts.items()))
        table.add_row(tactic, severity_label(worst(found)), Text(how, style="rs.muted"))
    return Group(head, table)


def pci_panel(gaps: list[tuple[Requirement, list[Finding]]]) -> RenderableType:
    """The PCI DSS requirements the findings bear on, in the standard's order."""
    head = Text(f"PCI DSS {PCI_VERSION}: ", style="rs.head")
    scope = Text(SCOPE, style="rs.muted")
    if not gaps:
        head.append("no finding here bears on a requirement")
        return Group(head, scope)
    head.append(f"findings bear on {plural(len(gaps), 'requirement')}")
    table = listing("REQ", "WHAT IT ASKS", "WORST", "FINDINGS")
    table.columns[1].no_wrap = table.columns[3].no_wrap = False
    for req, found in gaps:
        table.add_row(req.id, req.asks, severity_label(worst(found)),
                      Text(", ".join(sorted({finding.id for finding in found})), style="rs.muted"))
    return Group(head, table, scope)


def rules_panel(rules: Iterable[AuditRule], width: int = 120) -> RenderableType:
    """Every audit rule, one per line: its id, how it rates on a LAN and online.

    The ATT&CK and CWE ids only fit beside the titles on a wide terminal; on a narrow
    one they would squeeze each title into a column a word wide.
    """
    refs = width >= 110
    table = listing("RULE", "LAN", "INTERNET", "TITLE", *(["REFS"] if refs else []))
    table.columns[3].no_wrap = False
    for rule in rules:
        row = [Text(rule.id, style="rs.key"), Text(rule.lan, style=f"rs.sev.{rule.lan}"),
               Text(rule.wan, style=f"rs.sev.{rule.wan}"), rule.title]
        if refs:
            row.append(Text(" ".join(ref for ref in (rule.attack, rule.cwe) if ref) or "-",
                            style="rs.muted"))
        table.add_row(*row)
    return table


def explain_panel(rule: AuditRule) -> RenderableType:
    """Everything there is to say about one rule."""
    rows: list[tuple[str, RenderableType]] = [
        ("On a LAN", severity_label(rule.lan)), ("On the internet", severity_label(rule.wan)),
        ("Why", rule.why), ("Fix", rule.fix)]
    if rule.attack:
        name, tactics = TECHNIQUES[rule.attack]
        rows.append(("ATT&CK", f"{rule.attack} {name} ({', '.join(tactics).lower()})"))
    if rule.cwe:
        rows.append(("CWE", f"https://cwe.mitre.org/data/definitions/{rule.cwe[4:]}.html"))
    asks = [f"{req.id} {req.asks}" + (" (internet only)" if req.internet_only else "")
            for req in REQUIREMENTS if rule.id in req.rules]
    if asks:
        rows.append((f"PCI DSS {PCI_VERSION}", "\n".join(asks)))
    rows.append(("Accept it", f"--ignore {rule.id}"))
    return Group(Text.assemble((rule.title, "rs.head"), (f"  {rule.id}", "rs.muted")),
                 Text(""), kv_table([(label, Text(value) if isinstance(value, str) else value)
                                     for label, value in rows]))


def changes_panel(opened: list[PortResult], closed: list[int],
                  title: str = "Changes since the baseline") -> RenderableType:
    """What moved: ports that opened, and ports that shut."""
    head = Text(f"{title}: ", style="rs.head")
    if not opened and not closed:
        head.append("none")
        return head
    head.append(f"{len(opened):,} opened, {len(closed):,} closed")
    table = Table.grid(padding=(0, 2))
    for _ in range(4):
        table.add_column(no_wrap=True)
    for result in sorted(opened, key=lambda r: r.port):
        table.add_row(Text("+", style="rs.open"), f"{result.port}/tcp", Text(result.service),
                      Text("now open", style="rs.open"))
    for port in closed:
        table.add_row(Text("-", style="rs.bad"), f"{port}/tcp", SERVICES.get(port, "unknown"),
                      Text("closed or filtered", style="rs.muted"))
    return Group(head, table)


# --- Ping ---------------------------------------------------------------------

def ping_line(label: str, pong: Pong) -> Text:
    """One reply, the way ping itself prints it."""
    if pong.latency_ms is None:
        return Text(f"no reply from {label}: seq={pong.seq} ({pong.error or 'timed out'})",
                    style="rs.bad")
    text = Text(f"reply from {label}: seq={pong.seq} time={ms(pong.latency_ms)}")
    if pong.ttl:
        text.append(f" ttl={pong.ttl}", style="rs.muted")
    return text


# Which bit lights which dot in a braille cell, by [row][column] (Unicode's own order).
_BRAILLE = ((0x01, 0x08), (0x02, 0x10), (0x04, 0x20), (0x40, 0x80))


def latency_scope(history: list[Pong], width: int = 48, height: int = 4,
                  ceiling: float | None = None) -> Text:
    """Latency over time in braille, two replies per character, four levels per row.

    Consecutive replies are joined by a vertical stroke, so a spike reads as a
    spike. A lost reply puts a cross on the bottom row.
    """
    window = history[-width * 2:]
    if not window:
        return Text("no replies yet", style="rs.muted")
    width = (len(window) + 1) // 2
    levels = height * 4
    alive = [p.latency_ms for p in window if p.latency_ms is not None]
    top = ceiling or max(alive, default=0.0) * 1.25 or 1.0      # headroom over the peak
    cells = [[0] * width for _ in range(height)]
    lost = [False] * width
    previous: int | None = None
    for x, pong in enumerate(window):
        col, side = divmod(x, 2)
        if pong.latency_ms is None:
            lost[col], previous = True, None
            continue
        level = levels - 1 - round(min(pong.latency_ms / top, 1.0) * (levels - 1))
        low, high = sorted((level, level if previous is None else previous))
        for dot in range(low, high + 1):
            cells[dot // 4][col] |= _BRAILLE[dot % 4][side]
        previous = level
    text = Text(no_wrap=True)
    for row in range(height):
        for col in range(width):
            if row == height - 1 and lost[col]:
                text.append("×", style="rs.bad")
            else:
                text.append(chr(0x2800 + cells[row][col]))
        if row < height - 1:
            text.append("\n")
    return text


def ping_summary(target: Target, stats: PingStats, history: list[Pong]) -> RenderableType:
    """Closing statistics, under the same ``---`` rule ping uses."""
    last_ttl = next((p.ttl for p in reversed(history) if p.ttl), None)
    lines: list[RenderableType] = [
        Text(""),
        Text(f"--- {target.label} ping statistics ---", style="rs.head"),
        Text(f"{stats.sent} sent, {stats.received} received, {stats.loss_pct:.0f}% lost",
             style="rs.bad" if stats.lost else "rs.value"),
    ]
    if stats.samples:
        line = Text(f"min/avg/max {stats.best:.1f}/{stats.avg:.1f}/{stats.worst:.1f} ms")
        if stats.jitter is not None:
            line.append(f", jitter {stats.jitter:.1f} ms")
        lines.append(line)
    if last_ttl:
        lines.append(Text(f"ttl {last_ttl}: {guess_os(last_ttl)}", style="rs.muted"))
    if len(history) >= 10:
        peak = max(stats.samples, default=0.0)
        lines += [Text(""), latency_scope(history, width=60, height=4),
                  Text(f"last {plural(min(len(history), 120), 'reply', 'replies')}, "
                       f"peak {ms(peak)}", style="rs.muted")]
    return Group(*lines)


# --- Hosts --------------------------------------------------------------------

def hosts_table(hosts: list[Host]) -> Table:
    """Hosts that answered a sweep, in address order."""
    table = listing("ADDRESS", "NAME", "LATENCY", "OS GUESS")
    table.columns[1].no_wrap, table.columns[1].overflow = False, "ellipsis"
    table.columns[2].justify = "right"
    for host in sorted(hosts, key=lambda h: address_order(h.ip)):
        table.add_row(host.ip, one_line(host.name), ms(host.pong.latency_ms),
                      Text(guess_os(host.pong.ttl), style="rs.muted"))
    return table


def discovery_view(subnet: str, progress: Progress, found: list[Host]) -> RenderableType:
    """A running sweep: the hosts found so far, then the progress line."""
    pieces: list[RenderableType] = []
    if found:
        ordered = sorted(found, key=lambda h: address_order(h.ip))
        pieces.append(hosts_table(ordered[:LIVE_ROWS]))
        if len(found) > LIVE_ROWS:
            pieces.append(Text(f"and {len(found) - LIVE_ROWS:,} more", style="rs.muted"))
    pieces.append(progress)
    return Group(*pieces)


def discovery_summary(subnet: str, found: list[Host], done: int, total: int) -> RenderableType:
    """The sweep report."""
    pieces: list[RenderableType] = [Text(f"Hosts on {subnet}", style="rs.head"), Text("")]
    if found:
        pieces += [hosts_table(found), Text("")]
    tally = (f"{plural(total, 'address', 'addresses')} pinged" if done >= total
             else f"Stopped after {done:,} of {plural(total, 'address', 'addresses')}")
    if found:
        tally += f": {len(found):,} up."
    else:
        tally += ": none answered. Either nothing is there or ICMP is filtered."
    pieces.append(Text(tally, style="rs.muted" if done >= total else "rs.warn"))
    return Group(*pieces)


# --- Messages -----------------------------------------------------------------

def notice(console: Console, message: str, style: str = "rs.warn") -> None:
    """A one-line message. With output silenced (-q), problems still reach stderr."""
    if not console.quiet:
        console.print(Text(message, style=style))
    elif style in ("rs.bad", "rs.warn"):
        Console(stderr=True, theme=THEME, highlight=False).print(Text(message, style=style))


def say(line: str) -> None:
    """A line of -q output: plain text on stdout, flushed so a pipe gets it at once."""
    # Under a Live display on a terminal, sys.stdout is Rich's proxy into the console,
    # and a -q console is silent, so the line has to skip past the proxy.
    stream = getattr(sys.stdout, "rich_proxied_file", sys.stdout)
    print(line, file=stream, flush=True)
