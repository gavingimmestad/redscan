"""Command line and interactive front end for RedScan."""

from __future__ import annotations

import argparse
import csv
import io
import ipaddress
import json
import random
import socket
import sys
import time
import xml.etree.ElementTree as ET
from dataclasses import asdict
from datetime import datetime
from pathlib import Path

from rich import box
from rich.align import Align
from rich.console import Console, RenderableType
from rich.live import Live
from rich.rule import Rule
from rich.table import Table
from rich.terminal_theme import MONOKAI
from rich.text import Text

from . import __version__
from .audit import RULES, SEVERITIES, Finding, analyze
from .banner import hero, logo_text
from .net import (
    PORT_GROUPS,
    SWEEP_WORKERS,
    Host,
    OutageWatch,
    PingStats,
    Pong,
    PortResult,
    Target,
    clean,
    discover_hosts,
    icmp_ping,
    inspect_ports,
    local_ip,
    parse_ports,
    parse_subnet,
    resolve,
    scan_ports,
    tcp_ping,
)
from .nuke import can_play, detonate
from .theme import (
    DEFAULT_PALETTE,
    PALETTES,
    Palette,
    active_palette,
    build_theme,
    flowing_text,
    heat_stops,
    is_tripping,
    phase,
    ramp_color,
    role,
    set_palette,
)
from .ui import (
    ScanView,
    audit_panel,
    changes_panel,
    discovery_summary,
    discovery_view,
    findings_table,
    frame,
    heading,
    make_progress,
    needle_swing,
    notice,
    ping_panel,
    ping_summary,
    rules_panel,
    scan_summary,
    target_panel,
    threat_gauge,
    threat_level,
    threat_score,
)

PSYCHEDELIC = sorted(name for name, p in PALETTES.items() if p.psychedelic)

# What `--nuke` drops the warhead on when not given a target. A documentation
# address (RFC 5737), so a preview can never look like a statement about a real host.
DEMO_TARGET = "203.0.113.7"

MENU = [
    ("1", "Quick scan", "the 88 ports that matter, banners and a security audit"),
    ("2", "Custom port scan", "pick your own ports or ranges"),
    ("3", "Full sweep", "all 65,535 TCP ports - bring a coffee"),
    ("4", "Ping monitor", "live ICMP latency, loss and jitter"),
    ("5", "TCP ping", "latency to one port when ICMP is blocked"),
    ("6", "Recon combo", "ping, then scan the top ports in one pass"),
    ("7", "My network", "this machine's addresses"),
    ("8", "Repaint", "switch palette: " + ", ".join(sorted(PALETTES))),
    ("9", "Find hosts", "ping a whole subnet and list who answers"),
    ("q", "Quit", "close the console"),
]


# --- Numbers from the outside world -------------------------------------------

def _ranged(kind: type, low: float, high: float, what: str):
    """An argparse type for a number in a range, with an error a person can read.

    Without one, an impossible value got as far as the socket or the sleep before
    surfacing as a traceback, or was quietly accepted and did something nonsensical.
    """
    def parse(text: str):
        try:
            value = kind(text)
        except ValueError:
            raise argparse.ArgumentTypeError(f"expected {what}, got {text!r}") from None
        if not low <= value <= high:  # also catches nan, which fails every comparison
            raise argparse.ArgumentTypeError(f"expected {what}, got {text}")
        return value
    return parse


PORT_NUMBER = _ranged(int, 1, 65535, "a port from 1 to 65535")


def port_list(spec: str, exclude: str | None = None) -> list[int]:
    """The ports to scan: ``spec`` minus ``exclude``. Raises ValueError on a bad spec."""
    ports = parse_ports(spec)
    if exclude:
        skip = set(parse_ports(exclude))
        ports = [port for port in ports if port not in skip]
        if not ports:
            raise ValueError("--exclude leaves no ports to scan")
    return ports


def rule_ids(text: str) -> list[str]:
    """An argparse type for audit rules. A typo must not pass for an accepted risk."""
    ids = text.lower().replace(",", " ").split()
    unknown = [rule for rule in ids if rule not in RULES]
    if unknown or not ids:
        raise argparse.ArgumentTypeError(
            f"no such rule: {', '.join(unknown) or 'none given'} (see --list-rules)")
    return ids


# --- Palette plumbing ---------------------------------------------------------

_theme_depth = 0


def apply_palette(console: Console, name: str) -> Palette:
    """Switch palette and repaint the console's theme to match.

    Rich resolves a theme once per push, so switching means swapping the whole
    theme rather than mutating it. Any theme pushed earlier is popped first so
    the stack cannot grow every time somebody presses 8.
    """
    global _theme_depth
    palette = set_palette(name)
    while _theme_depth:
        console.pop_theme()
        _theme_depth -= 1
    console.push_theme(build_theme(palette))
    _theme_depth += 1
    return palette


def resolve_palette(args: argparse.Namespace) -> str:
    """Work out which palette the flags asked for.

    ``--palette`` wins outright. ``--trip`` with no palette picks a random
    psychedelic one, so consecutive runs do not look the same.
    """
    if args.palette:
        return args.palette
    if args.trip:
        return random.choice(PSYCHEDELIC)
    return DEFAULT_PALETTE


def swatch(palette: Palette, width: int = 22) -> Text:
    """A little gradient chip showing what a palette actually looks like."""
    stops = heat_stops(palette)
    text = Text()
    for i in range(width):
        text.append("█", style=ramp_color(i / max(width - 1, 1), stops))
    return text


def palette_gallery() -> RenderableType:
    """The `--list-palettes` output: every palette, drawn rather than described."""
    table = Table.grid(padding=(0, 2))
    table.add_column(style="rs.key", justify="right", no_wrap=True)
    table.add_column(no_wrap=True)
    table.add_column(style="rs.muted")
    for name in sorted(PALETTES):
        palette = PALETTES[name]
        label = f"{name}{' *' if palette.psychedelic else ''}"
        table.add_row(label, swatch(palette), palette.blurb)
    return frame(table, "PALETTES", padding=(1, 2))


def build_console(palette: str = DEFAULT_PALETTE) -> Console:
    """A console that knows how to render colour on every Windows terminal."""
    if sys.platform == "win32":  # make box drawing survive legacy code pages
        try:
            import ctypes

            kernel32 = ctypes.windll.kernel32
            kernel32.SetConsoleOutputCP(65001)
            kernel32.SetConsoleCP(65001)
            # Classic conhost starts with VT off, which drops Rich to 16 colours.
            handle = kernel32.GetStdHandle(-11)  # STD_OUTPUT_HANDLE
            mode = ctypes.c_uint32()
            if kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
                kernel32.SetConsoleMode(handle, mode.value | 0x0004)  # VT processing
        except Exception:  # pragma: no cover - cosmetic only
            pass
        for stream in (sys.stdout, sys.stderr):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception:  # pragma: no cover - cosmetic only
                pass
    console = Console(theme=build_theme(set_palette(palette)), highlight=False,
                      soft_wrap=False)
    return console


# --- Animated intro -----------------------------------------------------------

BOOT_STEPS = [
    "warming up the sockets",
    "loading 88 service fingerprints",
    "arming the thread pool",
    "calibrating the radar",
]

TRIP_BOOT_STEPS = [
    "dilating the sockets",
    "loading 88 service fingerprints",
    "arming the thread pool",
    "calibrating the kaleidoscope",
]


def boot(console: Console, animate: bool = True) -> None:
    """The gratuitous startup animation. Worth every millisecond."""
    console.print()
    if not animate:
        console.print(hero(console, phase=0, version=__version__))
        return

    tripping = is_tripping()
    lines = logo_text(console).plain.splitlines()
    with Live(console=console, refresh_per_second=30, transient=True) as live:
        for rows in range(1, len(lines) + 1):  # logo wipes in line by line
            live.update(Align.center(logo_text(console, rows=rows)))
            time.sleep(0.055)
        # The radar spins up. When tripping, run it longer and smoother so the
        # plasma field has time to visibly move across the art.
        steps = range(0, 60) if tripping else range(0, 26, 2)
        for step in steps:
            live.update(hero(console, phase=step, version=__version__))
            time.sleep(0.03 if tripping else 0.035)
    console.print(hero(console, phase=18, version=__version__))

    steps_text = TRIP_BOOT_STEPS if tripping else BOOT_STEPS
    with Live(console=console, refresh_per_second=24, transient=True) as live:
        for i, step in enumerate(steps_text, start=1):
            dots = Text("".join("·" for _ in range(i * 3)), style="rs.dim")
            label = (flowing_text(f"  {step} ", offset=phase(0.7)) if tripping
                     else Text(f"  {step} ", style=f"bold {role('bright')}"))
            live.update(Align.center(Text.assemble(
                label, dots, ("  ok", f"bold {role('hot')}"))))
            time.sleep(0.12)
    console.print()


# --- Actions ------------------------------------------------------------------

def do_scan(console: Console, target: Target, ports: list[int], workers: int,
            timeout: float, grab: bool, rate: float | None = None) -> ScanView:
    """Run a port scan behind the live dashboard."""
    view = ScanView(target=target, total=len(ports), grab=grab)
    progress = make_progress()
    task = progress.add_task("sweeping ports", total=len(ports))
    last_draw = 0.0
    # A moving palette has to be redrawn to move, so a quiet scan still needs
    # frames. A still one only redraws when something actually changed.
    idle_redraw = 0.05 if is_tripping() else 0.07

    results = scan_ports(target.ip, ports, workers=workers, timeout=timeout, grab=grab,
                         rate=rate)
    try:
        with Live(view.render(progress, console.width), console=console,
                  refresh_per_second=15, transient=True) as live:
            for result in results:
                view.record(result)
                progress.advance(task)
                now = time.perf_counter()
                # Redrawing on every one of 65k results would out-run the terminal.
                if result.is_open or now - last_draw > idle_redraw:
                    live.update(view.render(progress, console.width))
                    last_draw = now
            live.update(view.render(progress, console.width))
    except KeyboardInterrupt:
        notice(console, "interrupted", "rs.warn")
    finally:
        results.close()

    console.print(scan_summary(target, view))
    return view


def do_audit(console: Console, target: Target, view: ScanView,
             ignore: list[str] | tuple = (), animate: bool = False) -> list[Finding]:
    """Inspect whatever answered, then rule on it, leaving out the ``ignore`` rules."""
    if not view.open_ports or view.done < view.total:   # nothing found, or Ctrl+C
        return []
    with console.status(Text("auditing open ports: TLS, HTTP headers, exposure rules",
                             style="rs.hot"),
                        spinner="dots12", spinner_style="rs.spinner"):
        inspect_ports(target, view.open_ports)
    everything = analyze(target, view.open_ports)
    findings = [finding for finding in everything if finding.id not in ignore]
    if animate and console.is_terminal:
        swing_needle(console, threat_score(findings))
    console.print(audit_panel(view.open_ports, findings))
    count = len(everything) - len(findings)
    if count:        # silence here would read as a clean bill of health
        hidden = sorted({finding.id for finding in everything if finding.id in ignore})
        notice(console, f"{count} finding{'' if count == 1 else 's'} ignored: "
                        f"{', '.join(hidden)}", "rs.warn")
    return findings


def _remote(value: object, limit: int = 1000) -> str:
    """Text from an export file: whoever wrote the file could have put anything in it."""
    return clean(value, limit) if isinstance(value, str) else ""


def swing_needle(console: Console, score: int) -> None:
    """The threat needle swings up past the score and settles, before the verdict lands."""
    try:
        with Live(console=console, refresh_per_second=40, transient=True) as live:
            for needle in needle_swing(score):
                live.update(frame(Align.center(threat_gauge(score, needle)),
                                  "THREAT ASSESSMENT", padding=(1, 2)))
                time.sleep(0.025)
            time.sleep(0.25)
    except KeyboardInterrupt:       # skip the show, keep the verdict
        pass


def load_export(console: Console, path: str, what: str = "") -> dict | None:
    """An earlier ``--json`` export: its address, open ports and findings, checked.

    Returns None, having said why, when the file cannot be read or is not an export.
    Everything in it is treated as untrusted, the way a banner is.
    """
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        ports = {}
        for entry in data["open_ports"]:
            port = int(entry["port"])
            if not 1 <= port <= 65535:
                raise ValueError("a port is out of range")
            ports[port] = PortResult(port, "open", _remote(entry.get("service"), 40) or "unknown")
        findings = []
        for entry in data.get("findings") or []:
            if entry["severity"] not in SEVERITIES or not 1 <= int(entry["port"]) <= 65535:
                raise ValueError("not a finding")
            findings.append(Finding(_remote(entry["id"], 80), entry["severity"], int(entry["port"]),
                                    _remote(entry.get("title")), _remote(entry.get("detail")),
                                    _remote(entry.get("fix")), _remote(entry.get("attack"), 20)
                                    or None, _remote(entry.get("cwe"), 20) or None))
        ip = data.get("target", {}).get("ip")
        ip = str(ipaddress.ip_address(ip)) if isinstance(ip, str) else None
        scanned, queued = data.get("scanned"), data.get("queued")
    except OSError as exc:
        notice(console, f"could not read {what}{path}: {exc.strerror or exc}", "rs.bad")
        return None
    except (ValueError, KeyError, TypeError, AttributeError):
        notice(console, f"{path} is not a RedScan --json export", "rs.bad")
        return None
    return {"ip": ip, "ports": ports, "findings": findings,
            "complete": scanned == queued, "queued": queued}


def load_baseline(console: Console, path: str) -> tuple[str | None, set[int]] | None:
    """The address and open ports an earlier ``--json`` export recorded.

    Read before the scan, so a typo in the path costs a second, not a full sweep.
    Returns None, having said why, when the file is not a RedScan export.
    """
    export = load_export(console, path, "baseline ")
    return None if export is None else (export["ip"], set(export["ports"]))


def do_diff(console: Console, old_path: str, new_path: str) -> dict | None:
    """Compare two ``--json`` exports without touching the network.

    Returns the ports that opened and closed and the findings that appeared and went
    away, or None when either file is not an export (already reported).
    """
    old, new = load_export(console, old_path), load_export(console, new_path)
    if old is None or new is None:
        return None
    if old["ip"] != new["ip"]:
        notice(console, f"these are two different hosts: {old['ip']} and {new['ip']}", "rs.warn")
    if not (old["complete"] and new["complete"]):
        notice(console, "one of the scans was cut short, so a missing port may never have "
                        "been tried", "rs.warn")
    elif old["queued"] != new["queued"]:
        # shortcut: exports record how many ports were scanned, not which; compare
        # like with like until the export says which ports it covered.
        notice(console, f"the scans tried {old['queued']:,} and {new['queued']:,} ports, so a "
                        "port missing from one may not have been scanned", "rs.warn")
    opened = sorted(set(new["ports"]) - set(old["ports"]))
    closed = sorted(set(old["ports"]) - set(new["ports"]))
    console.print(changes_panel([new["ports"][port] for port in opened], closed))

    def key(finding: Finding) -> tuple[str, int]:
        return finding.id, finding.port

    before = {key(finding) for finding in old["findings"]}
    after = {key(finding) for finding in new["findings"]}
    appeared = [finding for finding in new["findings"] if key(finding) not in before]
    resolved = sorted(before - after, key=lambda pair: (pair[1], pair[0]))
    if appeared:
        console.print(frame(findings_table(appeared), "NEW FINDINGS", box_style=box.DOUBLE,
                            padding=(1, 2)))
    if resolved:
        notice(console, "no longer found: " + ", ".join(f"{rule} on {port}"
                                                       for rule, port in resolved), "rs.good")
    if not appeared and not resolved:
        notice(console, "the same findings as before", "rs.muted")
    return {"opened": opened, "closed": closed, "new_findings": appeared,
            "resolved_findings": resolved}


def do_compare(console: Console, target: Target, view: ScanView, ports: list[int],
               baseline: tuple[str | None, set[int]]) -> dict | None:
    """Show what changed since the baseline. Only ports scanned both times count."""
    if view.done < view.total:
        notice(console, "the scan was cut short, so there is nothing to compare", "rs.warn")
        return None
    ip, before = baseline
    if ip and ip != target.ip:
        notice(console, f"the baseline was recorded against {ip}, not {target.ip}", "rs.warn")
    now = {result.port: result for result in view.open_ports}
    changes = {"opened": sorted(set(now) - before),
               "closed": sorted((before & set(ports)) - set(now))}
    console.print(changes_panel([now[port] for port in changes["opened"]], changes["closed"]))
    return changes


def do_ping(console: Console, target: Target, count: int, interval: float,
            timeout_ms: int, port: int | None = None,
            animate: bool = True) -> tuple[PingStats, list[Pong]]:
    """Ping in a loop behind the live monitor. ``count <= 0`` runs forever."""
    stats = PingStats()
    history: list[Pong] = []
    watch = OutageWatch()
    label = f"{target.ip}:{port}" if port else target.ip
    endless = count <= 0
    if endless:
        notice(console, "continuous mode - press Ctrl+C to stop", "rs.warn")

    try:
        with Live(ping_panel(target, stats, history, console.width), console=console,
                  refresh_per_second=12, transient=True) as live:
            seq = 0
            while endless or seq < count:
                seq += 1
                pong = (tcp_ping(target.ip, port, seq, timeout_ms / 1000)
                        if port else icmp_ping(target.ip, seq, timeout_ms))
                stats.add(pong)
                history.append(pong)
                live.update(ping_panel(target, stats, history, console.width))
                event = watch.observe(pong)
                if event == "offline":
                    notice(console, f"{label} went offline: "
                                    f"{watch.misses} pings in a row unanswered", "rs.bad")
                    if animate and can_play(console):
                        _detonate_behind(live, console, label)
                        live.update(ping_panel(target, stats, history, console.width))
                elif event == "online":
                    notice(console, f"{label} is back after {watch.downtime:.0f}s", "rs.good")
                if endless or seq < count:
                    _wait(live, target, stats, history, console, interval)
    except KeyboardInterrupt:
        notice(console, "interrupted", "rs.warn")

    console.print(ping_summary(target, stats, history))
    return stats, history


def _detonate_behind(live: Live, console: Console, label: str) -> None:
    """Hand the terminal to the detonation, then put the dashboard back.

    Rich only allows one display at a time, so the dashboard has to stop first.
    ``stop()`` redraws once more and remembers how tall that was, and ``start()``
    then erases that many lines, so the display is blanked beforehand or the
    panels above it would be eaten on the way back.
    """
    live.update(Text(""))
    live.stop()
    try:
        detonate(console, label)
    finally:
        live.vertical_overflow = "ellipsis"  # stop() leaves it on "visible"
        live.start()


def _wait(live: Live, target: Target, stats: PingStats, history: list[Pong],
          console: Console, interval: float) -> None:
    """Sleep between pings, animating through the gap when the palette moves.

    A one-second interval used to mean one second of a frozen dashboard; a
    psychedelic palette needs frames to be psychedelic.
    """
    if not is_tripping():
        time.sleep(interval)
        return
    deadline = time.perf_counter() + interval
    while True:
        remaining = deadline - time.perf_counter()
        if remaining <= 0:
            return
        time.sleep(min(remaining, 1 / 12))
        live.update(ping_panel(target, stats, history, console.width))


def do_discover(console: Console, spec: str, timeout_ms: int,
                workers: int = SWEEP_WORKERS) -> tuple[str, list[Host], bool] | None:
    """Ping every address in a subnet behind a live view.

    Returns the subnet as swept, the hosts that answered and whether the sweep
    finished, or None when ``spec`` is not a subnet worth sweeping (already reported).
    """
    try:
        network = parse_subnet(spec)
    except ValueError as exc:
        notice(console, str(exc), "rs.bad")
        return None
    label = str(network)
    ips = [str(ip) for ip in network.hosts()]
    found: list[Host] = []
    done = 0
    progress = make_progress()
    task = progress.add_task("pinging", total=len(ips))
    results = discover_hosts(ips, timeout_ms, workers)
    try:
        # A callable, not a renderable, so the radar beam keeps turning between replies.
        with Live(console=console, refresh_per_second=15, transient=True,
                  get_renderable=lambda: discovery_view(label, progress, found)):
            for host in results:
                done += 1
                progress.advance(task)
                if host.pong.alive:
                    found.append(host)
    except KeyboardInterrupt:
        notice(console, "interrupted", "rs.warn")
    finally:
        results.close()
    console.print(discovery_summary(label, found, done, len(ips)))
    return label, found, done == len(ips)


def do_network_info(console: Console) -> None:
    """Show what this machine looks like from the inside."""
    rows = [
        ("hostname", socket.gethostname()),
        ("lan address", local_ip()),
        ("loopback", "127.0.0.1"),
    ]
    try:
        _, _, addresses = socket.gethostbyname_ex(socket.gethostname())
        if addresses:
            rows.append(("all addresses", ", ".join(addresses)))
    except OSError:
        pass

    table = Table.grid(padding=(0, 2))
    table.add_column(justify="right", style="rs.label")
    table.add_column(style="rs.value")
    for label, value in rows:
        table.add_row(label, Text(str(value), style=f"bold {role('glow')}"))
    console.print(frame(table, "THIS MACHINE", padding=(1, 2)))


# --- Export -------------------------------------------------------------------

def _spreadsheet_safe(cell: str) -> str:
    """Stop a banner from being a formula when the CSV lands in a spreadsheet.

    Banners come off the network, so a service could otherwise put =cmd(...) into a
    file the person who scanned it is about to open. A leading quote is the usual fix.
    """
    return f"'{cell}" if cell[:1] in ("=", "+", "-", "@", "\t", "\r") else cell


SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning",
               "low": "note", "info": "note"}
# GitHub code scanning buckets alerts by this 0-10 score.
SARIF_SCORE = {"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "3.0", "info": "0.0"}


def sarif_log(target: Target, findings: list[Finding]) -> dict:
    """Findings as a SARIF 2.1.0 log, the format code-scanning dashboards ingest."""
    rules = {finding.id: finding for finding in findings}   # one severity per rule per target
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "RedScan",
                "version": __version__,
                "informationUri": "https://github.com/gavingimmestad/redscan",
                "rules": [{
                    "id": rule.id,
                    "shortDescription": {"text": rule.title},
                    "help": {"text": rule.fix},
                    "properties": {
                        "security-severity": SARIF_SCORE[rule.severity],
                        "tags": ["security"]
                                + ([f"external/cwe/{rule.cwe.lower()}"] if rule.cwe else [])
                                + ([f"attack.{rule.attack.lower()}"] if rule.attack else []),
                    },
                } for rule in rules.values()],
            }},
            "results": [{
                "ruleId": finding.id,
                "level": SARIF_LEVEL[finding.severity],
                "message": {"text": f"{finding.title} on {target.ip}:{finding.port}. "
                                    f"{finding.detail}"},
                # A network endpoint is not a file, but code scanning wants a
                # physical location, so the endpoint doubles as the path.
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": {"uri": f"{target.ip}/tcp/{finding.port}"},
                        "region": {"startLine": 1},
                    },
                    "logicalLocations": [{
                        "fullyQualifiedName": f"{target.ip}:{finding.port}/tcp",
                        "kind": "resource",
                    }],
                }],
                "partialFingerprints": {
                    "redscan/v1": f"{finding.id}/{target.ip}/{finding.port}"},
            } for finding in findings],
        }],
    }


def junit_report(target: Target, view: ScanView, findings: list[Finding],
                 fail_on: str | None = None) -> str:
    """The audit as JUnit XML, the format CI servers show as a test report.

    Each open port is a test case, so a clean port shows up as a pass, and each finding
    is a case of its own: a failure when it is at ``fail_on`` or worse (every finding
    when no threshold is set), otherwise a pass with the finding in its output.
    """
    threshold = SEVERITIES.index(fail_on or "info")
    flagged = {finding.port for finding in findings}
    suite = ET.Element("testsuite", name=f"RedScan {target.ip}")
    cases = 0
    for result in sorted(view.open_ports, key=lambda r: r.port):
        if result.port not in flagged:
            ET.SubElement(suite, "testcase", classname=f"redscan.{target.ip}",
                          name=f"{result.port}/tcp {clean(result.service)}")
            cases += 1
    failures = 0
    for finding in findings:
        case = ET.SubElement(suite, "testcase", classname=f"redscan.{target.ip}",
                             name=f"{finding.id} on {finding.port}/tcp")
        body = f"{finding.detail}\nFix: {finding.fix}"
        if SEVERITIES.index(finding.severity) >= threshold:
            failure = ET.SubElement(case, "failure", type=finding.severity,
                                    message=f"{finding.severity.upper()}: {finding.title}")
            failure.text = body
            failures += 1
        else:
            ET.SubElement(case, "system-out").text = f"{finding.severity.upper()}: {body}"
        cases += 1
    errors = int(view.done < view.total)
    if errors:      # no findings from a scan cut short must not read as a green build
        case = ET.SubElement(suite, "testcase", classname=f"redscan.{target.ip}", name="scan")
        ET.SubElement(case, "error", type="interrupted",
                      message=f"the scan stopped after {view.done:,} of {view.total:,} ports")
        cases += 1
    suite.set("tests", str(cases))
    suite.set("failures", str(failures))
    suite.set("errors", str(errors))
    suite.set("time", f"{view.elapsed:.3f}")
    ET.indent(suite)
    return '<?xml version="1.0" encoding="UTF-8"?>\n' + ET.tostring(suite, encoding="unicode") + "\n"


def export_results(console: Console, target: Target, view: ScanView,
                   json_path: str | None, csv_path: str | None,
                   sarif_path: str | None = None,
                   findings: list[Finding] | tuple = (),
                   changes: dict | None = None, html_path: str | None = None,
                   audited: bool = False, markdown_path: str | None = None,
                   junit_path: str | None = None, fail_on: str | None = None) -> bool:
    """Write results in the requested formats. Returns False if any write failed.

    A bad path is reported rather than raised: the scan is already done, and however
    long it took, a typo in a filename should not end on a traceback.
    """
    ok = True
    if json_path:
        payload = {
            "target": asdict(target),
            "scanned": view.done,
            "queued": view.total,
            "elapsed_seconds": round(view.elapsed, 3),
            "counts": {
                "open": len(view.open_ports),
                "closed": view.closed,
                "filtered": view.filtered,
            },
            "open_ports": [asdict(p) for p in sorted(view.open_ports,
                                                     key=lambda r: r.port)],
            "findings": [asdict(f) for f in findings],
        }
        if audited and view.done >= view.total:
            payload["threat"] = {"score": threat_score(findings),
                                 "level": threat_level(threat_score(findings))[0]}
        if changes is not None:
            payload["changes_since_baseline"] = changes
        ok &= _save(console, "json", json_path, _text(json.dumps(payload, indent=2)))
    if csv_path:
        ok &= _save(console, "csv", csv_path, _csv(
            ["port", "state", "service", "latency_ms", "banner"],
            [[result.port, result.state, result.service, result.latency_ms,
              _spreadsheet_safe(result.banner or "")]
             for result in sorted(view.open_ports, key=lambda r: r.port)]))
    if sarif_path:
        ok &= _save(console, "sarif", sarif_path,
                    _text(json.dumps(sarif_log(target, list(findings)), indent=2)))
    if html_path:
        ok &= _save(console, "html", html_path,
                    _text(html_report(target, view, list(findings), changes, audited)))
    if markdown_path:
        ok &= _save(console, "markdown", markdown_path,
                    _text(markdown_report(target, view, list(findings), changes, audited)))
    if junit_path:
        ok &= _save(console, "junit", junit_path,
                    _text(junit_report(target, view, list(findings), fail_on)))
    return ok


def export_hosts(console: Console, subnet: str, found: list[Host], finished: bool,
                 json_path: str | None, csv_path: str | None) -> bool:
    """Write a sweep's live hosts. Returns False if any write failed."""
    hosts = sorted(found, key=lambda host: ipaddress.ip_address(host.ip))
    ok = True
    if json_path:
        payload = {"subnet": subnet, "complete": finished, "hosts": [
            {"ip": host.ip, "name": host.name, "latency_ms": host.pong.latency_ms,
             "ttl": host.pong.ttl} for host in hosts]}
        ok &= _save(console, "json", json_path, _text(json.dumps(payload, indent=2)))
    if csv_path:
        # A PTR name is remote text, as able to be a formula as any banner.
        ok &= _save(console, "csv", csv_path, _csv(
            ["ip", "name", "latency_ms", "ttl"],
            [[host.ip, _spreadsheet_safe(host.name or ""), host.pong.latency_ms, host.pong.ttl]
             for host in hosts]))
    return ok


def export_pings(console: Console, target: Target, stats: PingStats, history: list[Pong],
                 json_path: str | None, csv_path: str | None,
                 port: int | None = None) -> bool:
    """Write a ping run, reply by reply. Returns False if any write failed."""
    ok = True
    if json_path:
        payload = {
            "target": asdict(target),
            "port": port,       # None for ICMP
            "sent": stats.sent,
            "received": stats.received,
            "loss_pct": round(stats.loss_pct, 2),
            "best_ms": stats.best,
            "avg_ms": None if stats.avg is None else round(stats.avg, 2),
            "worst_ms": stats.worst,
            "jitter_ms": None if stats.jitter is None else round(stats.jitter, 2),
            "replies": [asdict(pong) for pong in history],
        }
        ok &= _save(console, "json", json_path, _text(json.dumps(payload, indent=2)))
    if csv_path:
        ok &= _save(console, "csv", csv_path, _csv(
            ["seq", "latency_ms", "ttl", "error"],
            [[pong.seq, pong.latency_ms, pong.ttl, pong.error] for pong in history]))
    return ok


def _save(console: Console, kind: str, where: str, write) -> bool:
    """Run one export's ``write(path)``, reporting rather than raising on a bad path."""
    path = Path(where)
    try:
        write(path)
    except OSError as exc:
        notice(console, f"could not write {path}: {exc.strerror or exc}", "rs.bad")
        return False
    notice(console, f"{kind} written to {path.resolve()}", "rs.good")
    return True


def _text(content: str):
    return lambda path: path.write_text(content, encoding="utf-8")


def _csv(header: list[str], rows: list[list]):
    def write(path: Path) -> None:
        with path.open("w", newline="", encoding="utf-8") as handle:
            writer = csv.writer(handle)
            writer.writerow(header)
            writer.writerows(rows)
    return write


HTML_PAGE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>RedScan report: {title}</title>
<style>
{{stylesheet}}
body {{{{ color: {{foreground}}; background-color: {{background}}; margin: 0; padding: 16px; }}}}
pre {{{{ margin: 0 auto; width: max-content; max-width: 100%; overflow-x: auto; }}}}
</style>
</head>
<body>
<pre style="font-family:'Cascadia Mono',Consolas,Menlo,'DejaVu Sans Mono',monospace"><code style="font-family:inherit">{{code}}</code></pre>
</body>
</html>
"""


def html_report(target: Target, view: ScanView, findings: list[Finding],
                changes: dict | None = None, audited: bool = False) -> str:
    """The after-action panels as one self-contained page, in the current palette."""
    report = Console(record=True, file=io.StringIO(), width=110, force_terminal=True,
                     color_system="truecolor", theme=build_theme(active_palette()),
                     highlight=False)
    # Not %Z: on Windows that is a long, localised zone name rather than an offset.
    stamp = datetime.now().astimezone().isoformat(" ", "minutes")
    report.print(Align.center(Text(f"RedScan {__version__}  ·  {stamp}", style="rs.muted")))
    report.print(target_panel(target))
    report.print(scan_summary(target, view))
    if audited and view.open_ports and view.done >= view.total:   # what do_audit printed
        report.print(audit_panel(view.open_ports, findings))
    if changes is not None:
        now = {result.port: result for result in view.open_ports}
        report.print(changes_panel([now[port] for port in changes["opened"]],
                                   changes["closed"]))
    # target.ip came out of the resolver, so it is a bare address: nothing to escape.
    return report.export_html(theme=MONOKAI, code_format=HTML_PAGE.format(title=target.ip))


def _code(text: object) -> str:
    """Remote text as a Markdown code span, where it can be nothing but text.

    No images or links to load, no HTML, and no @mention to go off when the report is
    pasted into an issue. A backtick would end the span and a pipe the table cell.
    """
    safe = clean(str(text), 1000).replace("`", "'").replace("|", "¦")
    return f"`{safe}`" if safe else "—"


def _rows(header: list[str], rows: list[list]) -> list[str]:
    return ["| " + " | ".join(map(str, row)) + " |"
            for row in (header, ["---"] * len(header), *rows)] + [""]


def markdown_report(target: Target, view: ScanView, findings: list[Finding],
                    changes: dict | None = None, audited: bool = False) -> str:
    """The scan as Markdown, for pasting into a ticket or a wiki."""
    ports = sorted(view.open_ports, key=lambda result: result.port)
    stamp = datetime.now().astimezone().isoformat(" ", "minutes")
    lines = [f"# RedScan report: {_code(target.label)}", "",
             f"RedScan {__version__}, {stamp}. {view.done:,} of {view.total:,} ports scanned: "
             f"{len(ports):,} open, {view.closed:,} closed, {view.filtered:,} filtered.", ""]
    if view.done < view.total:
        lines += ["**The scan was cut short, so this is only part of the picture.**", ""]
    if ports:
        lines += ["## Open ports", "", *_rows(
            ["Port", "Service", "Latency", "Banner"],
            [[r.port, _code(r.service), "—" if r.latency_ms is None else f"{r.latency_ms:.1f} ms",
              _code(r.banner or "")] for r in ports])]
    if changes is not None:
        lines += ["## Changes since the baseline", ""]
        lines += [f"- **{what}:** {', '.join(map(str, changes[key])) or 'none'}"
                  for what, key in (("Newly open", "opened"), ("No longer open", "closed"))]
        lines.append("")
    if audited and ports and view.done >= view.total:     # what do_audit printed
        with_tls = [(r.port, r.tls) for r in ports if r.tls]
        if with_tls:
            lines += ["## TLS", "", *_rows(
                ["Port", "Protocol", "Cipher", "Certificate", "Issuer", "Expires", "Trust"],
                [[port, _code(tls["version"]), _code(tls["cipher"]), _code(tls["subject"] or ""),
                  _code(tls["issuer"] or ""), tls["expires"] or "—",
                  "trusted" if tls["trusted"] else _code(tls["trust_error"])]
                 for port, tls in with_tls])]
        label, _ = threat_level(threat_score(findings))
        lines += ["## Findings", "", f"**Threat score: {threat_score(findings)}/100, {label}.**", ""]
        for finding in findings:
            refs = [f"`{finding.id}`", *filter(None, (finding.attack, finding.cwe))]
            lines += [f"### {finding.severity.upper()}: {finding.title} (port {finding.port})", "",
                      _code(finding.detail), "", f"- **Fix:** {finding.fix}",
                      f"- **Rule:** {', '.join(refs)}", ""]
        if not findings:
            lines += ["Nothing here trips a rule.", ""]
    return "\n".join(lines)


# --- Interactive menu ---------------------------------------------------------

def show_menu(console: Console) -> None:
    table = Table.grid(padding=(0, 2))
    table.add_column(justify="right", style="rs.key", width=3)
    table.add_column(style=f"bold {role('glow')}", width=18)
    table.add_column(style="rs.muted")
    for key, label, blurb in MENU:
        table.add_row(f"[{key}]", label, blurb)
    console.print(frame(table, "CHOOSE YOUR WEAPON", padding=(1, 2)))


def ask(console: Console, prompt: str, default: str = "") -> str:
    """Prompt with the active theme; empty input falls back to ``default``."""
    suffix = f" [rs.muted]({default})[/]" if default else ""
    try:
        answer = console.input(f"[rs.key]▸[/] [rs.label]{prompt}[/]{suffix} [rs.hot]»[/] ")
    except (EOFError, KeyboardInterrupt):
        return ""
    return answer.strip() or default


def choose_palette(console: Console) -> None:
    """Menu action 8: show the gallery and repaint to whatever is picked."""
    console.print(palette_gallery())
    name = ask(console, "palette", "kaleido").lower()
    if not name:
        return
    if name == "random":
        name = random.choice(PSYCHEDELIC)
    if name not in PALETTES:
        notice(console, f"unknown palette {name!r}", "rs.bad")
        return
    palette = apply_palette(console, name)
    notice(console, f"repainted: {palette.name} - {palette.blurb}", "rs.good")
    console.print(hero(console, phase=18, version=__version__))


def resolve_or_report(console: Console, host: str) -> Target | None:
    try:
        with console.status(Text(f"resolving {host}", style="rs.hot"),
                            spinner="dots12", spinner_style="rs.spinner"):
            return resolve(host)
    except ValueError as exc:
        notice(console, str(exc), "rs.bad")
        return None


def interactive(console: Console, args: argparse.Namespace) -> int:
    """Menu loop for when RedScan is launched without arguments."""
    while True:
        show_menu(console)
        choice = ask(console, "selection", "1").lower()
        console.print()

        # Enter picks the default, so nothing back means Ctrl+C or the end of input.
        # Treating that as a bad selection re-asked forever, flat out, on a closed stdin.
        if not choice or choice in {"q", "quit", "exit"}:
            console.print(Align.center(heading("stay curious. stay authorised.")))
            console.print()
            return 0

        if choice == "7":
            do_network_info(console)
            console.print(Rule(style="rs.rule"))
            continue

        if choice == "8":
            choose_palette(console)
            console.print(Rule(style="rs.rule"))
            continue

        if choice == "9":
            subnet = ask(console, "subnet", f"{local_ip()}/24")
            swept = do_discover(console, subnet, args.timeout_ms,
                                min(args.workers, SWEEP_WORKERS)) if subnet else None
            if swept:
                export_hosts(console, *swept, args.json, args.csv)
            console.print(Rule(style="rs.rule"))
            continue

        if choice not in {"1", "2", "3", "4", "5", "6"}:
            notice(console, f"unknown selection {choice!r}", "rs.bad")
            continue

        host = ask(console, "target host or ip", "127.0.0.1")
        if not host:
            continue
        target = resolve_or_report(console, host)
        if target is None:
            continue
        console.print(target_panel(target))

        spec = {"1": "top", "6": "top", "3": "full"}.get(choice, "")
        if choice == "2":
            spec = ask(console, "ports (e.g. 22,80,443, 1-1024 or web)", "1-1024")
            if not spec:
                continue
        elif choice == "3":
            notice(console, "full sweep: 65,535 ports - this takes a while", "rs.warn")
        try:
            ports = port_list(spec, args.exclude) if spec else []
        except ValueError as exc:
            notice(console, str(exc), "rs.bad")
            continue

        if choice in {"4", "6"}:
            count = 0 if choice == "4" else 4
            pings = do_ping(console, target, count, args.interval, args.timeout_ms,
                            animate=not args.no_anim)
            if choice == "4":   # the recon combo exports its scan instead
                export_pings(console, target, *pings, args.json, args.csv)
        if choice == "5":
            port_text = ask(console, "tcp port to ping", "443")
            if not port_text:
                continue
            try:
                tcp_port = PORT_NUMBER(port_text)
            except argparse.ArgumentTypeError:
                notice(console, f"not a port: {port_text!r}", "rs.bad")
                continue
            pings = do_ping(console, target, args.count or 4, args.interval,
                            args.timeout_ms, port=tcp_port, animate=not args.no_anim)
            export_pings(console, target, *pings, args.json, args.csv, tcp_port)

        if ports:
            view = do_scan(console, target, ports, args.workers,
                           args.timeout, not args.no_banner, args.rate)
            findings = [] if args.no_audit else do_audit(
                console, target, view, args.ignore, animate=not args.no_anim)
            export_results(console, target, view, args.json, args.csv,
                           args.sarif, findings, html_path=args.html,
                           audited=not args.no_audit, markdown_path=args.markdown,
                           junit_path=args.junit, fail_on=args.fail_on)

        console.print(Rule(style="rs.rule"))


# --- Argument parsing ---------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="redscan",
        description="RedScan - an unreasonably good looking port scanner and IP pinger.",
        epilog="Run with no arguments for the interactive menu.",
    )
    parser.add_argument("target", nargs="?",
                        help="hostname or IP address, or a subnet such as 192.168.1.0/24 "
                             "to find the hosts on it")
    parser.add_argument("-p", "--ports", default="top",
                        help="ports: '22,80,443', '1-1024', or a group: top, full, "
                             + ", ".join(PORT_GROUPS))
    parser.add_argument("-x", "--exclude", metavar="PORTS",
                        help="ports to leave out, same syntax as --ports")
    parser.add_argument("-P", "--ping", action="store_true",
                        help="ping the target before scanning")
    parser.add_argument("--ping-only", action="store_true",
                        help="ping and skip the port scan")
    parser.add_argument("-c", "--count", type=int, default=4,
                        help="ping count, 0 for continuous (default: 4)")
    parser.add_argument("-i", "--interval", default=1.0,
                        type=_ranged(float, 0.0, 86400.0, "seconds, from 0 up to a day"),
                        help="seconds between pings (default: 1.0)")
    parser.add_argument("--tcp-ping", type=PORT_NUMBER, metavar="PORT",
                        help="measure latency to a TCP port instead of ICMP")
    parser.add_argument("-w", "--workers", default=400,
                        type=_ranged(int, 1, 65535, "a worker count from 1 to 65535"),
                        help="concurrent socket workers (default: 400)")
    parser.add_argument("-t", "--timeout", default=0.6,
                        type=_ranged(float, 0.001, 3600.0, "seconds, from 0.001 up to an hour"),
                        help="per-port connect timeout in seconds (default: 0.6)")
    parser.add_argument("--rate", metavar="N",
                        type=_ranged(float, 0.01, 1e6, "ports per second, from 0.01 up"),
                        help="at most N new connections per second (default: no limit)")
    parser.add_argument("--timeout-ms", default=1200,
                        type=_ranged(int, 1, 3600000, "milliseconds, from 1 up to an hour"),
                        help="ping timeout in milliseconds (default: 1200)")
    parser.add_argument("--no-banner", action="store_true",
                        help="skip service banner grabbing")
    parser.add_argument("--no-anim", action="store_true",
                        help="skip the startup and detonation animations")
    parser.add_argument("--nuke", action="store_true",
                        help="preview what happens when a target goes offline, then exit")

    colour = parser.add_argument_group("colour")
    colour.add_argument("--palette", choices=sorted(PALETTES), metavar="NAME",
                        help="colour palette: " + ", ".join(sorted(PALETTES)))
    colour.add_argument("--trip", action="store_true",
                        help="pick a random psychedelic palette")
    colour.add_argument("--list-palettes", action="store_true",
                        help="show every palette and exit")

    parser.add_argument("--no-audit", action="store_true",
                        help="skip the security audit of open ports")
    parser.add_argument("--ignore", metavar="RULES", type=rule_ids, default=[], action="extend",
                        help="audit rules to leave out, by id, such as exposed-ssh,tls-self-signed")
    parser.add_argument("--list-rules", action="store_true",
                        help="show every audit rule and exit")
    parser.add_argument("--fail-on", metavar="SEVERITY", choices=SEVERITIES[::-1],
                        help="exit 1 when a finding is this severe or worse: "
                             + ", ".join(SEVERITIES[::-1]))
    parser.add_argument("--json", metavar="FILE", help="write results to JSON")
    parser.add_argument("--csv", metavar="FILE", help="write open ports, live hosts or pings to CSV")
    parser.add_argument("--sarif", metavar="FILE",
                        help="write findings as SARIF 2.1.0 for code scanning")
    parser.add_argument("--html", metavar="FILE",
                        help="write the scan, audit and changes as a self-contained web page")
    parser.add_argument("--markdown", metavar="FILE",
                        help="write the scan, audit and changes as Markdown for a ticket or wiki")
    parser.add_argument("--junit", metavar="FILE",
                        help="write the audit as JUnit XML, failing findings at --fail-on or worse")
    parser.add_argument("--baseline", metavar="FILE",
                        help="compare with an earlier --json export: what opened, what closed")
    parser.add_argument("--fail-on-change", action="store_true",
                        help="exit 1 when any port opened or closed since the baseline, "
                             "or between the --diff files")
    parser.add_argument("--diff", nargs=2, metavar=("OLD", "NEW"),
                        help="compare two --json exports without scanning: ports and findings")
    parser.add_argument("--net-info", action="store_true",
                        help="show this machine's addresses and exit")
    parser.add_argument("-V", "--version", action="version",
                        version=f"RedScan {__version__}")
    return parser


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.no_audit and (args.fail_on or args.sarif or args.junit):
        # A pipeline gate that passes because nothing was checked is worse than none.
        parser.error("--fail-on, --sarif and --junit need the audit: drop --no-audit")
    sweep = bool(args.target and "/" in args.target)
    if (sweep or args.ping_only) and (args.sarif or args.html or args.markdown or args.fail_on
                                      or args.junit):
        what = "a subnet sweep finds hosts" if sweep else "--ping-only scans nothing"
        parser.error(f"{what}: --sarif, --junit, --html, --markdown and --fail-on "
                     "are for port scans")
    if args.diff and (args.target or args.baseline or args.json or args.csv or args.sarif
                      or args.html or args.markdown or args.junit):
        parser.error("--diff compares two files and scans nothing: "
                     "give it no target, baseline or exports")
    if args.baseline and (not args.target or sweep or args.ping_only):
        parser.error("--baseline compares port scans: give it one host to scan")
    if args.fail_on_change and not (args.baseline or args.diff):
        parser.error("--fail-on-change needs a --baseline or --diff to compare with")
    console = build_console(resolve_palette(args))
    launched_bare = not argv

    if args.list_palettes or args.list_rules:
        console.print()
        console.print(palette_gallery() if args.list_palettes else rules_panel(RULES.values()))
        return 0

    try:
        if args.nuke:
            if not can_play(console):
                notice(console, "this terminal is too small or not interactive", "rs.warn")
                return 1
            detonate(console, args.target or DEMO_TARGET)
            return 0

        boot(console, animate=not args.no_anim)

        if args.net_info:
            do_network_info(console)
            return 0

        if args.diff:
            diff = do_diff(console, *args.diff)
            if diff is None:
                return 2
            if args.fail_on and any(SEVERITIES.index(f.severity) >= SEVERITIES.index(args.fail_on)
                                    for f in diff["new_findings"]):
                notice(console, f"new findings at {args.fail_on} or above: exiting 1", "rs.bad")
                return 1
            if args.fail_on_change and (diff["opened"] or diff["closed"]):
                notice(console, "ports changed between the two scans: exiting 1", "rs.bad")
                return 1
            return 0

        if not args.target:
            return interactive(console, args)

        if sweep:
            swept = do_discover(console, args.target, args.timeout_ms,
                                min(args.workers, SWEEP_WORKERS))
            if swept is None:
                return 2
            exported = export_hosts(console, *swept, args.json, args.csv)
            return 130 if not swept[2] else 0 if exported else 1

        target = resolve_or_report(console, args.target)
        if target is None:
            return 2
        console.print(target_panel(target))

        if args.ping or args.ping_only or args.tcp_ping:
            pings = do_ping(console, target, args.count, args.interval, args.timeout_ms,
                            port=args.tcp_ping, animate=not args.no_anim)
        if args.ping_only:
            return 0 if export_pings(console, target, *pings, args.json, args.csv,
                                     args.tcp_ping) else 1

        try:
            ports = port_list(args.ports, args.exclude)
        except ValueError as exc:
            notice(console, str(exc), "rs.bad")
            return 2
        baseline = load_baseline(console, args.baseline) if args.baseline else None
        if args.baseline and baseline is None:
            return 2

        view = do_scan(console, target, ports, args.workers, args.timeout,
                       not args.no_banner, args.rate)
        findings = [] if args.no_audit else do_audit(
            console, target, view, args.ignore, animate=not args.no_anim)
        changes = do_compare(console, target, view, ports, baseline) if baseline else None
        exported = export_results(console, target, view, args.json, args.csv,
                                  args.sarif, findings, changes, html_path=args.html,
                                  audited=not args.no_audit, markdown_path=args.markdown,
                                  junit_path=args.junit, fail_on=args.fail_on)
        if view.done < view.total:
            return 130
        if args.fail_on and any(SEVERITIES.index(f.severity) >= SEVERITIES.index(args.fail_on)
                                for f in findings):
            notice(console, f"findings at {args.fail_on} or above: exiting 1", "rs.bad")
            return 1
        if args.fail_on_change and changes and (changes["opened"] or changes["closed"]):
            notice(console, "ports changed since the baseline: exiting 1", "rs.bad")
            return 1
        return 0 if exported else 1
    except KeyboardInterrupt:
        notice(console, "aborted", "rs.warn")
        return 130
    finally:
        if launched_bare and sys.stdin and sys.stdin.isatty():
            try:
                console.input("\n[rs.muted]press enter to close[/] ")
            except (EOFError, KeyboardInterrupt):
                pass


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
