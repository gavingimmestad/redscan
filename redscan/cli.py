"""Command line and interactive front end for RedScan."""

from __future__ import annotations

import argparse
import codecs
import contextlib
import difflib
import io
import ipaddress
import os
import re
import socket
import sys
import threading
import time
import webbrowser
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor, wait
from datetime import datetime
from pathlib import Path
from typing import NamedTuple

from rich.columns import Columns
from rich.console import Console
from rich.live import Live
from rich.text import Text

from . import __version__, net
from .audit import RULES, SEVERITIES, Finding, analyze
from .compare import Baseline, baseline_for, do_compare, do_diff, load_baseline
from .net import (
    PORT_GROUPS,
    SWEEP_WORKERS,
    TOP_PORTS,
    Host,
    OutageWatch,
    PingStats,
    Pong,
    Target,
    address_order,
    discover_hosts,
    endpoint,
    icmp_ping,
    inspect_ports,
    local_ip,
    parse_ports,
    parse_subnet,
    resolve,
    scan_ports,
    tcp_ping,
    warm_tls,
)
from .nuke import can_play, detonate
from .opsec import COMMANDS
from .exports import HostScan, export_hosts, export_pings, export_scans
from .pci import pci_gaps
from .theme import THEME
from .udp import UDP_PROBES, scan_udp
from .ui import (
    ScanView,
    audit_panel,
    changes_panel,
    discovery_summary,
    discovery_view,
    explain_panel,
    kv_table,
    make_progress,
    network_panel,
    notice,
    ping_line,
    ping_summary,
    plural,
    rules_panel,
    run_summary,
    say,
    scan_summary,
    target_line,
)

# What `--nuke` drops the warhead on when not given a target. A documentation
# address (RFC 5737), so a preview can never look like a statement about a real host.
DEMO_TARGET = "203.0.113.7"

# Hosts scanned at once. They split --workers and --rate, so the run keeps to both.
HOST_LANES = 8

MENU = [
    ("1", "Quick scan", f"the {len(TOP_PORTS)} common ports, with banners and an audit"),
    ("2", "Custom scan", "your own ports, ranges or groups"),
    ("3", "Full scan", "all 65,535 TCP ports"),
    ("4", "Ping", "ICMP latency, loss and jitter until Ctrl+C"),
    ("5", "TCP ping", "latency to one port, for when ICMP is blocked"),
    ("6", "Ping and scan", "four pings, then the common ports"),
    ("7", "Network info", "this machine's addresses"),
    ("8", "Find hosts", "ping every address in a subnet"),
    ("9", "Save report", "the last scan, as a web page to keep or send"),
    ("f", "Folder or repo", "passwords, names and places it would give away"),
    ("l", "Link", "where it really goes, without opening it"),
    ("m", "Email", "whether a saved one (.eml) is a trap"),
    ("d", "Download", "whether a file is what it claims to be"),
    ("h", "Overview", "where you stand, and what to fix first"),
    ("t", "This computer", "every check of it at once; changes nothing"),
    ("u", "Updates", "which programs are out of date"),
    ("v", "Accounts", "15 questions about what no program can see"),
    ("w", "Password", "whether it is in a known breach"),
    ("a", "App", "all of this in a window, with buttons"),
    ("q", "Quit", ""),
]


# The menu's keys for the commands in redscan.opsec, and what each asks for first.
MENU_COMMANDS = {"f": ("check", "Folder, file or repo"), "l": ("link", "Paste the link"),
                 "m": ("mail", "Saved email"), "d": ("file", "File"), "t": ("checkup", ""),
                 "w": ("password", ""), "h": ("hub", ""), "a": ("app", ""),
                 "u": ("updates", ""), "v": ("review", "")}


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


class Ignore(NamedTuple):
    """An accepted risk: a rule everywhere, or only on one host, port or host's port."""

    rule: str
    host: str | None = None
    port: int | None = None

    def covers(self, finding: Finding, target: Target) -> bool:
        names = {target.ip, target.raw.lower(), *(name.lower() for name in
                                                   (target.hostname, target.reverse) if name)}
        return (finding.id == self.rule and self.port in (None, finding.port)
                and (self.host is None or self.host in names))


def _ignore(item: str) -> Ignore:
    """``rule``, ``rule@22``, ``rule@host``, ``rule@host:22`` or ``rule@[::1]:22``."""
    rule, at, where = item.partition("@")
    if rule not in RULES:
        raise argparse.ArgumentTypeError(f"no such rule: {rule or item} (see --list-rules)")
    if not at:
        return Ignore(rule)
    if where.isdigit():
        return Ignore(rule, port=PORT_NUMBER(where))
    host, port = where, None
    if where.startswith("["):
        host, _, rest = where[1:].partition("]")
        port = rest[1:] if rest.startswith(":") else rest or None
    elif where.count(":") == 1:                  # one colon: a port; more: bare IPv6
        host, port = where.split(":")
    if not host or port == "":
        raise argparse.ArgumentTypeError(f"expected rule@port, rule@host or rule@host:port, "
                                         f"got {item!r}")
    with contextlib.suppress(ValueError):       # one spelling of each address: ::1, not 0::1
        host = str(ipaddress.ip_address(host))
    return Ignore(rule, host, None if port is None else PORT_NUMBER(port))


def rule_ids(text: str) -> list[Ignore]:
    """An argparse type for audit rules. A typo must not pass for an accepted risk."""
    items = text.lower().replace(",", " ").split()
    if not items:
        raise argparse.ArgumentTypeError("no such rule: none given (see --list-rules)")
    return [_ignore(item) for item in items]


def build_console(color: str = "auto", quiet: bool = False, stderr: bool = False) -> Console:
    """A console that renders UTF-8 and colour on every Windows terminal.

    ``color`` is auto, always or never; Rich already honours NO_COLOR under auto.
    ``quiet`` silences it entirely, for -q, where only plain lines reach stdout.
    ``stderr`` moves it off stdout, for an export written there.
    """
    if sys.platform == "win32":  # make box drawing survive legacy code pages
        try:
            import ctypes

            kernel32 = ctypes.windll.kernel32
            kernel32.SetConsoleOutputCP(65001)
            kernel32.SetConsoleCP(65001)
            # Classic conhost starts with VT off, which drops Rich to 16 colours.
            for std in (-11, -12):           # STD_OUTPUT_HANDLE, STD_ERROR_HANDLE
                handle = kernel32.GetStdHandle(std)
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
    return Console(theme=THEME, highlight=False, soft_wrap=False, quiet=quiet, stderr=stderr,
                   force_terminal=True if color == "always" else None,
                   no_color=color == "never")


# --- Actions ------------------------------------------------------------------

def do_scan(console: Console, target: Target, ports: list[int], workers: int,
            timeout: float, grab: bool, rate: float | None = None,
            inspect: bool = False, udp: bool = False) -> ScanView:
    """Scan behind a progress line, then print the report.

    ``udp`` probes the UDP services RedScan knows how to talk to as well. ``inspect``
    talks TLS and HTTP to whatever answered before the report goes out, so the report
    can show web servers' versions and page titles and the audit has something to
    judge. A scan cut short is reported as it stands.
    """
    view = ScanView(target=target, total=len(ports), grab=grab, ports=ports)
    progress = make_progress()
    task = progress.add_task(f"scanning {target.ip}", total=len(ports))
    last_draw = 0.0

    results = scan_ports(target.ip, ports, workers=workers, timeout=timeout, grab=grab,
                         rate=rate)
    try:
        with Live(view.render(progress, console.width), console=console,
                  refresh_per_second=10, transient=True) as live:
            for result in results:
                view.record(result)
                progress.advance(task)
                if result.is_open:
                    if console.quiet:
                        say(endpoint(target.ip, result.port))
                    progress.update(task, description=f"scanning {target.ip}, "
                                                      f"{len(view.open_ports):,} open")
                now = time.perf_counter()
                # Redrawing on every one of 65k results would out-run the terminal.
                if result.is_open or now - last_draw > 0.1:
                    live.update(view.render(progress, console.width))
                    last_draw = now
    except KeyboardInterrupt:
        notice(console, "interrupted", "rs.warn")
    finally:
        results.close()
        view.finished_at = time.perf_counter()

    try:
        if udp and view.complete:
            with console.status(f"probing {len(UDP_PROBES)} UDP services"):
                view.udp = sorted(scan_udp(target.ip), key=lambda r: r.port)
            if console.quiet:
                for result in view.udp_open:
                    say(f"{endpoint(target.ip, result.port)}/udp")
        if inspect and view.open_ports and view.complete:
            with console.status(f"inspecting {len(view.open_ports):,} open "
                                f"port{'' if len(view.open_ports) == 1 else 's'}"):
                inspect_ports(target, view.open_ports, rate=rate)
    except KeyboardInterrupt:
        view.stopped = True
        notice(console, "interrupted", "rs.warn")
    console.print(scan_summary(target, view))
    return view


def collect(view: ScanView, ports: list[int], workers: int, timeout: float, grab: bool,
            rate: float | None, inspect: bool, udp: bool, stop: threading.Event) -> None:
    """do_scan's network half with no output, for a worker thread: fills in ``view``.

    Setting ``stop`` cuts the port scan short and skips the UDP probes and inspection.
    """
    view.started = time.perf_counter()
    results = scan_ports(view.target.ip, ports, workers=workers, timeout=timeout, grab=grab,
                         rate=rate)
    try:
        for result in results:
            if stop.is_set():
                break
            view.record(result)
    finally:
        results.close()
        view.finished_at = time.perf_counter()
    if stop.is_set() or not view.complete:
        view.stopped = view.complete
        return
    if udp:
        view.udp = sorted(scan_udp(view.target.ip), key=lambda r: r.port)
    if inspect and view.open_ports:
        inspect_ports(view.target, view.open_ports, rate=rate)


def scan_views(console: Console, targets: list[Target], ports: list[int],
               args: argparse.Namespace) -> Iterator[ScanView]:
    """Scan up to HOST_LANES hosts at once, yielding each host's view in target order.

    The hosts split ``--workers`` and ``--rate`` between them. Ctrl+C stops every scan:
    the host being waited on is yielded as it stands, cut short, and nothing after it.
    Close the iterator when done with it, to take the progress line down.
    """
    lanes = min(HOST_LANES, len(targets))
    views = [ScanView(target=target, total=len(ports), grab=not args.no_banner, ports=ports)
             for target in targets]
    stop = threading.Event()
    warm_tls()
    pool = ThreadPoolExecutor(max_workers=lanes)
    futures = [pool.submit(collect, view, ports, max(1, args.workers // lanes), args.timeout,
                           not args.no_banner, args.rate / lanes if args.rate else None,
                           not args.no_audit, args.udp, stop) for view in views]
    progress = make_progress()
    task = progress.add_task("", total=len(views) * len(ports))
    try:
        with Live(progress, console=console, refresh_per_second=10, transient=True):
            for view, future in zip(views, futures):
                try:
                    while not future.done():     # timed waits, so Ctrl+C gets through on Windows
                        wait([future], timeout=0.1)
                        progress.update(task, completed=sum(v.done for v in views),
                                        description=f"scanning {plural(len(views), 'host')}, "
                                                    f"{sum(f.done() for f in futures)} done")
                except KeyboardInterrupt:
                    stop.set()
                    notice(console, "interrupted", "rs.warn")
                    wait([future])
                    yield view
                    return
                future.result()                  # a scan that crashed raises here
                yield view
    finally:
        stop.set()
        pool.shutdown(wait=False, cancel_futures=True)


def show_scan(console: Console, view: ScanView) -> None:
    """What do_scan prints, for a view that ``collect`` filled in."""
    if console.quiet:
        for result in sorted(view.open_ports, key=lambda r: r.port):
            say(endpoint(view.target.ip, result.port))
        for result in view.udp_open:
            say(f"{endpoint(view.target.ip, result.port)}/udp")
    console.print(scan_summary(view.target, view))


def do_audit(console: Console, target: Target, view: ScanView,
             ignore: list[Ignore] | tuple = (), pci: bool = False) -> list[Finding]:
    """Rule on what answered, leaving out the ``ignore`` rules.

    It judges what ``do_scan(inspect=True)`` found out; uninspected ports still get
    the exposure and banner rules.
    """
    if not (view.open_ports or view.udp_open) or not view.complete:   # nothing, or Ctrl+C
        return []
    everything = analyze(target, view.open_ports + view.udp_open)

    def ignored(finding: Finding) -> bool:
        return any(entry.covers(finding, target) for entry in ignore)

    findings = [finding for finding in everything if not ignored(finding)]
    console.print()
    console.print(audit_panel(view.open_ports, findings,
                              pci_gaps(findings, not target.is_private) if pci else None))
    count = len(everything) - len(findings)
    if count:        # silence here would read as a clean bill of health
        hidden = sorted({finding.id for finding in everything if ignored(finding)})
        notice(console, f"{count} finding{'' if count == 1 else 's'} ignored: "
                        f"{', '.join(hidden)}", "rs.warn")
    return findings


def do_ping(console: Console, target: Target, count: int, interval: float,
            timeout_ms: int, port: int | None = None,
            nuke: bool = False) -> tuple[PingStats, list[Pong]]:
    """Ping in a loop, a line per reply. ``count <= 0`` runs until Ctrl+C.

    A host that answered and then misses three in a row is reported offline, and
    with ``nuke`` the detonation plays over it.
    """
    stats = PingStats()
    history: list[Pong] = []
    watch = OutageWatch()
    label = endpoint(target.ip, port) if port else target.ip
    endless = count <= 0
    console.print(Text.assemble("PING ", target_line(target),
                                (f", tcp port {port}" if port else "", "rs.muted"),
                                (" (Ctrl+C to stop)" if endless else "", "rs.muted")))
    try:
        seq = 0
        while endless or seq < count:
            seq += 1
            pong = (tcp_ping(target.ip, port, seq, timeout_ms / 1000)
                    if port else icmp_ping(target.ip, seq, timeout_ms))
            stats.add(pong)
            history.append(pong)
            console.print(ping_line(label, pong))
            event = watch.observe(pong)
            if event == "offline":
                notice(console, f"{label} went offline: "
                                f"{watch.misses} pings in a row unanswered", "rs.bad")
                if nuke and can_play(console):
                    detonate(console, label)
            elif event == "online":
                notice(console, f"{label} is back after {watch.downtime:.0f}s", "rs.good")
            if endless or seq < count:
                time.sleep(interval)
    except KeyboardInterrupt:
        pass
    console.print(ping_summary(target, stats, history))
    if console.quiet:
        avg = "-" if stats.avg is None else f"{stats.avg:.1f}ms"
        say(f"{label} sent={stats.sent} received={stats.received} "
            f"loss={stats.loss_pct:.0f}% avg={avg}")
    return stats, history


def do_discover(console: Console, spec: str, timeout_ms: int, workers: int = SWEEP_WORKERS,
                announce: bool = True) -> tuple[str, list[Host], bool] | None:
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
    task = progress.add_task(f"sweeping {label}", total=len(ips))
    results = discover_hosts(ips, timeout_ms, workers)
    try:
        with Live(console=console, refresh_per_second=10, transient=True,
                  get_renderable=lambda: discovery_view(label, progress, found)):
            for host in results:
                done += 1
                progress.advance(task)
                if host.pong.alive:
                    found.append(host)
                    progress.update(task, description=f"sweeping {label}, {len(found):,} up")
                    if console.quiet and announce:
                        say(host.ip)
    except KeyboardInterrupt:
        notice(console, "interrupted", "rs.warn")
    finally:
        results.close()
    console.print(discovery_summary(label, found, done, len(ips)))
    return label, found, done == len(ips)


def read_target_file(path: str) -> list[str]:
    """Targets from a file (``-`` for stdin): whitespace or commas between them, ``#`` comments.

    Raises OSError or UnicodeDecodeError when it cannot be read.
    """
    if path == "-":
        text = sys.stdin.read()
    else:
        data = Path(path).read_bytes()
        # Windows PowerShell's > writes UTF-16.
        wide = data.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE))
        text = data.decode("utf-16" if wide else "utf-8-sig")
    return [word for line in text.splitlines()
            for word in line.split("#", 1)[0].replace(",", " ").split()]


def gather_targets(console: Console, specs: list[str],
                   args: argparse.Namespace) -> tuple[list[Target], int, bool]:
    """Resolve hosts and expand subnets into the hosts to scan, each address once.

    A subnet is swept first and only the hosts that answer are kept, unless
    ``--all-hosts``. Returns the targets, how many specs could not be used (already
    reported), and whether a sweep was interrupted.
    """
    targets: list[Target] = []
    seen: set[str] = set()
    failed = 0
    for spec in specs:
        if "/" in spec:
            try:
                network = parse_subnet(spec)
            except ValueError as exc:
                notice(console, str(exc), "rs.bad")
                failed += 1
                continue
            if args.all_hosts:
                found = [Target(str(ip), str(ip)) for ip in network.hosts()]
            else:
                _, hosts, finished = do_discover(console, spec, args.timeout_ms,
                                                 min(args.workers, SWEEP_WORKERS), announce=False)
                console.print()
                if not finished:
                    return targets, failed, True
                found = [Target(host.ip, host.ip, reverse=host.name)
                         for host in sorted(hosts, key=lambda h: address_order(h.ip))]
        else:
            target = resolve_or_report(console, spec, args.ipv6)
            if target is None:
                failed += 1
                continue
            found = [target]
        for target in found:
            if target.ip not in seen:
                seen.add(target.ip)
                targets.append(target)
    return targets, failed, False


def scan_hosts(console: Console, targets: list[Target], ports: list[int],
               args: argparse.Namespace,
               baselines: list[Baseline] | None = None) -> list[HostScan]:
    """Ping (if asked), scan, audit and compare each host, reporting them in order.

    Several hosts are scanned at once unless each is pinged first, whose replies print
    as they come. Stops after a host whose scan was interrupted. With more than one host,
    ends by ranking them, naming what they share, and a line that sums the run up.
    """
    scans: list[HostScan] = []
    started = time.perf_counter()
    pinging = args.ping or args.tcp_ping
    views = scan_views(console, targets, ports, args) if len(targets) > 1 and not pinging \
        else None
    try:
        for index, target in enumerate(targets):
            if index:
                console.print()
            if views is not None:
                view = next(views, None)
                if view is None:        # Ctrl+C, though the host before still finished
                    break
                show_scan(console, view)
            else:
                if pinging:
                    do_ping(console, target, args.count, args.interval, args.timeout_ms,
                            port=args.tcp_ping, nuke=args.nuke)
                    console.print()
                view = do_scan(console, target, ports, args.workers, args.timeout,
                               not args.no_banner, args.rate, inspect=not args.no_audit,
                               udp=args.udp)
            findings = [] if args.no_audit else do_audit(console, target, view, args.ignore,
                                                         args.pci)
            changes = None
            if baselines is not None:
                changes = do_compare(console, target, view, ports,
                                     baseline_for(console, target, baselines,
                                                  len(targets) == 1))
            scans.append(HostScan(target, view, findings, changes, args.pci))
            if not view.complete:
                break
    finally:
        if views is not None:
            views.close()
    if len(scans) > 1:
        network = None if args.no_audit else \
            network_panel([(scan.view, scan.findings) for scan in scans])
        if network:
            console.print()
            console.print(network)
        console.print()
        console.print(run_summary([scan.view for scan in scans],
                                  None if args.no_audit else
                                  [finding for scan in scans for finding in scan.findings],
                                  time.perf_counter() - started))
    return scans


def report_pass(console: Console, number: int, scans: list[HostScan]) -> None:
    """One watch pass after the first: a line if nothing moved, else what did, per host."""
    stamp = datetime.now().strftime("%H:%M:%S")
    moved = [scan for scan in scans if scan.changes and (scan.changes["opened"]
                                                          or scan.changes["closed"])]
    if not moved:
        count = sum(len(scan.view.open_ports) for scan in scans)
        console.print(Text(f"{stamp}  pass {number}: no changes ({plural(count, 'open port')})",
                           style="rs.muted"))
        return
    for scan in moved:
        now = {result.port: result for result in scan.view.open_ports}
        console.print(changes_panel([now[port] for port in scan.changes["opened"]],
                                    scan.changes["closed"], f"{stamp}  {scan.target.label}"))
        if console.quiet:
            for port in scan.changes["opened"]:
                say(f"+{endpoint(scan.target.ip, port)}")
            for port in scan.changes["closed"]:
                say(f"-{endpoint(scan.target.ip, port)}")


def do_watch(console: Console, targets: list[Target], ports: list[int],
             args: argparse.Namespace,
             baselines: list[Baseline] | None = None) -> int:
    """Scan the same hosts every ``args.watch`` seconds and say what moved between passes.

    The first pass prints the full report (compared with ``baselines`` if given); later
    passes print a line each, or the ports that opened and closed since the pass before.
    Exports are rewritten after every pass. ``--fail-on-change`` and ``--fail-on`` end
    the watch with exit code 1 the first time they trip; Ctrl+C ends it with 0.
    """
    previous = baselines
    passes = 0
    try:
        while True:
            passes += 1
            if passes == 1:
                out = console
                scans = scan_hosts(console, targets, ports, args, previous)
            else:
                out = Console(file=io.StringIO(), theme=THEME, width=console.width)
                with console.status(f"pass {passes}: scanning {plural(len(targets), 'host')}"):
                    scans = scan_hosts(out, targets, ports, args, previous)
                report_pass(console, passes, scans)
            if not export_scans(out, scans, args.json, args.csv, args.sarif, args.html,
                                args.markdown, args.junit, not args.no_audit, args.fail_on):
                if out is not console:
                    notice(console, f"pass {passes}: could not write the exports", "rs.bad")
            if len(scans) < len(targets) or not scans[-1].view.complete:
                break                                # interrupted mid-pass
            findings = [finding for scan in scans for finding in scan.findings]
            if args.fail_on and any(SEVERITIES.index(f.severity) >= SEVERITIES.index(args.fail_on)
                                    for f in findings):
                notice(console, f"findings at {args.fail_on} or above: exiting 1", "rs.bad")
                return 1
            if args.fail_on_change and any(scan.changes and (scan.changes["opened"]
                                                             or scan.changes["closed"])
                                           for scan in scans):
                notice(console, "ports changed: exiting 1", "rs.bad")
                return 1
            previous = [(scan.target.ip, {result.port for result in scan.view.open_ports},
                         set(ports)) for scan in scans]
            if passes == 1:
                console.print()
                notice(console, f"watching: a pass every {args.watch:g}s, Ctrl+C to stop",
                       "rs.muted")
            time.sleep(args.watch)
    except KeyboardInterrupt:
        pass
    notice(console, f"stopped after {plural(passes, 'pass', 'passes')}", "rs.muted")
    return 0


def do_network_info(console: Console) -> None:
    """Show what this machine looks like from the inside."""
    rows = [
        ("hostname", socket.gethostname()),
        ("lan address", local_ip()),
        ("ipv6 address", local_ip(ipv6=True) or "none, no IPv6 route"),
        ("loopback", "127.0.0.1, ::1"),
    ]
    try:
        found = socket.getaddrinfo(socket.gethostname(), None, type=socket.SOCK_STREAM)
        addresses = list(dict.fromkeys(info[4][0] for info in found))
        if addresses:
            rows.append(("all addresses", ", ".join(sorted(addresses, key=address_order))))
    except OSError:
        pass

    console.print(Text("This machine", style="rs.head"))
    console.print(kv_table([(label, Text(str(value))) for label, value in rows]))


# --- Interactive menu ---------------------------------------------------------

def show_menu(console: Console, brief: bool = False) -> None:
    """The menu, or once it has been seen, only its keys and names."""
    if brief:
        console.print(Columns([Text.assemble((key, "rs.key"), f" {label}")
                               for key, label, _ in MENU], padding=(0, 3)))
        return
    console.print(Text(f"RedScan {__version__}", style="rs.accent"))
    console.print()
    for key, label, blurb in MENU:
        console.print(Text.assemble(f"  {key}  ", (f"{label:<16}", "rs.key"), (blurb, "rs.muted")))
    console.print()


def ask(console: Console, prompt: str, default: str = "") -> str:
    """Prompt for one line; empty input falls back to ``default``."""
    suffix = f" [{default}]" if default else ""
    try:
        answer = console.input(Text(f"{prompt}{suffix}: "))
    except (EOFError, KeyboardInterrupt):
        return ""
    return answer.strip() or default


def resolve_or_report(console: Console, host: str, ipv6: bool = False) -> Target | None:
    try:
        with console.status(f"resolving {host}"):
            return resolve(host, ipv6)
    except ValueError as exc:
        notice(console, str(exc), "rs.bad")
        return None


def interactive(console: Console, args: argparse.Namespace) -> int:
    """Menu loop for when RedScan is launched without arguments."""
    offer = {"scan": "127.0.0.1", "ping": "127.0.0.1"}  # the last target given that was any good
    scans: list[HostScan] = []
    show_menu(console)
    while True:
        choice = ask(console, "Choice", "1").lower()
        console.print()

        # Enter picks the default, so nothing back means Ctrl+C or the end of input.
        # Treating that as a bad selection re-asked forever, flat out, on a closed stdin.
        if not choice or choice in {"q", "quit", "exit"}:
            return 0

        if choice in {"1", "2", "3", "6"}:
            scans = menu_scan(console, args, choice, offer) or scans
        elif choice in {"4", "5"}:
            menu_ping(console, args, choice, offer)
        elif choice == "7":
            do_network_info(console)
        elif choice == "8":
            subnet = ask(console, "Subnet", f"{local_ip()}/24")
            swept = do_discover(console, subnet, args.timeout_ms,
                                min(args.workers, SWEEP_WORKERS)) if subnet else None
            if swept:
                export_hosts(console, *swept, args.json, args.csv)
                offer["scan"] = swept[0]
        elif choice == "9":
            save_report(console, scans, not args.no_audit)
        elif choice in MENU_COMMANDS:
            menu_command(console, *MENU_COMMANDS[choice])
        else:
            notice(console, f"no such choice: {choice!r}", "rs.bad")
        console.print()
        show_menu(console, brief=True)


def menu_command(console: Console, name: str, question: str) -> None:
    from .opsec import cli as commands

    typed = ask(console, question).strip('"') if question else ""   # Windows copies paths in quotes
    if typed or not question:
        commands.main([name, *([typed] if typed else [])])


def ask_targets(console: Console, prompt: str,
                default: str) -> tuple[str, list[str], list[int]] | None:
    """What was typed for a target, its hosts, and any ports it named. None to go back."""
    typed = ask(console, prompt, default)
    if not typed:
        return None
    try:
        split = [net.split_target(spec) for spec in typed.replace(",", " ").split() or [typed]]
    except ValueError as exc:
        notice(console, str(exc), "rs.bad")
        return None
    return typed, [host for host, _ in split], sorted({port for _, port in split if port})


def menu_scan(console: Console, args: argparse.Namespace, choice: str,
              offer: dict[str, str]) -> list[HostScan]:
    """The menu's four kinds of scan, on whatever the command line would take as targets."""
    asked = ask_targets(console, "Host, address or subnet", offer["scan"])
    if not asked:
        return []
    typed, specs, named = asked
    targets, _, stopped = gather_targets(console, specs, args)
    if stopped or not targets:
        return []
    offer["scan"] = typed
    if len(specs) == 1 and "/" not in specs[0]:
        offer["ping"] = specs[0]

    ports = ",".join(map(str, named))
    if choice == "2":
        ports = ask(console, "Ports (22,80,443 or 1-1024 or web)", ports or "1-1024")
        if not ports:
            return []
    else:
        ports = f"{'full' if choice == '3' else 'top'},{ports}"
    try:
        wanted = port_list(ports, args.exclude)
    except ValueError as exc:
        notice(console, str(exc), "rs.bad")
        return []
    if choice == "6":
        args = argparse.Namespace(**vars(args) | {"ping": True, "count": 4})
    scans = scan_hosts(console, targets, wanted, args)
    export_scans(console, scans, args.json, args.csv, args.sarif, args.html, args.markdown,
                 args.junit, not args.no_audit, args.fail_on)
    return scans


def menu_ping(console: Console, args: argparse.Namespace, choice: str,
              offer: dict[str, str]) -> None:
    """The menu's ping until Ctrl+C, and its pings of one TCP port."""
    asked = ask_targets(console, "Host or IP", offer["ping"])
    if not asked:
        return
    _, specs, named = asked
    if len(specs) > 1 or "/" in specs[0]:
        notice(console, "a ping goes to one host; Find hosts pings a whole subnet", "rs.bad")
        return
    target = resolve_or_report(console, specs[0], args.ipv6)
    if target is None:
        return
    offer["scan"] = offer["ping"] = specs[0]
    port = None
    if choice == "5":
        typed = ask(console, "TCP port", str(named[0]) if named else "443")
        if not typed:
            return
        try:
            port = PORT_NUMBER(typed)
        except argparse.ArgumentTypeError:
            notice(console, f"not a port: {typed!r}", "rs.bad")
            return
    pings = do_ping(console, target, (args.count or 4) if port else 0, args.interval,
                    args.timeout_ms, port=port, nuke=args.nuke)
    export_pings(console, target, *pings, args.json, args.csv, port)


def save_report(console: Console, scans: list[HostScan], audited: bool) -> None:
    """The last scan as a web page, for someone who came by the menu and not by --html."""
    if not scans:
        notice(console, "no scan to save yet: run one first")
        return
    what = scans[0].target.ip if len(scans) == 1 else f"{len(scans)}-hosts"
    name = re.sub(r"[^\w.-]", "-", f"redscan-{what}-{datetime.now():%Y-%m-%d-%H%M}.html")
    typed = ask(console, "Save as", name).strip('"')         # Windows copies a path in quotes
    if not typed:
        return
    path = Path(typed).expanduser()
    if path.is_dir():
        path /= name
    elif path.suffix.lower() not in (".html", ".htm"):      # scan-10.0.0.5 has no file type
        path = path.with_name(f"{path.name}.html")
    if path.exists() and not yes(console, f"{path} exists. Replace it", "n"):
        return
    if (export_scans(console, scans, html_path=str(path), audited=audited)
            and yes(console, "Open it now", "y")):
        webbrowser.open(path.resolve().as_uri())


def yes(console: Console, question: str, default: str) -> bool:
    return ask(console, question, default).lower() in {"y", "yes"}


# --- Argument parsing ---------------------------------------------------------

EXAMPLES = """\
examples:
  redscan 192.168.1.1                   the common ports, with an audit
  redscan 192.168.1.1 -p 1-1024         a range, a list (22,80) or a group (web,db)
  redscan 192.168.1.0/24                list the hosts on a network
  redscan 192.168.1.0/24 -p top         and scan each of them
  redscan 192.168.1.1 --html scan.html  a report to keep or send
  redscan 192.168.1.1 --watch 300       scan every 5 minutes and say what changed
  redscan 192.168.1.1 --ping-only -c 0  ping until Ctrl+C
  redscan --explain exposed-telnet      what a finding means and how to fix it

commands, for files, links and this computer (redscan COMMAND --help says more):
""" + "".join(f"  {name:<12}{about}\n" for name, about in COMMANDS.items())


class Parser(argparse.ArgumentParser):
    """argparse, except that a mistake gets a line about the mistake, not every option."""

    def error(self, message: str):
        unknown = re.match(r"unrecognized arguments: (-[^\s=]+)", message)
        if unknown:
            options = [option for action in self._actions for option in action.option_strings]
            close = difflib.get_close_matches(unknown[1], options, 1)
            message = f"no such option: {unknown[1]}" \
                      + (f" (did you mean {close[0]}?)" if close else "")
        self.exit(2, f"redscan: {message}\n{self.prog} --help lists every option.\n")


def build_parser() -> argparse.ArgumentParser:
    parser = Parser(
        prog="redscan", usage="redscan [target ...] [options]\n       redscan COMMAND ...",
        add_help=False, epilog=EXAMPLES,
        description="Scans ports over TCP and UDP, audits what it finds, and pings.\n"
                    "With no target it opens a menu.",
        formatter_class=lambda prog: argparse.RawDescriptionHelpFormatter(
            prog, max_help_position=27),
    )

    group = parser.add_argument_group("what to scan")
    group.add_argument("targets", nargs="*", metavar="target",
                       help="hosts, addresses or subnets such as 192.168.1.0/24. Subnets on "
                            "their own list their live hosts; with -p, those hosts are scanned "
                            "too. host:port and web addresses work as well")
    group.add_argument("-p", "--ports",
                       help="ports: '22,80,443', '1-1024', or a group: top (the default), "
                            "full, " + ", ".join(PORT_GROUPS))
    group.add_argument("-x", "--exclude", metavar="PORTS",
                       help="ports to leave out, same syntax as --ports")
    group.add_argument("-U", "--udp", action="store_true",
                       help="also probe UDP services: DNS, NTP, NetBIOS, SNMP, SSDP, IPMI, "
                            "mDNS and memcached")
    group.add_argument("-iL", "--input-list", metavar="FILE",
                       help="read more targets from a file, one or more per line, # for "
                            "comments; - reads standard input")
    group.add_argument("--all-hosts", action="store_true",
                       help="with a subnet, scan every address in it rather than only the "
                            "ones that answer ping")
    group.add_argument("-6", "--ipv6", action="store_true",
                       help="use host names' IPv6 addresses; by default a name with both "
                            "kinds of address is scanned over IPv4")
    group.add_argument("-n", "--no-dns", action="store_true",
                       help="skip reverse DNS: faster, and reports name no machines")

    group = parser.add_argument_group("the audit")
    group.add_argument("--fail-on", metavar="SEVERITY", choices=SEVERITIES[::-1],
                       help="exit 1 when a finding is this severe or worse: "
                            + ", ".join(SEVERITIES[::-1]))
    group.add_argument("--ignore", metavar="RULES", type=rule_ids, default=[], action="extend",
                       help="audit rules to leave out, by id, such as exposed-ssh,tls-self-signed; "
                            "rule@port, rule@host or rule@host:port leaves one out there only")
    group.add_argument("--explain", metavar="RULE",
                       help="show what one audit rule means and how to fix it, and exit")
    group.add_argument("--list-rules", action="store_true",
                       help="show every audit rule and exit")
    group.add_argument("--pci", action="store_true",
                       help="also say which PCI DSS requirements the findings bear on")
    group.add_argument("--no-audit", action="store_true",
                       help="skip the security audit of open ports")

    group = parser.add_argument_group(
        "saving the results", "For any of these a FILE of - is standard output, and the report "
                              "moves to stderr.")
    group.add_argument("--html", metavar="FILE",
                       help="write the scan, audit and changes as a self-contained web page")
    group.add_argument("--markdown", metavar="FILE",
                       help="write the scan, audit and changes as Markdown for a ticket or wiki")
    group.add_argument("--json", metavar="FILE", help="write results to JSON")
    group.add_argument("--csv", metavar="FILE",
                       help="write open ports, live hosts or pings to CSV")
    group.add_argument("--sarif", metavar="FILE",
                       help="write findings as SARIF 2.1.0 for code scanning")
    group.add_argument("--junit", metavar="FILE",
                       help="write the audit as JUnit XML, failing findings at --fail-on or worse")

    group = parser.add_argument_group("what changed")
    group.add_argument("--baseline", metavar="FILE",
                       help="compare with an earlier --json export: what opened, what closed")
    group.add_argument("--watch", metavar="SECONDS",
                       type=_ranged(float, 1.0, 604800.0, "seconds, from 1 up to a week"),
                       help="scan again every SECONDS and report the ports that opened or "
                            "closed since the pass before, until Ctrl+C")
    group.add_argument("--diff", nargs=2, metavar=("OLD", "NEW"),
                       help="compare two --json exports without scanning: ports and findings")
    group.add_argument("--fail-on-change", action="store_true",
                       help="exit 1 when any port opened or closed since the baseline, "
                            "between the --diff files, or between two --watch passes")

    group = parser.add_argument_group("pinging")
    group.add_argument("-P", "--ping", action="store_true",
                       help="ping the target before scanning")
    group.add_argument("--ping-only", action="store_true",
                       help="ping and skip the port scan")
    group.add_argument("--tcp-ping", type=PORT_NUMBER, metavar="PORT",
                       help="measure latency to a TCP port instead of ICMP")
    group.add_argument("-c", "--count", default=4, metavar="N",
                       type=_ranged(int, 0, 10**9, "a number of pings, or 0 for no limit"),
                       help="ping count, 0 for continuous (default: 4)")
    group.add_argument("-i", "--interval", default=1.0, metavar="SECONDS",
                       type=_ranged(float, 0.0, 86400.0, "seconds, from 0 up to a day"),
                       help="seconds between pings (default: 1.0)")
    group.add_argument("--timeout-ms", default=1200, metavar="MS",
                       type=_ranged(int, 1, 3600000, "milliseconds, from 1 up to an hour"),
                       help="ping timeout in milliseconds (default: 1200)")
    group.add_argument("--nuke", action="store_true",
                       help="when a pinged host goes offline, play an ASCII detonation over "
                            "it; on its own, preview the detonation and exit")

    group = parser.add_argument_group("speed")
    group.add_argument("-t", "--timeout", default=0.6, metavar="SECONDS",
                       type=_ranged(float, 0.001, 3600.0, "seconds, from 0.001 up to an hour"),
                       help="per-port connect timeout in seconds (default: 0.6)")
    group.add_argument("-w", "--workers", default=400, metavar="N",
                       type=_ranged(int, 1, 65535, "a worker count from 1 to 65535"),
                       help="concurrent socket workers (default: 400)")
    group.add_argument("--rate", metavar="N",
                       type=_ranged(float, 0.01, 1e6, "ports per second, from 0.01 up"),
                       help="at most N new connections per second (default: no limit)")
    group.add_argument("--no-banner", action="store_true",
                       help="skip service banner grabbing")

    group = parser.add_argument_group("everything else")
    group.add_argument("-q", "--quiet", action="store_true",
                       help="print only results, one per line: host:port for open ports, "
                            "an address per live host, a summary for pings")
    group.add_argument("--color", choices=("auto", "always", "never"), default="auto",
                       metavar="WHEN", help="colour: auto (the default, which honours NO_COLOR), "
                                            "always or never")
    group.add_argument("--net-info", action="store_true",
                       help="show this machine's addresses and exit")
    # Accepted and ignored: 1.x scripts and CI jobs pass it, and there is nothing left to skip.
    group.add_argument("--no-anim", action="store_true", help=argparse.SUPPRESS)
    group.add_argument("-V", "--version", action="version", version=f"RedScan {__version__}",
                       help="show the version and exit")
    group.add_argument("-h", "--help", action="help", help="show this help and exit")
    return parser


def double_clicked() -> bool:
    """Whether redscan.exe was opened from Explorer, and not typed in a terminal."""
    if not getattr(sys, "frozen", False) or sys.platform != "win32":
        return False
    import ctypes

    # Who shares this console: the exe, the one it unpacks itself into, and any shell above them.
    seen = (ctypes.c_uint32 * 8)()
    return 0 < ctypes.windll.kernel32.GetConsoleProcessList(seen, 8) <= 2


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    os.environ["NoDefaultCurrentDirectoryInExePath"] = "1"      # see net.program; cmd.exe heeds it
    if not argv and double_clicked():
        argv = ["app"]
    if argv and argv[0] in COMMANDS:
        from .opsec import cli as commands       # it borrows this module's parser and console

        return commands.main(argv)
    parser = build_parser()
    args = parser.parse_intermixed_args(argv)       # so a target can follow an option
    net.REVERSE_DNS = not args.no_dns
    specs = list(args.targets)
    if args.input_list:
        try:
            specs += read_target_file(args.input_list)
        except OSError as exc:
            parser.error(f"could not read {args.input_list}: {exc.strerror or exc}")
        except UnicodeDecodeError:
            parser.error(f"{args.input_list} is not a text file")
        if not specs:
            parser.error(f"{args.input_list} lists no targets")
    try:
        split = [net.split_target(spec) for spec in specs]
    except ValueError as exc:
        parser.error(str(exc))
    specs = [host for host, _ in split]
    named = sorted({port for _, port in split if port})
    subnets = [spec for spec in specs if "/" in spec]
    # Subnets and nothing else, and no ports asked for: list the live hosts, as 1.x did.
    sweep = bool(specs) and len(subnets) == len(specs) and not args.ports and not args.all_hosts
    if args.no_audit and (args.fail_on or args.sarif or args.junit or args.pci):
        # A pipeline gate that passes because nothing was checked is worse than none.
        parser.error("--fail-on, --sarif, --junit and --pci need the audit: drop --no-audit")
    if (sweep or args.ping_only) and (args.sarif or args.html or args.markdown or args.fail_on
                                      or args.junit or args.pci):
        what = "a subnet sweep finds hosts" if sweep else "--ping-only scans nothing"
        parser.error(f"{what}: --sarif, --junit, --html, --markdown, --pci and --fail-on "
                     "are for port scans")
    if args.diff and (specs or args.baseline or args.json or args.csv or args.sarif
                      or args.html or args.markdown or args.junit or args.pci):
        parser.error("--diff compares two files and scans nothing: "
                     "give it no target, baseline, exports or --pci")
    if args.baseline and (not specs or sweep or args.ping_only):
        parser.error("--baseline compares port scans: give it hosts to scan, or -p with a subnet")
    if args.ping_only and not sweep and (len(specs) != 1 or subnets):
        parser.error("--ping-only pings one host; to ping a whole subnet, give just the subnet")
    if args.ping_only and named and not args.tcp_ping:
        parser.error(f"--ping-only pings the host, not a port: for {named[0]}, use "
                     f"{specs[0]} --ping-only --tcp-ping {named[0]}")
    if args.all_hosts and not subnets:
        parser.error("--all-hosts goes with a subnet")
    if args.watch and (not specs or sweep or args.ping_only):
        parser.error("--watch scans hosts again and again: give it hosts to port scan")
    if args.fail_on_change and not (args.baseline or args.diff or args.watch):
        parser.error("--fail-on-change needs a --baseline, --diff or --watch to compare with")
    if args.nuke and specs and not (args.ping or args.ping_only or args.tcp_ping):
        parser.error("--nuke goes off when a pinged host goes offline: add -P, --ping-only "
                     "or --tcp-ping, or give no target to preview it")
    if args.quiet and not (specs or args.diff):
        parser.error("-q needs a target: the menu has nothing to be quiet about")
    piped = [flag for flag in ("--json", "--csv", "--sarif", "--html", "--markdown", "--junit")
             if getattr(args, flag[2:]) == "-"]
    if len(piped) > 1:
        parser.error(f"{' and '.join(piped)} cannot both write to standard output")
    if piped and args.quiet:
        parser.error(f"-q and {piped[0]} - would both write to standard output")
    if piped and not specs:
        parser.error(f"{piped[0]} - needs a target: the menu writes to standard output")
    if args.explain is not None and args.explain.lower() not in RULES:
        close = difflib.get_close_matches(args.explain.lower(), RULES, 3)
        parser.error(f"no such rule: {args.explain} "
                     + (f"(did you mean {' or '.join(close)}?)" if close else "(see --list-rules)"))
    console = build_console(args.color, args.quiet, stderr=bool(piped))
    launched_bare = not argv

    if args.list_rules:
        console.print(rules_panel(RULES.values(), console.width))
        return 0

    if args.explain:
        console.print(explain_panel(RULES[args.explain.lower()]))
        return 0

    try:
        if args.nuke and not specs:
            if not can_play(console):
                notice(console, "this terminal is too small or not interactive", "rs.warn")
                return 1
            detonate(console, DEMO_TARGET)
            return 0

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

        if not specs:
            return interactive(console, args)

        if sweep:
            labels, found, finished = [], [], True
            for spec in subnets:
                swept = do_discover(console, spec, args.timeout_ms,
                                    min(args.workers, SWEEP_WORKERS))
                if swept is None:
                    return 2
                labels.append(swept[0])
                found += swept[1]
                if not swept[2]:
                    finished = False
                    break
            if found and console.is_terminal:
                notice(console, f"to scan them: redscan {' '.join(labels)} -p top", "rs.muted")
            exported = export_hosts(console, ", ".join(labels), found, finished,
                                    args.json, args.csv)
            return 130 if not finished else 0 if exported else 1

        if args.ping_only:
            target = resolve_or_report(console, specs[0], args.ipv6)
            if target is None:
                return 2
            pings = do_ping(console, target, args.count, args.interval, args.timeout_ms,
                            port=args.tcp_ping, nuke=args.nuke)
            return 0 if export_pings(console, target, *pings, args.json, args.csv,
                                     args.tcp_ping) else 1

        try:
            # A port named in a target joins -p, or stands in for it when every target has one.
            asked = args.ports or ("" if all(port for _, port in split) else "top")
            ports = port_list(",".join([asked, *map(str, named)]), args.exclude)
        except ValueError as exc:
            notice(console, str(exc), "rs.bad")
            return 2
        baselines = load_baseline(console, args.baseline) if args.baseline else None
        if args.baseline and baselines is None:
            return 2

        targets, failed, stopped = gather_targets(console, specs, args)
        if stopped:
            return 130
        if not targets:
            if failed:
                return 2
            notice(console, "no hosts answered, so there is nothing to scan "
                            "(--all-hosts scans every address anyway)", "rs.warn")
            return 0

        if args.watch:
            return do_watch(console, targets, ports, args, baselines)
        scans = scan_hosts(console, targets, ports, args, baselines)
        findings = [finding for scan in scans for finding in scan.findings]
        if findings and console.is_terminal:
            console.print()
            notice(console, f"more about a finding: redscan --explain {findings[0].id}", "rs.muted")
        exported = export_scans(console, scans, args.json, args.csv, args.sarif, args.html,
                                args.markdown, args.junit, not args.no_audit, args.fail_on)
        if len(scans) < len(targets) or not scans[-1].view.complete:
            return 130
        if args.fail_on and any(SEVERITIES.index(f.severity) >= SEVERITIES.index(args.fail_on)
                                for f in findings):
            notice(console, f"findings at {args.fail_on} or above: exiting 1", "rs.bad")
            return 1
        if args.fail_on_change and any(scan.changes and (scan.changes["opened"]
                                                         or scan.changes["closed"])
                                       for scan in scans):
            notice(console, "ports changed since the baseline: exiting 1", "rs.bad")
            return 1
        if failed:
            return 2
        return 0 if exported else 1
    except KeyboardInterrupt:
        notice(console, "aborted", "rs.warn")
        return 130
    finally:
        if launched_bare and sys.stdin and sys.stdin.isatty():
            try:
                console.input("\nPress Enter to close. ")
            except (EOFError, KeyboardInterrupt):
                pass


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
