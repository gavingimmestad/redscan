"""Command line and interactive front end for RedScan."""

from __future__ import annotations

import argparse
import csv
import io
import ipaddress
import json
import socket
import sys
import time
import xml.etree.ElementTree as ET
from dataclasses import asdict, dataclass, field
from datetime import datetime
from pathlib import Path

from rich.console import Console
from rich.live import Live
from rich.terminal_theme import MONOKAI
from rich.text import Text

from . import __version__
from .audit import RULES, SEVERITIES, Finding, analyze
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
from .udp import UDP_PROBES, scan_udp
from .theme import THEME
from .ui import (
    ScanView,
    audit_panel,
    changes_panel,
    discovery_summary,
    discovery_view,
    findings_table,
    kv_table,
    make_progress,
    notice,
    ping_line,
    plural,
    ping_summary,
    risk_level,
    risk_score,
    rules_panel,
    run_summary,
    say,
    scan_summary,
    target_line,
)

# What `--nuke` drops the warhead on when not given a target. A documentation
# address (RFC 5737), so a preview can never look like a statement about a real host.
DEMO_TARGET = "203.0.113.7"

MENU = [
    ("1", "Quick scan", "the 88 common ports, with banners and an audit"),
    ("2", "Custom scan", "your own ports, ranges or groups"),
    ("3", "Full scan", "all 65,535 TCP ports"),
    ("4", "Ping", "ICMP latency, loss and jitter until Ctrl+C"),
    ("5", "TCP ping", "latency to one port, for when ICMP is blocked"),
    ("6", "Ping and scan", "four pings, then the common ports"),
    ("7", "Network info", "this machine's addresses"),
    ("8", "Find hosts", "ping every address in a subnet"),
    ("q", "Quit", ""),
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


def build_console(color: str = "auto", quiet: bool = False) -> Console:
    """A console that renders UTF-8 and colour on every Windows terminal.

    ``color`` is auto, always or never; Rich already honours NO_COLOR under auto.
    ``quiet`` silences it entirely, for -q, where only plain lines reach stdout.
    """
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
    return Console(theme=THEME, highlight=False, soft_wrap=False, quiet=quiet,
                   force_terminal=True if color == "always" else None,
                   no_color=color == "never")


@dataclass
class HostScan:
    """One host's part of a run: what was scanned, what it found, what changed."""

    target: Target
    view: ScanView
    findings: list[Finding] = field(default_factory=list)
    changes: dict | None = None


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
    view = ScanView(target=target, total=len(ports), grab=grab)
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
                        say(f"{target.ip}:{result.port}")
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

    if udp and view.complete:
        with console.status(f"probing {len(UDP_PROBES)} UDP services"):
            view.udp = sorted(scan_udp(target.ip), key=lambda r: r.port)
        if console.quiet:
            for result in view.udp_open:
                say(f"{target.ip}:{result.port}/udp")
    if inspect and view.open_ports and view.complete:
        with console.status(f"inspecting {len(view.open_ports):,} open "
                            f"port{'' if len(view.open_ports) == 1 else 's'}"):
            inspect_ports(target, view.open_ports)
    console.print(scan_summary(target, view))
    return view


def do_audit(console: Console, target: Target, view: ScanView,
             ignore: list[str] | tuple = ()) -> list[Finding]:
    """Rule on what answered, leaving out the ``ignore`` rules.

    It judges what ``do_scan(inspect=True)`` found out; uninspected ports still get
    the exposure and banner rules.
    """
    if not (view.open_ports or view.udp_open) or view.done < view.total:   # nothing, or Ctrl+C
        return []
    everything = analyze(target, view.open_ports + view.udp_open)
    findings = [finding for finding in everything if finding.id not in ignore]
    console.print()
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


def _export_entry(data: dict) -> dict:
    """One host's scan out of an export, checked. Raises on anything that is not one."""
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
        proto = entry.get("proto", "tcp")
        if proto not in ("tcp", "udp"):
            raise ValueError("not a protocol")
        findings.append(Finding(_remote(entry["id"], 80), entry["severity"], int(entry["port"]),
                                _remote(entry.get("title")), _remote(entry.get("detail")),
                                _remote(entry.get("fix")), _remote(entry.get("attack"), 20)
                                or None, _remote(entry.get("cwe"), 20) or None, proto))
    ip = data.get("target", {}).get("ip")
    ip = str(ipaddress.ip_address(ip)) if isinstance(ip, str) else None
    scanned, queued = data.get("scanned"), data.get("queued")
    return {"ip": ip, "ports": ports, "findings": findings,
            "complete": scanned == queued, "queued": queued}


def load_exports(console: Console, path: str, what: str = "") -> list[dict] | None:
    """The hosts an earlier ``--json`` export recorded: addresses, open ports, findings.

    Reads both shapes, one host or ``{"hosts": [...]}``. Returns None, having said why,
    when the file cannot be read or is not an export. Everything in it is treated as
    untrusted, the way a banner is.
    """
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        hosts = data["hosts"] if isinstance(data, dict) and "hosts" in data else [data]
        if not isinstance(hosts, list) or not hosts:
            raise ValueError("no hosts")
        return [_export_entry(host) for host in hosts]
    except OSError as exc:
        notice(console, f"could not read {what}{path}: {exc.strerror or exc}", "rs.bad")
    except (ValueError, KeyError, TypeError, AttributeError):
        notice(console, f"{path} is not a RedScan --json export", "rs.bad")
    return None


def load_baseline(console: Console, path: str) -> list[tuple[str | None, set[int]]] | None:
    """Each host's address and open ports from an earlier ``--json`` export.

    Read before the scan, so a typo in the path costs a second, not a full sweep.
    Returns None, having said why, when the file is not a RedScan export.
    """
    exports = load_exports(console, path, "baseline ")
    return None if exports is None else [(entry["ip"], set(entry["ports"])) for entry in exports]


def baseline_for(console: Console, target: Target, baselines: list[tuple[str | None, set[int]]],
                 alone: bool) -> tuple[str | None, set[int]]:
    """The baseline entry to hold ``target`` up against.

    Matched by address. One host then and one host now are compared whatever their
    addresses (do_compare says so when they differ). A host the baseline never saw
    starts from nothing, so every port open on it counts as new.
    """
    for ip, ports in baselines:
        if ip == target.ip:
            return ip, ports
    if alone and len(baselines) == 1:
        return baselines[0]
    notice(console, f"{target.ip} is not in the baseline, so every open port on it counts as new",
           "rs.warn")
    return target.ip, set()


def _ip_order(ip: str | None) -> tuple:
    return (ip is None, ipaddress.ip_address(ip) if ip else 0)


def do_diff(console: Console, old_path: str, new_path: str) -> dict | None:
    """Compare two ``--json`` exports without touching the network.

    Exports of several hosts are matched up by address; a host in only one of them
    has every port opened or closed. Returns the ports that opened and closed and the
    findings that appeared and went away across every host, or None when either file
    is not an export (already reported).
    """
    old, new = load_exports(console, old_path), load_exports(console, new_path)
    if old is None or new is None:
        return None
    if len(old) == len(new) == 1:
        pairs = [(old[0], new[0])]
    else:
        before = {entry["ip"]: entry for entry in old}
        after = {entry["ip"]: entry for entry in new}
        nothing = {"ports": {}, "findings": [], "complete": True, "queued": None}
        pairs = [(before.get(ip, nothing | {"ip": ip}), after.get(ip, nothing | {"ip": ip}))
                 for ip in sorted(set(before) | set(after), key=_ip_order)]
    total: dict = {"opened": [], "closed": [], "new_findings": [], "resolved_findings": []}
    for then, now in pairs:
        if len(pairs) > 1:
            console.print()
            console.print(Text(now["ip"] or "unknown address", style="rs.head"))
            if then["queued"] is None or now["queued"] is None:
                notice(console, "only in the " + ("new" if then["queued"] is None else "old")
                                + " scan", "rs.warn")
        for key, value in _diff_host(console, then, now, alone=len(pairs) == 1).items():
            total[key] += value
    return total


def _diff_host(console: Console, old: dict, new: dict, alone: bool) -> dict:
    """What moved on one host between two exports."""
    if alone and old["ip"] != new["ip"]:
        notice(console, f"these are two different hosts: {old['ip']} and {new['ip']}", "rs.warn")
    if not (old["complete"] and new["complete"]):
        notice(console, "one of the scans was cut short, so a missing port may never have "
                        "been tried", "rs.warn")
    elif None not in (old["queued"], new["queued"]) and old["queued"] != new["queued"]:
        # shortcut: exports record how many ports were scanned, not which; compare
        # like with like until the export says which ports it covered.
        notice(console, f"the scans tried {old['queued']:,} and {new['queued']:,} ports, so a "
                        "port missing from one may not have been scanned", "rs.warn")
    opened = sorted(set(new["ports"]) - set(old["ports"]))
    closed = sorted(set(old["ports"]) - set(new["ports"]))
    console.print(changes_panel([new["ports"][port] for port in opened], closed,
                                "Changes between the scans"))

    def key(finding: Finding) -> tuple[str, int]:
        return finding.id, finding.port

    before = {key(finding) for finding in old["findings"]}
    after = {key(finding) for finding in new["findings"]}
    appeared = [finding for finding in new["findings"] if key(finding) not in before]
    resolved = sorted(before - after, key=lambda pair: (pair[1], pair[0]))
    if appeared:
        console.print()
        console.print(Text(f"New findings: {len(appeared):,}", style="rs.head"))
        console.print(findings_table(appeared))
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
    console.print()
    console.print(changes_panel([now[port] for port in changes["opened"]], changes["closed"]))
    return changes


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
    label = f"{target.ip}:{port}" if port else target.ip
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
    text = sys.stdin.read() if path == "-" else Path(path).read_text(encoding="utf-8-sig")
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
                         for host in sorted(hosts, key=lambda h: ipaddress.ip_address(h.ip))]
        else:
            target = resolve_or_report(console, spec)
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
               baselines: list[tuple[str | None, set[int]]] | None = None) -> list[HostScan]:
    """Ping (if asked), scan, audit and compare each host in turn.

    Stops after a host whose scan was interrupted. With more than one host, ends on a
    line that sums the run up.
    """
    scans: list[HostScan] = []
    started = time.perf_counter()
    for index, target in enumerate(targets):
        if index:
            console.print()
        if args.ping or args.tcp_ping:
            do_ping(console, target, args.count, args.interval, args.timeout_ms,
                    port=args.tcp_ping, nuke=args.nuke)
            console.print()
        view = do_scan(console, target, ports, args.workers, args.timeout,
                       not args.no_banner, args.rate, inspect=not args.no_audit, udp=args.udp)
        findings = [] if args.no_audit else do_audit(console, target, view, args.ignore)
        changes = None
        if baselines is not None:
            changes = do_compare(console, target, view, ports,
                                 baseline_for(console, target, baselines, len(targets) == 1))
        scans.append(HostScan(target, view, findings, changes))
        if not view.complete:
            break
    if len(scans) > 1:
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
                say(f"+{scan.target.ip}:{port}")
            for port in scan.changes["closed"]:
                say(f"-{scan.target.ip}:{port}")


def do_watch(console: Console, targets: list[Target], ports: list[int],
             args: argparse.Namespace,
             baselines: list[tuple[str | None, set[int]]] | None = None) -> int:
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
            previous = [(scan.target.ip, {result.port for result in scan.view.open_ports})
                        for scan in scans]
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
        ("loopback", "127.0.0.1"),
    ]
    try:
        _, _, addresses = socket.gethostbyname_ex(socket.gethostname())
        if addresses:
            rows.append(("all addresses", ", ".join(addresses)))
    except OSError:
        pass

    console.print(Text("This machine", style="rs.head"))
    console.print(kv_table([(label, Text(str(value))) for label, value in rows]))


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
                "message": {"text": f"{finding.title} on {target.ip}:{finding.port}"
                                    f"/{finding.proto}. {finding.detail}"},
                # A network endpoint is not a file, but code scanning wants a
                # physical location, so the endpoint doubles as the path.
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": {"uri": f"{target.ip}/{finding.proto}/{finding.port}"},
                        "region": {"startLine": 1},
                    },
                    "logicalLocations": [{
                        "fullyQualifiedName": f"{target.ip}:{finding.port}/{finding.proto}",
                        "kind": "resource",
                    }],
                }],
                "partialFingerprints": {
                    "redscan/v1": f"{finding.id}/{target.ip}/{finding.port}"},
            } for finding in findings],
        }],
    }


def _junit_suite(target: Target, view: ScanView, findings: list[Finding],
                 fail_on: str | None) -> ET.Element:
    """One host's audit as a JUnit test suite.

    Each open port is a test case, so a clean port shows up as a pass, and each finding
    is a case of its own: a failure when it is at ``fail_on`` or worse (every finding
    when no threshold is set), otherwise a pass with the finding in its output.
    """
    threshold = SEVERITIES.index(fail_on or "info")
    flagged = {(finding.port, finding.proto) for finding in findings}
    suite = ET.Element("testsuite", name=f"RedScan {target.ip}")
    cases = 0
    for result in sorted(view.open_ports + view.udp_open, key=lambda r: (r.proto, r.port)):
        if (result.port, result.proto) not in flagged:
            ET.SubElement(suite, "testcase", classname=f"redscan.{target.ip}",
                          name=f"{result.port}/{result.proto} {clean(result.service)}")
            cases += 1
    failures = 0
    for finding in findings:
        case = ET.SubElement(suite, "testcase", classname=f"redscan.{target.ip}",
                             name=f"{finding.id} on {finding.port}/{finding.proto}")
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
    return suite


def _xml(element: ET.Element) -> str:
    ET.indent(element)
    body = ET.tostring(element, encoding="unicode")
    return f'<?xml version="1.0" encoding="UTF-8"?>\n{body}\n'


def junit_report(target: Target, view: ScanView, findings: list[Finding],
                 fail_on: str | None = None) -> str:
    """One host's audit as JUnit XML, the format CI servers show as a test report."""
    return _xml(_junit_suite(target, view, findings, fail_on))


def junit_reports(scans: list[HostScan], fail_on: str | None = None) -> str:
    """Several hosts' audits as JUnit XML: a ``<testsuites>`` with a suite per host."""
    if len(scans) == 1:
        return junit_report(scans[0].target, scans[0].view, scans[0].findings, fail_on)
    root = ET.Element("testsuites", name="RedScan")
    for scan in scans:
        root.append(_junit_suite(scan.target, scan.view, scan.findings, fail_on))
    for count in ("tests", "failures", "errors"):
        root.set(count, str(sum(int(suite.get(count)) for suite in root)))
    return _xml(root)


def sarif_logs(scans: list[HostScan]) -> dict:
    """Several hosts' findings as one SARIF run."""
    logs = [sarif_log(scan.target, scan.findings) for scan in scans]
    log, runs = logs[0], [entry["runs"][0] for entry in logs]
    # shortcut: a rule keeps the severity of the first host it turned up on, so a rule
    # rated low on a LAN host and high on a public one shows as low; split runs if needed.
    rules = {rule["id"]: rule for run in runs for rule in run["tool"]["driver"]["rules"]}
    log["runs"][0]["tool"]["driver"]["rules"] = list(rules.values())
    log["runs"][0]["results"] = [result for run in runs for result in run["results"]]
    return log


def scan_payload(scan: HostScan, audited: bool) -> dict:
    """One host's results the way ``--json`` records them."""
    view, findings = scan.view, scan.findings
    payload = {
        "target": asdict(scan.target),
        "scanned": view.done,
        "queued": view.total,
        "elapsed_seconds": round(view.elapsed, 3),
        "counts": {
            "open": len(view.open_ports),
            "closed": view.closed,
            "filtered": view.filtered,
        },
        "open_ports": [asdict(p) for p in sorted(view.open_ports, key=lambda r: r.port)],
        "findings": [asdict(f) for f in findings],
    }
    if audited and view.done >= view.total:
        payload["risk"] = {"score": risk_score(findings), "level": risk_level(risk_score(findings))}
    if view.udp:
        payload["udp"] = [asdict(result) for result in view.udp]
    if scan.changes is not None:
        payload["changes_since_baseline"] = scan.changes
    return payload


def export_scans(console: Console, scans: list[HostScan], json_path: str | None = None,
                 csv_path: str | None = None, sarif_path: str | None = None,
                 html_path: str | None = None, markdown_path: str | None = None,
                 junit_path: str | None = None, audited: bool = False,
                 fail_on: str | None = None) -> bool:
    """Write a run's results in the requested formats. Returns False if any write failed.

    One host keeps the single-host shape of every format; several get a ``hosts`` list
    in JSON, a host column in CSV, a section each in HTML and Markdown and a suite each
    in JUnit. A bad path is reported rather than raised: the scan is already done, and
    however long it took, a typo in a filename should not end on a traceback.
    """
    ok = True
    if json_path:
        hosts = [scan_payload(scan, audited) for scan in scans]
        payload = hosts[0] if len(hosts) == 1 else {"redscan": __version__, "hosts": hosts}
        ok &= _save(console, "json", json_path, _text(json.dumps(payload, indent=2)))
    if csv_path:
        ok &= _save(console, "csv", csv_path, _csv(
            ["host", "port", "proto", "state", "service", "version", "latency_ms", "title",
             "banner"],
            [[scan.target.ip, result.port, result.proto, result.state, result.service,
              _spreadsheet_safe(result.version or ""), result.latency_ms,
              _spreadsheet_safe((result.http or {}).get("title") or ""),
              _spreadsheet_safe(result.banner or "")]
             for scan in scans
             for result in sorted(scan.view.open_ports + scan.view.udp_open,
                                  key=lambda r: (r.proto, r.port))]))
    if sarif_path:
        ok &= _save(console, "sarif", sarif_path, _text(json.dumps(sarif_logs(scans), indent=2)))
    if html_path:
        ok &= _save(console, "html", html_path, _text(html_page(scans, audited)))
    if markdown_path:
        ok &= _save(console, "markdown", markdown_path, _text(markdown_page(scans, audited)))
    if junit_path:
        ok &= _save(console, "junit", junit_path, _text(junit_reports(scans, fail_on)))
    return ok


def export_results(console: Console, target: Target, view: ScanView,
                   json_path: str | None, csv_path: str | None,
                   sarif_path: str | None = None,
                   findings: list[Finding] | tuple = (),
                   changes: dict | None = None, html_path: str | None = None,
                   audited: bool = False, markdown_path: str | None = None,
                   junit_path: str | None = None, fail_on: str | None = None) -> bool:
    """One host's results in the requested formats. Returns False if any write failed."""
    return export_scans(console, [HostScan(target, view, list(findings), changes)], json_path,
                        csv_path, sarif_path, html_path, markdown_path, junit_path, audited,
                        fail_on)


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
    """One host's report as a self-contained page: the same text the terminal shows."""
    return html_page([HostScan(target, view, findings, changes)], audited)


def html_page(scans: list[HostScan], audited: bool = False) -> str:
    """The report for every host, as one self-contained page."""
    report = Console(record=True, file=io.StringIO(), width=110, force_terminal=True,
                     color_system="truecolor", theme=THEME, highlight=False)
    # Not %Z: on Windows that is a long, localised zone name rather than an offset.
    stamp = datetime.now().astimezone().isoformat(" ", "minutes")
    report.print(Text(f"RedScan {__version__}, {stamp}", style="rs.muted"))
    for scan in scans:
        view = scan.view
        report.print()
        report.print(scan_summary(scan.target, view))
        # what do_audit printed
        if audited and (view.open_ports or view.udp_open) and view.done >= view.total:
            report.print()
            report.print(audit_panel(view.open_ports, scan.findings))
        if scan.changes is not None:
            now = {result.port: result for result in view.open_ports}
            report.print()
            report.print(changes_panel([now[port] for port in scan.changes["opened"]],
                                       scan.changes["closed"]))
    if len(scans) > 1:
        report.print()
        report.print(run_summary([scan.view for scan in scans],
                                 [finding for scan in scans for finding in scan.findings]
                                 if audited else None))
    # Target addresses came out of the resolver, so they are bare: nothing to escape.
    title = scans[0].target.ip if len(scans) == 1 else f"{len(scans)} hosts"
    return report.export_html(theme=MONOKAI, code_format=HTML_PAGE.format(title=title))


def _code(text: object) -> str:
    """Remote text as a Markdown code span, where it can be nothing but text.

    No images or links to load, no HTML, and no @mention to go off when the report is
    pasted into an issue. A backtick would end the span and a pipe the table cell.
    """
    safe = clean(str(text), 1000).replace("`", "'").replace("|", "¦")
    return f"`{safe}`" if safe else "-"


def _rows(header: list[str], rows: list[list]) -> list[str]:
    return ["| " + " | ".join(map(str, row)) + " |"
            for row in (header, ["---"] * len(header), *rows)] + [""]


def markdown_page(scans: list[HostScan], audited: bool = False) -> str:
    """The report for every host as Markdown: one host as before, several in sections."""
    if len(scans) == 1:
        scan = scans[0]
        return markdown_report(scan.target, scan.view, scan.findings, scan.changes, audited)
    stamp = datetime.now().astimezone().isoformat(" ", "minutes")
    lines = [f"# RedScan report: {len(scans)} hosts", "", f"RedScan {__version__}, {stamp}.", "",
             *_rows(["Host", "Open ports", "Findings", "Risk"],
                    [[_code(scan.target.label), len(scan.view.open_ports), len(scan.findings),
                      f"{risk_score(scan.findings)}/100" if audited and scan.view.complete
                      else "-"] for scan in scans])]
    for scan in scans:
        section = markdown_report(scan.target, scan.view, scan.findings, scan.changes, audited)
        # Every remote value sits inside a code span or a table cell, so a line that
        # starts with # is one of our headings: push each down a level.
        lines += [f"#{line}" if line.startswith("#") else line for line in section.splitlines()]
        lines.append("")
    return "\n".join(lines)


def markdown_report(target: Target, view: ScanView, findings: list[Finding],
                    changes: dict | None = None, audited: bool = False) -> str:
    """The scan as Markdown, for pasting into a ticket or a wiki."""
    ports = sorted(view.open_ports, key=lambda result: result.port) + view.udp_open
    stamp = datetime.now().astimezone().isoformat(" ", "minutes")
    lines = [f"# RedScan report: {_code(target.label)}", "",
             f"RedScan {__version__}, {stamp}. {view.done:,} of {view.total:,} ports scanned: "
             f"{len(ports):,} open, {view.closed:,} closed, {view.filtered:,} filtered.", ""]
    if view.done < view.total:
        lines += ["**The scan was cut short, so this is only part of the picture.**", ""]
    if ports:
        lines += ["## Open ports", "", *_rows(
            ["Port", "Service", "Version", "Latency", "Title", "Banner"],
            [[r.port if r.proto == "tcp" else f"{r.port}/udp", _code(r.service),
              _code(r.version or ""),
              "-" if r.latency_ms is None else f"{r.latency_ms:.1f} ms",
              _code((r.http or {}).get("title") or ""), _code(r.banner or "")] for r in ports])]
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
                  _code(tls["issuer"] or ""), tls["expires"] or "-",
                  "trusted" if tls["trusted"] else _code(tls["trust_error"])]
                 for port, tls in with_tls])]
        score = risk_score(findings)
        lines += ["## Findings", "", f"**Risk score: {score}/100, {risk_level(score)}.**", ""]
        for finding in findings:
            refs = [f"`{finding.id}`", *filter(None, (finding.attack, finding.cwe))]
            where = finding.port if finding.proto == "tcp" else f"{finding.port}/udp"
            lines += [f"### {finding.severity.upper()}: {finding.title} (port {where})", "",
                      _code(finding.detail), "", f"- **Fix:** {finding.fix}",
                      f"- **Rule:** {', '.join(refs)}", ""]
        if not findings:
            lines += ["Nothing here trips a rule.", ""]
    return "\n".join(lines)


# --- Interactive menu ---------------------------------------------------------

def show_menu(console: Console) -> None:
    console.print(Text(f"RedScan {__version__}", style="rs.accent"))
    console.print()
    for key, label, blurb in MENU:
        console.print(Text.assemble(f"  {key}  ", (f"{label:<15}", "rs.key"), (blurb, "rs.muted")))
    console.print()


def ask(console: Console, prompt: str, default: str = "") -> str:
    """Prompt for one line; empty input falls back to ``default``."""
    suffix = f" [{default}]" if default else ""
    try:
        answer = console.input(Text(f"{prompt}{suffix}: "))
    except (EOFError, KeyboardInterrupt):
        return ""
    return answer.strip() or default


def resolve_or_report(console: Console, host: str) -> Target | None:
    try:
        with console.status(f"resolving {host}"):
            return resolve(host)
    except ValueError as exc:
        notice(console, str(exc), "rs.bad")
        return None


def interactive(console: Console, args: argparse.Namespace) -> int:
    """Menu loop for when RedScan is launched without arguments."""
    while True:
        show_menu(console)
        choice = ask(console, "Choice", "1").lower()
        console.print()

        # Enter picks the default, so nothing back means Ctrl+C or the end of input.
        # Treating that as a bad selection re-asked forever, flat out, on a closed stdin.
        if not choice or choice in {"q", "quit", "exit"}:
            return 0

        if choice == "7":
            do_network_info(console)
            console.print()
            continue

        if choice == "8":
            subnet = ask(console, "Subnet", f"{local_ip()}/24")
            swept = do_discover(console, subnet, args.timeout_ms,
                                min(args.workers, SWEEP_WORKERS)) if subnet else None
            if swept:
                export_hosts(console, *swept, args.json, args.csv)
            console.print()
            continue

        if choice not in {"1", "2", "3", "4", "5", "6"}:
            notice(console, f"unknown selection {choice!r}", "rs.bad")
            continue

        host = ask(console, "Host or IP", "127.0.0.1")
        if not host:
            continue
        target = resolve_or_report(console, host)
        if target is None:
            continue

        spec = {"1": "top", "6": "top", "3": "full"}.get(choice, "")
        if choice == "2":
            spec = ask(console, "Ports (22,80,443 or 1-1024 or web)", "1-1024")
            if not spec:
                continue
        try:
            ports = port_list(spec, args.exclude) if spec else []
        except ValueError as exc:
            notice(console, str(exc), "rs.bad")
            continue

        if choice in {"4", "6"}:
            count = 0 if choice == "4" else 4
            pings = do_ping(console, target, count, args.interval, args.timeout_ms,
                            nuke=args.nuke)
            if choice == "4":   # the recon combo exports its scan instead
                export_pings(console, target, *pings, args.json, args.csv)
        if choice == "5":
            port_text = ask(console, "TCP port", "443")
            if not port_text:
                continue
            try:
                tcp_port = PORT_NUMBER(port_text)
            except argparse.ArgumentTypeError:
                notice(console, f"not a port: {port_text!r}", "rs.bad")
                continue
            pings = do_ping(console, target, args.count or 4, args.interval,
                            args.timeout_ms, port=tcp_port, nuke=args.nuke)
            export_pings(console, target, *pings, args.json, args.csv, tcp_port)

        if ports:
            view = do_scan(console, target, ports, args.workers,
                           args.timeout, not args.no_banner, args.rate,
                           inspect=not args.no_audit, udp=args.udp)
            findings = [] if args.no_audit else do_audit(console, target, view, args.ignore)
            export_results(console, target, view, args.json, args.csv,
                           args.sarif, findings, html_path=args.html,
                           audited=not args.no_audit, markdown_path=args.markdown,
                           junit_path=args.junit, fail_on=args.fail_on)

        console.print()


# --- Argument parsing ---------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="redscan",
        description="Port scanner (TCP and UDP), pinger and exposure audit.",
        epilog="Run with no arguments for the interactive menu.",
    )
    parser.add_argument("targets", nargs="*", metavar="target",
                        help="hosts, addresses or subnets such as 192.168.1.0/24. Subnets "
                             "on their own list their live hosts; with -p, those hosts are "
                             "scanned too")
    parser.add_argument("-iL", "--input-list", metavar="FILE",
                        help="read more targets from a file, one or more per line, # for "
                             "comments; - reads standard input")
    parser.add_argument("--all-hosts", action="store_true",
                        help="with a subnet, scan every address in it rather than only the "
                             "ones that answer ping")
    parser.add_argument("-p", "--ports",
                        help="ports: '22,80,443', '1-1024', or a group: top (the default), "
                             "full, " + ", ".join(PORT_GROUPS))
    parser.add_argument("-x", "--exclude", metavar="PORTS",
                        help="ports to leave out, same syntax as --ports")
    parser.add_argument("-U", "--udp", action="store_true",
                        help="also probe UDP services: DNS, NTP, NetBIOS, SNMP, SSDP, mDNS "
                             "and memcached")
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
    # Accepted and ignored: 1.x scripts and CI jobs pass it, and there is nothing left to skip.
    parser.add_argument("--no-anim", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--nuke", action="store_true",
                        help="when a pinged host goes offline, play an ASCII detonation over "
                             "it; on its own, preview the detonation and exit")
    parser.add_argument("--color", choices=("auto", "always", "never"), default="auto",
                        help="colour output (default: auto, which honours NO_COLOR)")
    parser.add_argument("-q", "--quiet", action="store_true",
                        help="print only results, one per line: host:port for open ports, "
                             "an address per live host, a summary for pings")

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
                             "between the --diff files, or between two --watch passes")
    parser.add_argument("--watch", metavar="SECONDS",
                        type=_ranged(float, 1.0, 604800.0, "seconds, from 1 up to a week"),
                        help="scan again every SECONDS and report the ports that opened or "
                             "closed since the pass before, until Ctrl+C")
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
    subnets = [spec for spec in specs if "/" in spec]
    # Subnets and nothing else, and no ports asked for: list the live hosts, as 1.x did.
    sweep = bool(specs) and len(subnets) == len(specs) and not args.ports and not args.all_hosts
    if args.no_audit and (args.fail_on or args.sarif or args.junit):
        # A pipeline gate that passes because nothing was checked is worse than none.
        parser.error("--fail-on, --sarif and --junit need the audit: drop --no-audit")
    if (sweep or args.ping_only) and (args.sarif or args.html or args.markdown or args.fail_on
                                      or args.junit):
        what = "a subnet sweep finds hosts" if sweep else "--ping-only scans nothing"
        parser.error(f"{what}: --sarif, --junit, --html, --markdown and --fail-on "
                     "are for port scans")
    if args.diff and (specs or args.baseline or args.json or args.csv or args.sarif
                      or args.html or args.markdown or args.junit):
        parser.error("--diff compares two files and scans nothing: "
                     "give it no target, baseline or exports")
    if args.baseline and (not specs or sweep or args.ping_only):
        parser.error("--baseline compares port scans: give it hosts to scan, or -p with a subnet")
    if args.ping_only and not sweep and (len(specs) != 1 or subnets):
        parser.error("--ping-only pings one host; to ping a whole subnet, give just the subnet")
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
    console = build_console(args.color, args.quiet)
    launched_bare = not argv

    if args.list_rules:
        console.print(rules_panel(RULES.values()))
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
            exported = export_hosts(console, ", ".join(labels), found, finished,
                                    args.json, args.csv)
            return 130 if not finished else 0 if exported else 1

        if args.ping_only:
            target = resolve_or_report(console, specs[0])
            if target is None:
                return 2
            pings = do_ping(console, target, args.count, args.interval, args.timeout_ms,
                            port=args.tcp_ping, nuke=args.nuke)
            return 0 if export_pings(console, target, *pings, args.json, args.csv,
                                     args.tcp_ping) else 1

        try:
            ports = port_list(args.ports or "top", args.exclude)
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
        exported = export_scans(console, scans, args.json, args.csv, args.sarif, args.html,
                                args.markdown, args.junit, not args.no_audit, args.fail_on)
        if len(scans) < len(targets) or not scans[-1].view.complete:
            return 130
        findings = [finding for scan in scans for finding in scan.findings]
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
