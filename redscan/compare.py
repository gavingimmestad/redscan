"""Reading earlier exports back, and saying what changed: --baseline and --diff."""

from __future__ import annotations

import ipaddress
import json
from pathlib import Path

from rich.console import Console
from rich.text import Text

from .audit import SEVERITIES, Finding
from .net import PortResult, Target, address_order, clean, parse_ports
from .ui import ScanView, changes_panel, findings_table, notice

# A host from an earlier export: its address, the ports open then, and the ports that
# scan tried (None for an export from before 2.3.0, which only kept a count).
Baseline = tuple[str | None, set[int], set[int] | None]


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
    covered = data.get("ports_queued")      # missing from exports before 2.3.0
    covered = set(parse_ports(covered)) if isinstance(covered, str) and covered.strip() else None
    if not all(isinstance(count, (int, type(None))) for count in (scanned, queued)):
        raise ValueError("not a count of ports")
    udp = {int(entry["port"]) for entry in data.get("udp") or []}
    return {"ip": ip, "ports": ports, "findings": findings,
            "complete": scanned == queued, "queued": queued, "covered": covered,
            "udp": udp, "audited": "risk" in data or bool(findings)}


def load_exports(console: Console, path: str, what: str = "") -> list[dict] | None:
    """The hosts an earlier ``--json`` export recorded: addresses, open ports, findings.

    Reads both shapes, one host or ``{"hosts": [...]}``. Returns None, having said why,
    when the file cannot be read or is not an export. Everything in it is treated as
    untrusted, the way a banner is.
    """
    try:
        data = json.loads(Path(path).read_bytes())    # bytes, so UTF-16 from PowerShell works
        hosts = data["hosts"] if isinstance(data, dict) and "hosts" in data else [data]
        if not isinstance(hosts, list) or not hosts:
            raise ValueError("no hosts")
        return [_export_entry(host) for host in hosts]
    except OSError as exc:
        notice(console, f"could not read {what}{path}: {exc.strerror or exc}", "rs.bad")
    except (ValueError, KeyError, TypeError, AttributeError, OverflowError, RecursionError):
        notice(console, f"{path} is not a RedScan --json export", "rs.bad")
    return None


def load_baseline(console: Console, path: str) -> list[Baseline] | None:
    """Each host's address, open ports and scanned ports from an earlier ``--json`` export.

    Read before the scan, so a typo in the path costs a second, not a full sweep.
    Returns None, having said why, when the file is not a RedScan export.
    """
    exports = load_exports(console, path, "baseline ")
    return None if exports is None else [(entry["ip"], set(entry["ports"]), entry["covered"])
                                         for entry in exports]


def baseline_for(console: Console, target: Target, baselines: list[Baseline],
                 alone: bool) -> Baseline:
    """The baseline entry to hold ``target`` up against.

    Matched by address. One host then and one host now are compared whatever their
    addresses (do_compare says so when they differ). A host the baseline never saw
    starts from nothing, so every port open on it counts as new.
    """
    for entry in baselines:
        if entry[0] == target.ip:
            return entry
    if alone and len(baselines) == 1:
        return baselines[0]
    notice(console, f"{target.ip} is not in the baseline, so every open port on it counts as new",
           "rs.warn")
    return target.ip, set(), None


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
        nothing = {"ports": {}, "findings": [], "complete": True, "queued": None, "covered": None,
                   "udp": None, "audited": True}
        pairs = [(before.get(ip, nothing | {"ip": ip}), after.get(ip, nothing | {"ip": ip}))
                 for ip in sorted(set(before) | set(after), key=address_order)]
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
    # Exports from 2.3.0 on say which ports they tried; older ones only how many.
    both = old["covered"] is not None and new["covered"] is not None
    if not (old["complete"] and new["complete"]):
        notice(console, "one of the scans was cut short, so a missing port may never have "
                        "been tried", "rs.warn")
    elif not both and None not in (old["queued"], new["queued"]) \
            and old["queued"] != new["queued"]:
        notice(console, f"the scans tried {old['queued']:,} and {new['queued']:,} ports, so a "
                        "port missing from one may not have been scanned", "rs.warn")
    opened = set(new["ports"]) - set(old["ports"])
    closed = set(old["ports"]) - set(new["ports"])
    # A port only one scan tried neither opened nor closed, as far as anyone knows.
    unseen = (opened - old["covered"]) | (closed - new["covered"]) if both else set()
    opened, closed = sorted(opened - unseen), sorted(closed - unseen)
    console.print(changes_panel([new["ports"][port] for port in opened], closed,
                                "Changes between the scans"))
    if unseen:
        notice(console, "left out, as only one of the scans tried them: "
                        + ", ".join(map(str, sorted(unseen))), "rs.warn")

    if not (old["audited"] and new["audited"]):
        notice(console, "findings are not compared, as not both of the scans were audited",
               "rs.warn")
        return {"opened": opened, "closed": closed, "new_findings": [], "resolved_findings": []}

    def key(finding: Finding) -> tuple[str, int, str]:
        return finding.id, finding.port, finding.proto

    def tried(port: int, proto: str) -> bool:
        if proto == "udp":
            return None in (old["udp"], new["udp"]) or port in old["udp"] & new["udp"]
        return not both or (port in old["covered"] and port in new["covered"])

    before = {key(finding) for finding in old["findings"]}
    after = {key(finding) for finding in new["findings"]}
    appeared = [finding for finding in new["findings"]
                if key(finding) not in before and tried(finding.port, finding.proto)]
    resolved = sorted(((rule, port) for rule, port, proto in before - after
                       if tried(port, proto)), key=lambda pair: (pair[1], pair[0]))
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
               baseline: Baseline) -> dict | None:
    """Show what changed since the baseline. Only ports scanned both times count."""
    if view.done < view.total:
        notice(console, "the scan was cut short, so there is nothing to compare", "rs.warn")
        return None
    ip, before, covered = baseline
    if ip and ip != target.ip:
        notice(console, f"the baseline was recorded against {ip}, not {target.ip}", "rs.warn")
    now = {result.port: result for result in view.open_ports}
    opened = set(now) - before
    unseen = opened - covered if covered is not None else set()
    changes = {"opened": sorted(opened - unseen),
               "closed": sorted((before & set(ports)) - set(now))}
    console.print()
    console.print(changes_panel([now[port] for port in changes["opened"]], changes["closed"]))
    if unseen:
        notice(console, "open now, but the baseline never tried them: "
                        + ", ".join(map(str, sorted(unseen))), "rs.warn")
    return changes
