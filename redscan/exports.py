"""Writing a run down: JSON, CSV, SARIF, JUnit, HTML and Markdown."""

from __future__ import annotations

import csv
import io
import json
import sys
import xml.etree.ElementTree as ET
from collections.abc import Iterable
from dataclasses import asdict, dataclass, field
from datetime import datetime
from pathlib import Path
from urllib.parse import quote

from rich.console import Console
from rich.text import Text

from . import __version__
from .attack import TECHNIQUES, attack_path, worst
from .page import html_page
from .pci import SCOPE, VERSION as PCI_VERSION, pci_gaps
from .plan import Shared, by_problem, fix_plan, shared_problems, tls_grades
from .audit import SEVERITIES, Finding, rule_fix
from .net import Host, PingStats, Pong, Target, address_order, clean, endpoint, port_spec
from .ui import (CUT_SHORT, ScanView, notice, plural, ports_and_details, risk_level,
                 risk_score)


@dataclass
class HostScan:
    """One host's part of a run: what was scanned, what it found, what changed."""

    target: Target
    view: ScanView
    findings: list[Finding] = field(default_factory=list)
    changes: dict | None = None
    pci: bool = False            # --pci: say which PCI DSS requirements the findings bear on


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
    return _sarif([(target, findings)])


def sarif_logs(scans: list[HostScan]) -> dict:
    """Several hosts' findings as one SARIF run."""
    return _sarif([(scan.target, scan.findings) for scan in scans])


def _sarif(hosts: list[tuple[Target, list[Finding]]]) -> dict:
    # SARIF gives a rule one severity, and code scanning sorts alerts by it, so a rule
    # that is low on a LAN host and high on a public one must read high. Each result
    # keeps its own level.
    rules: dict[str, Finding] = {}
    for _, findings in hosts:
        for finding in findings:
            held = rules.get(finding.id)
            if held is None or SEVERITIES.index(finding.severity) > SEVERITIES.index(held.severity):
                rules[finding.id] = finding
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
                    "help": {"text": rule_fix(rule)},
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
                "message": {"text": f"{finding.title} on {endpoint(target.ip, finding.port)}"
                                    f"/{finding.proto}. {finding.detail}"},
                # A network endpoint is not a file, but code scanning wants a
                # physical location, so the endpoint doubles as the path.
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": {"uri": f"{quote(target.ip, safe='')}"
                                                    f"/{finding.proto}/{finding.port}"},
                        "region": {"startLine": 1},
                    },
                    "logicalLocations": [{
                        "fullyQualifiedName": f"{endpoint(target.ip, finding.port)}"
                                              f"/{finding.proto}",
                        "kind": "resource",
                    }],
                }],
                "partialFingerprints": {
                    "redscan/v1": f"{finding.id}/{target.ip}/{finding.port}"},
            } for target, findings in hosts for finding in findings],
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
    errors = int(not view.complete)
    if errors:      # no findings from a scan cut short must not read as a green build
        case = ET.SubElement(suite, "testcase", classname=f"redscan.{target.ip}", name="scan")
        where = f"while inspecting {plural(len(view.open_ports), 'open port')}" if view.stopped \
            else f"after {view.done:,} of {view.total:,} ports"
        ET.SubElement(case, "error", type="interrupted", message=f"the scan stopped {where}")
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


def scan_payload(scan: HostScan, audited: bool) -> dict:
    """One host's results the way ``--json`` records them."""
    view, findings = scan.view, scan.findings
    payload = {
        "target": asdict(scan.target),
        "scanned": view.done,
        "queued": view.total,
        **({"ports_queued": port_spec(view.ports)} if view.ports else {}),
        "elapsed_seconds": round(view.elapsed, 3),
        "counts": {
            "open": len(view.open_ports),
            "closed": view.closed,
            "filtered": view.filtered,
        },
        "open_ports": [asdict(p) for p in sorted(view.open_ports, key=lambda r: r.port)],
        "findings": [asdict(f) for f in findings],
    }
    if audited and view.complete:
        payload["risk"] = {"score": risk_score(findings), "level": risk_level(risk_score(findings))}
        payload["attack_path"] = [
            {"tactic": tactic, "worst": worst(found),
             "techniques": sorted({finding.attack for finding in found}),
             "findings": sorted({finding.id for finding in found})}
            for tactic, found in attack_path(findings)]
        payload["fix_plan"] = [
            {"fix": step.fix, "port": step.port, "proto": step.proto,
             "findings": [finding.id for finding in step.findings], "points": step.points,
             "risk_after": step.risk_after}
            for step in fix_plan(findings)]
        if scan.pci:
            payload["pci_dss"] = {"version": PCI_VERSION, "requirements": [
                {"id": req.id, "asks": req.asks, "worst": worst(found),
                 "findings": sorted({finding.id for finding in found})}
                for req, found in pci_gaps(findings, not scan.target.is_private)]}
        grades = tls_grades(view.open_ports, findings)
        if grades:
            payload["tls_grades"] = {str(port): grade for port, grade in sorted(grades.items())}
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
        payload = hosts[0]
        if len(hosts) > 1:
            payload = {"redscan": __version__, "hosts": hosts}
            if audited:
                payload["shared_findings"] = [
                    {"id": problem.worst.id, "title": problem.worst.title,
                     "worst": problem.worst.severity, "fix": problem.fix,
                     "hosts": list(problem.hosts), "points": problem.points}
                    for problem in _shared(scans)]
        ok &= _save(console, "json", json_path, json.dumps(payload, indent=2))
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
        ok &= _save(console, "sarif", sarif_path, json.dumps(sarif_logs(scans), indent=2))
    if html_path:
        ok &= _save(console, "html", html_path, html_page(scans, audited))
    if markdown_path:
        ok &= _save(console, "markdown", markdown_path, markdown_page(scans, audited))
    if junit_path:
        ok &= _save(console, "junit", junit_path, junit_reports(scans, fail_on))
    return ok


def export_results(console: Console, target: Target, view: ScanView,
                   json_path: str | None, csv_path: str | None,
                   sarif_path: str | None = None,
                   findings: list[Finding] | tuple = (),
                   changes: dict | None = None, html_path: str | None = None,
                   audited: bool = False, markdown_path: str | None = None,
                   junit_path: str | None = None, fail_on: str | None = None,
                   pci: bool = False) -> bool:
    """One host's results in the requested formats. Returns False if any write failed."""
    return export_scans(console, [HostScan(target, view, list(findings), changes, pci)], json_path,
                        csv_path, sarif_path, html_path, markdown_path, junit_path, audited,
                        fail_on)


def export_hosts(console: Console, subnet: str, found: list[Host], finished: bool,
                 json_path: str | None, csv_path: str | None) -> bool:
    """Write a sweep's live hosts. Returns False if any write failed."""
    hosts = sorted(found, key=lambda host: address_order(host.ip))
    ok = True
    if json_path:
        payload = {"subnet": subnet, "complete": finished, "hosts": [
            {"ip": host.ip, "name": host.name, "latency_ms": host.pong.latency_ms,
             "ttl": host.pong.ttl} for host in hosts]}
        ok &= _save(console, "json", json_path, json.dumps(payload, indent=2))
    if csv_path:
        # A PTR name is remote text, as able to be a formula as any banner.
        ok &= _save(console, "csv", csv_path, _csv(
            ["ip", "name", "latency_ms", "ttl"],
            [[host.ip, _spreadsheet_safe(host.name or ""), host.pong.latency_ms, host.pong.ttl]
             for host in hosts]))
    return ok


def pings_payload(target: Target, stats: PingStats, history: Iterable[Pong],
                  port: int | None = None) -> dict:
    return {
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


def export_pings(console: Console, target: Target, stats: PingStats, history: list[Pong],
                 json_path: str | None, csv_path: str | None,
                 port: int | None = None) -> bool:
    """Write a ping run, reply by reply. Returns False if any write failed."""
    ok = True
    if json_path:
        payload = pings_payload(target, stats, history, port)
        ok &= _save(console, "json", json_path, json.dumps(payload, indent=2))
    if csv_path:
        ok &= _save(console, "csv", csv_path, _csv(
            ["seq", "latency_ms", "ttl", "error"],
            [[pong.seq, pong.latency_ms, pong.ttl, pong.error] for pong in history]))
    return ok


def _save(console: Console, kind: str, where: str, content: str) -> bool:
    """Write one export, reporting rather than raising on a bad path. ``-`` is stdout."""
    data = content.encode("utf-8")      # bytes, so no platform rewrites the line ends
    if where == "-":
        sys.stdout.flush()
        sys.stdout.buffer.write(data)
        sys.stdout.buffer.flush()
        return True
    path = Path(where)
    try:
        path.write_bytes(data)
    except OSError as exc:
        notice(console, f"could not write {path}: {exc.strerror or exc}", "rs.bad")
        return False
    # One unbroken line, and a link where the terminal takes them, so it can be opened.
    path = path.resolve()
    console.print(Text.assemble((f"{kind} written to ", "rs.good"),
                                (str(path), f"link {path.as_uri()}")), soft_wrap=True)
    return True


def _csv(header: list[str], rows: list[list]) -> str:
    out = io.StringIO()
    writer = csv.writer(out)            # CRLF after every row, as RFC 4180 has it
    writer.writerow(header)
    writer.writerows(rows)
    return out.getvalue()


def html_report(target: Target, view: ScanView, findings: list[Finding],
                changes: dict | None = None, audited: bool = False) -> str:
    """One host's report as a self-contained page."""
    return html_page([HostScan(target, view, findings, changes)], audited)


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


def _shared(scans: list[HostScan]) -> list[Shared]:
    """What the hosts that were scanned to the end have in common."""
    return shared_problems((scan.target.ip, scan.findings) for scan in scans if scan.view.complete)


def markdown_page(scans: list[HostScan], audited: bool = False) -> str:
    """The report for every host as Markdown: one host as before, several in sections."""
    if len(scans) == 1:
        scan = scans[0]
        return markdown_report(scan.target, scan.view, scan.findings, scan.changes, audited,
                               scan.pci)
    stamp = datetime.now().astimezone().isoformat(" ", "minutes")
    lines = [f"# RedScan report: {len(scans)} hosts", "", f"RedScan {__version__}, {stamp}.", "",
             *_rows(["Host", "Open ports", "Findings", "Risk"],
                    [[_code(scan.target.label), len(scan.view.open_ports),
                      len(scan.findings) if audited and scan.view.complete else "-",
                      f"{risk_score(scan.findings)}/100" if audited and scan.view.complete
                      else "-"] for scan in scans])]
    shared = _shared(scans) if audited else []
    if shared:
        lines += ["## Shared problems", "", *_rows(
            ["Worst", "Hosts", "What", "Fix", "Where"],
            [[problem.worst.severity, len(problem.hosts),
              f"{problem.worst.title} (`{problem.worst.id}`)", problem.fix,
              ", ".join(problem.hosts)] for problem in shared])]
    for scan in scans:
        section = markdown_report(scan.target, scan.view, scan.findings, scan.changes, audited,
                                  scan.pci)
        # Every remote value sits inside a code span or a table cell, so a line that
        # starts with # is one of our headings: push each down a level.
        lines += [f"#{line}" if line.startswith("#") else line for line in section.splitlines()]
        lines.append("")
    return "\n".join(lines)


def markdown_report(target: Target, view: ScanView, findings: list[Finding],
                    changes: dict | None = None, audited: bool = False,
                    pci: bool = False) -> str:
    """The scan as Markdown, for pasting into a ticket or a wiki."""
    ports = sorted(view.open_ports, key=lambda result: result.port) + view.udp_open
    stamp = datetime.now().astimezone().isoformat(" ", "minutes")
    lines = [f"# RedScan report: {_code(target.label)}", "",
             f"RedScan {__version__}, {stamp}. {view.done:,} of {view.total:,} ports scanned: "
             f"{len(ports):,} open, {view.closed:,} closed, {view.filtered:,} filtered.", ""]
    if not view.complete:
        lines += [f"**{CUT_SHORT}**", ""]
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
    if audited and ports and view.complete:     # what do_audit printed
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
        for group in by_problem(findings):
            finding = group[0]
            ports_, details = ports_and_details(group)
            refs = [f"`{finding.id}`", *filter(None, (finding.attack, finding.cwe))]
            where = ", ".join(port.removesuffix("/tcp") for port in ports_)
            lines += [f"### {finding.severity.upper()}: {finding.title} "
                      f"(port{'s' if len(group) > 1 else ''} {where})", "",
                      "\n\n".join(map(_code, details)), "", f"- **Fix:** {finding.fix}",
                      f"- **Rule:** {', '.join(refs)}", ""]
        if not findings:
            lines += ["Nothing here trips a rule.", ""]
        path = attack_path(findings)
        if path:
            lines += ["## Attack path (MITRE ATT&CK)", "", *_rows(
                ["Tactic", "Worst", "Techniques"],
                [[tactic, worst(found), ", ".join(
                    f"{tid} {TECHNIQUES[tid][0]}" for tid in sorted({f.attack for f in found}))]
                 for tactic, found in path])]
        if pci:
            gaps = pci_gaps(findings, not target.is_private)
            lines += [f"## PCI DSS {PCI_VERSION}", "", SCOPE, "", *(_rows(
                ["Requirement", "What it asks", "Worst", "Findings"],
                [[req.id, req.asks, worst(found),
                  ", ".join(f"`{id_}`" for id_ in sorted({f.id for f in found}))]
                 for req, found in gaps])
                if gaps else ["No finding here bears on a requirement.", ""])]
        steps = [step for step in fix_plan(findings) if step.points]
        if len(steps) > 1:
            lines += ["## Fix first", "", *_rows(
                ["#", "Port", "Fix", "Clears", "Risk after"],
                [[n, f"{step.port}/{step.proto}", step.fix,
                  ", ".join(f"`{f.id}`" for f in step.findings), f"{step.risk_after}/100"]
                 for n, step in enumerate(steps, start=1)])]
    return "\n".join(lines)
