"""The web report: every host of a run on one page that needs nothing else to be read.

The page is built as a tree and not as a string, so that ElementTree escapes whatever the
far end sent. Its security policy is the second lock: it may load nothing and run nothing.
"""

from __future__ import annotations

import xml.etree.ElementTree as ET
from collections import Counter
from collections.abc import Iterable
from datetime import datetime
from typing import TYPE_CHECKING

from . import __version__
from .attack import TACTICS, TECHNIQUES, attack_path, worst
from .audit import SEVERITIES, Finding
from .net import SERVICES, PortResult, address_order
from .pci import SCOPE, VERSION as PCI_VERSION, pci_gaps
from .plan import (RISK_LEVELS, RISK_WEIGHT, by_problem, fix_plan, plan_headline, risk_level,
                   risk_score, shared_problems, tls_grades)
from .ui import (CUT_SHORT, SILENT, details, ms, plural, port_label, port_order,
                 ports_and_details, run_summary, scan_tally, target_line, udp_tally)

if TYPE_CHECKING:
    from .exports import HostScan

POLICY = "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'"

# Severity runs from dark to light as well as by hue, so it holds up for colour-blind eyes.
# On paper it is always the light theme.
STYLE = """
:root { color-scheme: light dark; --bg: #fff; --ink: #17191e; --muted: #5a606b; --line: #dcdfe4;
  --track: #eceef1; --link: #1b5e82; --label: #fff; --critical: #860c1e; --high: #cf3f1d;
  --medium: #f0b02e; --low: #26789f; --info: #5a606b; }
@media screen and (prefers-color-scheme: dark) { :root { --bg: #131417; --ink: #e9eaed;
  --muted: #a2a8b3; --line: #30343a; --track: #26292e; --link: #7cc7ea; --label: #131417;
  --critical: #d9363e; --high: #fb9150; --medium: #ffe28f; --low: #4fa9d3; --info: #a2a8b3; } }
* { box-sizing: border-box; }
body { margin: 0 auto; max-width: 1040px; padding: 28px 20px 56px; background: var(--bg);
  color: var(--ink); font: 16px/1.55 system-ui, "Segoe UI", sans-serif; overflow-wrap: anywhere; }
h1, h2, h3, h4 { line-height: 1.25; margin: 0; }
h1 { font-size: 2rem; }
h2 { font-size: 1.5rem; margin-top: 44px; }
h3 { font-size: 1.15rem; margin-top: 32px; }
article h3, article h4 { font-size: 1.05rem; margin: 0; }
p { margin: 6px 0; max-width: 46rem; }
a { color: var(--link); }
code { font: .92em ui-monospace, "Cascadia Mono", Consolas, Menlo, monospace; }
code.port { white-space: nowrap; }
.muted, small { color: var(--muted); }
.note { font-weight: 600; }
.host { border-top: 3px solid var(--line); margin-top: 56px; }
.host h2 { margin-top: 24px; }
.critical { background: var(--critical); }
.high { background: var(--high); }
.medium { background: var(--medium); }
.low { background: var(--low); }
.info { background: var(--info); }
.chip { display: inline-block; padding: 1px 8px; margin: 2px 6px 2px 0; border-radius: 4px;
  color: var(--label); font-size: .82rem; font-weight: 700; }
.chip.critical { color: #fff; }
.chip.medium { color: #17191e; }
.score { margin: 24px 0 8px; }
.score > p:first-child { font-size: 1.35rem; font-weight: 700; margin: 0; }
.score strong { font-size: 4.2rem; line-height: 1; }
.bar { display: block; height: 8px; border-radius: 4px; background: var(--track);
  overflow: hidden; }
.bar i { display: block; height: 100%; }
.meter { display: flex; gap: 3px; margin: 10px 0 12px; font-size: .85rem; color: var(--muted); }
.meter .bar { height: 14px; border-radius: 3px; margin-bottom: 4px; }
.meter .now { color: var(--ink); font-weight: 700; }
.risk { display: grid; grid-template-columns: minmax(48px, 1fr) 6.2rem; gap: 10px;
  align-items: center; white-space: nowrap; font-variant-numeric: tabular-nums; }
.plan { margin: 12px 0; padding-left: 1.9rem; }
.plan li { border-top: 1px solid var(--line); padding: 9px 0 9px 4px; }
.plan li::marker { color: var(--muted); font-weight: 700; }
.step { display: grid; grid-template-columns: minmax(0, 1fr) 270px; gap: 2px 24px;
  align-items: center; }
article { border-top: 1px solid var(--line); margin-top: 16px; padding-top: 16px; }
@media (min-width: 900px) { article { display: grid; gap: 32px; align-items: start;
  grid-template-columns: minmax(0, 1fr) minmax(0, 24rem); } }
article:target { outline: 2px solid var(--link); outline-offset: 10px; border-radius: 2px; }
.fix { background: var(--track); padding: 10px 14px; border-radius: 6px; margin: 8px 0; }
.wide { overflow-x: auto; margin: 12px 0; }
table { width: 100%; border-collapse: collapse; font-size: .95rem; overflow-wrap: break-word; }
[data-label=Info], [data-label=Version] { overflow-wrap: anywhere; }
th { text-align: left; color: var(--muted); font-weight: 600; white-space: nowrap; }
th, td { padding: 8px 18px 8px 0; border-bottom: 1px solid var(--line); vertical-align: top; }
footer { margin-top: 56px; border-top: 1px solid var(--line); padding-top: 12px; font-size: .9rem; }
@media (max-width: 680px) {
  h1 { font-size: 1.6rem; }
  .step { grid-template-columns: minmax(0, 1fr); }
  thead { display: none; }
  table, tbody { display: block; }
  tr { display: block; padding: 10px 0; border-bottom: 1px solid var(--line); }
  td { display: flow-root; border: 0; padding: 3px 0 3px 7rem; }
  td::before { content: attr(data-label); float: left; width: 6.6rem; margin-left: -7rem;
    color: var(--muted); }
  td:empty { display: none; }
}
@media print {
  * { -webkit-print-color-adjust: exact; print-color-adjust: exact; }
  body { max-width: none; padding: 0; font-size: 11pt; }
  article, li, tr { break-inside: avoid; }
  h1, h2, h3, h4 { break-after: avoid; }
}
"""


def _el(tag: str, *inside: object, **attributes: object) -> ET.Element:
    """An element with text and others in it. ``class_`` is class, ``data_label`` data-label."""
    node = ET.Element(tag, {name.rstrip("_").replace("_", "-"): str(value)
                            for name, value in attributes.items() if value is not None})
    last = None
    for item in inside:
        if isinstance(item, ET.Element):
            node.append(item)
            last = item
        elif item is not None and last is None:
            node.text = (node.text or "") + str(item)
        elif item is not None:
            last.tail = (last.tail or "") + str(item)
    return node


def _table(headers: list[str], rows: Iterable[list[object]]) -> ET.Element:
    """A table without the columns nobody filled in. Each cell knows its header, for phones."""
    rows = list(rows)
    used = [n for n in range(len(headers)) if any(row[n] not in ("", None) for row in rows)]
    return _el("div", _el(
        "table",
        _el("thead", _el("tr", *(_el("th", headers[n], scope="col") for n in used))),
        _el("tbody", *(_el("tr", *(_el("td", row[n], data_label=headers[n]) for n in used))
                       for row in rows))), class_="wide")


def _commas(items: Iterable[object]) -> ET.Element:
    parts = [part for item in items for part in (", ", item)]
    return _el("span", *parts[1:])


def _port(label: object) -> ET.Element:
    return _el("code", label, class_="port")


def _chip(severity: str) -> ET.Element:
    return _el("b", severity.capitalize(), class_=f"chip {severity}")


def _risk(score: int, still: bool = False) -> ET.Element:
    """A score as a bar in the colour of its level, with the number beside it."""
    bar = _el("i", _el("i", class_=risk_level(score), style=f"width:{score}%"), class_="bar")
    return _el("span", bar, f"{'still ' if still else ''}{score}/100", class_="risk")


def _score(findings: list[Finding]) -> ET.Element:
    """The headline: the score on its scale, so that 38/100 means something, and the counts."""
    score = risk_score(findings)
    level = risk_level(score)
    names = [name for _, name in reversed(RISK_LEVELS[:-1])]                 # low to critical
    ends = [*(floor for floor, _ in reversed(RISK_LEVELS[:-2])), 100]        # 15, 40, 70, 100
    bands = []
    for name, start, end in zip(names, [0, *ends], ends):
        full = max(0, min(100, 100 * (score - start) // (end - start)))
        bar = _el("i", _el("i", class_=level, style=f"width:{full}%"), class_="bar")
        bands.append(_el("span", bar, name, style=f"flex:{end - start}",
                         class_="now" if name == level else None))
    counts = Counter(finding.severity for finding in findings)
    return _el("div",
               _el("p", _el("strong", score),
                   f"/100, {level} risk" if score else "/100, no risk scored"),
               _el("div", *bands, class_="meter", aria_hidden="true"),
               _el("p", f"{plural(len(findings), 'finding')}: ",
                   *(_el("b", f"{counts[severity]} {severity}", class_=f"chip {severity}")
                     for severity in reversed(SEVERITIES) if counts[severity]))
               if findings else _el("p", "Nothing here trips a rule."),
               class_="score")


def _plan(findings: list[Finding], anchors: dict[Finding, str], heading: str) -> list[ET.Element]:
    """What to fix first, and how far down each fix takes the score."""
    steps = [step for step in fix_plan(findings) if step.points]
    if len(steps) < 2:      # one fix is not a plan: the finding already says it
        return []
    score = risk_score(findings)
    items = []
    for step in steps:
        problem = max(step.findings, key=lambda finding: SEVERITIES.index(finding.severity))
        more = len(step.findings) - 1
        what = _el("span", _el("a", problem.title, href=f"#{anchors[problem]}"),
                   f" and {more} more " if more else " ", _el("small", _port(port_label(step))))
        items.append(_el("li", _el("div", what, _risk(step.risk_after, step.risk_after == score),
                                   class_="step")))
    headline = plan_headline(steps, score)
    return [_el(heading, "Fix first"), _el("p", f"{headline[0].upper()}{headline[1:]}. "
                                            "Each bar is the risk left once that fix is in."),
            _el("ol", *items, class_="plan")]


def _finding(group: list[Finding], anchor: str, heading: str) -> ET.Element:
    """One problem: where it is, what was seen there, and how to fix it."""
    finding = group[0]
    ports, seen = ports_and_details(group)
    refs: list[object] = [_el("code", finding.id)]
    if finding.attack:
        name = TECHNIQUES[finding.attack][0] if finding.attack in TECHNIQUES else ""
        refs.append(_el("a", f"{finding.attack} {name}".strip(), href="https://attack.mitre.org/"
                        f"techniques/{finding.attack.replace('.', '/')}/"))
    if finding.cwe:
        refs.append(_el("a", finding.cwe, href="https://cwe.mitre.org/data/definitions/"
                        f"{finding.cwe.removeprefix('CWE-')}.html"))
    what = _el("div", _el(heading, _chip(finding.severity), finding.title),
               _el("p", _commas(map(_port, ports)), class_="muted"),
               *(_el("p", line) for line in seen), _el("p", _el("small", _commas(refs))))
    return _el("article", what, _el("p", _el("b", "Fix: "), finding.fix, class_="fix"), id=anchor)


def _ports(results: list[PortResult], show_banner: bool) -> ET.Element:
    return _table(["Port", "Service", "Version", "Info", "Latency"],
                  [[_port(port_label(result)), result.service, result.version,
                    details(result) if show_banner else "",
                    "" if result.latency_ms is None else ms(result.latency_ms)]
                   for result in results])


def _tls(results: list[PortResult], findings: list[Finding]) -> ET.Element:
    grades = tls_grades(results, findings)

    def expires(tls: dict) -> str:
        if tls["days_left"] is None:
            return tls["expires"]
        left = "expired" if tls["days_left"] < 0 else plural(tls["days_left"], "day")
        return f"{tls['expires']} ({left})"

    return _table(["Port", "Grade", "Protocol", "Cipher", "Certificate", "Issuer", "Expires",
                   "Trust"],
                  [[_port(port_label(result)), _el("b", grades[result.port]),
                    f"{tls['version']}, also {tls['legacy']}"
                    if tls["legacy"] and tls["legacy"] != tls["version"] else tls["version"],
                    tls["cipher"], tls["subject"], tls["issuer"], expires(tls),
                    "trusted" if tls["trusted"] else tls["trust_error"] or "untrusted"]
                   for result in results for tls in [result.tls]])


def _changes(scan: HostScan, heading: str) -> list[ET.Element]:
    """What moved since the baseline: ports that opened, and ports that shut."""
    now = {result.port: result.service for result in scan.view.open_ports}
    rows = [[_port(f"{port}/tcp"), now[port], _el("b", "now open")]
            for port in scan.changes["opened"]]
    rows += [[_port(f"{port}/tcp"), SERVICES.get(port, "unknown"), "closed or filtered"]
             for port in scan.changes["closed"]]
    return [_el(heading, "Changes since the baseline"),
            _table(["Port", "Service", "Now"], rows) if rows else _el("p", "None.")]


def _host(scan: HostScan, audited: bool, anchor: str, level: int) -> list[ET.Element]:
    """One host: the score, what to fix first, then everything behind it."""
    view, findings, heading = scan.view, scan.findings, f"h{level + 1}"
    ports = sorted(view.open_ports + view.udp_open, key=port_order)
    parts = [_el(f"h{level}", "Scan report for ", target_line(scan.target).plain),
             _el("p", scan_tally(view).plain, class_="muted")]
    if view.udp:
        parts.append(_el("p", udp_tally(view).plain, class_="muted"))
    if not view.complete:
        parts.append(_el("p", CUT_SHORT, class_="note"))
    elif not ports:
        parts.append(_el("p", "No open ports.", f" {SILENT}" if view.silent else None,
                         class_="note"))
    judged = audited and ports and view.complete                # what do_audit printed
    groups = by_problem(findings) if judged else []
    anchors = {finding: f"{anchor}-{n}" for n, group in enumerate(groups, 1) for finding in group}
    if judged:
        parts.append(_score(findings))
    if scan.changes is not None:
        parts += _changes(scan, heading)
    if judged:
        parts += _plan(findings, anchors, heading)
    if ports:
        parts += [_el(heading, "Open ports"), _ports(ports, view.grab)]
    if groups:
        parts.append(_el(heading, "Findings"))
        parts += [_finding(group, anchors[group[0]], f"h{level + 2}") for group in groups]
    if not judged:
        return parts

    with_tls = [result for result in ports if result.tls]
    if with_tls:
        parts += [_el(heading, "TLS"), _tls(with_tls, findings),
                  _el("p", "A is a modern handshake and a sound certificate. B still takes an old "
                      "protocol, or has a weak key or signature. T will not be trusted by "
                      "clients. F has expired, or uses a broken cipher.", class_="muted")]
    path = attack_path(findings)
    if path:
        parts += [_el(heading, "Attack path"),
                  _el("p", f"The findings open {len(path)} of the {len(TACTICS)} MITRE ATT&CK "
                      "tactics, here in the order an intruder would use them."),
                  _table(["Tactic", "Worst", "Techniques"],
                         [[tactic, _chip(worst(found)),
                           _commas(f"{tid} {TECHNIQUES[tid][0]}"
                                   for tid in sorted({f.attack for f in found}))]
                          for tactic, found in path])]
    if scan.pci:
        gaps = pci_gaps(findings, not scan.target.is_private)
        parts += [_el(heading, f"PCI DSS {PCI_VERSION}"),
                  _table(["Requirement", "What it asks", "Worst", "Findings"],
                         [[req.id, req.asks, _chip(worst(found)),
                           _commas(_el("code", id_) for id_ in sorted({f.id for f in found}))]
                          for req, found in gaps])
                  if gaps else _el("p", "No finding here bears on a requirement."),
                  _el("p", SCOPE, class_="muted")]
    return parts


def _overview(scans: list[HostScan], anchors: dict[str, str], audited: bool) -> list[ET.Element]:
    """How the run adds up: every host with its score, then what they have in common."""
    findings = [finding for scan in scans for finding in scan.findings] if audited else None
    rows = []
    for scan in scans:
        found = scan.findings
        host = _el("a", scan.target.label, href=f"#{anchors[scan.target.ip]}")
        rows.append([host, len(scan.view.open_ports),
                     *(["", "", ""] if not audited
                       else ["", "", "cut short"] if not scan.view.complete
                       else [len(found), _chip(worst(found)) if found else "-",
                             _risk(risk_score(found))])])
    parts = [_el("h1", f"RedScan report: {len(scans)} hosts"),
             _el("p", run_summary([scan.view for scan in scans], findings).plain),
             _el("h2", "Hosts, worst first" if audited else "Hosts"),
             _table(["Host", "Open ports", "Findings", "Worst", "Risk"], rows)]
    shared = shared_problems((scan.target.ip, scan.findings) for scan in scans
                             if scan.view.complete) if audited else []
    if shared:
        parts += [_el("h2", "Shared problems"),
                  _el("p", f"{plural(len(shared), 'finding')} on two or more hosts, "
                      "most risk first."),
                  _table(["Worst", "What", "Fix", "Where"],
                         [[_chip(problem.worst.severity), problem.worst.title, problem.fix,
                           _commas(_el("a", ip, href=f"#{anchors[ip]}") for ip in problem.hosts)]
                          for problem in shared])]
    return parts


def html_page(scans: list[HostScan], audited: bool = False) -> str:
    """The report for every host, as one self-contained page."""
    # Not %Z: on Windows that is a long, localised zone name rather than an offset.
    stamp = datetime.now().astimezone().isoformat(" ", "minutes")
    made = _el("p", f"RedScan {__version__}, {stamp}", class_="muted")
    if len(scans) == 1:
        title = scans[0].target.ip
        body = [made, *_host(scans[0], audited, "f", 1)]
    else:
        title = f"{len(scans)} hosts"
        scans = sorted(scans, key=lambda scan: (
            not scan.view.complete, -sum(RISK_WEIGHT[f.severity] for f in scan.findings),
            address_order(scan.target.ip)))
        anchors = {scan.target.ip: f"host-{n}" for n, scan in enumerate(scans, 1)}
        body = [made, *_overview(scans, anchors, audited)]
        body += [_el("section", *_host(scan, audited, anchors[scan.target.ip], 2),
                     id=anchors[scan.target.ip], class_="host") for scan in scans]
    if audited:
        body.append(_el("footer", "The risk score adds {critical} for each critical finding, "
                        "{high} for high, {medium} for medium and {low} for low, and stops at 100."
                        .format(**RISK_WEIGHT), class_="muted"))
    page = _el("html",
               _el("head", _el("meta", charset="UTF-8"),
                   _el("meta", http_equiv="Content-Security-Policy", content=POLICY),
                   _el("meta", name="viewport", content="width=device-width, initial-scale=1"),
                   _el("meta", name="referrer", content="no-referrer"),
                   _el("title", f"RedScan report: {title}"), _el("style", STYLE)),
               _el("body", _el("main", *body)), lang="en")
    return "<!DOCTYPE html>\n" + ET.tostring(page, encoding="unicode", method="html") + "\n"
