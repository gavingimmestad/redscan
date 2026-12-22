import json

from redscan import ui
from redscan.audit import Finding
from redscan.exports import HostScan, markdown_report, scan_payload
from redscan.net import PortResult, Target
from redscan.ui import ScanView
from redscan.plan import fix_plan, risk_score, tls_grade, tls_grades

from test_ui import render, tls_result


def finding(rule, severity, port, fix="Fix it.", proto="tcp"):
    return Finding(rule, severity, port, rule, "detail", fix, "T1190", None, proto)


def test_one_fix_clears_its_findings_together_and_the_biggest_goes_first():
    findings = [finding("a", "low", 80, "Add headers."), finding("b", "critical", 21, "Upgrade vsftpd."),
                finding("c", "medium", 80, "Add headers."), finding("d", "high", 6379, "Set a password."),
                finding("e", "info", 80, "Hide the version.")]
    steps = fix_plan(findings)
    assert [(s.port, s.points) for s in steps] == [(21, 40), (6379, 18), (80, 9), (80, 0)]
    assert [f.id for f in steps[2].findings] == ["a", "c"]
    assert [s.risk_after for s in steps] == [27, 9, 0, 0]
    assert sum(s.points for s in steps) == risk_score(findings)


def test_the_cap_holds_while_the_plan_works_down():
    findings = [finding(f"r{i}", "critical", 1000 + i) for i in range(4)]
    assert [s.risk_after for s in fix_plan(findings)] == [100, 80, 40, 0]


def test_ties_are_broken_the_same_way_every_run():
    a = [finding("x", "medium", 443), finding("y", "medium", 22), finding("z", "medium", 22, proto="udp")]
    assert [(s.port, s.proto) for s in fix_plan(a)] == [(22, "tcp"), (22, "udp"), (443, "tcp")]
    assert fix_plan(a) == fix_plan(list(reversed(a)))


def test_tls_grades():
    assert tls_grade(set()) == "A"
    assert tls_grade({"tls-expiring", "http-missing-headers"}) == "A"
    assert tls_grade({"tls-deprecated-protocol"}) == "B"
    assert tls_grade({"tls-self-signed", "tls-weak-key"}) == "T"
    assert tls_grade({"tls-self-signed", "tls-expired"}) == "F"
    assert tls_grade({"tls-weak-cipher"}) == "F"
    results = [tls_result(), PortResult(80, "open", "http", 1.0)]
    assert tls_grades(results, [finding("tls-weak-key", "low", 443), finding("tls-expired", "low", 80)]) == {443: "B"}


def test_the_audit_grades_tls_and_ends_with_the_plan():
    findings = [finding("tls-self-signed", "low", 443, "Get a real certificate."),
                finding("exposed-telnet", "high", 23, "Disable Telnet.")]
    out = render(ui.audit_panel([tls_result()], findings), 140)
    assert "GRADE" in out and " T " in out
    assert "Fix first: the top 2 of 2 fixes take risk from 20/100 to 0/100 (none)" in out
    assert out.index("Attack path") < out.index("Fix first")
    assert ui.fix_panel(findings[:1]) is None          # one fix is not a plan


def test_long_plans_are_cut_short_in_the_terminal():
    findings = [finding(f"r{i}", "medium", 1000 + i) for i in range(11)]
    out = render(ui.fix_panel(findings), 140)
    assert "and 3 more fixes" in out
    assert "top 6 of 11 fixes take risk from 77/100 to 35/100" in out
    small = [finding(f"m{i}", "medium", 200 + i) for i in range(4)]       # 28: medium
    assert "the top 3 of 4 fixes take risk from 28/100 to 7/100" in render(ui.fix_panel(small), 140)


def test_a_fix_that_leaves_the_score_at_its_cap_says_still():
    findings = [finding(f"c{i}", "critical", 100 + i) for i in range(4)]        # 160 points, shown as 100
    rows = render(ui.fix_panel(findings), 140).splitlines()[2:]
    assert [row.split("  ")[-1].strip() for row in rows] == ["still 100/100", "80/100", "40/100", "0/100"]


def test_when_the_first_fix_is_enough_the_headline_says_the_first():
    findings = [finding("a", "critical", 1), finding("b", "low", 2)]
    assert "Fix first: the first of 2 fixes takes risk from 42/100 to 2/100 (low)" in render(
        ui.fix_panel(findings), 140)


def test_from_high_up_the_headline_counts_the_fixes_to_get_out_of_high():
    findings = [finding(f"c{i}", "critical", 100 + i) for i in range(3)] + [finding("h", "high", 9)]
    out = render(ui.fix_panel(findings), 140)
    assert "the top 3 of 4 fixes take risk from 100/100 to 18/100 (medium)" in out


def test_json_and_markdown_carry_the_plan_and_grades():
    target = Target(raw="h", ip="10.0.0.5", hostname=None, reverse=None)
    view = ScanView(target=target, total=2, ports=[23, 443])
    for result in (PortResult(23, "open", "telnet", 1.0), tls_result()):
        view.record(result)
    findings = [finding("tls-self-signed", "low", 443, "Get a real certificate."),
                finding("exposed-telnet", "high", 23, "Disable Telnet.")]
    payload = json.loads(json.dumps(scan_payload(HostScan(target, view, findings, None), audited=True)))
    assert payload["fix_plan"][0] == {"fix": "Disable Telnet.", "port": 23, "proto": "tcp",
                                      "findings": ["exposed-telnet"], "points": 18, "risk_after": 2}
    assert payload["tls_grades"] == {"443": "T"}
    page = markdown_report(target, view, findings, audited=True)
    assert "## Fix first" in page and "| 1 | 23/tcp | Disable Telnet. | `exposed-telnet` | 2/100 |" in page
