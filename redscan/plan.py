"""The risk score, what to fix first, and a letter grade for each TLS port."""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass

from .audit import SEVERITIES, Finding, rule_fix

RISK_WEIGHT = {"critical": 40, "high": 18, "medium": 7, "low": 2, "info": 0}
RISK_LEVELS = ((70, "critical"), (40, "high"), (15, "medium"), (1, "low"), (0, "none"))


def risk_score(findings: Iterable[Finding]) -> int:
    """One number for the audit: severities weighted and summed, capped at 100.

    A single critical finding is enough for "high" on its own; info weighs nothing.
    """
    return min(100, sum(RISK_WEIGHT[finding.severity] for finding in findings))


def risk_level(score: int) -> str:
    return next(label for floor_, label in RISK_LEVELS if score >= floor_)


@dataclass(frozen=True, slots=True)
class Step:
    """One fix on one port, and every finding it clears."""

    fix: str
    port: int
    proto: str
    findings: tuple[Finding, ...]
    points: int          # the risk weight it takes off
    risk_after: int      # the score once it and every step before it are done


def fix_plan(findings: Iterable[Finding]) -> list[Step]:
    """Fixes in the order that takes the most risk off first.

    Findings on the same port with the same fix are one step. Ties go to the worse
    severity, then the lower port, so the order is the same every run. Steps that clear
    only info findings come last, since they take nothing off the score.
    """
    groups: dict[tuple[str, int, str], list[Finding]] = defaultdict(list)
    for finding in findings:
        groups[(finding.proto, finding.port, finding.fix)].append(finding)

    def order(item):
        (proto, port, fix), found = item
        return (-sum(RISK_WEIGHT[f.severity] for f in found),
                -max(SEVERITIES.index(f.severity) for f in found), port, proto, fix)

    left = sum(RISK_WEIGHT[f.severity] for found in groups.values() for f in found)
    steps = []
    for (proto, port, fix), found in sorted(groups.items(), key=order):
        points = sum(RISK_WEIGHT[f.severity] for f in found)
        left -= points
        steps.append(Step(fix, port, proto, tuple(found), points, min(100, left)))
    return steps


def plan_headline(steps: list[Step], score: int) -> str:
    """``the top 8 of 17 fixes take risk from 100/100 to 38/100 (medium)``"""
    # how many it takes to get out of "high"; from lower down, just the first three
    top = next((n for n, step in enumerate(steps, 1) if step.risk_after < 40), len(steps)) \
        if score >= 40 else min(3, len(steps))
    after = steps[top - 1].risk_after
    which = f"the top {top} of {len(steps):,} fixes take" if top > 1 \
        else f"the first of {len(steps):,} fixes takes"
    return f"{which} risk from {score}/100 to {after}/100 ({risk_level(after)})"


def by_problem(findings: Iterable[Finding]) -> list[list[Finding]]:
    """Findings in the order given, with one problem's together when several ports have it."""
    groups: dict[tuple, list[Finding]] = defaultdict(list)
    for finding in findings:
        groups[finding.id, finding.severity, finding.title, finding.fix].append(finding)
    return list(groups.values())


@dataclass(frozen=True, slots=True)
class Shared:
    """One problem that several hosts have."""

    worst: Finding             # the finding as it rates on the host where it is worst
    hosts: tuple[str, ...]     # addresses, in the order the hosts were given
    points: int                # the risk weight it adds up to over all of them
    fix: str                   # the one they all need, or the rule's when it differs


def shared_problems(hosts: Iterable[tuple[str, Iterable[Finding]]]) -> list[Shared]:
    """What two or more hosts have in common, the most risk first.

    Takes ``(address, findings)`` pairs. A host with a problem on several ports counts once
    as a host, and every port counts in the points. Problems that weigh nothing are left out.
    """
    groups: dict[str, dict[str, list[Finding]]] = defaultdict(lambda: defaultdict(list))
    for ip, findings in hosts:
        for finding in findings:
            groups[finding.id][ip].append(finding)
    shared = []
    for by_host in groups.values():
        found = [finding for held in by_host.values() for finding in held]
        points = sum(RISK_WEIGHT[finding.severity] for finding in found)
        if len(by_host) > 1 and points:
            worst = max(found, key=lambda f: SEVERITIES.index(f.severity))
            same = len({finding.fix for finding in found}) == 1
            shared.append(Shared(worst, tuple(by_host), points,
                                 worst.fix if same else rule_fix(worst)))
    return sorted(shared, key=lambda s: (-s.points, -len(s.hosts), s.worst.id))


# The best grade a TLS port can get with each finding; the worst one applies.
GRADE_CAP = {"tls-expired": "F", "tls-weak-cipher": "F", "tls-deprecated-protocol": "B",
             "tls-weak-key": "B", "tls-weak-signature": "B"}
UNTRUSTED = {"tls-self-signed", "tls-untrusted", "tls-name-mismatch"}
GRADE_STYLE = {"A": "rs.good", "B": "rs.sev.medium", "T": "rs.sev.medium", "F": "rs.bad"}


def tls_grade(rule_ids: set[str]) -> str:
    """A letter for one TLS port, in the spirit of SSL Labs.

    A: a modern handshake and a sound certificate. B: it still accepts TLS 1.0 or 1.1, or
    the certificate has a short key or a SHA-1 or MD5 signature. T: clients will not trust
    the certificate. F: the certificate has expired or the cipher is broken. F outranks T,
    because a trusted certificate would not save it.
    """
    caps = {GRADE_CAP[rule] for rule in rule_ids if rule in GRADE_CAP}
    if "F" in caps:
        return "F"
    if rule_ids & UNTRUSTED:
        return "T"
    return "B" if caps else "A"


def tls_grades(results, findings: Iterable[Finding]) -> dict[int, str]:
    """{port: grade} for every TCP port that spoke TLS."""
    by_port: dict[int, set[str]] = defaultdict(set)
    for finding in findings:
        if finding.proto == "tcp":
            by_port[finding.port].add(finding.id)
    return {result.port: tls_grade(by_port[result.port]) for result in results if result.tls}
