"""The risk score, what to fix first, and a letter grade for each TLS port."""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass

from .audit import SEVERITIES, Finding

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
