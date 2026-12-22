"""Where audit findings sit on the MITRE ATT&CK matrix (Enterprise), and the path they open."""

from __future__ import annotations

from collections.abc import Iterable

from .audit import SEVERITIES, Finding

# The tactics, in the order an intrusion moves through them.
TACTICS = (
    "Reconnaissance", "Resource Development", "Initial Access", "Execution", "Persistence",
    "Privilege Escalation", "Defense Evasion", "Credential Access", "Discovery",
    "Lateral Movement", "Collection", "Command and Control", "Exfiltration", "Impact",
)

# Every technique a rule cites: its ATT&CK name and the tactics ATT&CK files it under.
TECHNIQUES: dict[str, tuple[str, tuple[str, ...]]] = {
    "T1021.001": ("Remote Services: Remote Desktop Protocol", ("Lateral Movement",)),
    "T1021.002": ("Remote Services: SMB/Windows Admin Shares", ("Lateral Movement",)),
    "T1021.003": ("Remote Services: Distributed Component Object Model", ("Lateral Movement",)),
    "T1021.004": ("Remote Services: SSH", ("Lateral Movement",)),
    "T1021.005": ("Remote Services: VNC", ("Lateral Movement",)),
    "T1021.006": ("Remote Services: Windows Remote Management", ("Lateral Movement",)),
    "T1039": ("Data from Network Shared Drive", ("Collection",)),
    "T1040": ("Network Sniffing", ("Credential Access", "Discovery")),
    "T1056.001": ("Input Capture: Keylogging", ("Collection", "Credential Access")),
    "T1059.006": ("Command and Scripting Interpreter: Python", ("Execution",)),
    "T1059.007": ("Command and Scripting Interpreter: JavaScript", ("Execution",)),
    "T1078.001": ("Valid Accounts: Default Accounts",
                  ("Initial Access", "Persistence", "Privilege Escalation", "Defense Evasion")),
    "T1083": ("File and Directory Discovery", ("Discovery",)),
    "T1087.002": ("Account Discovery: Domain Account", ("Discovery",)),
    "T1090": ("Proxy", ("Command and Control",)),
    "T1110.002": ("Brute Force: Password Cracking", ("Credential Access",)),
    "T1125": ("Video Capture", ("Collection",)),
    "T1133": ("External Remote Services", ("Initial Access", "Persistence")),
    "T1190": ("Exploit Public-Facing Application", ("Initial Access",)),
    "T1210": ("Exploitation of Remote Services", ("Lateral Movement",)),
    "T1213": ("Data from Information Repositories", ("Collection",)),
    "T1213.003": ("Data from Information Repositories: Code Repositories", ("Collection",)),
    "T1496": ("Resource Hijacking", ("Impact",)),
    "T1498.002": ("Network Denial of Service: Reflection Amplification", ("Impact",)),
    "T1525": ("Implant Internal Image", ("Persistence",)),
    "T1539": ("Steal Web Session Cookie", ("Credential Access",)),
    "T1552": ("Unsecured Credentials", ("Credential Access",)),
    "T1552.001": ("Unsecured Credentials: Credentials In Files", ("Credential Access",)),
    "T1557": ("Adversary-in-the-Middle", ("Credential Access", "Collection")),
    "T1557.001": ("Adversary-in-the-Middle: LLMNR/NBT-NS Poisoning and SMB Relay",
                  ("Credential Access", "Collection")),
    "T1590": ("Gather Victim Network Information", ("Reconnaissance",)),
    "T1592.002": ("Gather Victim Host Information: Software", ("Reconnaissance",)),
    "T1602.001": ("Data from Configuration Repository: SNMP (MIB Dump)", ("Collection",)),
    "T1609": ("Container Administration Command", ("Execution",)),
    "T1610": ("Deploy Container", ("Execution", "Defense Evasion")),
    "T1613": ("Container and Resource Discovery", ("Discovery",)),
}


def attack_path(findings: Iterable[Finding]) -> list[tuple[str, list[Finding]]]:
    """The tactics the findings hand an attacker, in intrusion order, each with its findings."""
    by_tactic: dict[str, list[Finding]] = {}
    for finding in findings:
        for tactic in TECHNIQUES.get(finding.attack or "", ("", ()))[1]:
            by_tactic.setdefault(tactic, []).append(finding)
    return [(tactic, by_tactic[tactic]) for tactic in TACTICS if tactic in by_tactic]


def worst(findings: Iterable[Finding]) -> str:
    return max((finding.severity for finding in findings), key=SEVERITIES.index)
