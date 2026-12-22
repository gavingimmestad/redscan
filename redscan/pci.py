"""Which PCI DSS 4.0.1 requirements the audit's findings bear on.

PCI DSS is the card industry's security standard, and it covers any host that handles card
payments or connects to one that does. A scan can show a gap. It can't show compliance.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass

from .audit import Finding

VERSION = "4.0.1"
SCOPE = ("Applies if this host handles card payments or connects to one that does. "
         "A scan can show gaps, not compliance.")


@dataclass(frozen=True, slots=True)
class Requirement:
    id: str
    asks: str                    # in our words: the standard's own text is copyrighted
    rules: frozenset[str]
    internet_only: bool = False  # about traffic from untrusted networks


def _req(id: str, asks: str, rules: str, internet_only: bool = False) -> Requirement:
    return Requirement(id, asks, frozenset(rules.split()), internet_only)


_NO_LOGIN = """datastore-no-login vnc-no-password adb-no-auth x11-no-auth socks-no-auth
    exposed-docker-api
    rtsp-no-auth docker-api-no-client-cert nfs-world-export registry-no-auth debugger-exposed
    fastcgi-exposed ldap-anonymous-read rsync-no-auth ftp-anonymous ipmi-anonymous
    job-api-no-auth grafana-anonymous jupyter-no-token model-server-no-auth kubelet-no-auth
    kubelet-read-only cluster-api-no-acl"""

_WEAK_CRYPTO = "tls-deprecated-protocol tls-weak-cipher tls-weak-signature tls-weak-key"
_WEAK_SSH = "ssh-weak-kex ssh-weak-cipher ssh-weak-mac ssh-weak-hostkey"

REQUIREMENTS = (
    _req("1.4.2", "Untrusted networks reach only services meant to be public",
         f"""{_NO_LOGIN} exposed-telnet exposed-ftp cleartext-mail exposed-ldap exposed-smb
         exposed-msrpc exposed-rdp exposed-vnc exposed-winrm exposed-ssh exposed-docker-api exposed-adb
         exposed-x11 exposed-nfs exposed-proxy exposed-admin-console exposed-pptp exposed-rtsp
         exposed-printer exposed-mqtt udp-open-resolver snmp-public-community exposed-ssdp
         exposed-netbios exposed-mdns exposed-ipmi""", internet_only=True),
    _req("1.4.4", "Untrusted networks can't reach stored card data directly",
         "exposed-database unauthenticated-datastore datastore-no-login exposed-memcached-udp",
         internet_only=True),
    _req("2.2.2", "No vendor default accounts or passwords",
         "snmp-public-community ipmi-anonymous"),
    _req("2.2.4", "Only services that are needed are running",
         "exposed-adb adb-no-auth debugger-exposed kubelet-read-only "
         "spring-actuator-exposed exposed-memcached-udp"),
    _req("2.2.5", "Insecure services are justified and made safer",
         """exposed-telnet exposed-ftp cleartext-mail exposed-vnc vnc-no-password
         exposed-x11 x11-no-auth exposed-pptp exposed-ipmi ipmi-anonymous smb-v1
         ssh-protocol-1 starttls-refused"""),
    _req("2.2.6", "Security settings prevent misuse",
         """http-directory-listing http-git-exposed http-dotenv-exposed smb-signing-not-required
         rdp-no-nla"""),
    _req("2.2.7", "Remote administration uses strong encryption",
         f"exposed-telnet exposed-docker-api ssh-protocol-1 {_WEAK_SSH}"),
    _req("4.2.1", "Card data crosses public networks under strong encryption",
         f"""http-cleartext starttls-refused tls-expired tls-self-signed tls-untrusted
         tls-name-mismatch {_WEAK_CRYPTO}""",
         internet_only=True),
    _req("6.3.3", "Security patches are installed",
         """apache-path-traversal jenkins-file-read grafana-file-read ssh-regresshion
         ssh-terrapin exim-vulnerable dnsmasq-vulnerable backdoored-release eol-software"""),
    _req("7.3.3", "Access is denied unless it is granted",
         f"http-git-exposed http-dotenv-exposed spring-actuator-exposed {_NO_LOGIN}"),
    _req("8.3.1", "Every user is authenticated", _NO_LOGIN),
    _req("8.3.2", "Passwords can't be read in transit or storage",
         "exposed-telnet http-basic-auth-cleartext"),
    _req("12.3.3", "Ciphers and protocols in use are reviewed every year",
         f"{_WEAK_CRYPTO} {_WEAK_SSH}"),
    _req("12.3.4", "Software in use is reviewed every year, and still gets fixes",
         "eol-software"),
)

# Worth fixing, but on their own they don't show a requirement being missed.
UNMAPPED = frozenset(("tls-expiring", "http-missing-headers", "http-version-disclosure",
                      "http-cookie-no-httponly", "http-cookie-not-secure"))


def pci_gaps(findings: Iterable[Finding],
             public: bool) -> list[tuple[Requirement, list[Finding]]]:
    """The requirements the findings bear on, in the standard's order, each with its findings."""
    found = list(findings)
    gaps = [(req, [finding for finding in found if finding.id in req.rules])
            for req in REQUIREMENTS if public or not req.internet_only]
    return [(req, hits) for req, hits in gaps if hits]
