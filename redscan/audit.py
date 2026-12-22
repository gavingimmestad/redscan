"""Turns open ports into findings: what is exposed, why it matters, how to fix it.

Severity depends on where the target sits - SMB on a LAN is routine, SMB on the
internet is an incident - so every rule carries a rating for each. Port rules
go by the service that normally lives on a port; they flag exposure, they do
not prove a vulnerability.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, replace
from datetime import date
from typing import Iterable, Iterator

from .net import PortResult, Target, clean

SEVERITIES = ("info", "low", "medium", "high", "critical")   # mildest first


@dataclass(frozen=True, slots=True)
class Finding:
    """One thing worth fixing, pinned to a port."""

    id: str
    severity: str
    port: int
    title: str
    detail: str
    fix: str
    attack: str | None = None    # MITRE ATT&CK technique
    cwe: str | None = None
    proto: str = "tcp"


@dataclass(frozen=True, slots=True)
class Rule:
    id: str
    title: str
    lan: str                     # severity on a private address
    wan: str                     # severity on a public one
    fix: str
    attack: str | None = None
    cwe: str | None = None
    why: str = ""

    def at(self, port: int, public: bool, detail: str = "", proto: str = "tcp") -> Finding:
        return Finding(self.id, self.wan if public else self.lan, port, self.title,
                       detail or self.why, self.fix, self.attack, self.cwe, proto)


# --- Exposure: what a port being reachable at all says ------------------------

_EXPOSED: dict[tuple[int, ...], Rule] = {
    (23,): Rule(
        "exposed-telnet", "Telnet exposed", "high", "critical",
        "Disable Telnet and use SSH.", "T1040", "CWE-319",
        "Logins and sessions cross the network in cleartext."),
    (21,): Rule(
        "exposed-ftp", "FTP exposed", "medium", "high",
        "Move to SFTP or FTPS and disable anonymous logins.", "T1040", "CWE-319",
        "Credentials and files are transferred in cleartext."),
    (110, 143): Rule(
        "cleartext-mail", "Cleartext mail retrieval exposed", "low", "medium",
        "Serve mail on 993/995 only, or refuse logins before STARTTLS.",
        "T1040", "CWE-319",
        "POP3 and IMAP on these ports only encrypt if the client insists on STARTTLS."),
    (389,): Rule(
        "exposed-ldap", "LDAP exposed", "low", "high",
        "Require LDAPS or StartTLS plus LDAP signing; keep it off the internet.",
        "T1040", "CWE-319",
        "Simple binds on 389 send directory passwords in cleartext."),
    (139, 445): Rule(
        "exposed-smb", "SMB file sharing exposed", "low", "critical",
        "Block 139/445 at the perimeter, disable SMBv1 and require SMB signing.",
        "T1021.002", "CWE-284",
        "The classic path for ransomware spread, relay attacks and worms such as WannaCry."),
    (135,): Rule(
        "exposed-msrpc", "Windows RPC endpoint mapper exposed", "low", "high",
        "Limit 135 and the dynamic RPC range to management hosts.",
        "T1021.003", "CWE-284",
        "It maps every RPC service on the host and fronts remote DCOM and WMI execution."),
    (3389,): Rule(
        "exposed-rdp", "Remote Desktop exposed", "low", "high",
        "Put RDP behind a VPN or gateway and require NLA plus MFA.",
        "T1021.001", "CWE-284",
        "A top target for credential stuffing and pre-auth exploits such as BlueKeep."),
    (5900,): Rule(
        "exposed-vnc", "VNC remote desktop exposed", "medium", "high",
        "Tunnel VNC over SSH or a VPN and set a strong password.",
        "T1021.005", "CWE-284",
        "VNC authentication is weak and many builds send the session unencrypted."),
    (5985, 5986): Rule(
        "exposed-winrm", "Windows Remote Management exposed", "low", "high",
        "Restrict WinRM to management subnets and prefer HTTPS on 5986.",
        "T1021.006", "CWE-284",
        "Remote PowerShell: one valid credential is code execution."),
    (22,): Rule(
        "exposed-ssh", "SSH exposed", "info", "low",
        "Allow keys only, disable root login and restrict source addresses.",
        "T1021.004", None,
        "Reachable SSH attracts constant password guessing."),
    (1433, 1521, 3306, 5432): Rule(
        "exposed-database", "Database listener exposed", "low", "high",
        "Bind to a private interface and firewall the port to the app servers.",
        "T1190", "CWE-284",
        "Databases should answer their application tier, not the whole network."),
    (1883, 2181, 2379, 5984, 6379, 9092, 9200, 9300, 11211, 27017, 27018): Rule(
        "unauthenticated-datastore", "Data service that often runs without authentication",
        "medium", "critical",
        "Bind to a private interface, then turn on authentication and TLS.",
        "T1190", "CWE-306",
        "Redis, MongoDB, Elasticsearch, Memcached and their kin are routinely "
        "deployed with no login at all."),
    (2375,): Rule(
        "exposed-docker-api", "Docker API exposed without TLS", "high", "critical",
        "Close 2375; use the local socket, or mutual TLS on 2376.",
        "T1610", "CWE-306",
        "Whoever reaches this port can start privileged containers and take over the host."),
    (5555,): Rule(
        "exposed-adb", "Android Debug Bridge exposed", "medium", "high",
        "Turn off network debugging on the device.", "T1133", "CWE-306",
        "ADB over TCP gives shell access and is unauthenticated on many devices."),
    (6000,): Rule(
        "exposed-x11", "X11 display exposed", "medium", "high",
        "Start X with -nolisten tcp and use SSH X forwarding.",
        "T1056.001", "CWE-284",
        "An open X server lets remote clients capture keystrokes and the screen."),
    (2049,): Rule(
        "exposed-nfs", "NFS exposed", "low", "high",
        "Export to named hosts only and require Kerberos (sec=krb5p).",
        "T1039", "CWE-284",
        "Exports trust client addresses, so whoever reaches them may be able to mount them."),
    (1080, 3128): Rule(
        "exposed-proxy", "Proxy service exposed", "low", "high",
        "Require authentication and restrict which clients may connect.",
        "T1090", "CWE-441",
        "An open proxy lets strangers route traffic through this host and hide behind it."),
    (2082, 2083, 2086, 5601, 7001, 9090, 10000, 15672): Rule(
        "exposed-admin-console", "Administrative console exposed", "low", "high",
        "Restrict it to an admin network or VPN and enforce MFA.",
        "T1190", "CWE-284",
        "Management interfaces are prime targets for default credentials and known exploits."),
    (1723,): Rule(
        "exposed-pptp", "PPTP VPN exposed", "medium", "high",
        "Migrate to WireGuard, IKEv2 or OpenVPN.", "T1133", "CWE-327",
        "PPTP's MS-CHAPv2 handshake can be cracked offline; the protocol is broken."),
    (554,): Rule(
        "exposed-rtsp", "Camera or video stream (RTSP) exposed", "info", "high",
        "Keep cameras off the internet: block 554 at the perimeter and watch them over a VPN "
        "or the vendor's app.", "T1125", "CWE-284",
        "Camera streams on the internet get found and watched, and many cameras keep weak "
        "or default passwords."),
    (515, 631, *range(9100, 9108)): Rule(
        "exposed-printer", "Printer exposed", "info", "high",
        "Keep printers off the internet: block 515, 631 and 9100 at the perimeter.",
        "T1190", "CWE-284",
        "Anyone who reaches it can print, read the queue and, on many printers, change "
        "settings or firmware; printers on the internet get made to print spam."),
}
PORT_RULES: dict[int, Rule] = {port: rule for ports, rule in _EXPOSED.items()
                               for port in ports}

# --- TLS: what the handshake and the certificate say --------------------------

TLS_EXPIRED = Rule(
    "tls-expired", "TLS certificate has expired", "medium", "high",
    "Renew the certificate and automate renewal (ACME).", "T1557", "CWE-324",
    why="Clients that check certificates refuse it, and people who learn to click past the "
        "warning would click past an impostor's too.")
TLS_EXPIRING = Rule(
    "tls-expiring", "TLS certificate expires soon", "low", "low",
    "Renew the certificate and automate renewal (ACME).",
    why="Once it lapses, clients that check certificates stop connecting.")
TLS_SELF_SIGNED = Rule(
    "tls-self-signed", "Self-signed TLS certificate", "low", "medium",
    "Serve a certificate issued by a CA your clients already trust.", "T1557", "CWE-295",
    why="Nothing vouches for it, so a client can't tell the server from someone in the "
        "middle.")
TLS_UNTRUSTED = Rule(
    "tls-untrusted", "TLS certificate chain is not trusted", "low", "medium",
    "Serve the full chain from a CA your clients trust.", "T1557", "CWE-295",
    why="Clients that check certificates refuse it, and ones that don't can't tell the server "
        "from an impostor.")
TLS_MISMATCH = Rule(
    "tls-name-mismatch", "TLS certificate does not match the hostname", "low", "medium",
    "Reissue the certificate with this hostname among its alternative names.",
    "T1557", "CWE-297",
    why="A certificate for another name doesn't show that this is the server the client asked "
        "for.")
TLS_LEGACY = Rule(
    "tls-deprecated-protocol", "Deprecated TLS protocol accepted", "low", "medium",
    "Disable SSLv3, TLS 1.0 and TLS 1.1 (RFC 8996); serve TLS 1.2 or newer.",
    "T1557", "CWE-327",
    why="SSLv3, TLS 1.0 and TLS 1.1 lean on MD5 and SHA-1, and attacks such as POODLE and "
        "BEAST work on the older two.")
TLS_WEAK_CIPHER = Rule(
    "tls-weak-cipher", "Weak TLS cipher negotiated", "medium", "high",
    "Disable RC4, DES, 3DES, NULL, EXPORT and anonymous suites; offer AES-GCM or "
    "ChaCha20-Poly1305.", "T1557", "CWE-327",
    why="These ciphers can be broken, or encrypt nothing at all, so someone in the path may "
        "read the traffic.")
TLS_WEAK_SIGNATURE = Rule(
    "tls-weak-signature", "TLS certificate signed with MD5 or SHA-1", "low", "medium",
    "Reissue the certificate signed with SHA-256 or better.", "T1557", "CWE-328",
    "Collisions in both hashes can be computed, so the signature proves little.")
TLS_WEAK_KEY = Rule(
    "tls-weak-key", "TLS certificate key under 2048 bits", "low", "medium",
    "Reissue the certificate with an RSA key of 2048 bits or more, or an EC key.",
    "T1557", "CWE-326", "NIST stopped allowing RSA keys this short after 2013.")

TLS_NOT_OFFERED = Rule(
    "starttls-refused", "Service refuses to upgrade to TLS", "low", "medium",
    "Install a certificate and turn on STARTTLS (AUTH TLS on FTP), or serve the "
    "implicit-TLS port instead.", "T1040", "CWE-319",
    "It declined STARTTLS, so logins and content cross the network in cleartext.")

# OpenSSL X509_V_ERR_* codes, as reported by ssl.SSLCertVerificationError.
_CERT_EXPIRED, _SELF_SIGNED, _NAME_MISMATCH = 10, (18, 19), 62
EXPIRY_WARNING_DAYS = 30
# Pieces of an OpenSSL cipher name that mark it broken. Names split on - and _, so
# DES matches DES-CBC3-SHA but not the AES inside every modern suite.
_WEAK_CIPHER_PARTS = {"RC4", "DES", "3DES", "NULL", "EXP", "EXPORT", "ADH", "AECDH",
                      "ANON", "MD5"}


def _weak_cipher(tls: dict) -> bool:
    parts = set(re.split(r"[-_]", (tls.get("cipher") or "").upper()))
    bits = tls.get("bits")
    return bool(parts & _WEAK_CIPHER_PARTS) or (isinstance(bits, int) and 0 < bits < 128)


def _tls_findings(port: int, tls: dict, public: bool) -> Iterator[Finding]:
    days, code = tls["days_left"], tls["verify_code"]
    if code == _CERT_EXPIRED or (days is not None and days < 0):
        yield TLS_EXPIRED.at(port, public, f"The certificate expired on {tls['expires']}."
                             if tls["expires"] else "The certificate is past its end date.")
    elif days is not None and days <= EXPIRY_WARNING_DAYS:
        yield TLS_EXPIRING.at(port, public,
                              f"The certificate expires in {days} days, on {tls['expires']}.")
    if code in _SELF_SIGNED:
        yield TLS_SELF_SIGNED.at(port, public,
                                 "No public authority vouches for this certificate, so "
                                 "clients cannot tell it from an impostor's.")
    elif code == _NAME_MISMATCH:
        yield TLS_MISMATCH.at(port, public, f"It was issued to {tls['subject'] or 'another name'}.")
    elif not tls["trusted"] and code != _CERT_EXPIRED:
        yield TLS_UNTRUSTED.at(port, public,
                               f"This machine's trust store rejected it: {tls['trust_error']}.")
    if tls["legacy"]:
        yield TLS_LEGACY.at(port, public, f"The server completed a {tls['legacy']} handshake.")
    if _weak_cipher(tls):
        bits = f" with {tls['bits']}-bit keys" if tls.get("bits") else ""
        yield TLS_WEAK_CIPHER.at(port, public,
                                 f"The handshake settled on {clean(tls['cipher'])}{bits}.")
    # A certificate that signed itself (18) is trusted, or not, without its signature.
    if tls.get("weak_signature") and code != _SELF_SIGNED[0]:
        yield TLS_WEAK_SIGNATURE.at(port, public, f"The certificate is signed with "
                                                  f"{tls['weak_signature']}. {TLS_WEAK_SIGNATURE.why}")
    if tls.get("rsa_bits") and tls["rsa_bits"] < 2048:
        yield TLS_WEAK_KEY.at(port, public, f"The certificate has a {tls['rsa_bits']}-bit RSA "
                                            f"key. {TLS_WEAK_KEY.why}")


# --- HTTP: what the response headers say --------------------------------------

HTTP_CLEARTEXT = Rule(
    "http-cleartext", "HTTP served without TLS", "low", "medium",
    "Redirect every request to HTTPS and enable HSTS.", "T1040", "CWE-319",
    why="Anyone in the path can read the pages, forms and cookies, and change them on the "
        "way.")
HTTP_HEADERS = Rule(
    "http-missing-headers", "Missing HTTP security headers", "low", "low",
    "Set them at the web server or in the application.", None, "CWE-693",
    why="They tell browsers to block common attacks, such as clickjacking, script injection "
        "and downgrades to plain HTTP.")
HTTP_VERSION = Rule(
    "http-version-disclosure", "Web server discloses its version", "info", "low",
    "Strip version details from response headers.", "T1592.002", "CWE-200",
    why="It tells an attacker which known flaws to try first.")
HTTP_BASIC_CLEARTEXT = Rule(
    "http-basic-auth-cleartext", "Password prompt over plain HTTP", "medium", "high",
    "Serve the login over HTTPS only and redirect plain HTTP to it.", "T1040", "CWE-319",
    "Basic authentication sends the username and password with every request, only "
    "base64-encoded, so anyone on the path can read them.")
HTTP_DIRECTORY_LISTING = Rule(
    "http-directory-listing", "Web server lists a directory's files", "low", "medium",
    "Turn off automatic indexes (Options -Indexes in Apache, autoindex off in nginx) or "
    "put an index page there.", "T1083", "CWE-548",
    why="Anyone can look through it for backups, logs and files that nothing links to.")
HTTP_GIT = Rule(
    "http-git-exposed", "Git repository downloadable from the web server", "medium", "high",
    "Deny every path under /.git/ on the web server, and deploy without the repository in "
    "the web root.", "T1213.003", "CWE-527",
    "Anyone can rebuild the source code and its whole history from it, with every password "
    "or key ever committed.")
HTTP_DOTENV = Rule(
    "http-dotenv-exposed", ".env file downloadable from the web server", "high", "critical",
    "Keep .env out of the web root, or deny every path that starts with a dot, then change "
    "every password and key it held.", "T1552.001", "CWE-538",
    "It holds the application's settings, which usually means its database password and "
    "API keys.")
APACHE_TRAVERSAL = Rule(
    "apache-path-traversal", "Apache version that serves files outside the web root "
    "(CVE-2021-41773)", "high", "critical",
    "Upgrade Apache httpd to 2.4.51 or later.", "T1190", "CWE-22",
    "A URL with an encoded ../ in it reaches files outside the document root that "
    "'Require all denied' does not guard, and runs commands where CGI is on; 2.4.50's fix "
    "missed a second encoding (CVE-2021-42013).")
_APACHE_TRAVERSAL = re.compile(r"\bApache/2\.4\.(?:49|50)(?!\d)")
JENKINS_FILE_READ = Rule(
    "jenkins-file-read", "Jenkins version whose CLI reads any file (CVE-2024-23897)",
    "high", "critical",
    "Upgrade Jenkins to 2.442 or LTS 2.426.3, or later; until then, turn its CLI off.",
    "T1190", "CWE-22",
    "Its CLI expands @file arguments, so anyone can read the first lines of any file on the "
    "controller, and whoever may read Jenkins whole files, its keys and secrets among them.")
_JENKINS = re.compile(r"(\d+)\.(\d+)(?:\.(\d+))?(?![\d.])")


def _jenkins_findings(port: int, version: str, public: bool) -> Iterator[Finding]:
    """Jenkins by its X-Jenkins header: weekly releases before 2.442, LTS before 2.426.3."""
    found = _JENKINS.match(version)
    if not found:
        return
    parts = tuple(int(part) for part in found.groups() if part)
    if parts < ((2, 426, 3) if len(parts) == 3 else (2, 442)):
        yield JENKINS_FILE_READ.at(port, public, f"Its X-Jenkins header says {found[0]}. "
                                                 f"{JENKINS_FILE_READ.why}")


HTTP_ACTUATOR = Rule(
    "spring-actuator-exposed", "Spring Boot actuator open to anyone", "high", "critical",
    "Expose health alone (management.endpoints.web.exposure.include=health), or move the "
    "actuator to a management port behind Spring Security.", "T1552", "CWE-200",
    "Between them they hand out the application's memory with the passwords, keys and "
    "session tokens in it (heapdump), its settings (env, configprops) and logs, or control "
    "of it (shutdown, gateway, jolokia).")
# The actuator endpoints that leak secrets or take orders; the rest only describe the app.
_ACTUATOR_RISKY = {"heapdump", "env", "configprops", "logfile", "threaddump", "httptrace",
                   "httpexchanges", "sessions", "jolokia", "gateway", "shutdown"}
JOB_API_OPEN = Rule(
    "job-api-no-auth", "Hadoop YARN or Apache Flink runs jobs for anyone", "high", "critical",
    "Turn on Kerberos (SPNEGO) for YARN's web endpoints, or put Flink's REST API behind a "
    "proxy that wants a login, since it has none of its own, and keep both off the internet.",
    "T1190", "CWE-306",
    "Anyone who reaches it can submit a job, which runs their code on the cluster; botnets "
    "scan for these to mine cryptocurrency.")
MODEL_SERVER_OPEN = Rule(
    "model-server-no-auth", "AI model server open to anyone", "medium", "high",
    "Leave OLLAMA_HOST at its default, 127.0.0.1, or put a proxy that wants a login in front.",
    "T1496", "CWE-306",
    "Ollama has no login of its own. Anyone who reaches it can run models on this machine's "
    "hardware, and download, replace or delete the ones it holds.")
KUBELET_OPEN = Rule(
    "kubelet-no-auth", "Kubernetes kubelet takes orders from anyone", "high", "critical",
    "Set authentication.anonymous.enabled to false and authorization.mode to Webhook in the "
    "kubelet's config, and firewall 10250 to the control plane.", "T1609", "CWE-306",
    "The kubelet runs commands inside every container on its node, so whoever it lets in can "
    "take the node over and use the secrets its pods hold.")
KUBELET_READ_ONLY = Rule(
    "kubelet-read-only", "Kubernetes kubelet's read-only port is open", "medium", "high",
    "Set readOnlyPort to 0 in the kubelet's config.", "T1613", "CWE-306",
    "It has no login, and describes every pod on the node: images, addresses, and any secret "
    "written straight into an environment variable.")
CLUSTER_API_OPEN = Rule(
    "cluster-api-no-acl", "Consul or Nomad answers its API to anyone", "high", "critical",
    "Turn ACLs on (acl enabled = true, and default_policy = deny in Consul), and firewall the "
    "API to the machines that use it.", "T1190", "CWE-306",
    "Both leave access control off until told otherwise. Nomad then runs any job it is handed, "
    "and Consul lets anyone rewrite the services and settings other machines trust.")
OPEN_API_RULES = {"Ollama": MODEL_SERVER_OPEN, "Kubelet": KUBELET_OPEN,
                  "Kubelet read-only": KUBELET_READ_ONLY, "Consul": CLUSTER_API_OPEN,
                  "Nomad": CLUSTER_API_OPEN}
GRAFANA_ANONYMOUS = Rule(
    "grafana-anonymous", "Grafana lets anyone in without a login", "medium", "high",
    "Turn [auth.anonymous] off in grafana.ini, and share the dashboards meant for everyone "
    "as public dashboards instead.", "T1213", "CWE-306",
    "Anyone can open its dashboards and, through the API they use, query every data "
    "source the anonymous role may read, with that data source's own credentials.")
JUPYTER_OPEN = Rule(
    "jupyter-no-token", "Jupyter runs code for anyone", "high", "critical",
    "Set a token or a password (jupyter server password), never start it with an empty "
    "token, and reach it over SSH or a VPN.", "T1059.006", "CWE-306",
    "Whoever reaches it can start a kernel and run any code as the account it runs under.")
COOKIE_NOT_SECURE = Rule(
    "http-cookie-not-secure", "Cookie on an HTTPS service lacks the Secure flag", "low", "medium",
    "Add Secure, so browsers never send the cookie over plain HTTP.", "T1539", "CWE-614",
    why="Browsers may also send it over plain HTTP, where anyone in the path can read it.")
COOKIE_NO_HTTPONLY = Rule(
    "http-cookie-no-httponly", "Cookie readable by page scripts (no HttpOnly)", "info", "low",
    "Add HttpOnly to every cookie scripts do not need, session cookies above all.",
    "T1539", "CWE-1004",
    why="A script injected into the page can read it, and a stolen session cookie is as good "
        "as a login.")


def _cookie(header: str) -> tuple[str, set[str]]:
    """A Set-Cookie value as its name and the set of attribute names it carries."""
    pair, _, attributes = header.partition(";")
    return (pair.partition("=")[0].strip() or "(unnamed)",
            {attribute.partition("=")[0].strip().lower() for attribute in attributes.split(";")})


def _cookie_findings(port: int, cookies: list[str], over_tls: bool,
                     public: bool) -> Iterator[Finding]:
    parsed = [_cookie(header) for header in cookies]
    # Secure only counts over TLS: browsers ignore it on cookies set over plain HTTP.
    for rule, flag in ((COOKIE_NOT_SECURE, "secure"), (COOKIE_NO_HTTPONLY, "httponly")):
        names = [name for name, flags in parsed if flag not in flags]
        if names and (over_tls or flag != "secure"):
            more = f" and {len(names) - 5} more" if len(names) > 5 else ""
            yield rule.at(port, public, f"Set without it: {', '.join(names[:5])}{more}.")


# Apache and nginx say "Index of /", Python's http.server and Tomcat "Directory listing for /".
_LISTING_TITLE = re.compile(r"^(index of|directory listing for) /", re.IGNORECASE)
_BASIC = re.compile(r"(^|,)\s*basic\b", re.IGNORECASE)


def _http_findings(port: int, http: dict, over_tls: bool, public: bool) -> Iterator[Finding]:
    status, headers = http["status"], http["headers"]
    if status == 400:        # it rejected our request outright; its headers say nothing
        return
    if not over_tls and status == 401 and _BASIC.search(headers.get("www-authenticate", "")):
        yield HTTP_BASIC_CLEARTEXT.at(port, public)
    title = http.get("title") or ""
    if status == 200 and _LISTING_TITLE.match(title):
        yield HTTP_DIRECTORY_LISTING.at(port, public,
                                        f"The page at / is titled \"{clean(title, 80)}\": "
                                        "anyone can browse the files under it.")
    if http.get("git_head"):
        yield HTTP_GIT.at(port, public, f"GET /.git/HEAD answered \"{http['git_head']}\". "
                                        f"{HTTP_GIT.why}")
    if http.get("dotenv"):
        names = _listed([clean(name, 60) for name in http["dotenv"]])
        yield HTTP_DOTENV.at(port, public, f"GET /.env answered with settings for {names}. "
                                           f"{HTTP_DOTENV.why}")
    yield from _jenkins_findings(port, headers.get("x-jenkins", ""), public)
    apache = _APACHE_TRAVERSAL.search(headers.get("server", ""))
    if apache:
        yield APACHE_TRAVERSAL.at(port, public, f"Its Server header says {apache[0]}. "
                                                f"{APACHE_TRAVERSAL.why}")
    risky = [name for name in http.get("actuator") or () if name in _ACTUATOR_RISKY]
    if risky:
        yield HTTP_ACTUATOR.at(port, public, f"GET /actuator listed {_listed(risky)}. "
                                             f"{HTTP_ACTUATOR.why}")
    if http.get("job_api"):
        yield JOB_API_OPEN.at(port, public, f"{http['job_api']} answered its REST API without "
                                            f"a login. {JOB_API_OPEN.why}")
    if http.get("open_api"):
        api = http["open_api"]
        rule = OPEN_API_RULES[api["service"]]
        yield rule.at(port, public, f"{api['version'] or api['service']} answered GET "
                                    f"{api['asked']} without a login. {rule.why}")
    if http.get("grafana_anonymous"):
        yield GRAFANA_ANONYMOUS.at(port, public, "GET /api/search listed dashboards without a "
                                                 f"login. {GRAFANA_ANONYMOUS.why}")
    if (http.get("jupyter") or {}).get("open"):
        yield JUPYTER_OPEN.at(port, public, "GET /api/kernels answered without a token. "
                                            f"{JUPYTER_OPEN.why}")
    yield from _cookie_findings(port, http.get("cookies", []), over_tls, public)
    redirect = 300 <= status < 400
    if not over_tls and not (redirect and
                             headers.get("location", "").lower().startswith("https://")):
        yield HTTP_CLEARTEXT.at(port, public, f"Answered {status} over plain HTTP without "
                                              "redirecting to HTTPS.")
    if not redirect:         # a redirect has no page to protect
        csp = headers.get("content-security-policy", "")
        missing = [name for name, present in (
            ("Strict-Transport-Security", not over_tls or "strict-transport-security" in headers),
            ("Content-Security-Policy", bool(csp)),
            ("X-Content-Type-Options", "x-content-type-options" in headers),
            ("X-Frame-Options", "x-frame-options" in headers or "frame-ancestors" in csp.lower()),
        ) if not present]
        if missing:
            yield HTTP_HEADERS.at(port, public, "Not set: " + ", ".join(missing) + ".")
    leaks = [f"{name.title()}: {headers[name]}" for name in ("server", "x-powered-by")
             if re.search(r"\d\.\d", headers.get(name, ""))]
    if leaks:
        yield HTTP_VERSION.at(port, public, "; ".join(leaks))


# --- Banners: what the service says about itself -----------------------------

SSH_V1 = Rule(
    "ssh-protocol-1", "SSH protocol 1 offered", "medium", "high",
    "Allow protocol 2 only, or replace the server; protocol 1 cannot be made safe.",
    "T1557", "CWE-327",
    why="SSH 1 has design flaws that let someone in the path insert commands or take over a "
        "session.")
SSH_REGRESSHION = Rule(
    "ssh-regresshion", "OpenSSH version affected by regreSSHion (CVE-2024-6387)",
    "medium", "high",
    "Upgrade to OpenSSH 9.8p1 or later; until then LoginGraceTime 0 closes the race.",
    "T1190", "CWE-364",
    why="A race in the login timeout can let someone run code as root without logging in.")
BACKDOORED = Rule(
    "backdoored-release", "Server version that shipped with a backdoor", "critical", "critical",
    "Replace it with a clean build and treat the host as compromised.", "T1190", "CWE-506",
    why="Whoever knows of the backdoor can run commands on the server.")

# Releases whose official download was swapped for a backdoored one.
_BACKDOORS = (
    (re.compile(r"\bvsftpd 2\.3\.4\b", re.IGNORECASE),
     "vsftpd 2.3.4 was distributed with a backdoor that opens a root shell on "
     "port 6200 (CVE-2011-2523)."),
    (re.compile(r"\bProFTPD 1\.3\.3c\b", re.IGNORECASE),
     "The ProFTPD 1.3.3c source on the official mirror was replaced with a "
     "backdoored copy in 2010."),
    (re.compile(r"\bMiniServ/1\.(?:890|9[0-2]0)\b"),
     "Webmin 1.890 from SourceForge runs commands for anyone through a backdoor in "
     "password_change.cgi (CVE-2019-15107), and 1.900 to 1.920 do too wherever "
     "changing expired passwords is turned on."),
)
# Portable OpenSSH only ("p" releases): OpenBSD's own build is not exploitable.
_OPENSSH = re.compile(r"\bOpenSSH_(\d+)\.(\d+)p\d")


def _banner_findings(port: int, banner: str, public: bool) -> Iterator[Finding]:
    if banner.startswith("SSH-1."):      # 1.99 means "1 or 2", which still means 1
        yield SSH_V1.at(port, public, f"The server announced {banner.split()[0]}.")
    version = _OPENSSH.search(banner)
    if version and (8, 5) <= (int(version[1]), int(version[2])) < (9, 8):
        yield SSH_REGRESSHION.at(port, public,
                                 f"It announces {version[0]}; 8.5p1 to 9.7p1 allow "
                                 "unauthenticated code execution on glibc Linux. "
                                 "Distributions often backport the fix without "
                                 "changing this number, so check the package.")
    yield from _exim_findings(port, banner, public)


EXIM_FLAWED = Rule(
    "exim-vulnerable", "Exim version with known remote code execution flaws", "medium", "high",
    "Upgrade Exim to 4.94.2 or later, or to the patched package of your distribution.",
    "T1190", "CWE-787",
    why="The flaws can be reached by sending it mail, and some let the sender run commands as "
        "root.")
_EXIM = re.compile(r"\bExim (\d+)\.(\d+)(?:\.(\d+))?")


def _exim_findings(port: int, banner: str, public: bool) -> Iterator[Finding]:
    """Exim, as its SMTP greeting gives it: before 4.94.2 21Nails, 4.87 to 4.91 worse."""
    found = _EXIM.search(banner)
    if not found:
        return
    version = tuple(int(part or 0) for part in found.groups())
    if version >= (4, 94, 2):
        return
    flaws = ("21Nails (CVE-2020-28007 to 28026 and CVE-2021-27216), ten of them reachable "
             "over the network and some chained as far as running code as root")
    if (4, 87) <= version[:2] <= (4, 91):
        flaws = ("the Return of the WIZard (CVE-2019-10149), which runs commands as root "
                 f"through a recipient's address, and {flaws}")
    yield EXIM_FLAWED.at(port, public, f"It announces {found[0]}, so it has {flaws}. "
                                       "Distributions often backport fixes without changing "
                                       "the number, so check the package.")


def _backdoor_findings(port: int, said: str, public: bool) -> Iterator[Finding]:
    """``said``: the banner, Server headers and versions, where a backdoored release shows."""
    for pattern, why in _BACKDOORS:
        if pattern.search(said):
            yield BACKDOORED.at(port, public, why)


DNSMASQ_FLAWED = Rule(
    "dnsmasq-vulnerable", "dnsmasq version with known remote flaws", "medium", "high",
    "Upgrade dnsmasq to 2.83 or later; on a router, that means its current firmware.",
    "T1190", "CWE-787",
    why="The flaws let forged DNS replies poison its cache or overflow its memory.")
_DNSMASQ = re.compile(r"dnsmasq (\d+)\.(\d+)")


def _dnsmasq_findings(port: int, version: str, public: bool) -> Iterator[Finding]:
    """dnsmasq, as version.bind gives it: before 2.83 DNSpooq, before 2.78 worse."""
    found = _DNSMASQ.match(version)
    if not found or (int(found[1]), int(found[2])) >= (2, 83):
        return
    flaws = ("DNSpooq (CVE-2020-25681 to 25687): cache poisoning, and buffer overflows "
             "when DNSSEC is on")
    if (int(found[1]), int(found[2])) < (2, 78):
        flaws = ("CVE-2017-14491, a heap overflow a crafted reply turns into code "
                 f"execution, and {flaws}")
    yield DNSMASQ_FLAWED.at(port, public, f"It announces {found[0]}, so it has {flaws}. "
                                          "Distributions often backport fixes without "
                                          "changing the number, so check the package.")


GRAFANA_FILE_READ = Rule(
    "grafana-file-read", "Grafana version that hands out any file (CVE-2021-43798)",
    "high", "critical",
    "Upgrade Grafana: 8.0.7, 8.1.8, 8.2.7 and 8.3.1 closed it, and every later release.",
    "T1190", "CWE-22",
    "A plugin URL with ../ in it reads any file Grafana can, grafana.db with its users and "
    "data source passwords among them, without a login.")
_GRAFANA = re.compile(r"\bGrafana (\d+)\.(\d+)\.(\d+)")
_GRAFANA_FIXED = {0: 7, 1: 8, 2: 7, 3: 1}       # 8.x minor: the patch release that fixed it


def _grafana_findings(port: int, said: str, public: bool) -> Iterator[Finding]:
    found = _GRAFANA.search(said)
    if (found and found[1] == "8" and int(found[2]) in _GRAFANA_FIXED
            and int(found[3]) < _GRAFANA_FIXED[int(found[2])]):
        yield GRAFANA_FILE_READ.at(port, public, f"It announces {found[0]}. "
                                                 f"{GRAFANA_FILE_READ.why}")


# --- SSH: what the server offers in its key exchange ----------------------------

SSH_WEAK_KEX = Rule(
    "ssh-weak-kex", "SSH offers SHA-1 key exchange", "low", "medium",
    "Drop the -sha1 methods from KexAlgorithms; keep curve25519-sha256, "
    "sntrup761x25519-sha512 or mlkem768x25519-sha256.", "T1557", "CWE-327",
    why="Collisions in SHA-1 can be computed, so these exchanges are a weaker promise that "
        "nobody is in the middle.")
SSH_WEAK_CIPHER = Rule(
    "ssh-weak-cipher", "SSH offers weak ciphers", "low", "medium",
    "Offer only chacha20-poly1305@openssh.com, aes256-gcm@openssh.com, "
    "aes128-gcm@openssh.com and aes-ctr in Ciphers.", "T1557", "CWE-327",
    why="These ciphers have known weaknesses that can leak parts of a session.")
SSH_WEAK_MAC = Rule(
    "ssh-weak-mac", "SSH offers weak MACs", "low", "medium",
    "Offer only hmac-sha2-256-etm@openssh.com, hmac-sha2-512-etm@openssh.com and "
    "umac-128-etm@openssh.com in MACs.", "T1557", "CWE-328",
    why="A broken hash or a shortened tag makes altered traffic easier to pass off as "
        "genuine.")
SSH_WEAK_HOSTKEY = Rule(
    "ssh-weak-hostkey", "SSH signs with DSA or SHA-1 host keys", "low", "medium",
    "Remove ssh-dss and ssh-rsa from HostKeyAlgorithms, and serve ssh-ed25519 or "
    "rsa-sha2-512.", "T1557", "CWE-327",
    why="DSA keys are short and SHA-1 has been broken, so the server's proof of who it is "
        "counts for less.")
SSH_TERRAPIN = Rule(
    "ssh-terrapin", "SSH open to the Terrapin attack (CVE-2023-48795)",
    "low", "medium",
    "Upgrade to a server with strict key exchange (OpenSSH 9.6 or later), or turn off "
    "chacha20-poly1305 and the -etm MACs that go with CBC ciphers.", "T1557", "CWE-354",
    why="Someone in the path can cut messages from the start of a session unnoticed, which "
        "can turn off protections both sides agreed on.")

_STRICT_KEX = "kex-strict-s-v00@openssh.com"


def _weak_kex(name: str) -> bool:
    return "sha1" in re.split(r"[-@]", name)       # group1, group14 and gex alike


def _weak_cipher_ssh(name: str) -> bool:
    return (name == "none" or "-cbc" in name
            or name.startswith(("arcfour", "3des", "blowfish", "cast128", "des")))


def _weak_mac(name: str) -> bool:
    # HMAC-SHA1 and umac-64 are still sound as MACs (a forgery has to be guessed online,
    # and each miss ends the connection) and stock OpenSSH offers both, so only broken
    # hashes, truncated tags and MACs that OpenSSH has since removed count.
    return name == "none" or any(part in name for part in ("md5", "-96", "ripemd"))


def _listed(names: list[str]) -> str:
    more = f" and {len(names) - 5} more" if len(names) > 5 else ""
    return ", ".join(names[:5]) + more


def _ssh_findings(port: int, ssh: dict, public: bool) -> Iterator[Finding]:
    kex, ciphers, macs = ssh.get("kex", []), ssh.get("ciphers", []), ssh.get("macs", [])
    for rule, names in (
        (SSH_WEAK_KEX, [name for name in kex if _weak_kex(name)]),
        (SSH_WEAK_CIPHER, [name for name in ciphers if _weak_cipher_ssh(name)]),
        (SSH_WEAK_MAC, [name for name in macs if _weak_mac(name)]),
        (SSH_WEAK_HOSTKEY, [name for name in ssh.get("hostkey", [])
                            if name.startswith(("ssh-dss", "ssh-rsa"))]),
    ):
        if names:
            yield rule.at(port, public, f"Offered: {_listed(names)}.")
    # Terrapin needs chacha20-poly1305, or CBC with an encrypt-then-MAC MAC, and a
    # server that has not agreed to reset sequence numbers with strict kex.
    open_modes = [name for name in ciphers if name == "chacha20-poly1305@openssh.com"]
    cbc = [name for name in ciphers if "-cbc" in name]
    etm = [name for name in macs if "-etm@" in name]
    if cbc and etm:
        open_modes.append(f"{cbc[0]} with {etm[0]}")
    if open_modes and _STRICT_KEX not in kex:
        yield SSH_TERRAPIN.at(port, public,
                              f"It offers {_listed(open_modes)} without strict key exchange, "
                              "so an attacker in the path can drop the first messages after "
                              "the handshake unnoticed.")


# --- End of life: software whose release branch no longer gets fixes ----------

EOL_SOFTWARE = Rule(
    "eol-software", "Software past its end of life", "low", "medium",
    "Upgrade to a release branch that still gets security fixes.", "T1190", "CWE-1104",
    "Its release branch no longer gets security fixes upstream.")

# When each release branch stopped getting security fixes upstream: Apache, nginx, PHP,
# OpenSSL, MySQL, MariaDB, MongoDB, PostgreSQL, Grafana, Node.js, RabbitMQ (community
# support) and ZooKeeper from endoflife.date, IIS from the Windows Server release it
# shipped with (IIS 10 spans 2016 to 2025, so it is never flagged), SQL Server by release,
# ending with its last service pack, and Boa, the web server in many cameras and DVRs, at
# its last release (0.94.14rc21). Future dates wait their turn.
# shortcut: dated 2026-12-02 (the databases, Grafana and Node.js 2026-12-09, RabbitMQ and
# ZooKeeper 2026-12-10), and a branch released since is never flagged; refresh it from
# endoflife.date/api/<product>.json once a year.
_END_OF_LIFE: dict[str, dict[str, str]] = {
    "apache": {"2.2": "2017-07-11", "2.0": "2013-07-10", "1.3": "2010-02-03"},
    "boa": {"0.94": "2005-02-23", "0.93": "2005-02-23", "0.92": "2005-02-23"},
    "zookeeper": {"3.8": "2027-05-24", "3.7": "2024-01-19", "3.6": "2022-12-30",
        "3.5": "2022-06-01", "3.4": "2020-06-01"},
    "nginx": {"1.29": "2026-05-13", "1.28": "2026-04-14", "1.27": "2025-06-24",
        "1.26": "2025-04-23", "1.25": "2024-05-29", "1.24": "2024-04-23",
        "1.23": "2023-05-23", "1.22": "2023-04-11", "1.21": "2022-06-21",
        "1.20": "2022-05-24", "1.19": "2021-05-25", "1.18": "2021-04-20",
        "1.17": "2020-05-26", "1.16": "2020-04-20", "1.15": "2019-05-21",
        "1.14": "2019-04-23", "1.13": "2018-06-05", "1.12": "2018-04-17",
        "1.11": "2017-04-25", "1.10": "2017-04-12", "1.9": "2016-05-24",
        "1.8": "2016-04-26", "1.7": "2015-04-28", "1.6": "2015-04-21", "1.5": "2014-04-24",
        "1.4": "2014-04-24", "1.3": "2013-05-07", "1.2": "2013-04-24", "1.1": "2012-05-15",
        "1.0": "2012-04-23"},
    "php": {"8.6": "2030-12-31", "8.5": "2029-12-31", "8.4": "2028-12-31",
        "8.3": "2027-12-31", "8.2": "2026-12-31", "8.1": "2025-12-31", "8.0": "2023-11-26",
        "7.4": "2022-11-28", "7.3": "2021-12-06", "7.2": "2020-11-30", "7.1": "2019-12-01",
        "7.0": "2019-01-10", "5.6": "2018-12-31", "5.5": "2016-07-21", "5.4": "2015-09-14",
        "5.3": "2014-08-14", "5.2": "2011-01-06", "5.1": "2006-08-24", "5.0": "2005-09-05",
        "4.4": "2008-08-07", "4.3": "2005-03-31", "4.2": "2002-09-06", "4.1": "2002-03-12",
        "4.0": "2001-06-23"},
    "openssl": {"4.1": "2027-11-23", "4.0": "2027-05-14", "3.6": "2026-11-01",
        "3.5": "2030-04-08", "3.4": "2026-10-22", "3.3": "2026-04-09", "3.2": "2025-11-23",
        "3.1": "2025-03-14", "3.0": "2026-09-07", "1.1.1": "2023-09-11",
        "1.1.0": "2019-09-11", "1.0.2": "2019-12-31", "1.0.1": "2016-12-31",
        "1.0.0": "2015-12-31", "0.9.8": "2015-12-31"},
    "microsoft-iis": {"8.5": "2023-10-10", "8.0": "2023-10-10", "7.5": "2020-01-14",
        "7.0": "2020-01-14", "6.0": "2015-07-14"},
    "mysql": {"26.7": "2026-10-20", "9.7": "2034-04-30", "9.6": "2026-04-21",
        "9.5": "2026-01-20", "9.4": "2025-10-21", "9.3": "2025-07-22",
        "9.2": "2025-04-15", "9.1": "2025-01-21", "9.0": "2024-10-15",
        "8.4": "2032-04-30", "8.3": "2024-04-30", "8.2": "2024-01-16",
        "8.1": "2023-10-25", "8.0": "2026-04-30", "5.7": "2023-10-31",
        "5.6": "2021-02-28", "5.5": "2018-12-31", "5.1": "2013-12-31",
        "5.0": "2011-12-31", "4.1": "2009-12-31", "4.0": "2008-09-30",
        "3.23": "2006-12-31"},
    "mariadb": {"13.1": "2027-03-31", "13.0": "2026-12-31", "12.3": "2029-06-12",
        "12.2": "2026-05-28", "12.1": "2026-02-13", "12.0": "2025-11-18",
        "11.8": "2028-06-04", "11.7": "2025-05-12", "11.6": "2025-02-13",
        "11.5": "2024-11-21", "11.4": "2029-05-29", "11.3": "2024-05-29",
        "11.2": "2024-11-21", "11.1": "2024-08-21", "11.0": "2024-06-06",
        "10.11": "2028-02-16", "10.10": "2023-11-17", "10.9": "2023-08-22",
        "10.8": "2023-05-20", "10.7": "2023-02-09", "10.6": "2026-07-06",
        "10.5": "2025-06-24", "10.4": "2024-06-18", "10.3": "2023-05-25",
        "10.2": "2022-05-23", "10.1": "2020-10-17", "10.0": "2019-03-31",
        "5.5": "2020-04-11", "5.3": "2017-03-01", "5.2": "2015-11-10",
        "5.1": "2015-02-01"},
    "mongodb": {"9.0": "2031-10-31", "8.3": "2029-10-31", "8.2": "2026-07-31",
        "8.1": "2025-09-30", "8.0": "2029-10-31", "7.3": "2024-10-02",
        "7.2": "2024-03-27", "7.1": "2024-01-23", "7.0": "2027-08-31",
        "6.3": "2023-08-31", "6.2": "2023-04-24", "6.1": "2023-02-09",
        "6.0": "2025-07-31", "5.3": "2022-07-19", "5.2": "2022-03-23",
        "5.1": "2022-01-19", "5.0": "2024-10-31", "4.4": "2024-02-29",
        "4.2": "2023-04-30", "4.0": "2022-04-30", "3.6": "2021-04-30",
        "3.4": "2020-01-31", "3.2": "2018-09-30", "3.0": "2018-02-28",
        "2.6": "2016-10-31", "2.4": "2013-03-31", "2.2": "2014-02-28",
        "2.0": "2013-03-31", "1.8": "2012-09-30", "1.6": "2012-02-28",
        "1.4": "2012-09-30", "1.2": "2011-06-30", "1.0": "2010-08-31"},
    "postgresql": {"19": "2031-11-19", "18": "2030-11-14", "17": "2029-11-08",
        "16": "2028-11-09", "15": "2027-11-11", "14": "2026-11-12", "13": "2025-11-13",
        "12": "2024-11-21", "11": "2023-11-09", "10": "2022-11-10", "9.6": "2021-11-11",
        "9.5": "2021-02-11", "9.4": "2020-02-13", "9.3": "2018-11-08",
        "9.2": "2017-11-09", "9.1": "2016-10-27", "9.0": "2015-10-08",
        "8.4": "2014-07-24", "8.3": "2013-02-07", "8.2": "2011-12-05",
        "8.1": "2010-11-08", "8.0": "2010-10-01", "7.4": "2010-10-01",
        "7.3": "2007-11-27", "7.2": "2007-02-04", "7.1": "2006-04-13",
        "7.0": "2005-05-08", "6.5": "2004-06-09", "6.4": "2003-10-30",
        "6.3": "2003-03-01"},
    "sql server": {"2025": "2036-01-06", "2022": "2033-01-11", "2019": "2030-01-08",
        "2017": "2027-10-12", "2016": "2026-07-14", "2014": "2024-07-09",
        "2012": "2022-07-12", "2008": "2019-07-09", "2005": "2016-04-12",
        "2000": "2013-04-09"},
    "grafana": {"13.3": "2027-07-20", "13.2": "2027-05-18", "13.1": "2027-03-20",
        "13.0": "2027-01-09", "12.4": "2027-05-24", "12.3": "2026-08-19",
        "12.2": "2026-06-23", "12.1": "2026-04-22", "12.0": "2026-02-05",
        "11.6": "2026-06-25", "11.5": "2025-10-28", "11.4": "2025-09-05",
        "11.3": "2025-07-22", "11.2": "2025-05-27", "11.1": "2025-04-23",
        "11.0": "2025-02-14", "10.4": "2025-06-05", "10.3": "2024-10-23",
        "10.2": "2024-07-24", "10.1": "2024-01-23", "10.0": "2023-10-24",
        "9.5": "2024-05-14", "9.4": "2023-06-09", "9.3": "2023-04-06",
        "9.2": "2023-02-27", "9.1": "2022-11-29", "9.0": "2022-10-11",
        "8": "2023-06-09", "7": "2022-06-14", "6": "2021-06-08"},
    "node.js": {"26": "2029-04-30", "25": "2026-06-01", "24": "2028-04-30",
        "23": "2025-06-01", "22": "2027-04-30", "21": "2024-06-01", "20": "2026-04-30",
        "19": "2023-06-01", "18": "2025-04-30", "17": "2022-06-01", "16": "2023-09-11",
        "15": "2021-06-01", "14": "2023-04-30", "13": "2020-06-01", "12": "2022-04-30",
        "11": "2019-06-30", "10": "2021-04-30", "9": "2018-06-30", "8": "2019-12-31",
        "7": "2017-06-30", "6": "2019-04-30", "5": "2016-06-30", "4": "2018-04-30"},
    "rabbitmq": {"4.4": "2027-07-31", "4.3": "2027-01-31", "4.2": "2026-07-31",
        "4.1": "2026-01-30", "4.0": "2025-04-30", "3.13": "2024-09-30", "3.12": "2024-02-29",
        "3.11": "2023-06-01", "3.10": "2022-09-28", "3.9": "2023-01-31", "3.8": "2022-07-31",
        "3.7": "2020-09-30", "3.6": "2018-05-31", "3.5": "2016-10-31", "3.4": "2015-10-31",
        "3.3": "2015-03-31", "3.2": "2014-10-31", "3.1": "2014-04-30", "3.0": "2013-11-30"},
}
# A product as a header names it (nginx/1.18.0) or as the VERSION column does (MySQL 8.0.36)
_ANNOUNCED = re.compile(r"\b(Apache|nginx|PHP|OpenSSL|Microsoft-IIS|Boa|MySQL|MariaDB|MongoDB"
                        r"|PostgreSQL|SQL Server|Grafana|Node\.js|RabbitMQ|ZooKeeper)"
                        r"[/ ](\d[\w.-]{0,30})", re.IGNORECASE)


def _today() -> date:
    return date.today()


def _ended(product: str, version: str) -> tuple[str, str] | None:
    """The branch ``version`` belongs to and the day it ended, if that day has come."""
    branches = _END_OF_LIFE[product.lower()]
    # "1.2" must not take "1.20.1"; of two that fit, the longer branch is the real one.
    fits = [branch for branch in branches if re.match(re.escape(branch) + r"(?!\d)", version)]
    if not fits:
        return None
    branch = max(fits, key=len)
    return (branch, branches[branch]) if branches[branch] <= _today().isoformat() else None


def _eol_findings(port: int, said: str, public: bool) -> Iterator[Finding]:
    """``said``: the Server and X-Powered-By headers, and the version the scan read."""
    ended = []
    for product, version in dict.fromkeys(_ANNOUNCED.findall(said)):
        hit = _ended(product, version)
        if hit:
            ended.append(f"{product} {version} (the {hit[0]} branch ended {hit[1]})")
    if ended:
        yield EOL_SOFTWARE.at(port, public,
                              f"It announces {_listed(ended)}. Distributions often backport "
                              "fixes without changing the number, so check the package.")


# --- Data stores: whether a request that needs a login got through ---------------

DATASTORE_NO_LOGIN = Rule(
    "datastore-no-login", "Data service works without a login", "high", "critical",
    "Turn on authentication (requirepass or ACLs in Redis, authorization in MongoDB, SASL "
    "in Memcached, security in Elasticsearch, allow_anonymous false in Mosquitto, "
    "scram-sha-256 in place of trust in PostgreSQL's pg_hba.conf, auth-enabled in InfluxDB, "
    "basic_auth_users in Prometheus's web config file, enforce.auth.enabled in ZooKeeper, an "
    "admin in CouchDB's local.ini, etcdctl auth enable in etcd), "
    "then bind the service to a private interface.", "T1190", "CWE-306",
    "Anyone who can reach it can read and change its data.")
MQTT_EXPOSED = Rule(
    "exposed-mqtt", "MQTT broker exposed", "low", "high",
    "Firewall 1883 to the devices that publish, and move them to TLS on 8883.",
    "T1190", "CWE-319",
    "Plain MQTT sends the login, and every message after it, in the clear.")


# The part of that fix that is about the store on each port, so nobody has to pick theirs
# out of the list. The rule keeps the list, for whoever reads about it on its own.
_MONGO = "Set security.authorization to enabled in MongoDB's config"
_LOGINS_ON = {
    1883: "Set allow_anonymous false and a password_file in Mosquitto",
    2181: "Set enforce.auth.enabled=true and enforce.auth.schemes in ZooKeeper",
    2379: "Give etcd a root user and run etcdctl auth enable",
    5432: "Use scram-sha-256 in place of trust in PostgreSQL's pg_hba.conf",
    5601: "Turn on security in Elasticsearch (xpack.security.enabled), which gives Kibana its login",
    5984: "Add an admin to CouchDB's local.ini",
    6379: "Set a password in Redis (requirepass, or ACLs)",
    8086: "Set auth-enabled = true in InfluxDB's config",
    9090: "Set basic_auth_users in Prometheus's web config file",
    9200: "Turn on security in Elasticsearch (xpack.security.enabled), or OpenSearch's "
          "security plugin",
    11211: "Turn on SASL in Memcached",
    27017: _MONGO,
    27018: _MONGO,
}


def _datastore_finding(port: int, facts: dict, public: bool) -> Finding:
    """Confirmed: no login, or a login, in place of the port rule's 'often runs without'."""
    said = f"It answered {facts['asked']} with {facts['reply']}"
    if facts["open"]:
        finding = DATASTORE_NO_LOGIN.at(port, public,
                                        f"{said} without a login. {DATASTORE_NO_LOGIN.why}")
        return replace(finding, fix=f"{_LOGINS_ON[port]}, then bind it to a private interface.")
    rule = MQTT_EXPOSED if facts["asked"] == "CONNECT" else RULES["exposed-database"]
    return rule.at(port, public, f"{said}, so it wants a login. {rule.why}")


VNC_NO_PASSWORD = Rule(
    "vnc-no-password", "VNC lets anyone in without a password", "high", "critical",
    "Set a VNC password or require the system login, and reach VNC over SSH or a VPN "
    "rather than an open port.", "T1021.005", "CWE-306",
    "Whoever reaches this port sees the screen and works the keyboard and mouse.")
_RFB_NONE = 1           # the RFB security type that asks for nothing
ADB_NO_AUTH = Rule(
    "adb-no-auth", "Android Debug Bridge lets any host in", "high", "critical",
    "Turn off network debugging on the device, or turn USB debugging authorization back "
    "on so each computer needs approving.", "T1133", "CWE-306",
    "Whoever reaches this port gets a shell on the device, with no key and no prompt.")
X11_NO_AUTH = Rule(
    "x11-no-auth", "X server takes any client", "high", "critical",
    "Start X with -nolisten tcp, take hosts back out of xhost (xhost -), and use SSH X "
    "forwarding for remote windows.", "T1056.001", "CWE-306",
    "Whoever reaches this port can read every keystroke and capture the screen.")
SOCKS_NO_AUTH = Rule(
    "socks-no-auth", "SOCKS proxy needs no login", "medium", "critical",
    "Require a user name and password on the proxy, or bind it to localhost, as ssh -D "
    "does unless told otherwise.", "T1090", "CWE-306",
    "Anyone who reaches it can relay connections through this host, out to the internet "
    "under its address or in to the networks behind it.")
RTSP_NO_AUTH = Rule(
    "rtsp-no-auth", "Camera streams to anyone without a login", "medium", "high",
    "Turn on RTSP authentication in the camera's settings and give it a password of its "
    "own, and keep 554 off the internet.", "T1125", "CWE-306",
    "Anyone who reaches it can watch the camera live, and cameras that need no login are "
    "indexed and shared by the thousands.")


def _already_done(rule: Rule, result: PortResult) -> str:
    """The port rule's reason, and what a check showed of its fix is in place already."""
    smb = result.smb
    if smb and smb["signing_required"] and smb["smb1"] is False:
        return (f"{rule.why} This one requires signing and refuses SMBv1, so what is left "
                "is who can reach it.")
    if result.rdp and result.rdp["nla"]:
        return f"{rule.why} This one requires NLA, so only a valid login gets a session."
    if result.rtsp and result.rtsp["open"] is False:
        return f"{rule.why} This one asks for a login before it describes its stream."
    return ""                                # Rule.at falls back to the reason alone


def _confirmed(result: PortResult, public: bool) -> Finding | None:
    """What a service said about its own login, which stands in for its port rule."""
    if result.datastore:
        return _datastore_finding(result.port, result.datastore, public)
    if result.vnc and _RFB_NONE in result.vnc["security"]:
        return VNC_NO_PASSWORD.at(result.port, public, "It offered the security type None, "
                                  f"so a viewer connects without a password. {VNC_NO_PASSWORD.why}")
    if result.adb and not result.adb["auth"]:
        return ADB_NO_AUTH.at(result.port, public, "It answered a connect with its own, "
                              f"without asking for a key. {ADB_NO_AUTH.why}")
    if result.x11 and result.x11["open"]:
        return X11_NO_AUTH.at(result.port, public, "It accepted a client that brought no "
                              f"credentials. {X11_NO_AUTH.why}")
    if result.nfs and result.nfs["open"]:
        return NFS_WORLD.at(result.port, public, f"mountd exports {_listed(result.nfs['open'])} "
                                                 f"to every client. {NFS_WORLD.why}")
    if result.socks and result.socks["open"]:
        return SOCKS_NO_AUTH.at(result.port, public, "It took a SOCKS5 greeting that offered "
                                f"no login. {SOCKS_NO_AUTH.why}")
    if result.rtsp and result.rtsp["open"]:
        return RTSP_NO_AUTH.at(result.port, public, "It described its stream to a DESCRIBE "
                               f"with no credentials. {RTSP_NO_AUTH.why}")
    if result.docker and result.docker["open"]:
        tls, engine = result.docker.get("tls"), result.docker.get("version")
        rule = DOCKER_ANY_CLIENT if tls else RULES["exposed-docker-api"]
        said = f"{engine}, API {result.docker['api']}" if engine else f"API {result.docker['api']}"
        how = "over TLS with no client certificate" if tls else "with no credentials"
        return rule.at(result.port, public, f"It answered GET /version {how} ({said}). "
                       f"{rule.why}")
    return None

SMB_V1 = Rule(
    "smb-v1", "SMBv1 enabled", "high", "critical",
    "Turn SMBv1 off: Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol on "
    "Windows, server min protocol = SMB2 in Samba.", "T1210", "CWE-327",
    "SMBv1 is what EternalBlue, WannaCry and NotPetya spread over. Windows has left it out "
    "by default since 2017.")
SMB_SIGNING_OFF = Rule(
    "smb-signing-not-required", "SMB signing not required", "medium", "high",
    "Require signing: the policy 'Microsoft network server: Digitally sign communications "
    "(always)' on Windows, server signing = mandatory in Samba.", "T1557.001", "CWE-294",
    "Without signing, a login caught anywhere on the network can be relayed to this server.")
RDP_NO_NLA = Rule(
    "rdp-no-nla", "Remote Desktop does not require NLA", "medium", "high",
    "Require Network Level Authentication: System Properties > Remote on Windows, or the "
    "policy 'Require user authentication for remote connections by using Network Level "
    "Authentication'.", "T1021.001", "CWE-306",
    "Without it the server starts a session and draws its login screen for anyone, before "
    "any credentials: the ground pre-auth exploits such as BlueKeep (CVE-2019-0708) need.")
DOCKER_ANY_CLIENT = Rule(
    "docker-api-no-client-cert", "Docker API over TLS takes any client", "high", "critical",
    "Start dockerd with --tlsverify and a --tlscacert, so only clients holding a "
    "certificate it signed get in.", "T1610", "CWE-306",
    "TLS without --tlsverify only encrypts: whoever reaches the port can still start "
    "privileged containers and take over the host.")
NFS_WORLD = Rule(
    "nfs-world-export", "NFS export open to every client", "high", "critical",
    "Export each directory to the hosts that need it, by name or subnet and never to *, "
    "and require Kerberos (sec=krb5p) where clients support it.", "T1039", "CWE-284",
    "Any machine that reaches it can mount the directory and, over NFSv3, claim to be any "
    "user but root on its files.")
REGISTRY_OPEN = Rule(
    "registry-no-auth", "Container registry open without a login", "high", "critical",
    "Configure authentication on the registry (htpasswd or a token service) and serve it "
    "over TLS.", "T1525", "CWE-306",
    "Anyone who reaches it can pull its images, and with the registry's defaults push "
    "over them, so whatever deploys from it runs their code.")
DEBUGGER_OPEN = Rule(
    "debugger-exposed", "Node.js or Chrome debugger open to the network", "high", "critical",
    "Keep --inspect on 127.0.0.1, its default, leave out --remote-debugging-address, and "
    "reach a debugger over an SSH tunnel.", "T1059.007", "CWE-489",
    "A debugger runs whatever code it is handed: anyone who reaches it controls the "
    "process, and a browser's hands over every site it is logged in to as well.")
FASTCGI_OPEN = Rule(
    "fastcgi-exposed", "FastCGI (PHP-FPM) open to the network", "high", "critical",
    "Have PHP-FPM listen on 127.0.0.1 or a Unix socket (listen = /run/php/php-fpm.sock), "
    "or set listen.allowed_clients to the web server's address.", "T1190", "CWE-306",
    "FastCGI has no login: anyone who reaches it can have it run any PHP file on the "
    "server, with php.ini settings of their choosing, which is enough to run their own code.")
LDAP_ANONYMOUS = Rule(
    "ldap-anonymous-read", "LDAP directory readable without a login", "medium", "high",
    "Let anonymous clients do nothing but bind: 'by anonymous auth' in OpenLDAP's access "
    "rules, and anonymous operations left off (dsHeuristics) in Active Directory.",
    "T1087.002", "CWE-306",
    "Anyone can list the users, groups and machines in it, the map an attacker starts from.")
RSYNC_NO_AUTH = Rule(
    "rsync-no-auth", "rsync module open without a password", "medium", "high",
    "Give each module auth users and a secrets file, or hosts allow for the hosts that "
    "need it. Leave a module open only when it is meant to be public, as on a mirror.",
    "T1039", "CWE-306",
    "Anyone can copy its files, and write to it unless it is read only.")
FTP_ANONYMOUS = Rule(
    "ftp-anonymous", "FTP lets anyone log in as anonymous", "medium", "high",
    "Turn anonymous logins off (anonymous_enable=NO in vsftpd). If the server is there to "
    "publish files, keep it read-only and give it nothing else.", "T1078.001", "CWE-306",
    "Whoever reaches the port can read what it shares, and on many devices write to it.")


def _smb_findings(port: int, facts: dict, public: bool) -> Iterator[Finding]:
    if facts["smb1"]:
        yield SMB_V1.at(port, public, f"It accepted an SMBv1 negotiate. {SMB_V1.why}")
    if facts["signing_required"] is False:
        yield SMB_SIGNING_OFF.at(port, public, f"It negotiated SMB {facts['dialect']} "
                                               f"without requiring signing. {SMB_SIGNING_OFF.why}")


# --- UDP: services that answered a probe ----------------------------------------

UDP_RESOLVER = Rule(
    "udp-open-resolver", "DNS server resolves names for anyone who asks", "info", "high",
    "Allow recursion only for your own networks, or turn it off on an authoritative server.",
    "T1498.002", "CWE-406",
    "It looked up example.com on request. An open resolver reflects and amplifies DDoS "
    "traffic, and leaks what its users have been resolving.")
SNMP_PUBLIC = Rule(
    "snmp-public-community", "SNMP answers to the community string 'public'", "medium", "high",
    "Change the community string, or move to SNMPv3 with authentication, and firewall "
    "161/udp to the monitoring hosts.", "T1602.001", "CWE-1392",
    "Anyone can read the device's description, interfaces, routes and often its ARP table.")
SSDP_EXPOSED = Rule(
    "exposed-ssdp", "UPnP discovery (SSDP) answers", "info", "high",
    "Block 1900/udp at the edge and turn off UPnP on interfaces that face the internet.",
    "T1498.002", "CWE-406",
    "SSDP replies are many times larger than the request, a favourite DDoS reflector.")
MEMCACHED_UDP = Rule(
    "exposed-memcached-udp", "Memcached answers over UDP", "medium", "critical",
    "Start memcached with -U 0 to turn UDP off, and bind it to a private interface.",
    "T1498.002", "CWE-406",
    "Memcached over UDP amplifies traffic tens of thousands of times (CVE-2018-1000115).")
NETBIOS_EXPOSED = Rule(
    "exposed-netbios", "NetBIOS name service answers", "info", "medium",
    "Turn off NetBIOS over TCP/IP, or block 137/udp at the edge.", "T1590", "CWE-200",
    "It gives away the machine's name and its workgroup or domain to anyone who asks.")
MDNS_EXPOSED = Rule(
    "exposed-mdns", "Multicast DNS answers unicast queries", "info", "medium",
    "Block 5353/udp at the edge; mDNS is meant for the local link only.", "T1590", "CWE-200",
    "It lists the services the machine offers, and can be used as a DDoS reflector.")

IPMI_EXPOSED = Rule(
    "exposed-ipmi", "IPMI answers on 623/udp", "medium", "critical",
    "Keep the BMC on an isolated management network or behind a VPN; IPMI cannot be made "
    "safe on a shared one.", "T1110.002", "CWE-522",
    "The BMC behind it runs the server below its operating system, and IPMI 2.0 hands a "
    "password hash to anyone who names a valid user, to crack offline (CVE-2013-4786).")
IPMI_ANONYMOUS = Rule(
    "ipmi-anonymous", "IPMI allows anonymous logins", "high", "critical",
    "Turn off the anonymous (null) user on the BMC and give every account a strong password.",
    "T1078.001", "CWE-306",
    "Anyone who reaches the BMC can log in to it with no user name and no password.")

_UDP_RULES = {161: SNMP_PUBLIC, 1900: SSDP_EXPOSED, 11211: MEMCACHED_UDP,
              137: NETBIOS_EXPOSED, 5353: MDNS_EXPOSED, 623: IPMI_EXPOSED}


def _udp_findings(result: PortResult, public: bool) -> Iterator[Finding]:
    facts = result.probe or {}
    if result.port == 53 and facts.get("recursion"):
        yield UDP_RESOLVER.at(53, public, proto="udp")
    if result.port == 623 and facts.get("anonymous"):
        yield IPMI_ANONYMOUS.at(623, public, proto="udp")
    rule = _UDP_RULES.get(result.port)
    if rule:
        detail = rule.why
        if result.banner and result.port in (137, 161, 623):
            detail = f"{rule.why} It answered: {result.banner}."
        yield rule.at(result.port, public, detail, proto="udp")


# Every rule above by id, in the order they are defined.
RULES: dict[str, Rule] = {rule.id: rule for rule in (
    *_EXPOSED.values(), *(value for value in list(globals().values()) if isinstance(value, Rule)))}


def rule_fix(finding: Finding) -> str:
    """The fix as the rule has it, for all it can turn up on and not just this one product."""
    return RULES[finding.id].fix if finding.id in RULES else finding.fix


def analyze(target: Target, results: Iterable[PortResult]) -> list[Finding]:
    """Every finding for a scan, worst first."""
    public = not target.is_private
    findings: list[Finding] = []
    for result in results:
        if not result.is_open:
            continue
        if result.proto == "udp":
            findings.extend(_udp_findings(result, public))
            continue
        rule = PORT_RULES.get(result.port)
        confirmed = _confirmed(result, public)
        if confirmed:
            findings.append(confirmed)
        elif rule:
            findings.append(rule.at(result.port, public, _already_done(rule, result)))
        if result.banner:
            findings.extend(_banner_findings(result.port, result.banner, public))
        if result.ssh:
            findings.extend(_ssh_findings(result.port, result.ssh, public))
        if result.smb:
            findings.extend(_smb_findings(result.port, result.smb, public))
        if result.rdp and result.rdp["nla"] is False:
            findings.append(RDP_NO_NLA.at(result.port, public, "Offered TLS without NLA, it "
                                          f"went ahead. {RDP_NO_NLA.why}"))
        if result.ftp and result.ftp["anonymous"]:
            findings.append(FTP_ANONYMOUS.at(result.port, public, "It took USER anonymous "
                                             f"with 230, logged in. {FTP_ANONYMOUS.why}"))
        if result.ldap and result.ldap["open"]:
            findings.append(LDAP_ANONYMOUS.at(result.port, public, "Without a bind, it showed "
                                              f"entries under {result.ldap['base']}. "
                                              f"{LDAP_ANONYMOUS.why}"))
        if result.registry and result.registry["open"]:
            names = result.registry["repositories"]
            listed = f"repositories {_listed(names)}" if names else "an empty catalog"
            findings.append(REGISTRY_OPEN.at(result.port, public, "Without a login it listed "
                                             f"{listed}. {REGISTRY_OPEN.why}"))
        if result.devtools:
            findings.append(DEBUGGER_OPEN.at(result.port, public, "It answered GET "
                                             f"/json/version as {result.devtools['browser']}. "
                                             f"{DEBUGGER_OPEN.why}"))
        if result.fastcgi:
            values =", ".join(f"{name} {value}" for name, value
                               in result.fastcgi.get("values", {}).items())
            findings.append(FASTCGI_OPEN.at(result.port, public, "It answered FCGI_GET_VALUES "
                                            f"with {result.fastcgi['record']}"
                                            f"{f' ({values})' if values else ''}. "
                                            f"{FASTCGI_OPEN.why}"))
        if result.rsync and result.rsync["open"]:
            findings.append(RSYNC_NO_AUTH.at(result.port, public, "Without a password it opened "
                                             f"{', '.join(result.rsync['open'])}. "
                                             f"{RSYNC_NO_AUTH.why}"))
        if result.starttls is False:
            findings.append(TLS_NOT_OFFERED.at(result.port, public))
        if result.tls:
            findings.extend(_tls_findings(result.port, result.tls, public))
        if result.http:
            findings.extend(_http_findings(result.port, result.http,
                                           bool(result.tls), public))
        headers = (result.http or {}).get("headers") or {}
        said = " ".join(filter(None, (headers.get("server"), headers.get("x-powered-by"),
                                      result.version, (result.http or {}).get("app"))))
        findings.extend(_eol_findings(result.port, said, public))
        findings.extend(_dnsmasq_findings(result.port, result.version or "", public))
        findings.extend(_grafana_findings(result.port, said, public))
        findings.extend(_backdoor_findings(result.port, f"{result.banner or ''} {said}", public))
    return sorted(findings, key=lambda f: (-SEVERITIES.index(f.severity), f.port, f.proto))
