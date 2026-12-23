"""The engine: name resolution, ICMP/TCP pinging and threaded port scanning."""

from __future__ import annotations

import contextlib
import email
import functools
import html
import ipaddress
import math
import os
import platform
import re
import secrets
import socket
import ssl
import struct
import subprocess
import tempfile
import threading
import time
import warnings
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from functools import lru_cache
from typing import Iterable, Iterator

from . import __version__

IS_WINDOWS = platform.system().lower().startswith("win")
_NO_WINDOW = 0x08000000 if IS_WINDOWS else 0


def program(name: str) -> str:
    """Where a program really is. Raises FileNotFoundError when it is nowhere.

    Given only its name, Windows looks beside redscan.exe and in the current folder before its own.
    Those are Downloads, or a folder being checked: a powershell.exe or git.exe there would run.
    """
    if not IS_WINDOWS:
        return name
    system = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32")
    for folder in (system, os.path.join(system, "WindowsPowerShell", "v1.0"),
                   *os.environ.get("PATH", "").split(os.pathsep)):
        path = os.path.join(folder.strip('"'), f"{name}.exe")
        if os.path.isabs(path) and os.path.isfile(path):
            return path
    raise FileNotFoundError(f"{name} isn't on this computer")


# A hand-picked list of the ports that actually tell you something.
TOP_PORTS: tuple[int, ...] = (
    21, 22, 23, 25, 53, 67, 69, 80, 81, 88, 110, 111, 123, 135, 137, 139, 143,
    161, 389, 443, 445, 465, 514, 515, 548, 554, 587, 631, 636, 873, 902, 989,
    990, 993, 995, 1080, 1194, 1433, 1521, 1723, 1883, 2049, 2082, 2083, 2086,
    2181, 2375, 2376, 2379, 3000, 3128, 3268, 3306, 3389, 4444, 4567, 4646, 5000,
    5060, 5432, 5555, 5601, 5672, 5900, 5984, 5985, 5986, 6000, 6379, 6667, 7001, 8000,
    8008, 8080, 8081, 8086, 8088, 8123, 8443, 8500, 8888, 9000, 9090, 9092, 9200,
    9222, 9229, 9300, 10000, 10250, 10255, 11211, 11434, 15672, 27017, 27018, 32400, 50000,
)

SERVICES: dict[int, str] = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "domain", 67: "dhcp",
    69: "tftp", 80: "http", 81: "http-alt", 88: "kerberos", 110: "pop3",
    111: "rpcbind", 123: "ntp", 135: "msrpc", 137: "netbios-ns",
    139: "netbios-ssn", 143: "imap", 161: "snmp", 389: "ldap", 443: "https",
    445: "smb", 465: "smtps", 514: "syslog", 515: "printer", 548: "afp",
    554: "rtsp", 587: "submission", 631: "ipp", 636: "ldaps", 873: "rsync", 902: "vmware",
    989: "ftps-data", 990: "ftps", 993: "imaps", 995: "pop3s",
    1080: "socks", 1194: "openvpn", 1433: "mssql", 1521: "oracle",
    1723: "pptp", 1883: "mqtt", 2049: "nfs", 2082: "cpanel", 2083: "cpanel-s",
    2086: "whm", 2181: "zookeeper", 2375: "docker", 2376: "docker-s", 2379: "etcd",
    3000: "dev-http", 3128: "squid", 3268: "globalcat", 3306: "mysql",
    3389: "rdp", 4444: "krb524", 4567: "galera", 4646: "nomad", 5000: "upnp",
    5060: "sip", 5432: "postgres", 5555: "adb", 5601: "kibana",
    5672: "amqp", 5900: "vnc", 5984: "couchdb", 5985: "winrm", 5986: "winrm-s", 6000: "x11",
    6379: "redis", 6667: "irc", 7001: "weblogic", 8000: "http-alt",
    8008: "http-alt", 8080: "http-proxy", 8081: "http-alt", 8086: "influxdb",
    8088: "http-alt", 8123: "home-assistant", 8443: "https-alt",
    8500: "consul", 8888: "http-alt", 9000: "sonarqube", 9090: "prometheus",
    9092: "kafka", 9200: "elasticsearch", 9222: "chrome-devtools", 9229: "node-inspector",
    9300: "elastic-nodes", 10000: "webmin", 10250: "kubelet",
    10255: "kubelet-ro", 11211: "memcached", 11434: "ollama",
    15672: "rabbitmq-ui", 27017: "mongodb",
    27018: "mongodb-shard", 32400: "plex", 50000: "sap",
}

HTTP_PORTS = {80, 81, 443, 591, 2082, 2083, 2086, 3000, 4646, 5000, 5601, 8000,
              8008, 8080, 8081, 8086, 8088, 8123, 8443, 8500, 8888, 9000, 9090,
              9200, 10000, 10255, 11434, 15672, 32400}

# Names for the ports that tend to be wanted together, usable anywhere a port is.
PORT_GROUPS: dict[str, tuple[int, ...]] = {
    "web": tuple(sorted(HTTP_PORTS)),
    "mail": (25, 110, 143, 465, 587, 993, 995),
    "db": (1433, 1521, 2379, 3306, 5432, 5984, 6379, 8086, 9200, 11211, 27017, 27018),
    "remote": (22, 23, 3389, 5555, 5900, 5985, 5986, 6000),
    "files": (20, 21, 69, 139, 445, 548, 873, 989, 990, 2049),
}

# Ports that expect a TLS hello straight away (no STARTTLS dance first).
TLS_PORTS = {465, 636, 853, 990, 992, 993, 995, 2376, 3269, 5061, 5671, 5986,
             6443, 6697, 8883, 9443, 10250}
LEGACY_TLS = ("SSLv3", "TLSv1", "TLSv1.1")


def service_name(port: int) -> str:
    """Friendly service label for a port, falling back to the OS database."""
    if port in SERVICES:
        return SERVICES[port]
    try:
        return socket.getservbyport(port, "tcp")
    except OSError:
        return "unknown"


@dataclass(slots=True)
class Target:
    """A resolved scan target."""

    raw: str
    ip: str
    hostname: str | None = None
    reverse: str | None = None

    @property
    def label(self) -> str:
        name = self.reverse or self.hostname
        return f"{self.ip} ({name})" if name and name != self.ip else self.ip

    @property
    def is_private(self) -> bool:
        try:
            # Not is_private, which is False for 100.64.0.0/10: carrier NAT and Tailscale.
            return not ipaddress.ip_address(self.ip).is_global
        except ValueError:
            return False


def family(ip: str) -> socket.AddressFamily:
    """The socket family an address needs."""
    return socket.AF_INET6 if ":" in ip else socket.AF_INET


def endpoint(ip: str, port: int | str) -> str:
    """``10.0.0.5:22``, or ``[::1]:22``, where a bare colon would be ambiguous."""
    return f"[{ip}]:{port}" if ":" in ip else f"{ip}:{port}"


def address_order(ip: str | None) -> tuple:
    """A sort key that puts IPv4 before IPv6 and unknown addresses last.

    ipaddress refuses to compare a v4 address with a v6 one, so sorting a mixed list
    by the address alone raises TypeError.
    """
    if not ip:
        return (1, 0, 0)
    address = ipaddress.ip_address(ip)
    return (0, address.version, int(address))


def split_target(spec: str) -> tuple[str, int | None]:
    """The host in what people paste, and the port if it names one.

    Takes a host or a subnet as it is, ``host:22``, ``[::1]:22`` and web addresses, with
    or without the ``https://``. Raises ValueError when there is no host, or no such port.
    """
    spec = spec.strip()
    head, _, tail = spec.partition("/")
    with contextlib.suppress(ValueError):
        ipaddress.ip_address(head)
        if tail:
            return spec, None                    # a subnet, which parse_subnet judges
    rest = re.sub(r"^[a-z][a-z0-9+.-]*://", "", spec, flags=re.IGNORECASE)
    rest = re.split(r"[/?#]", rest, maxsplit=1)[0].rpartition("@")[2]
    named = re.fullmatch(r"(\[[^\[\]]+\]|[^:\[\]]+)(?::([^:]*))?", rest)
    if not named:
        if rest.count(":") > 1:                  # IPv6 with no brackets has no room for a port
            return rest, None
        raise ValueError(f"no host in {spec!r}")
    host, port = named.groups()
    if port is not None and not (port.isdecimal() and 1 <= int(port) <= 65535):
        raise ValueError(f"bad target {spec!r}: {port!r} is not a port from 1 to 65535")
    return host, int(port) if port else None


def resolve(host: str, ipv6: bool = False) -> Target:
    """Resolve a hostname or IP into a Target, with reverse DNS when possible.

    A name with both kinds of address resolves to its IPv4 one, or to its IPv6 one with
    ``ipv6``; a name with only an IPv6 address resolves to that either way. ``ipv6``
    makes a name without one an error. Literal addresses, bracketed or not, are used
    as they are.
    """
    host = host.strip()
    if not host:
        raise ValueError("empty target")
    literal = host[1:-1] if host.startswith("[") and host.endswith("]") else host
    try:
        found = socket.getaddrinfo(literal, None, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise ValueError(f"could not find {host!r}: check the spelling, and that this "
                         "computer is online") from exc
    except UnicodeError as exc:  # empty or over-long labels fail in the idna codec
        raise ValueError(f"could not find {host!r}: not a valid host name") from exc
    by_family = {kind: [info[4][0] for info in found if info[0] == kind]
                 for kind in (socket.AF_INET, socket.AF_INET6)}
    order = (socket.AF_INET6,) if ipv6 else (socket.AF_INET, socket.AF_INET6)
    addresses = next((by_family[kind] for kind in order if by_family[kind]), None)
    if not addresses:
        raise ValueError(f"{host!r} has no IPv6 address" if ipv6
                         else f"could not find {host!r}")
    ip = addresses[0]
    try:
        ipaddress.ip_address(literal)        # 0:0::1 is ::1 spelled out, not a name
        name = None
    except ValueError:
        name = literal if literal.isascii() else literal.encode("idna").decode()
    return Target(raw=host, ip=ip, hostname=name, reverse=_reverse_dns(ip))


REVERSE_DNS = True   # -n turns it off: no PTR lookups, and no machine names in reports


def _reverse_dns(ip: str, deadline: float = 1.5) -> str | None:
    """The PTR name for an address, if it turns up in time.

    gethostbyaddr ignores socket timeouts and can sit for several seconds on an address
    with no PTR record, so a deadline has to come from outside the call.
    """
    if not REVERSE_DNS:
        return None
    found: list[str] = []

    def look_up() -> None:
        try:
            found.append(clean(socket.gethostbyaddr(ip)[0], 253))
        except OSError:
            pass

    worker = threading.Thread(target=look_up, daemon=True)
    worker.start()
    worker.join(deadline)
    return found[0] if found else None


# --- Pinging ------------------------------------------------------------------

@dataclass(slots=True)
class Pong:
    """One ping reply (or the lack of one)."""

    seq: int
    latency_ms: float | None
    ttl: int | None = None
    error: str | None = None

    @property
    def alive(self) -> bool:
        return self.latency_ms is not None


# Windows translates everything here but "TTL=": Zeit=12ms in German, temps=12 ms in
# French. So take the number right before the TTL, not the one after the word for time.
_WIN_TIME = re.compile(r"[=<]\s*(\d+)\s*[^\s=<]*\s+TTL=", re.IGNORECASE)
_NIX_TIME = re.compile(r"time\s*[=<]\s*([\d.]+)\s*ms", re.IGNORECASE)
_TTL = re.compile(r"ttl[=:]\s*(\d+)", re.IGNORECASE)
# Windows prints no TTL for an IPv6 reply ("Reply from ::1: time<1ms"), so there the
# reply is a line that ends in a time. The statistics lines never do, and the one that
# sums up round trips is only printed when real replies came back.
_WIN6_TIME = re.compile(r"[=<]\s*(\d+)\s*[^\s=<\d,()]*\s*$", re.MULTILINE)


def _ping_command(ip: str, timeout_ms: int) -> list[str]:
    if IS_WINDOWS:
        return [program("ping"), "-n", "1", "-w", str(timeout_ms), ip]
    wait = max(1, round(timeout_ms / 1000))
    # -W is seconds on Linux; macOS spells the overall deadline -t, and its ping is
    # IPv4 only, with ping6 beside it and no deadline flag (the subprocess timeout serves).
    if platform.system().lower() == "darwin":
        if ":" in ip:
            return ["ping6", "-c", "1", ip]
        return ["ping", "-c", "1", "-t", str(wait), ip]
    return ["ping", "-c", "1", "-W", str(wait), ip]


def icmp_ping(ip: str, seq: int = 0, timeout_ms: int = 1200) -> Pong:
    """One ICMP echo via the system ping binary (no raw sockets, no admin)."""
    started = time.perf_counter()
    try:
        proc = subprocess.run(
            _ping_command(ip, timeout_ms),
            capture_output=True,
            text=True,
            errors="replace",  # ping writes in the console's code page, not ours
            timeout=max(timeout_ms / 1000 + 2, 3),
            creationflags=_NO_WINDOW,
        )
    except subprocess.TimeoutExpired:
        return Pong(seq, None, error="timed out")
    except (OSError, ValueError) as exc:
        return Pong(seq, None, error=str(exc))

    out = f"{proc.stdout}\n{proc.stderr}"
    ttl_match = _TTL.search(out)
    ttl = int(ttl_match.group(1)) if ttl_match else None

    if IS_WINDOWS and ":" in ip:
        match = _WIN6_TIME.search(out) if proc.returncode == 0 else None
        if match is None:
            return Pong(seq, None, error="no reply")
    else:
        # Only a real echo reply carries a TTL, in every language ping speaks. Windows
        # exits 0 on "Destination host unreachable", and that sentence is translated too,
        # so on a German machine a dead host looked alive and the offline alarm could
        # never fire.
        if proc.returncode != 0 or ttl_match is None:
            return Pong(seq, None, ttl=ttl, error="no reply")
        match = _WIN_TIME.search(out) if IS_WINDOWS else _NIX_TIME.search(out)
    if match:
        latency = float(match.group(1))
        # Windows prints "time<1ms" for sub-millisecond replies.
        if latency == 0:
            latency = 0.4
        return Pong(seq, latency, ttl=ttl)

    elapsed = (time.perf_counter() - started) * 1000
    return Pong(seq, round(elapsed, 2), ttl=ttl)


def tcp_ping(ip: str, port: int, seq: int = 0, timeout: float = 1.2) -> Pong:
    """Latency to an open TCP port - works where ICMP is firewalled off."""
    sock = _tcp_socket(timeout, family(ip))
    started = time.perf_counter()
    try:
        code = sock.connect_ex((ip, port))
    except OSError:
        return Pong(seq, None, error="no reply")
    finally:
        sock.close()
    if code == 0:
        return Pong(seq, round((time.perf_counter() - started) * 1000, 2))
    return Pong(seq, None, error="refused" if code in _REFUSED else "no reply")


@dataclass(slots=True)
class PingStats:
    """Rolling statistics over a ping run."""

    sent: int = 0
    received: int = 0
    samples: list[float] = field(default_factory=list)

    def add(self, pong: Pong) -> None:
        self.sent += 1
        if pong.latency_ms is not None:
            self.received += 1
            self.samples.append(pong.latency_ms)

    @property
    def lost(self) -> int:
        return self.sent - self.received

    @property
    def loss_pct(self) -> float:
        return (self.lost / self.sent * 100) if self.sent else 0.0

    @property
    def best(self) -> float | None:
        return min(self.samples) if self.samples else None

    @property
    def worst(self) -> float | None:
        return max(self.samples) if self.samples else None

    @property
    def avg(self) -> float | None:
        return sum(self.samples) / len(self.samples) if self.samples else None

    @property
    def jitter(self) -> float | None:
        """Mean absolute deviation between consecutive replies."""
        if len(self.samples) < 2:
            return None
        deltas = [abs(b - a) for a, b in zip(self.samples, self.samples[1:])]
        return sum(deltas) / len(deltas)


OFFLINE_AFTER = 3  # unanswered pings in a row before a host counts as offline


@dataclass(slots=True)
class OutageWatch:
    """Decides when a target that *was* answering has actually gone offline.

    One lost ping is weather, so it takes several in a row. And a target that has
    never answered has not gone anywhere: far more often than not that is a
    firewall eating ICMP, not an outage.
    """

    threshold: int = OFFLINE_AFTER
    seen_alive: bool = False
    misses: int = 0
    down: bool = False
    since: float = 0.0

    def observe(self, pong: Pong) -> str | None:
        """Feed in one reply. Returns "offline" or "online" as the state flips."""
        if pong.alive:
            recovered = self.down
            self.seen_alive, self.misses, self.down = True, 0, False
            return "online" if recovered else None
        if not self.seen_alive or self.down:
            return None
        if self.misses == 0:
            self.since = time.perf_counter()
        self.misses += 1
        if self.misses < self.threshold:
            return None
        self.down = True
        return "offline"

    @property
    def downtime(self) -> float:
        """Seconds since the first unanswered ping of the current outage."""
        return time.perf_counter() - self.since


# --- Port scanning ------------------------------------------------------------

@dataclass(slots=True)
class PortResult:
    """What one port said: a TCP connect attempt, or a UDP probe."""

    port: int
    state: str              # open | closed | filtered, and open|filtered for silent UDP
    service: str
    latency_ms: float | None = None
    banner: str | None = None
    tls: dict | None = None     # filled in by inspect_ports
    http: dict | None = None    # filled in by inspect_ports
    starttls: bool | None = None    # did it accept STARTTLS? None: not asked, or no answer
    version: str | None = None  # product and version, from the banner or a Server header
    proto: str = "tcp"
    probe: dict | None = None   # what a UDP probe's reply said, for the audit
    ssh: dict | None = None     # the algorithms an SSH server offers, from inspect_ports
    datastore: dict | None = None   # did a data store or MQTT broker need a login? inspect_ports
    vnc: dict | None = None     # the RFB security types a VNC server offers, from inspect_ports
    smb: dict | None = None     # SMB dialect, signing and SMBv1, from inspect_ports
    ftp: dict | None = None     # does FTP let anonymous in? inspect_ports
    adb: dict | None = None     # does adbd want a key? inspect_ports
    x11: dict | None = None     # does an X server take any client? inspect_ports
    docker: dict | None = None  # does the Docker API answer without credentials? inspect_ports
    socks: dict | None = None   # does a SOCKS5 proxy go on without a login? inspect_ports
    rdp: dict | None = None     # does Remote Desktop require NLA? inspect_ports
    rsync: dict | None = None   # the modules an rsync daemon opens with no password
    ldap: dict | None = None    # does LDAP show its directory without a bind? inspect_ports
    nfs: dict | None = None     # what an NFS server exports, and to whom, from inspect_ports
    registry: dict | None = None    # does a Docker registry list images without a login?
    fastcgi: dict | None = None     # does FastCGI, PHP-FPM most often, answer anyone?
    devtools: dict | None = None    # does a Node.js or Chrome debugger answer anyone?
    rtsp: dict | None = None        # does a camera describe its stream without a login?

    @property
    def is_open(self) -> bool:
        return self.state == "open"


# A banner is whatever the far end felt like sending, so nothing that can steer a
# terminal or disguise text gets through: C0 and C1 controls (0x9b is a one-byte CSI),
# zero-width and bidi overrides, the replacement characters binary decodes into, and
# the lone surrogates and non-characters that a UTF-8 or XML file cannot hold.
_BANNER_STRIP = re.compile(
    r"[\x00-\x08\x0b-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2060-\u2069"
    r"\ud800-\udfff\ufeff\ufffd-\uffff]"
)


def _grab_banner(sock: socket.socket, port: int) -> str | None:
    """Best-effort service fingerprint from an already-open socket."""
    try:
        sock.settimeout(1.0)
        if port in HTTP_PORTS:
            host = sock.getpeername()[0].partition("%")[0]    # Ollama refuses a made-up one
            host = f"[{host}]" if ":" in host else host
            sock.sendall(f"HEAD / HTTP/1.0\r\nHost: {host}\r\nUser-Agent: RedScan\r\n\r\n"
                         .encode("ascii"))
        raw = sock.recv(512)
    except OSError:
        return None
    if not raw:
        return None
    hello = _MYSQL_HELLO.match(raw)
    if hello:                     # binary, but for the version in it
        return f"MySQL {hello[1].decode('ascii')}"
    text = raw.decode("utf-8", errors="replace")
    first = next((ln for ln in text.splitlines() if ln.strip()), "")
    cleaned = _BANNER_STRIP.sub("", first).strip()
    return cleaned[:96] or None


# MySQL's greeting, which MariaDB shares: a 3-byte length, sequence 0, protocol 10, and
# the server version up to a NUL.
_MYSQL_HELLO = re.compile(rb"[\s\S]{3}\x00\x0a(\d[\w.+~-]{0,60})\x00")

# Protocols that introduce themselves the moment you connect. HTTP is not here: it
# only answers our HEAD, which only goes to ports already labelled as web ports.
_FINGERPRINTS = (
    (re.compile(r"^MySQL \d"), "mysql"),
    (re.compile(r"^SSH-\d"), "ssh"),
    (re.compile(r"^220[ -].*(FTP|FileZilla)", re.IGNORECASE), "ftp"),
    (re.compile(r"^220[ -].*\bE?SMTP\b", re.IGNORECASE), "smtp"),
    (re.compile(r"^\+OK\b"), "pop3"),
    (re.compile(r"^\* OK\b"), "imap"),
    (re.compile(r"^RFB \d{3}\.\d{3}"), "vnc"),
)


def identify(port: int, banner: str | None) -> str:
    """The service on a port, going by what it said over the port number it sits on.

    The port's own label wins when it is the same protocol under a more specific
    name (smtps, vnc-1), so the banner only speaks up for strays like SSH on 2222.
    """
    label = service_name(port)
    for pattern, name in _FINGERPRINTS:
        if banner and pattern.search(banner):
            return label if name in label else name
    return label


# Product and version from what a service says about itself. First match wins, so the
# specific patterns go before the catch-alls.
_PRODUCTS = (
    (re.compile(r"^SSH-[\d.]+-OpenSSH_([\w.]+)"), "OpenSSH {0}"),
    (re.compile(r"^SSH-[\d.]+-dropbear_([\w.]+)", re.IGNORECASE), "Dropbear {0}"),
    (re.compile(r"^SSH-[\d.]+-([A-Za-z][\w.-]*?)[_-]v?(\d[\w.]*)"), "{0} {1}"),
    (re.compile(r"^SSH-[\d.]+-([A-Za-z][\w.-]*)"), "{0}"),
    (re.compile(r"\bvsFTPd ([\d.]+)", re.IGNORECASE), "vsftpd {0}"),
    (re.compile(r"\bProFTPD ([\w.]+)"), "ProFTPD {0}"),
    (re.compile(r"\bFileZilla Server(?: version)? ([\d.]+)"), "FileZilla Server {0}"),
    (re.compile(r"\bPure-FTPd\b"), "Pure-FTPd"),
    (re.compile(r"\bMicrosoft FTP Service\b"), "Microsoft FTP"),
    (re.compile(r"\bExim ([\d.]+)"), "Exim {0}"),
    (re.compile(r"\bPostfix\b"), "Postfix"),
    (re.compile(r"\bSendmail ([\d.]+)", re.IGNORECASE), "Sendmail {0}"),
    (re.compile(r"\bMicrosoft ESMTP MAIL Service\b"), "Microsoft Exchange"),
    (re.compile(r"\bDovecot\b"), "Dovecot"),
    (re.compile(r"\bCyrus\b.*?v?(\d[\d.]+)"), "Cyrus IMAP {0}"),
    (re.compile(r"^RFB (\d{3})\.(\d{3})"), "RFB {0}.{1}"),
    # MariaDB once put 5.5.5- in front, for clients that only knew MySQL 5
    (re.compile(r"^MySQL (?:5\.5\.5-)?(\d+\.\d+\.\d+)-MariaDB"), "MariaDB {0}"),
    (re.compile(r"^MySQL (\d+\.\d+\.\d+)"), "MySQL {0}"),
)
# The first product/version token of a Server header: "nginx/1.24.0 (Ubuntu)".
_SERVER = re.compile(r"^\s*([A-Za-z][\w.+-]*)(?:/([\w.+-]+))?")


def product(banner: str | None) -> str | None:
    """``OpenSSH 9.6p1`` from ``SSH-2.0-OpenSSH_9.6p1 Ubuntu-3``, and so on."""
    for pattern, shape in _PRODUCTS:
        match = pattern.search(banner or "")
        if match:
            return clean(shape.format(*match.groups()), 40)
    return None


def server_product(header: str | None) -> str | None:
    """``nginx 1.24.0`` from a ``Server: nginx/1.24.0 (Ubuntu)`` header."""
    match = _SERVER.match(header or "")
    if not match:
        return None
    return clean(" ".join(part for part in match.groups() if part), 40)


_REFUSED = (10061, 111, 61)  # ECONNREFUSED on Windows, Linux and macOS

# SIO_TCP_INITIAL_RTO, with TCP_INITIAL_RTO_PARAMETERS set to "leave the RTT alone,
# send no SYN retransmissions". The struct is four bytes once padded.
_SIO_TCP_INITIAL_RTO = 0x98000011
_NO_SYN_RETRIES = struct.pack("<HBx", 0xFFFF, 0xFE)


def _disable_syn_retries(sock: socket.socket) -> None:
    """Make Windows report a refused connection the moment it is refused.

    Windows answers an RST by trying again, twice, half a second apart, so a closed
    port takes two seconds to say no. Any shorter timeout, the default included,
    called every closed port "filtered". A silent host still times out exactly as
    before, and a lost SYN would not have been retried inside the default timeout
    anyway. Best effort: if the call is unsupported we just wait like everyone else.
    """
    try:
        wsa_ioctl, returned = _wsa_ioctl()
        wsa_ioctl(sock.fileno(), _SIO_TCP_INITIAL_RTO, _NO_SYN_RETRIES, len(_NO_SYN_RETRIES),
                  None, 0, returned(), None, None)
    except (ImportError, AttributeError, OSError):
        pass


@lru_cache(maxsize=1)
def _wsa_ioctl():
    """WSAIoctl from Winsock, and a maker for the out-parameter it insists on."""
    import ctypes
    from ctypes import wintypes

    function = ctypes.WinDLL("ws2_32").WSAIoctl
    function.argtypes = [ctypes.c_size_t, wintypes.DWORD, ctypes.c_char_p, wintypes.DWORD,
                         ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD),
                         ctypes.c_void_p, ctypes.c_void_p]
    return function, lambda: ctypes.byref(wintypes.DWORD())


def _tcp_socket(timeout: float, kind: socket.AddressFamily = socket.AF_INET) -> socket.socket:
    sock = socket.socket(kind, socket.SOCK_STREAM)
    if IS_WINDOWS:
        _disable_syn_retries(sock)
    sock.settimeout(timeout)
    return sock


def probe_port(ip: str, port: int, timeout: float = 0.6,
               grab: bool = True) -> PortResult:
    """Connect to one TCP port and classify the result."""
    sock = _tcp_socket(timeout, family(ip))
    started = time.perf_counter()
    try:
        code = sock.connect_ex((ip, port))
        elapsed = round((time.perf_counter() - started) * 1000, 2)
        if code == 0:
            banner = _grab_banner(sock, port) if grab else None
            return PortResult(port, "open", identify(port, banner), elapsed, banner,
                              version=product(banner))
        # ECONNREFUSED means something is home and said no; the rest is silence.
        # Only open ports ever show a service name, and asking the OS for one costs more
        # than the probe itself on Windows, so the rest just get the built-in table.
        return PortResult(port, "closed" if code in _REFUSED else "filtered",
                          SERVICES.get(port, "unknown"), elapsed)
    except OSError:
        return PortResult(port, "filtered", SERVICES.get(port, "unknown"))
    finally:
        try:
            sock.close()
        except OSError:
            pass


class Pacer:
    """Hands out start times no closer together than ``1 / rate``, across threads."""

    def __init__(self, rate: float) -> None:
        self.gap = 1 / rate
        # perf_counter, not monotonic: on Windows monotonic ticks every 15.6 ms, which
        # is three slots at --rate 200, so starts bunched up between ticks.
        self.next = time.perf_counter()
        self.lock = threading.Lock()

    def wait(self) -> None:
        with self.lock:
            now = time.perf_counter()
            slot = max(self.next, now)
            self.next = slot + self.gap
        time.sleep(slot - now)


def scan_ports(ip: str, ports: Iterable[int], workers: int = 400,
               timeout: float = 0.6, grab: bool = True,
               rate: float | None = None) -> Iterator[PortResult]:
    """Scan ports concurrently, yielding each result the moment it lands.

    ``rate`` caps new connections per second. Workers are then trimmed to what that
    rate can keep busy, so no thread queues for a slot much longer than one timeout,
    and Ctrl+C is not left waiting behind a long line of sleepers.
    """
    ports = list(ports)
    if not ports:
        return
    probe = probe_port
    if rate:
        pacer = Pacer(rate)
        workers = min(workers, math.ceil(rate * (timeout + 1.0)))   # +1 s for a banner

        def probe(*args):
            pacer.wait()
            return probe_port(*args)
    pool = ThreadPoolExecutor(max_workers=max(1, min(workers, len(ports))))
    try:
        futures = [pool.submit(probe, ip, p, timeout, grab) for p in ports]
        for future in as_completed(futures):
            yield future.result()
    finally:
        # Abandoned early, drop the queue. Waiting for it here is what used to leave
        # Ctrl+C sitting for minutes on a full sweep, finishing the scan it was stopping.
        pool.shutdown(wait=False, cancel_futures=True)


# --- Service inspection -------------------------------------------------------
#
# Scanning only connects and listens. This part talks, so it sticks to ports
# where a TLS hello, an HTTP request or a STARTTLS command is what the service
# expects, and to silent ports with no name, which may well be web servers. Raw
# print ports are never asked: a printer on 9100 would put our handshake on paper.

def clean(text: str, limit: int = 96) -> str:
    """Remote text made safe to print: no control characters, one line, bounded."""
    return " ".join(_BANNER_STRIP.sub("", text).split())[:limit]


@functools.cache
def _tls_context(kind: str) -> ssl.SSLContext:
    """A client context that will talk to anything, however old.

    ``any`` and ``legacy`` only observe; ``trust`` also verifies the chain and
    ``name`` the hostname on top of that.
    """
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.set_ciphers("DEFAULT:@SECLEVEL=0")   # OpenSSL 3 refuses TLS 1.0/1.1 above level 0
    with warnings.catch_warnings():          # Python deprecates the versions we came to find
        warnings.simplefilter("ignore", DeprecationWarning)
        ctx.minimum_version = ssl.TLSVersion.MINIMUM_SUPPORTED
        if kind == "legacy":
            ctx.maximum_version = ssl.TLSVersion.TLSv1_1
    ctx.check_hostname = kind == "name"
    if kind in ("trust", "name"):
        ctx.load_default_certs()
    else:
        ctx.verify_mode = ssl.CERT_NONE
    return ctx


class StartTLSRefused(OSError):
    """The service understood STARTTLS and said no."""


# How each protocol is asked to switch to TLS: what to say (nothing, to hear the
# greeting), the line that ends the reply, and the status in it that means go on.
_CODE = re.compile(rb"^(\d{3})(?!-).*\n", re.MULTILINE)
_POP3 = re.compile(rb"^(\+OK|-ERR).*\n", re.MULTILINE)
_SMTP = ((b"", _CODE, b"220"), (b"EHLO redscan.invalid\r\n", _CODE, b"250"),
         (b"STARTTLS\r\n", _CODE, b"220"))
_STARTTLS = {
    "smtp": _SMTP,
    "submission": _SMTP,
    "ftp": ((b"", _CODE, b"220"), (b"AUTH TLS\r\n", _CODE, b"234")),
    "pop3": ((b"", _POP3, b"+OK"), (b"STLS\r\n", _POP3, b"+OK")),
    "imap": ((b"", re.compile(rb"^\* (\w+).*\n", re.MULTILINE), b"OK"),
             (b"a STARTTLS\r\n", re.compile(rb"^a (\w+).*\n", re.MULTILINE), b"OK")),
}


def _say(sock: socket.socket, say: bytes, reply: re.Pattern, service: str,
         timeout: float) -> re.Match:
    """Send a line, or nothing, and read until ``reply`` matches. OSError if it never does."""
    sock.settimeout(timeout)
    sock.sendall(say)
    deadline = time.monotonic() + timeout
    raw = b""
    while not (answer := reply.search(raw)):
        if len(raw) > 8192 or time.monotonic() >= deadline:
            raise OSError(f"no {service} reply")
        sock.settimeout(max(deadline - time.monotonic(), 0.01))
        chunk = sock.recv(1024)
        if not chunk:
            raise OSError(f"{service} hung up")
        raw += chunk
    return answer


def _ask_for_tls(sock: socket.socket, service: str, timeout: float) -> None:
    """Talk a plaintext service up to the moment a TLS handshake can start.

    Raises StartTLSRefused on a clear no, and plain OSError when the service never
    finished answering or is not what its port suggested, which proves nothing.
    """
    script = _STARTTLS[service]
    for step, (say, reply, wanted) in enumerate(script, start=1):
        answer = _say(sock, say, reply, service, timeout)
        if answer[1].upper() != wanted:
            # 421 is "closing the connection": too busy to say, rather than no.
            refused = step == len(script) and answer[1] != b"421"
            raise (StartTLSRefused if refused else OSError)(f"{service} answered {answer[1]!r}")


# The --rate pacer for the inspection running on this thread, set by inspect_ports.
_pacing = threading.local()


def _connect(address: tuple, timeout: float) -> socket.socket:
    """socket.create_connection, held to --rate when inspect_ports was given one."""
    pacer = getattr(_pacing, "pacer", None)
    if pacer:
        pacer.wait()
    return socket.create_connection(address, timeout=timeout)


def _tls_connect(ip: str, port: int, kind: str, hostname: str | None,
                 timeout: float, service: str = "") -> ssl.SSLSocket:
    """Connect and handshake. The timeout bounds each step, not each packet."""
    context = _tls_context(kind)             # before the socket: a failure here leaks nothing
    sock = _connect((ip, port), timeout=timeout)
    try:
        if service in _STARTTLS:
            _ask_for_tls(sock, service, timeout)
            sock.settimeout(timeout)
        return context.wrap_socket(sock, server_hostname=hostname)
    except BaseException:
        sock.close()
        raise


def _decode_cert(der: bytes) -> dict:
    """Parse a DER certificate with the interpreter's own OpenSSL."""
    # shortcut: ssl._ssl._test_decode_cert is private CPython API and only reads
    # files; switch to the `cryptography` package if a future Python drops it.
    fd, path = tempfile.mkstemp(suffix=".pem")
    try:
        with os.fdopen(fd, "w") as handle:
            handle.write(ssl.DER_cert_to_PEM_cert(der))
        return ssl._ssl._test_decode_cert(path)
    except Exception:                        # no decoder or a mangled cert: carry on without
        return {}
    finally:
        os.unlink(path)


# Signature algorithms whose hash can be collided, by the DER bytes of their OID.
_WEAK_SIGNATURES = {
    bytes.fromhex("2a864886f70d010102"): "md2WithRSAEncryption",
    bytes.fromhex("2a864886f70d010104"): "md5WithRSAEncryption",
    bytes.fromhex("2a864886f70d010105"): "sha1WithRSAEncryption",
    bytes.fromhex("2a8648ce3d0401"): "ecdsa-with-SHA1",
    bytes.fromhex("2a8648ce380403"): "dsa-with-sha1",
}
_RSA_KEY = bytes.fromhex("2a864886f70d010101")     # rsaEncryption


def _der(data: bytes, at: int) -> tuple[int, int, int]:
    """The tag of the DER element at ``at``, and where its contents start and end."""
    tag, length, at = data[at], data[at + 1], at + 2
    if length & 0x80:
        size = length & 0x7F
        length, at = int.from_bytes(data[at:at + size], "big"), at + size
    return tag, at, at + length


def _der_children(data: bytes, start: int, end: int) -> list[tuple[int, int, int]]:
    children = []
    while start < end:
        children.append(_der(data, start))
        start = children[-1][2]
    return children


def _cert_crypto(der: bytes) -> tuple[str | None, int | None]:
    """A certificate's signature algorithm, when it is a broken one, and its RSA key size.

    The stdlib's decoder gives neither, so this walks the DER for just these two.
    """
    try:
        _, start, end = _der(der, 0)
        tbs, algorithm = _der_children(der, start, end)[:2]
        _, oid_start, oid_end = _der(der, algorithm[1])
        weak = _WEAK_SIGNATURES.get(der[oid_start:oid_end])
        fields = _der_children(der, tbs[1], tbs[2])
        if fields[0][0] == 0xA0:             # the optional explicit version
            fields = fields[1:]
        # serial, signature, issuer, validity, subject, then the public key
        _, key_start, key_end = fields[5]
        key_algorithm, key = _der_children(der, key_start, key_end)[:2]
        _, oid_start, oid_end = _der(der, key_algorithm[1])
        if der[oid_start:oid_end] != _RSA_KEY:
            return weak, None
        _, start, end = _der(der, key[1] + 1)          # past the BIT STRING's pad count
        _, start, end = _der_children(der, start, end)[0]     # the modulus
        return weak, int.from_bytes(der[start:end], "big").bit_length()
    except (IndexError, ValueError):
        return None, None


def _cert_name(rdns: tuple | None, *prefer: str) -> str | None:
    """The first of the ``prefer`` attributes present in an X.509 name."""
    fields = {key: value for rdn in rdns or () for key, value in rdn}
    name = next((fields[key] for key in prefer if fields.get(key)), None)
    return clean(name) if name else None


def _tls_facts(tls: ssl.SSLSocket) -> dict:
    """Protocol, cipher and certificate details from a completed handshake."""
    version = tls.version()
    cipher, _, bits = tls.cipher()
    der = tls.getpeercert(True) or b""
    # The parsed certificate is only handed over after a verified handshake.
    cert = tls.getpeercert() or _decode_cert(der)
    weak_signature, rsa_bits = _cert_crypto(der)
    facts = {
        "version": version,
        "cipher": cipher,
        "bits": bits,
        # Newer certificates carry no common name at all, only alternative names.
        "subject": (_cert_name(cert.get("subject"), "commonName", "organizationName")
                    or next((clean(v) for _, v in cert.get("subjectAltName", ())), None)),
        "issuer": _cert_name(cert.get("issuer"), "organizationName", "commonName"),
        "expires": None,
        "days_left": None,
        "weak_signature": weak_signature,   # md5WithRSAEncryption and the like, else None
        "rsa_bits": rsa_bits,               # None for EC and Ed25519 keys
        "trusted": True,        # inspect_port overrules this when verification fails
        "trust_error": None,
        "verify_code": None,    # OpenSSL X509_V_ERR_* number behind trust_error
        "legacy": version if version in LEGACY_TLS else None,
    }
    with contextlib.suppress(KeyError, ValueError, OverflowError):
        expires = ssl.cert_time_to_seconds(cert["notAfter"])
        # Not time.gmtime: Windows gives up on dates past the year 3000.
        facts["expires"] = (datetime(1970, 1, 1) + timedelta(seconds=expires)).date().isoformat()
        facts["days_left"] = int((expires - time.time()) // 86400)
    return facts


_HTTP_KEPT = ("server", "x-powered-by", "location", "strict-transport-security",
              "content-security-policy", "x-content-type-options", "x-frame-options",
              "www-authenticate", "x-jenkins")


HTTP_READ_LIMIT = 65536     # bytes of a page read looking for its <title>
_TITLE = re.compile(rb"<title[^>]*>(.*?)</title", re.IGNORECASE | re.DOTALL)
_LENGTH = re.compile(rb"\ncontent-length:\s*(\d{1,18})(?!\d)", re.IGNORECASE)


def _page_title(body: bytes, content_type: str) -> str | None:
    """The text of a page's <title>, unescaped and made safe to print."""
    match = _TITLE.search(body)
    if not match:
        return None
    charset = re.search(r"charset=([\w-]+)", content_type, re.IGNORECASE)
    try:
        text = match[1].decode(charset[1] if charset else "utf-8", "replace")
    except (LookupError, UnicodeError):      # a charset Python can't decode a page with
        text = match[1].decode("utf-8", "replace")
    return clean(html.unescape(text), 80) or None


def _cookie(header: str) -> str:
    """A Set-Cookie header with its value cut short but its attributes, which get judged, whole."""
    value, *attributes = header.split(";")
    return "; ".join([clean(value, 200), *(clean(part, 200) for part in attributes[:20])])


def http_probe(sock: socket.socket, host: str, timeout: float = 3.0) -> dict | None:
    """``GET /`` on a connected socket: the status, the headers worth judging, the title."""
    deadline = time.monotonic() + timeout
    raw = b""
    try:
        sock.sendall(f"GET / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: RedScan\r\n"
                     "Accept: text/html,*/*\r\nConnection: close\r\n\r\n"
                     .encode("ascii", "replace"))
        # Read the headers, then the page as far as its title. Stop at the read limit,
        # the deadline or the first byte that is not HTTP, whichever comes first.
        while (len(raw) < HTTP_READ_LIMIT and b"HTTP/".startswith(raw[:5])
               and time.monotonic() < deadline):
            head, gap, body = raw.partition(b"\r\n\r\n")
            length = _LENGTH.search(head)
            if gap and (_TITLE.search(body) or b"text/html" not in head.lower()
                        or (length and len(body) >= int(length[1]))):
                break
            sock.settimeout(max(deadline - time.monotonic(), 0.01))
            chunk = sock.recv(4096)
            if not chunk:
                break
            raw += chunk
    except OSError:
        pass                                 # judge whatever arrived before it went wrong
    raw_head, _, body = raw.partition(b"\r\n\r\n")
    head = raw_head.decode("latin-1")
    status = re.match(r"HTTP/\d\.\d (\d{3})", head)
    if not status:
        return None
    headers = email.message_from_string(head.partition("\r\n")[2])
    return {
        "status": int(status[1]),
        # A header can come more than once, and a policy or a list of prompts can be long.
        "headers": {name: clean(", ".join(headers.get_all(name)),
                                8192 if name in ("content-security-policy", "www-authenticate")
                                else 200)
                    for name in _HTTP_KEPT if headers[name]},
        "cookies": [_cookie(cookie) for cookie in headers.get_all("set-cookie") or ()],
        "title": _page_title(body, headers["content-type"] or ""),
    }


# Raw print ports: whatever arrives on them comes out of the printer, so nothing is
# ever sent there to find out what they are.
NEVER_PROBE = frozenset({515, *range(9100, 9108)})
GUESS_TIMEOUT = 2.0     # seconds per attempt at naming a port nothing is known about


def unrecognised(result: PortResult) -> bool:
    """An open TCP port that sent no banner, on a port number RedScan has no name for.

    These are the ports worth asking whether they speak TLS or HTTP: a web app on
    4180 or a TLS service on 7443 otherwise shows up as ``unknown`` and goes unaudited.
    """
    return (result.is_open and result.proto == "tcp" and not result.banner
            and result.port not in SERVICES and result.port not in TLS_PORTS
            and result.port not in NEVER_PROBE)


def inspect_port(ip: str, result: PortResult, hostname: str | None = None,
                 timeout: float = 3.0) -> None:
    """Fill in ``result.tls`` and ``result.http`` for one open port.

    A port nothing is known about is renamed after what it turned out to speak:
    ``https``, ``tls`` or ``http``. A web server is also asked for ``/.git/HEAD``,
    ``/.env`` and ``/actuator``, one that looks like Jupyter whether it runs code without a
    token, one that looks like Grafana for its version and whether it lets anyone in, and
    one that may be Hadoop YARN or Apache Flink whether it takes jobs without a login. An
    Ollama, Consul, Nomad or kubelet port is asked whether its API wants a login.
    """
    if not unrecognised(result):
        _inspect_port(ip, result, hostname, timeout)
    else:
        timeout = min(timeout, GUESS_TIMEOUT)
        _inspect_port(ip, result, hostname, timeout, guessing=True)
        if result.tls:
            result.service = "https" if result.http else "tls"
        elif result.http:
            result.service = "http"
    if result.http and result.http["status"] != 400:
        head = git_head(ip, result.port, hostname, bool(result.tls), timeout)
        if head:
            result.http["git_head"] = head
        names = dotenv_names(ip, result.port, hostname, bool(result.tls), timeout)
        if names:
            result.http["dotenv"] = names
        endpoints = actuator_endpoints(ip, result.port, hostname, bool(result.tls), timeout)
        if endpoints:
            result.http["actuator"] = endpoints
        if _jupyter_like(result.http):
            verdict = jupyter_open(ip, result.port, hostname, bool(result.tls), timeout)
            if verdict is not None:
                result.http["jupyter"] = {"open": verdict}
        if _grafana_like(result.http):
            grafana = grafana_version(ip, result.port, hostname, bool(result.tls), timeout)
            if grafana:
                result.http["app"] = f"Grafana {grafana}"     # nginx may hold the VERSION
                result.version = result.version or result.http["app"]
                anonymous = _lists_for_anyone(ip, result.port, "/api/search?limit=1",
                                              hostname, bool(result.tls), timeout)
                if anonymous is not None:
                    result.http["grafana_anonymous"] = anonymous
        jobs = job_api(ip, result.port, result.http, hostname, bool(result.tls), timeout)
        if jobs:
            result.http["job_api"] = jobs
            result.version = result.version or jobs
        api = open_api(ip, result.port, hostname, bool(result.tls), timeout)
        if api:
            result.http["open_api"] = api
            result.version = result.version or api["version"]


# Hadoop YARN's ResourceManager and Apache Flink run whatever job their REST API is handed.
# One that tells anyone about itself, with no login, takes jobs from anyone the same way.
# shortcut: YARN is asked on 8088 only, so a ResourceManager moved off it goes unseen;
# match its redirect to /cluster if that turns out to matter.
YARN_PORTS, FLINK_PORTS = {8088}, {8081}


def job_api(ip: str, port: int, http: dict, hostname: str | None, over_tls: bool,
            timeout: float = 3.0) -> str | None:
    """``Hadoop YARN 3.3.6`` or ``Apache Flink 1.18.1``, when either answers with no login."""
    if port in YARN_PORTS:
        reply = _http_get(ip, port, "/ws/v1/cluster/info", timeout, hostname, over_tls)
        found = re.search(rb'"resourceManagerVersion"\s*:\s*"(\d[\w.+-]{0,40})"', reply)
        if found and b'"clusterInfo"' in reply and re.match(rb"HTTP/\d\.\d 200", reply):
            return f"Hadoop YARN {found[1].decode()}"
    if port in FLINK_PORTS or "apache flink" in (http.get("title") or "").lower():
        reply = _http_get(ip, port, "/config", timeout, hostname, over_tls)
        found = re.search(rb'"flink-version"\s*:\s*"(\d[\w.+-]{0,40})"', reply)
        if found and re.match(rb"HTTP/\d\.\d 200", reply):
            return f"Apache Flink {found[1].decode()}"
    return None


# APIs that let anyone in unless told otherwise, by port: the service, what it is asked, and
# what only that service answers, with its version where it gives one. The kubelet has no
# lesser question than its list of pods, so that reply is recognised and thrown away.
# shortcut: asked on their usual ports only, so one moved elsewhere goes unseen; go by the
# page on / if that turns out to matter.
_VERSION = rb'"Version"\s*:\s*"(?P<version>\d[\w.+-]{0,30})"'
_POD_LIST = re.compile(rb'"kind"\s*:\s*"PodList"')
OPEN_APIS: dict[int, tuple[str, str, re.Pattern]] = {
    4646: ("Nomad", "/v1/agent/self", re.compile(rb'"config"\s*:\s*\{[\s\S]*?' + _VERSION)),
    8500: ("Consul", "/v1/agent/self", re.compile(rb'"Config"\s*:\s*\{[^{}]*?' + _VERSION)),
    10250: ("Kubelet", "/pods", _POD_LIST),
    10255: ("Kubelet read-only", "/pods", _POD_LIST),
    11434: ("Ollama", "/api/version", re.compile(
        rb'\{"version"\s*:\s*"(?P<version>\d[\w.+-]{0,30})"\s*\}')),
}


def open_api(ip: str, port: int, hostname: str | None, over_tls: bool,
             timeout: float = 3.0) -> dict | None:
    """What an API on its usual port said to a caller with no login, or None if it refused."""
    if port not in OPEN_APIS:
        return None
    service, path, answer = OPEN_APIS[port]
    reply = _http_get(ip, port, path, timeout, hostname, over_tls)
    found = answer.search(reply.partition(b"\r\n\r\n")[2])
    if not found or not re.match(rb"HTTP/\d\.\d 200", reply):
        return None
    version = found.groupdict().get("version")
    return {"service": service, "asked": path,
            "version": f"{service} {version.decode()}" if version else None}


# The whole of a HEAD file, after a chunk size when the reply is chunked.
_GIT_HEAD = re.compile(rb"(?:[0-9a-fA-F]{1,8}\r\n)?"
                       rb"(ref: refs/[\w./-]{1,100}|[0-9a-f]{40}|[0-9a-f]{64})[ \t\r]*(?:\n|\Z)")


def git_head(ip: str, port: int, hostname: str | None, over_tls: bool,
             timeout: float = 3.0) -> str | None:
    """The HEAD of a git repository a web server hands out at ``/.git/``, if it does.

    Only a body that is a HEAD counts, ``ref: refs/heads/main`` or a commit id: plenty
    of sites answer 200 with their home page whatever the path.
    """
    reply = _http_get(ip, port, "/.git/HEAD", timeout, hostname, over_tls)
    if not re.match(rb"HTTP/\d\.\d 200\b", reply):
        return None
    head = _GIT_HEAD.match(reply.partition(b"\r\n\r\n")[2])
    return head[1].decode() if head else None


_ENV_SETTING = re.compile(rb"(?:export[ \t]+)?([A-Za-z_][A-Za-z0-9_.]{0,60})[ \t]*=")
_CHUNK_SIZE = re.compile(rb"[0-9a-fA-F]{1,8}")


def dotenv_names(ip: str, port: int, hostname: str | None, over_tls: bool,
                 timeout: float = 3.0) -> list[str] | None:
    """The names set in a ``.env`` file a web server hands out, if it does. Never the values.

    It counts when it reads as settings from its first line, ``DB_PASSWORD=...``: a page,
    JSON or a soft 404 does not.
    """
    reply = _http_get(ip, port, "/.env", timeout, hostname, over_tls)
    if not re.match(rb"HTTP/\d\.\d 200\b", reply):
        return None
    lines = [line.strip() for line in reply.partition(b"\r\n\r\n")[2].splitlines()]
    lines = [line for line in lines
             if line and not line.startswith(b"#") and not _CHUNK_SIZE.fullmatch(line)]
    found = [_ENV_SETTING.match(line) for line in lines]
    names = list(dict.fromkeys(match[1].decode() for match in found if match))
    if not lines or not found[0] or len(names) < 2 or 2 * sum(map(bool, found)) < len(lines):
        return None
    return names[:50]


_ACTUATOR_HREF = re.compile(rb'"href"\s*:\s*"[^"]{0,200}?/actuator/([\w-]{1,40})')


def actuator_endpoints(ip: str, port: int, hostname: str | None, over_tls: bool,
                       timeout: float = 3.0) -> list[str] | None:
    """The endpoints a Spring Boot actuator lists at ``/actuator``, if one does.

    Only ``health`` is listed out of the box.
    """
    head, _, body = _http_get(ip, port, "/actuator", timeout, hostname,
                              over_tls).partition(b"\r\n\r\n")
    if not re.match(rb"HTTP/\d\.\d 200\b", head) or b'"_links"' not in body:
        return None
    return [name.decode() for name in dict.fromkeys(_ACTUATOR_HREF.findall(body))][:40] or None


def _jupyter_like(http: dict) -> bool:
    """Jupyter's own server header, its redirect to /tree or /lab, or its name in the title."""
    headers = http.get("headers") or {}
    return (headers.get("server", "").startswith("TornadoServer")
            or bool(re.search(r"/(?:tree|lab)/?(?:\?|$)", headers.get("location", "")))
            or "jupyter" in (http.get("title") or "").lower())


def _grafana_like(http: dict) -> bool:
    """Grafana's title, or the redirect to /login that it answers / with."""
    location = (http.get("headers") or {}).get("location", "")
    return ("grafana" in (http.get("title") or "").lower()
            or bool(re.fullmatch(r"(?:https?://[^/]+)?(?:/[\w.-]+)*/login/?", location)))


def grafana_version(ip: str, port: int, hostname: str | None, over_tls: bool,
                    timeout: float = 3.0) -> str | None:
    """The version Grafana's health check gives anyone, if it is Grafana."""
    body = _http_get(ip, port, "/api/health", timeout, hostname, over_tls).partition(
        b"\r\n\r\n")[2]
    found = re.search(rb'"version"\s*:\s*"(\d+\.\d+\.\d+[\w.+-]{0,20})"', body)
    return found[1].decode() if found and b'"database"' in body else None


def jupyter_open(ip: str, port: int, hostname: str | None, over_tls: bool,
                 timeout: float = 3.0) -> bool | None:
    """Whether a Jupyter server lists its kernels, so runs code, for a client with no token."""
    return _lists_for_anyone(ip, port, "/api/kernels", hostname, over_tls, timeout)


def _lists_for_anyone(ip: str, port: int, path: str, hostname: str | None, over_tls: bool,
                      timeout: float) -> bool | None:
    """Whether ``GET path`` gives a JSON list to a client with no credentials: True, False
    for a 401 or 403, None for anything else."""
    reply = _http_get(ip, port, path, timeout, hostname, over_tls)
    status = re.match(rb"HTTP/\d\.\d (\d{3})", reply)
    if not status:
        return None
    if status[1] in (b"401", b"403"):
        return False
    body = reply.partition(b"\r\n\r\n")[2]
    if status[1] == b"200" and re.match(rb"(?:[0-9a-fA-F]{1,8}\r\n)?\s*\[", body):
        return True
    return None


def _inspect_port(ip: str, result: PortResult, hostname: str | None, timeout: float,
                  guessing: bool = False) -> None:
    # The Host header takes an IPv6 address in brackets, and without its zone.
    host = hostname or (f"[{ip.partition('%')[0]}]" if ":" in ip else ip)
    upgrades = result.service in _STARTTLS
    verdict: dict = {}
    # Handshake the way a careful client would. Only when the certificate fails
    # that do we come back without verification to see what was presented.
    for kind in ("name" if hostname else "trust", "any"):
        try:
            with _tls_connect(ip, result.port, kind, hostname, timeout, result.service) as tls:
                result.tls = _tls_facts(tls) | verdict
                if upgrades:
                    result.starttls = True
                else:
                    result.http = http_probe(tls, host, timeout)
            break
        except StartTLSRefused:
            result.starttls = bool(verdict)  # a bad certificate means it agreed a moment ago
            return
        except ssl.SSLCertVerificationError as exc:
            verdict = {"trusted": False, "trust_error": exc.verify_message,
                       "verify_code": exc.verify_code}
        except (OSError, ValueError):        # no TLS here; it may still be plain HTTP
            if not verdict and not upgrades and (result.port in HTTP_PORTS or guessing
                                                 or result.port in OPEN_APIS
                                                 or (result.banner or "").startswith("HTTP/")):
                with contextlib.suppress(OSError):
                    with _connect((ip, result.port), timeout=timeout) as sock:
                        result.http = http_probe(sock, host, timeout)
                _note_version(result)
            return

    # And does it still shake hands when offered nothing newer than TLS 1.1?
    if result.tls and not result.tls["legacy"]:
        with contextlib.suppress(OSError, ValueError):
            with _tls_connect(ip, result.port, "legacy", hostname, timeout,
                              result.service) as old:
                result.tls["legacy"] = old.version()
    _note_version(result)


def _note_version(result: PortResult) -> None:
    """A web server names itself in its Server header, when the banner did not."""
    if not result.version and result.http:
        result.version = server_product(result.http["headers"].get("server"))


# --- SSH algorithms -----------------------------------------------------------
#
# An SSH server lists every algorithm it will use in its first binary packet, the
# KEXINIT, before anyone has logged in. Reading it takes our version string and
# nothing more; the connection closes before a key is exchanged.

SSH_IDENT = f"SSH-2.0-RedScan_{__version__}\r\n".encode("ascii")
SSH_LISTS = ("kex", "hostkey", "ciphers", "ciphers_s2c", "macs", "macs_s2c",
             "compression", "compression_s2c")
_SSH_MAX_PACKET = 65536      # RFC 4253 asks for 35,000; anything near this is not SSH
_SSH_NAME = re.compile(r"^[\x21-\x7e]{1,64}$")     # printable ASCII, no spaces


def speaks_ssh(result: PortResult) -> bool:
    """An open port with an SSH-2 banner, or on the SSH port without one."""
    banner = result.banner or ""
    if banner:
        return banner.startswith(("SSH-2.", "SSH-1.99"))
    return result.is_open and result.proto == "tcp" and result.service == "ssh"


def parse_kexinit(payload: bytes) -> dict:
    """The name-lists of an SSH_MSG_KEXINIT payload. Raises ValueError if it is not one.

    Client-to-server and server-to-client lists are folded together, since an
    algorithm offered in either direction is offered. Names that are not printable
    ASCII are dropped, and each list stops at 64 names.
    """
    if payload[:1] != b"\x14" or len(payload) < 17:
        raise ValueError("not a KEXINIT")
    offset, lists = 17, {}
    for key in SSH_LISTS:
        if offset + 4 > len(payload):
            raise ValueError("KEXINIT cut short")
        (size,) = struct.unpack_from(">I", payload, offset)
        offset += 4
        if offset + size > len(payload):
            raise ValueError("name-list runs past the packet")
        names = payload[offset:offset + size].decode("ascii", "replace").split(",")
        lists[key] = [name for name in names if _SSH_NAME.match(name)][:64]
        offset += size
    for key in ("ciphers", "macs", "compression"):
        lists[key] = list(dict.fromkeys(lists[key] + lists.pop(f"{key}_s2c")))
    return lists


def ssh_algorithms(ip: str, port: int, timeout: float = 3.0) -> dict | None:
    """What the SSH server on a port offers, or None when it never got that far."""
    deadline = time.monotonic() + timeout
    buffer = b""

    def more() -> None:
        nonlocal buffer
        if time.monotonic() >= deadline or len(buffer) > _SSH_MAX_PACKET + 8192:
            raise OSError("no KEXINIT in time")
        sock.settimeout(max(deadline - time.monotonic(), 0.01))
        chunk = sock.recv(4096)
        if not chunk:
            raise OSError("closed before KEXINIT")
        buffer += chunk

    try:
        with _connect((ip, port), timeout=timeout) as sock:
            sock.sendall(SSH_IDENT)
            # A server may send other lines before its version string (RFC 4253, 4.2).
            while True:
                while b"\n" not in buffer:
                    more()
                line, _, buffer = buffer.partition(b"\n")
                if line.startswith(b"SSH-"):
                    break
            while len(buffer) < 5:
                more()
            (length,) = struct.unpack_from(">I", buffer)
            if not 12 <= length <= _SSH_MAX_PACKET:
                return None
            while len(buffer) < 4 + length:
                more()
            padding = buffer[4]
            return parse_kexinit(buffer[5:4 + length - padding])
    except (OSError, ValueError, struct.error, IndexError):
        return None


def inspect_ssh(ip: str, result: PortResult, hostname: str | None = None,
                timeout: float = 3.0) -> None:
    """Fill in ``result.ssh`` for one open SSH port."""
    result.ssh = ssh_algorithms(ip, result.port, timeout)


# --- VNC ------------------------------------------------------------------------
#
# A VNC server lists the ways it lets a viewer in before anyone logs in. RedScan reads
# that list and hangs up without picking one, so no password is ever tried.

def speaks_vnc(result: PortResult) -> bool:
    """An open port that introduced itself as RFB, or the VNC port without a banner."""
    banner = result.banner or ""
    if banner:
        return banner.startswith("RFB ")
    return result.is_open and result.proto == "tcp" and result.service == "vnc"


def vnc_security(ip: str, port: int, timeout: float = 3.0) -> list[int] | None:
    """The RFB security types a VNC server offers, or None when it never got that far."""
    deadline = time.monotonic() + timeout
    try:
        with _connect((ip, port), timeout=timeout) as sock:
            def take(count: int) -> bytes:
                data = b""
                while len(data) < count:
                    if time.monotonic() >= deadline:
                        raise OSError("no RFB reply in time")
                    sock.settimeout(max(deadline - time.monotonic(), 0.01))
                    chunk = sock.recv(count - len(data))
                    if not chunk:
                        raise OSError("closed mid-handshake")
                    data += chunk
                return data

            version = re.match(rb"RFB (\d{3})\.(\d{3})\n", take(12))
            if not version:
                return None
            offered = int(version[1]), int(version[2])
            if offered < (3, 7):             # 3.3: the server picks one type itself
                sock.sendall(b"RFB 003.003\n")
                (kind,) = struct.unpack(">I", take(4))
                return [kind] if kind else None          # 0: refused, a reason follows
            sock.sendall(b"RFB 003.008\n" if offered >= (3, 8) else b"RFB 003.007\n")
            count = take(1)[0]
            return list(take(count)) if count else None  # 0: refused, a reason follows
    except OSError:
        return None


def inspect_vnc(ip: str, result: PortResult, hostname: str | None = None,
                timeout: float = 3.0) -> None:
    """Fill in ``result.vnc`` for one open VNC port."""
    security = vnc_security(ip, result.port, timeout)
    result.vnc = {"security": security} if security else None


# --- SMB ------------------------------------------------------------------------
#
# The negotiate that opens every SMB session, before any login, answers two questions:
# does the server still speak SMBv1, and does it insist that traffic is signed?

SMB_PORTS = {445}
_SMB2_DIALECTS = (0x0202, 0x0210, 0x0300, 0x0302, 0x0311)


def _framed(reply: bytes) -> bool:
    """A whole message has arrived: SMB over TCP puts its length in the first 4 bytes."""
    return len(reply) >= 4 and len(reply) >= 4 + int.from_bytes(reply[1:4], "big")


def _smb2_negotiate() -> bytes:
    """An SMB2 NEGOTIATE for 2.0.2 to 3.1.1, with the preauth context 3.1.1 requires."""
    header = (b"\xfeSMB" + struct.pack("<HHIHHIIQIIQ", 64, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0)
              + bytes(16))
    dialects = struct.pack(f"<{len(_SMB2_DIALECTS)}H", *_SMB2_DIALECTS)
    offset = 64 + 36 + len(dialects)
    offset += -offset % 8                # negotiate contexts start 8-byte aligned
    # SecurityMode 1: signing enabled here, not required, so the server's own rule shows
    body = (struct.pack("<HHHHI", 36, len(_SMB2_DIALECTS), 1, 0, 0) + secrets.token_bytes(16)
            + struct.pack("<IHH", offset, 1, 0) + dialects)
    preauth = struct.pack("<HHH", 1, 32, 0x0001) + secrets.token_bytes(32)   # SHA-512
    context = struct.pack("<HHI", 0x0001, len(preauth), 0) + preauth
    message = header + body + bytes(offset - 64 - len(body)) + context
    return struct.pack(">I", len(message)) + message


def _smb1_negotiate() -> bytes:
    """An SMB1 NEGOTIATE offering only NT LM 0.12, the dialect every SMBv1 server speaks."""
    dialects = b"\x02NT LM 0.12\x00"
    message = (b"\xffSMB" + struct.pack("<BIBH", 0x72, 0, 0x18, 0xC801) + bytes(20)
               + b"\x00" + struct.pack("<H", len(dialects)) + dialects)
    return struct.pack(">I", len(message)) + message


def smb_negotiate(ip: str, port: int, timeout: float = 3.0) -> dict | None:
    """The SMB2 dialect and signing rule a server picks, and whether it takes SMBv1.

    None when it answered neither negotiate, so nothing about it is known.
    """
    reply = _exchange(ip, port, _smb2_negotiate(), _framed, timeout)
    facts = {"dialect": None, "signing_required": None}
    with contextlib.suppress(struct.error):
        status, command = struct.unpack_from("<IH", reply, 4 + 8)
        mode, dialect = struct.unpack_from("<HH", reply, 4 + 64 + 2)
        if reply[4:8] == b"\xfeSMB" and status == 0 and command == 0:
            minor = dialect & 0xF
            facts = {"dialect": f"{dialect >> 8}.{dialect >> 4 & 0xF}"
                                + (f".{minor}" if minor else ""),
                     "signing_required": bool(mode & 0x0002)}
    reply = _exchange(ip, port, _smb1_negotiate(), _framed, timeout)
    # 17 parameter words is NT LM 0.12 accepted; a refusal has 1, or hangs up.
    smb1 = reply[4:9] == b"\xffSMB\x72" and reply[9:13] == bytes(4) and reply[36:37] == b"\x11"
    if not (facts["dialect"] or smb1):
        return None
    return {**facts, "smb1": smb1}


def inspect_smb(ip: str, result: PortResult, hostname: str | None = None,
                timeout: float = 3.0) -> None:
    """Fill in ``result.smb`` for one open SMB port."""
    result.smb = smb_negotiate(ip, result.port, timeout)


# --- FTP ------------------------------------------------------------------------

def ftp_anonymous(ip: str, port: int, timeout: float = 3.0) -> bool | None:
    """Does an FTP server let ``anonymous`` log in? None when it never said either way.

    Nothing is listed or fetched: on a yes, RedScan says QUIT and leaves.
    """
    try:
        with _connect((ip, port), timeout=timeout) as sock:
            if _say(sock, b"", _CODE, "ftp", timeout)[1] != b"220":
                return None
            code = _say(sock, b"USER anonymous\r\n", _CODE, "ftp", timeout)[1]
            if code == b"331":                       # RFC 1635: any address will do
                code = _say(sock, b"PASS anonymous@\r\n", _CODE, "ftp", timeout)[1]
            with contextlib.suppress(OSError):
                sock.sendall(b"QUIT\r\n")
    except OSError:
        return None
    return True if code == b"230" else False if code.startswith(b"5") else None


def inspect_ftp(ip: str, result: PortResult, hostname: str | None = None,
                timeout: float = 3.0) -> None:
    """Fill in ``result.ftp`` for one open FTP port."""
    anonymous = ftp_anonymous(ip, result.port, timeout)
    result.ftp = None if anonymous is None else {"anonymous": anonymous}


# --- ADB ------------------------------------------------------------------------
#
# adbd answers a host's CNXN with its own when it lets anyone in, and with AUTH (or
# STLS, for wireless debugging) when it wants a key first. RedScan hangs up either
# way: no shell is opened, and with no key sent no prompt reaches the device's screen.

ADB_PORTS = {5555}
_ADB_CNXN, _ADB_AUTH, _ADB_STLS = 0x4E584E43, 0x48545541, 0x534C5453


def _adb_connect() -> bytes:
    payload = b"host::\x00"
    return struct.pack("<6I", _ADB_CNXN, 0x01000000, 4096, len(payload), sum(payload),
                       _ADB_CNXN ^ 0xFFFFFFFF) + payload


def adb_auth(ip: str, port: int, timeout: float = 3.0) -> bool | None:
    """Does adbd want a key before it lets a host in? None when it never said."""
    reply = _exchange(ip, port, _adb_connect(), lambda r: len(r) >= 24, timeout)
    with contextlib.suppress(struct.error):
        command, *_, magic = struct.unpack_from("<6I", reply)
        if magic == command ^ 0xFFFFFFFF:
            return {_ADB_CNXN: False, _ADB_AUTH: True, _ADB_STLS: True}.get(command)
    return None


def inspect_adb(ip: str, result: PortResult, hostname: str | None = None,
                timeout: float = 3.0) -> None:
    """Fill in ``result.adb`` for one open ADB port."""
    auth = adb_auth(ip, result.port, timeout)
    result.adb = None if auth is None else {"auth": auth}


# --- X11 ------------------------------------------------------------------------

X11_PORTS = {6000}


def x11_open(ip: str, port: int, timeout: float = 3.0) -> bool | None:
    """Does an X server take a client that brings no credentials? None if it never said.

    The reply's first byte is all it takes: 1 Success, 0 Failed, 2 Authenticate.
    """
    setup = b"l\x00" + struct.pack("<HHHH", 11, 0, 0, 0) + b"\x00\x00"   # little-endian, X11.0
    reply = _exchange(ip, port, setup, lambda r: len(r) >= 8, timeout)
    if len(reply) < 8:
        return None
    if reply[0] == 2:
        return False
    major = struct.unpack_from("<H", reply, 2)[0]
    return reply[0] == 1 if reply[0] in (0, 1) and major == 11 else None


def inspect_x11(ip: str, result: PortResult, hostname: str | None = None,
                timeout: float = 3.0) -> None:
    """Fill in ``result.x11`` for one open X11 port."""
    accepted = x11_open(ip, result.port, timeout)
    result.x11 = None if accepted is None else {"open": accepted}


# --- Data stores ----------------------------------------------------------------
#
# Redis, Memcached, MongoDB, Elasticsearch and MQTT brokers are often left with no login
# at all. Each gets one request that needs a login when one is set, and only the verdict
# is kept: a PING, memcached's version, MongoDB's database list (the names are thrown
# away), Elasticsearch's GET / and an MQTT CONNECT with no user name. PostgreSQL gets a
# startup message for its usual superuser, and says whether it wants a password,
# InfluxDB a SHOW DATABASES, Kibana a search of its saved objects, Prometheus a look at
# its build, ZooKeeper a session that lists the children of /, CouchDB a look at the roles
# it gives a caller with no login, and etcd a count of its keys (the keys stay put).

_MONGO_PORTS = {27017, 27018}
_ELASTIC_PORTS = {9200}
_MQTT_PORTS = {1883}
_POSTGRES_PORTS = {5432}
_INFLUX_PORTS = {8086}
_KIBANA_PORTS = {5601}
_PROMETHEUS_PORTS = {9090}
_ZOOKEEPER_PORTS = {2181}
_COUCHDB_PORTS = {5984}
_ETCD_PORTS = {2379}
DATASTORE_PORTS = {6379, 11211, *_MONGO_PORTS, *_ELASTIC_PORTS, *_MQTT_PORTS, *_POSTGRES_PORTS,
                   *_INFLUX_PORTS, *_KIBANA_PORTS, *_PROMETHEUS_PORTS, *_ZOOKEEPER_PORTS,
                   *_COUCHDB_PORTS, *_ETCD_PORTS}
_ASKED = {6379: "PING", 11211: "version"}
_CONNACK = {0: "accepted", 4: "bad user name or password", 5: "not authorized"}


_LIST_DATABASES = b"\x10listDatabases\x00" + struct.pack("<i", 1) + b"\x08nameOnly\x00\x01"
_BUILD_INFO = b"\x10buildInfo\x00" + struct.pack("<i", 1)     # answered before any login


def _mongo_request(command: bytes = _LIST_DATABASES) -> bytes:
    """An OP_MSG of ``{<command>, $db: "admin"}``: listDatabases unless told otherwise."""
    body = command + b"\x02$db\x00" + struct.pack("<i", 6) + b"admin\x00"
    msg = struct.pack("<I", 0) + b"\x00" + struct.pack("<i", len(body) + 5) + body + b"\x00"
    return struct.pack("<iiii", 16 + len(msg), 1, 0, 2013) + msg    # 2013 is OP_MSG


def _mongo_whole(reply: bytes) -> bool:
    return len(reply) >= 4 and len(reply) >= struct.unpack_from("<i", reply)[0]


def mongo_version(ip: str, port: int, timeout: float = 3.0) -> str | None:
    """``MongoDB 7.0.12``, from buildInfo, which MongoDB answers even when it wants a login."""
    reply = _exchange(ip, port, _mongo_request(_BUILD_INFO), _mongo_whole, timeout)
    found = re.search(rb"\x02version\x00.{4}(\d[\w.+-]{0,30})\x00", reply, re.DOTALL)
    return f"MongoDB {found[1].decode()}" if found else None


def _mqtt_connect() -> bytes:
    """An MQTT 3.1.1 CONNECT with no user name, no will and a throwaway client id.

    The id is random so it can never knock a real client off: a broker drops whoever
    already holds an id when another connection claims it.
    """
    client = f"redscan{secrets.token_hex(4)}".encode()
    body = b"\x00\x04MQTT\x04\x02\x00\x3c" + struct.pack(">H", len(client)) + client
    return b"\x10" + bytes([len(body)]) + body          # 0x02: clean session, nothing else


def _http_get(ip: str, port: int, path: str, timeout: float, hostname: str | None = None,
              over_tls: bool | None = None, post: bytes | None = None) -> bytes:
    """``GET path`` over TLS, which Elasticsearch 8 serves out of the box, then plain HTTP.

    ``over_tls`` keeps to the one that is known to work, and ``hostname`` goes in the
    Host header and the TLS server name, as a browser would send them. With ``post`` it
    is a POST of that JSON instead.
    """
    host = hostname or (f"[{ip.partition('%')[0]}]" if ":" in ip else ip)
    sent = "" if post is None else \
        f"Content-Type: application/json\r\nContent-Length: {len(post)}\r\n"
    request = (f"{'GET' if post is None else 'POST'} {path} HTTP/1.1\r\nHost: {host}\r\n"
               f"User-Agent: RedScan\r\nAccept: application/json\r\n{sent}"
               "Connection: close\r\n\r\n").encode("ascii", "replace") + (post or b"")

    def whole(reply: bytes) -> bool:
        head, gap, body = reply.partition(b"\r\n\r\n")
        length = _LENGTH.search(head)
        return bool(gap and length and len(body) >= int(length[1]))

    def tls(address: tuple, timeout: float) -> ssl.SSLSocket:
        return _tls_connect(address[0], address[1], "any", hostname, timeout)

    for connect in {None: (tls, _connect), True: (tls,), False: (_connect,)}[over_tls]:
        reply = _exchange(ip, port, request, whole, timeout, connect)
        if reply.startswith(b"HTTP/"):
            return reply
    return b""


def _exchange(ip: str, port: int, request: bytes, complete, timeout: float,
              connect=None) -> bytes:
    """Send ``request``; read until ``complete(reply)``, a hang-up, 64 KB or the deadline."""
    deadline = time.monotonic() + timeout
    reply = b""
    try:
        with (connect or _connect)((ip, port), timeout=timeout) as sock:
            sock.sendall(request)
            while (not complete(reply) and len(reply) < 65536
                   and time.monotonic() < deadline):
                sock.settimeout(max(deadline - time.monotonic(), 0.01))
                chunk = sock.recv(4096)
                if not chunk:
                    break
                reply += chunk
    except (OSError, ValueError):        # ValueError: no TLS context on this build
        pass
    return reply


def datastore_login(ip: str, port: int, timeout: float = 3.0) -> dict | None:
    """Whether the data store on a port did as asked without a login.

    ``{"open": True, ...}`` when it did, ``{"open": False, ...}`` when it wanted a login
    or turned outside clients away, None when the reply settled nothing. ``asked`` and
    ``reply`` say what was sent and what came back, cleaned for printing.
    """
    if port in _MONGO_PORTS:
        reply = _exchange(ip, port, _mongo_request(), _mongo_whole, timeout)
        at = reply.rfind(b"\x01ok\x00")              # the reply's top-level ok, a double
        if at < 0 or len(reply) < at + 12:
            return None
        if struct.unpack_from("<d", reply, at + 4)[0] == 1:
            return {"open": True, "asked": "listDatabases", "reply": "ok"}
        if b"Unauthorized" in reply or b"requires authentication" in reply:
            return {"open": False, "asked": "listDatabases", "reply": "Unauthorized"}
        return None
    if port in _MQTT_PORTS:
        reply = _exchange(ip, port, _mqtt_connect(), lambda r: len(r) >= 4, timeout)
        if len(reply) < 4 or reply[:2] != b"\x20\x02" or reply[3] not in _CONNACK:
            return None
        return {"open": reply[3] == 0, "asked": "CONNECT",
                "reply": f"CONNACK {reply[3]} ({_CONNACK[reply[3]]})"}
    if port in _ELASTIC_PORTS:
        reply = _http_get(ip, port, "/", timeout)
        status = re.match(rb"HTTP/\d\.\d (\d{3})", reply)
        body = reply.partition(b"\r\n\r\n")[2]
        if status and status[1] in (b"401", b"403"):
            return {"open": False, "asked": "GET /", "reply": f"HTTP {status[1].decode()}"}
        if not (status and status[1] == b"200" and re.search(rb'"cluster_name"\s*:', body)):
            return None
        facts = {"open": True, "asked": "GET /", "reply": "its cluster details"}
        number = re.search(rb'"number"\s*:\s*"(\d[\w.\-]{0,30})"', body)
        if number:
            opensearch = re.search(rb'"distribution"\s*:\s*"opensearch"', body)
            facts["version"] = f"{'OpenSearch' if opensearch else 'Elasticsearch'} " \
                               f"{number[1].decode()}"
        return facts
    if port in _POSTGRES_PORTS:
        return postgres_login(ip, port, timeout)
    if port in _INFLUX_PORTS:
        return influx_login(ip, port, timeout)
    if port in _KIBANA_PORTS:
        return kibana_login(ip, port, timeout)
    if port in _PROMETHEUS_PORTS:
        return prometheus_login(ip, port, timeout)
    if port in _ZOOKEEPER_PORTS:
        return zookeeper_login(ip, port, timeout)
    if port in _COUCHDB_PORTS:
        return couchdb_login(ip, port, timeout)
    if port in _ETCD_PORTS:
        return etcd_login(ip, port, timeout)
    if port not in _ASKED:
        return None
    raw = _exchange(ip, port, _ASKED[port].encode() + b"\r\n", lambda r: b"\n" in r, timeout)
    line = clean(raw.decode("utf-8", errors="replace").partition("\n")[0])
    verdict = {"asked": _ASKED[port], "reply": line}
    if line == "+PONG" or line.startswith("VERSION "):
        return {"open": True, **verdict}
    if (line.startswith(("-NOAUTH", "-DENIED", "-ERR operation not permitted"))
            or "unauthenticated" in line.lower()):
        return {"open": False, **verdict}
    return None


_PG_HELLO = b"user\x00postgres\x00database\x00postgres\x00application_name\x00RedScan\x00\x00"
_PG_STARTUP = struct.pack(">II", 8 + len(_PG_HELLO), 0x30000) + _PG_HELLO   # protocol 3.0
_PG_AUTH = {0: "AuthenticationOk", 3: "AuthenticationCleartextPassword",
            5: "AuthenticationMD5Password", 7: "AuthenticationGSS", 9: "AuthenticationSSPI",
            10: "AuthenticationSASL"}


def _pg_messages(reply: bytes) -> list[tuple[bytes, bytes]]:
    """The whole backend messages at the start of ``reply``, as (type, body)."""
    messages, at = [], 0
    while len(reply) >= at + 5:
        size = struct.unpack_from(">I", reply, at + 1)[0]
        if size < 4 or len(reply) < at + 1 + size:
            break
        messages.append((reply[at:at + 1], reply[at + 5:at + 1 + size]))
        at += 1 + size
    return messages


def _pg_settled(reply: bytes) -> bool:
    """An error, a request for credentials, or a session ready for queries."""
    return any(kind in (b"E", b"Z") or (kind == b"R" and body[:4] != bytes(4))
               for kind, body in _pg_messages(reply))


def postgres_login(ip: str, port: int, timeout: float = 3.0) -> dict | None:
    """Whether PostgreSQL lets ``postgres`` in with no password (trust in pg_hba.conf).

    Like psql, it hangs up when asked for a password, which PostgreSQL does not log.
    """
    messages = _pg_messages(_exchange(ip, port, _PG_STARTUP, _pg_settled, timeout))
    asks = [struct.unpack(">I", body[:4])[0] for kind, body in messages
            if kind == b"R" and len(body) >= 4]
    if not asks or asks[0] not in _PG_AUTH:      # turned away by pg_hba.conf, or not PostgreSQL
        return None
    facts = {"open": asks[0] == 0, "asked": "a startup message for postgres",
             "reply": _PG_AUTH[asks[0]]}
    for kind, body in messages:
        name, _, value = body.partition(b"\x00")
        if kind == b"S" and name == b"server_version" and re.match(rb"\d", value):
            version = value.split(b"\x00")[0].split()[0].decode("ascii", "replace")
            facts["version"] = f"PostgreSQL {clean(version, 30)}"
    return facts


def influx_login(ip: str, port: int, timeout: float = 3.0) -> dict | None:
    """Whether InfluxDB lists its databases without a login, as 1.x does out of the box."""
    head, _, body = _http_get(ip, port, "/query?q=SHOW+DATABASES", timeout).partition(b"\r\n\r\n")
    status = re.match(rb"HTTP/\d\.\d (\d{3})", head)
    version = re.search(rb"(?im)^X-Influxdb-Version:[ \t]*v?(\d[\w.-]{0,30})", head)
    if not (status and version):                 # every InfluxDB reply carries its version
        return None
    facts = {"asked": "SHOW DATABASES", "version": f"InfluxDB {version[1].decode()}"}
    if status[1] in (b"401", b"403"):
        return {"open": False, "reply": f"HTTP {status[1].decode()}", **facts}
    if status[1] == b"200" and b'"results"' in body:
        return {"open": True, "reply": "its list of databases", **facts}
    return None


def prometheus_login(ip: str, port: int, timeout: float = 3.0) -> dict | None:
    """Whether Prometheus answers its API, and so its metrics and targets, without a login.

    One that wants a login settles nothing: Cockpit, a login page, shares 9090.
    """
    head, _, body = _http_get(ip, port, "/api/v1/status/buildinfo",
                              timeout).partition(b"\r\n\r\n")
    version = re.search(rb'"version"\s*:\s*"(\d[\w.+-]{0,30})"', body)
    if (re.match(rb"HTTP/\d\.\d 200", head) and version
            and re.search(rb'"status"\s*:\s*"success"', body)):
        return {"open": True, "asked": "GET /api/v1/status/buildinfo", "reply": "its build",
                "version": f"Prometheus {version[1].decode()}"}
    return None


def couchdb_login(ip: str, port: int, timeout: float = 3.0) -> dict | None:
    """Whether CouchDB makes anyone a server admin: the admin party 1.x and 2.x start in.

    ``GET /_session`` names the roles of whoever asks, and until an admin is set up a
    caller with no login has ``_admin``.
    """
    head, _, body = _http_get(ip, port, "/_session", timeout).partition(b"\r\n\r\n")
    status = re.match(rb"HTTP/\d\.\d (\d{3})", head)
    server = re.search(rb"(?im)^Server:[ \t]*CouchDB\b(?:/(\d[\w.-]{0,30}))?", head)
    if not (status and server):                  # every CouchDB reply names it
        return None
    facts = {"asked": "GET /_session"}
    if server[1]:                                # server_header_versions = false leaves it out
        facts["version"] = f"CouchDB {server[1].decode()}"
    if status[1] in (b"401", b"403"):            # require_valid_user: a login before anything
        return {"open": False, "reply": f"HTTP {status[1].decode()}", **facts}
    roles = re.search(rb'"userCtx"\s*:\s*\{[^}]*?"roles"\s*:\s*\[([^\]]*)\]', body)
    if status[1] != b"200" or not roles:
        return None
    if b'"_admin"' in roles[1]:
        return {"open": True, "reply": "the _admin role", **facts}
    return {"open": False, "reply": "no admin rights", **facts}


_ETCD_COUNT = b'{"key":"AA==","range_end":"AA==","count_only":true}'   # every key, counted


def etcd_login(ip: str, port: int, timeout: float = 3.0) -> dict | None:
    """Whether etcd answers a read without a login, as it does until auth is enabled.

    It asks for a count of the keys, so no key or value comes back. The JSON gateway moved
    from /v3alpha (up to 3.2) through /v3beta (3.3) to /v3 (3.4 on), so the version, which
    etcd gives anyone, picks the path.
    """
    head, _, body = _http_get(ip, port, "/version", timeout).partition(b"\r\n\r\n")
    found = re.search(rb'"etcdserver"\s*:\s*"((\d+)\.(\d+)[\w.+-]{0,30})"', body)
    if not (re.match(rb"HTTP/\d\.\d 200", head) and found):
        return None
    release = (int(found[2]), int(found[3]))
    gateway = "/v3alpha" if release < (3, 3) else "/v3beta" if release < (3, 4) else "/v3"
    path = f"{gateway}/kv/range"
    facts = {"asked": f"POST {path}", "version": f"etcd {found[1].decode()}"}
    head, _, body = _http_get(ip, port, path, timeout, post=_ETCD_COUNT).partition(b"\r\n\r\n")
    if re.match(rb"HTTP/\d\.\d 200", head) and b'"cluster_id"' in body:
        return {"open": True, "reply": "a count of its keys", **facts}
    denied = re.search(rb"etcdserver: (?:user name is empty|permission denied|invalid auth token)",
                       body)
    if denied:
        return {"open": False, "reply": denied[0].decode(), **facts}
    return None


def kibana_login(ip: str, port: int, timeout: float = 3.0) -> dict | None:
    """Whether Kibana shows its saved objects, and so Elasticsearch's data, without a login.

    One that wants a login settles nothing: a login page is how Kibana ought to look.
    """
    head, _, body = _http_get(ip, port, "/api/saved_objects/_find?type=index-pattern&per_page=1",
                              timeout).partition(b"\r\n\r\n")
    status = re.match(rb"HTTP/\d\.\d (\d{3})", head)
    if (status and status[1] == b"200" and re.search(rb"(?im)^kbn-name:", head)
            and b'"saved_objects"' in body):
        return {"open": True, "asked": "GET /api/saved_objects/_find",
                "reply": "its saved objects"}
    return None


# ZooKeeper frames each request and reply behind a big-endian length. One write opens a
# session with no login, asks getChildren("/") on it, and closes it again rather than
# leave it to expire.
_ZK_ASK = (struct.pack(">iiqiqi16s?", 45, 0, 0, 10000, 0, 16, b"", False)   # ConnectRequest
           + struct.pack(">iiii1s?", 14, 1, 8, 1, b"/", False)     # xid 1, op 8: getChildren
           + struct.pack(">iii", 8, 2, -11))                      # xid 2, op -11: closeSession
_ZK_REFUSED = {-102: "NoAuth", -115: "AuthFailed", -124: "SessionClosedRequireSaslAuth"}


def _zk_frames(reply: bytes) -> list[bytes]:
    """The whole length-prefixed frames at the start of ``reply``."""
    frames, at = [], 0
    while len(reply) >= at + 4:
        size = int.from_bytes(reply[at:at + 4], "big")
        if len(reply) < at + 4 + size:
            break
        frames.append(reply[at + 4:at + 4 + size])
        at += 4 + size
    return frames


def zookeeper_login(ip: str, port: int, timeout: float = 3.0) -> dict | None:
    """Whether ZooKeeper lists the children of / for a session that brought no login, and
    the version it gives ``srvr``, the one four-letter word it allows by default."""
    frames = _zk_frames(_exchange(ip, port, _ZK_ASK, lambda r: len(_zk_frames(r)) >= 2,
                                  timeout))
    if len(frames) < 2 or len(frames[0]) < 36 or len(frames[1]) < 16:
        return None
    xid, _, err = struct.unpack_from(">iqi", frames[1])
    if xid != 1 or (err and err not in _ZK_REFUSED):
        return None
    facts = {"open": not err, "asked": "getChildren /",
             "reply": _ZK_REFUSED.get(err, "its root's children")}
    version = re.match(rb"Zookeeper version: (\d+\.\d+\.\d+)",
                       _exchange(ip, port, b"srvr", lambda r: b"\n" in r, timeout))
    if version:
        facts["version"] = f"ZooKeeper {version[1].decode()}"
    return facts


def inspect_datastore(ip: str, result: PortResult, hostname: str | None = None,
                      timeout: float = 3.0) -> None:
    """Fill in ``result.datastore``, and a version where the reply gave one away."""
    result.datastore = datastore_login(ip, result.port, timeout)
    reply = (result.datastore or {}).get("reply", "")
    if reply.startswith("VERSION ") and not result.version:   # clean() leaves a word after it
        result.version = f"memcached {reply.split()[1]}"
    if (result.datastore or {}).get("version") and not result.version:
        result.version = result.datastore["version"]
    if result.port in _MONGO_PORTS and not result.version:
        result.version = mongo_version(ip, result.port, timeout)


# --- Docker ---------------------------------------------------------------------
#
# 2376 is the API over TLS. Started with --tls but not --tlsverify, the daemon encrypts
# and still takes any client, certificate or none.

DOCKER_PORTS = {2375, 2376}


def docker_api(ip: str, port: int, timeout: float = 3.0) -> dict | None:
    """What the Docker API on a port says to ``GET /version``, asked with no credentials.

    ``{"open": True, "api": "1.47", "version": "Docker 27.3.1"}`` when it answered, with
    ``"tls": True`` when that was over TLS, ``{"open": False}`` when it wanted a login,
    None when the reply settled nothing.
    """
    reply = _http_get(ip, port, "/version", timeout, over_tls=True)
    tls = bool(reply)
    reply = reply or _http_get(ip, port, "/version", timeout, over_tls=False)
    status = re.match(rb"HTTP/\d\.\d (\d{3})", reply)
    if status and status[1] in (b"401", b"403"):
        return {"open": False}
    body = reply.partition(b"\r\n\r\n")[2]
    api = re.search(rb'"ApiVersion"\s*:\s*"(\d[\d.]{0,9})"', body)
    if not (status and status[1] == b"200" and api):
        return None
    facts = {"open": True, "api": api[1].decode()}
    number = re.search(rb'"Version"\s*:\s*"(\d[\w.+~-]{0,40})"', body)   # the engine's is first
    if number:
        facts["version"] = f"{'Podman' if b'Podman' in body else 'Docker'} {number[1].decode()}"
    if tls:
        facts["tls"] = True
    return facts


def inspect_docker(ip: str, result: PortResult, hostname: str | None = None,
                   timeout: float = 3.0) -> None:
    """Fill in ``result.docker``, and the engine's version when it gave one."""
    result.docker = docker_api(ip, result.port, timeout)
    if (result.docker or {}).get("version") and not result.version:
        result.version = result.docker["version"]


# --- SOCKS ----------------------------------------------------------------------

SOCKS_PORTS = {1080}


def socks_open(ip: str, port: int, timeout: float = 3.0) -> bool | None:
    """Whether a SOCKS5 proxy goes on with a client that offers no login.

    Only the greeting is sent, offering the one method "no authentication": the proxy
    takes it (True) or picks another or none (False). No connection is ever asked for.
    """
    reply = _exchange(ip, port, b"\x05\x01\x00", lambda r: len(r) >= 2, timeout)
    if len(reply) < 2 or reply[0] != 5:
        return None
    return reply[1] == 0


def inspect_socks(ip: str, result: PortResult, hostname: str | None = None,
                  timeout: float = 3.0) -> None:
    """Fill in ``result.socks`` for one open SOCKS port."""
    accepted = socks_open(ip, result.port, timeout)
    result.socks = None if accepted is None else {"open": accepted}


# --- RDP ------------------------------------------------------------------------

RDP_PORTS = {3389}
# An X.224 Connection Request carrying an RDP Negotiation Request for TLS alone
# (PROTOCOL_SSL), with no cookie: the first message of every RDP connection.
_RDP_ASK = bytes.fromhex("03000013" "0ee000000000" "00" "01000800" "01000000")


def rdp_nla(ip: str, port: int, timeout: float = 3.0) -> bool | None:
    """Whether a Remote Desktop server requires NLA, a login before any session.

    Offered TLS without NLA, a server that requires NLA turns it down and says so
    (True). One that takes it, or only speaks the old RDP security, gives anyone a
    session and its login screen first (False). None when the answer is not RDP's.
    """
    reply = _exchange(ip, port, _RDP_ASK,
                      lambda r: len(r) >= 4 and len(r) >= int.from_bytes(r[2:4], "big"), timeout)
    size = int.from_bytes(reply[2:4], "big")                       # the TPKT's own length
    if len(reply) < max(size, 11) or reply[0] != 3 or reply[5] != 0xD0:   # Connection Confirm
        return None
    if size < 19:
        return False                         # no negotiation: the old RDP security only
    kind, value = reply[11], int.from_bytes(reply[15:19], "little")
    if kind == 0x02:                         # RDP_NEG_RSP: it took TLS
        return False
    if kind == 0x03 and value in (2, 3):     # RDP_NEG_FAILURE: TLS not allowed, no certificate
        return False
    if kind == 0x03 and value in (5, 6):     # HYBRID_REQUIRED, SSL_WITH_USER_AUTH_REQUIRED
        return True
    return None


def inspect_rdp(ip: str, result: PortResult, hostname: str | None = None,
                timeout: float = 3.0) -> None:
    """Fill in ``result.rdp`` for one open Remote Desktop port."""
    required = rdp_nla(ip, result.port, timeout)
    result.rdp = None if required is None else {"nla": required}


# --- rsync ----------------------------------------------------------------------
#
# An rsync daemon lists the modules it shares to anyone who asks, and tells a client
# that names one whether it wants a password (@RSYNCD: AUTHREQD) or not (@RSYNCD: OK)
# before any file moves. RedScan hangs up after the answer.

RSYNC_PORTS = {873}
_RSYNC_MODULES_ASKED = 10            # a connection each
_RSYNC_LAST = (b"@RSYNCD: OK", b"@RSYNCD: AUTHREQD", b"@RSYNCD: EXIT", b"@ERROR")


def _rsync_ask(ip: str, port: int, what: bytes, timeout: float) -> list[bytes] | None:
    """Greet an rsync daemon, ask for ``what``, and return the lines after its greeting."""
    def done(reply: bytes) -> bool:
        return any(line.startswith(_RSYNC_LAST) for line in reply.split(b"\n")[1:-1])

    reply = _exchange(ip, port, b"@RSYNCD: 31.0\n" + what + b"\n", done, timeout)
    lines = [line.rstrip(b"\r") for line in reply.split(b"\n")]
    return lines[1:] if lines[0].startswith(b"@RSYNCD: ") else None


def rsync_modules(ip: str, port: int, timeout: float = 3.0) -> dict | None:
    """The modules an rsync daemon lists, and which of them it opens with no password."""
    listing = _rsync_ask(ip, port, b"#list", timeout)
    if listing is None:
        return None
    names = [line.split(b"\t")[0].strip() for line in listing        # "name<tab>comment"
             if b"\t" in line and not line.startswith(b"@")]
    names = [name for name in names if name][:_RSYNC_MODULES_ASKED]
    opened = [name for name in names
              if b"@RSYNCD: OK" in (_rsync_ask(ip, port, name, timeout) or [])]

    def shown(name: bytes) -> str:
        return clean(name.decode("utf-8", "replace"), 40)
    return {"modules": [shown(name) for name in names], "open": [shown(name) for name in opened]}


def inspect_rsync(ip: str, result: PortResult, hostname: str | None = None,
                  timeout: float = 3.0) -> None:
    """Fill in ``result.rsync`` for one open rsync daemon."""
    result.rsync = rsync_modules(ip, result.port, timeout)


# --- LDAP -----------------------------------------------------------------------
#
# Asked without a bind, an LDAP server hands anyone its root DSE, which names the
# directory: that is by design. Whether it then shows entries of the directory itself
# is up to its access rules. RedScan asks for two at most, with no attributes, and keeps
# only whether one other than the top came back.

LDAP_PORTS = {389, 3268}                  # 3268: Active Directory's global catalog
LDAPS_PORTS = {636, 3269}                 # the same two, over TLS
_LDAP_ENTRY, _LDAP_DONE = 0x64, 0x65      # SearchResultEntry, SearchResultDone


def _ber(tag: int, content: bytes) -> bytes:
    if len(content) < 0x80:
        return bytes([tag, len(content)]) + content
    size = len(content).to_bytes((len(content).bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(size)]) + size + content


def _ldap_search(message: int, base: bytes, scope: int, limit: int,
                 attributes: tuple[bytes, ...]) -> bytes:
    """A SearchRequest for (objectClass=*) under ``base``, never following aliases."""
    search = (_ber(0x04, base) + _ber(0x0A, bytes([scope])) + _ber(0x0A, b"\x00")
              + _ber(0x02, bytes([limit])) + _ber(0x02, b"\x00") + _ber(0x01, b"\x00")
              + _ber(0x87, b"objectClass")
              + _ber(0x30, b"".join(_ber(0x04, name) for name in attributes)))
    return _ber(0x30, _ber(0x02, bytes([message])) + _ber(0x63, search))


def _ldap_ops(reply: bytes) -> list[tuple[int, int, int]] | None:
    """The operation in each whole LDAPMessage of ``reply``; None when it is not LDAP."""
    ops, at = [], 0
    with contextlib.suppress(IndexError):    # a message cut short: keep what came before
        while at < len(reply):
            tag, start, end = _der(reply, at)
            if tag != 0x30:
                return None
            if end > len(reply):
                break
            ops.append(_der_children(reply, start, end)[1])
            at = end
    return ops


def _ldap_ask(ip: str, port: int, search: bytes, timeout: float) -> tuple[bytes, list] | None:
    """Send one search; the reply and its operations, when it ends in a SearchResultDone."""
    def done(reply: bytes) -> bool:
        ops = _ldap_ops(reply)
        return ops is None or any(op[0] == _LDAP_DONE for op in ops)

    def tls(address: tuple, timeout: float) -> ssl.SSLSocket:
        return _tls_connect(address[0], address[1], "any", None, timeout)

    reply = _exchange(ip, port, search, done, timeout, tls if port in LDAPS_PORTS else None)
    ops = _ldap_ops(reply)
    return (reply, ops) if ops and ops[-1][0] == _LDAP_DONE else None


def ldap_anonymous(ip: str, port: int, timeout: float = 3.0) -> dict | None:
    """Whether an LDAP server shows entries of its directory to a client that never bound.

    ``{"base": "dc=example,dc=com", "open": True}`` when it does, ``"open": False`` when
    it refused or showed nothing past the top, None when it named no directory.
    """
    asked = _ldap_ask(ip, port, _ldap_search(1, b"", 0, 0, (b"namingContexts",
                                                             b"defaultNamingContext")), timeout)
    if not asked:
        return None
    reply, ops = asked
    named: dict[bytes, list[bytes]] = {}
    try:
        for tag, start, end in ops:
            if tag == _LDAP_ENTRY:
                attributes = _der_children(reply, start, end)[1]
                for _, at, stop in _der_children(reply, attributes[1], attributes[2]):
                    kind, values = _der_children(reply, at, stop)[:2]
                    named[reply[kind[1]:kind[2]].lower()] = [
                        reply[s:e] for _, s, e in _der_children(reply, values[1], values[2])]
    except IndexError:
        return None
    base = (named.get(b"defaultnamingcontext") or named.get(b"namingcontexts") or [b""])[0]
    if not base:
        return None
    asked = _ldap_ask(ip, port, _ldap_search(2, base, 2, 2, (b"1.1",)), timeout)
    if not asked:
        return None
    reply, ops = asked
    try:
        names = {reply[s:e].lower() for tag, start, end in ops if tag == _LDAP_ENTRY
                 for _, s, e in _der_children(reply, start, end)[:1]}       # objectName
    except IndexError:
        return None
    return {"base": clean(base.decode("utf-8", "replace"), 120),
            "open": bool(names - {base.lower()})}


def inspect_ldap(ip: str, result: PortResult, hostname: str | None = None,
                 timeout: float = 3.0) -> None:
    """Fill in ``result.ldap`` for one open LDAP port."""
    result.ldap = ldap_anonymous(ip, result.port, timeout)


# --- NFS ------------------------------------------------------------------------
#
# mountd tells anyone who asks which directories an NFS server exports and to which
# clients: it is what showmount -e reads. RedScan asks the portmapper on 111 where
# mountd listens, asks mountd for that list, and mounts nothing.

NFS_PORTS = {2049}
_PORTMAPPER = 111
_EVERYONE = {"*", "0.0.0.0/0", "::/0", "(everyone)"}


def _rpc_message(reply: bytes) -> bytes | None:
    """The message in an ONC RPC record over TCP, once its last fragment is in."""
    message, at = b"", 0
    while len(reply) >= at + 4:
        mark = struct.unpack_from(">I", reply, at)[0]
        end = at + 4 + (mark & 0x7FFFFFFF)
        if len(reply) < end:
            return None
        message += reply[at + 4:end]
        if mark & 0x80000000:
            return message
        at = end
    return None


def _rpc_call(ip: str, port: int, program: int, version: int, procedure: int, args: bytes,
              timeout: float) -> bytes | None:
    """One RPC call with no credentials; the results, when the call was accepted."""
    xid = secrets.randbits(32)
    call = struct.pack(">6I4I", xid, 0, 2, program, version, procedure, 0, 0, 0, 0) + args
    reply = _rpc_message(_exchange(ip, port, struct.pack(">I", 0x80000000 | len(call)) + call,
                                   lambda r: _rpc_message(r) is not None, timeout))
    # xid, REPLY, MSG_ACCEPTED, a verifier of any length, then SUCCESS
    if not reply or len(reply) < 24 or struct.unpack(">III", reply[:12]) != (xid, 1, 0):
        return None
    at = 20 + (-(-struct.unpack_from(">I", reply, 16)[0] // 4) * 4)
    if len(reply) < at + 4 or struct.unpack_from(">I", reply, at)[0] != 0:
        return None
    return reply[at + 4:]


def _xdr_exports(data: bytes) -> list[tuple[str, list[str]]]:
    """mountd's EXPORT reply: each directory, and the client groups it goes to."""
    at = 0

    def number() -> int:
        nonlocal at
        at += 4
        return struct.unpack_from(">I", data, at - 4)[0]

    def text() -> str:
        nonlocal at
        size = number()
        value = data[at:at + size]
        at += -(-size // 4) * 4
        return clean(value.decode("utf-8", "replace"), 120)

    exports = []
    while number() == 1 and len(exports) < 64:
        directory, groups = text(), []
        while number() == 1:
            groups.append(text())
        exports.append((directory, groups))
    return exports


def nfs_exports(ip: str, timeout: float = 3.0) -> dict | None:
    """The directories an NFS server exports, and those it exports to every client."""
    found = _rpc_call(ip, _PORTMAPPER, 100000, 2, 3,            # PMAPPROC_GETPORT
                      struct.pack(">4I", 100005, 3, 6, 0), timeout)   # mountd v3 over TCP
    port = struct.unpack(">I", found[:4])[0] if found and len(found) >= 4 else 0
    if not 0 < port < 65536:
        return None
    listing = _rpc_call(ip, port, 100005, 3, 5, b"", timeout)        # MOUNTPROC3_EXPORT
    if listing is None:
        return None
    try:
        exports = _xdr_exports(listing)
    except struct.error:                     # cut short: judge none of it
        return None
    return {"exports": [directory for directory, _ in exports],
            "open": [directory for directory, groups in exports
                     if not groups or _EVERYONE & set(groups)]}


def inspect_nfs(ip: str, result: PortResult, hostname: str | None = None,
                timeout: float = 3.0) -> None:
    """Fill in ``result.nfs`` for one open NFS port."""
    result.nfs = nfs_exports(ip, timeout)


# --- SQL Server -----------------------------------------------------------------
#
# SQL Server answers a client's PRELOGIN, before any login, with its own version.

MSSQL_PORTS = {1433}
# PRELOGIN: VERSION, ENCRYPTION, INSTOPT, THREADID and MARS, all zero or empty.
_PRELOGIN = bytes.fromhex("1201002f00000100" "00001a0006" "0100200001" "0200210001"
                          "0300220004" "0400260001" "ff" "000000000000" "00" "00" "00000000"
                          "00")
_MSSQL_YEARS = {(8, 0): "2000", (9, 0): "2005", (10, 0): "2008", (10, 50): "2008 R2",
                (11, 0): "2012", (12, 0): "2014", (13, 0): "2016", (14, 0): "2017",
                (15, 0): "2019", (16, 0): "2022", (17, 0): "2025"}


def mssql_version(ip: str, port: int, timeout: float = 3.0) -> str | None:
    """``SQL Server 2019 15.0.2000``, from the reply to a PRELOGIN."""
    reply = _exchange(ip, port, _PRELOGIN,
                      lambda r: len(r) >= 8 and len(r) >= int.from_bytes(r[2:4], "big"), timeout)
    if len(reply) < 8 or reply[0] != 0x04:                       # a tabular result
        return None
    payload = reply[8:int.from_bytes(reply[2:4], "big")]
    for at in range(0, len(payload) - 4, 5):
        token, start, size = payload[at], *struct.unpack_from(">HH", payload, at + 1)
        if token == 0xFF:
            break
        if token == 0 and size >= 6 and len(payload) >= start + 6:
            major, minor, build = struct.unpack_from(">BBH", payload, start)
            year = _MSSQL_YEARS.get((major, minor))
            if (major, minor, build) == (12, 0, 2000):  # Azure SQL says this, whatever it runs
                year = None
            return f"SQL Server {year + ' ' if year else ''}{major}.{minor}.{build}"
    return None


def inspect_mssql(ip: str, result: PortResult, hostname: str | None = None,
                  timeout: float = 3.0) -> None:
    """Fill in ``result.version`` for one open SQL Server port."""
    result.version = result.version or mssql_version(ip, result.port, timeout)


# --- DNS servers ----------------------------------------------------------------
#
# Most DNS servers say what they run when asked for version.bind in the CHAOS class:
# BIND gives its number, a router's dnsmasq "dnsmasq-2.80".

DNS_PORTS = {53}
_VERSION_BIND = b"\x07version\x04bind\x00" + struct.pack(">HH", 16, 3)   # TXT, CHAOS


def _skip_name(data: bytes, at: int) -> int:
    """Where the DNS name that starts at ``at`` ends: after its last label or a pointer."""
    while data[at] and data[at] < 0xC0:
        at += 1 + data[at]
    return at + (2 if data[at] else 1)


def _dns_product(said: str) -> str | None:
    said = clean(said, 60)
    dnsmasq = re.match(r"dnsmasq-(?:pi-hole-)?v?(\d+\.\d+[\w.]*)", said, re.IGNORECASE)
    if dnsmasq:
        return f"dnsmasq {dnsmasq[1]}"
    if re.match(r"9\.\d+\.\d+", said):                 # BIND 9 gives just its number
        return f"BIND {said.split()[0]}"
    if re.match(r"[A-Za-z][\w .]{0,30}[ -]v?\d+\.\d+", said):   # unbound 1.17.1, NSD 4.3.5
        return said
    return None                                          # "none", "go away", nothing


def dns_version(ip: str, port: int, timeout: float = 3.0) -> str | None:
    """``dnsmasq 2.80``, ``BIND 9.18.24``: what a DNS server says it runs, over TCP."""
    txid = secrets.randbits(16)
    query = struct.pack(">6H", txid, 0, 1, 0, 0, 0) + _VERSION_BIND    # no recursion
    reply = _exchange(ip, port, struct.pack(">H", len(query)) + query,
                      lambda r: len(r) >= 2 and len(r) >= 2 + int.from_bytes(r[:2], "big"),
                      timeout)[2:]
    try:
        reply_id, flags, questions, answers = struct.unpack_from(">4H", reply)
        if reply_id != txid or not flags & 0x8000 or flags & 0x000F or not answers:
            return None
        at = 12
        for _ in range(questions):
            at = _skip_name(reply, at) + 4
        at = _skip_name(reply, at)
        kind = struct.unpack_from(">H", reply, at)[0]
        said = reply[at + 11:at + 11 + reply[at + 10]]     # the TXT's first string
    except (struct.error, IndexError):
        return None
    return _dns_product(said.decode("ascii", "replace")) if kind == 16 else None


def inspect_dns(ip: str, result: PortResult, hostname: str | None = None,
                timeout: float = 3.0) -> None:
    """Fill in ``result.version`` for one open DNS port."""
    result.version = result.version or dns_version(ip, result.port, timeout)


# --- Container registries -------------------------------------------------------
#
# A Docker registry with no auth configured, as the stock registry image runs, lets
# anyone pull its images and push over them. Its catalog says which it is.

REGISTRY_PORTS = {5000}


def registry_catalog(ip: str, port: int, hostname: str | None = None,
                     timeout: float = 3.0) -> dict | None:
    """Whether a Docker registry lists its repositories, at most 20, without a login."""
    head, _, body = _http_get(ip, port, "/v2/_catalog?n=20", timeout,
                              hostname).partition(b"\r\n\r\n")
    status = re.match(rb"HTTP/\d\.\d (\d{3})", head)
    if not (status and re.search(rb"(?im)^Docker-Distribution-Api-Version:", head)):
        return None                              # not a registry: AirPlay also takes 5000
    if status[1] in (b"401", b"403"):
        return {"open": False}
    listed = re.search(rb'"repositories"\s*:\s*\[([^\]]*)\]', body)
    if status[1] != b"200" or not listed:
        return None
    names = re.findall(rb'"([^"\\]{1,100})"', listed[1])[:20]
    return {"open": True,
            "repositories": [clean(name.decode("utf-8", "replace"), 100) for name in names]}


def inspect_registry(ip: str, result: PortResult, hostname: str | None = None,
                     timeout: float = 3.0) -> None:
    """Fill in ``result.registry`` for one open registry port."""
    result.registry = registry_catalog(ip, result.port, hostname, timeout)


# --- FastCGI ---------------------------------------------------------------------
#
# FastCGI has no login: whoever reaches PHP-FPM can have it run any PHP file on the
# server, with php.ini settings of their choosing. FCGI_GET_VALUES, the management
# record a FastCGI server answers before any request, shows one is there and runs nothing.

FASTCGI_PORTS = {9000}
_FCGI_NAMES = b"".join(bytes([len(name), 0]) + name
                       for name in (b"FCGI_MAX_CONNS", b"FCGI_MAX_REQS", b"FCGI_MPXS_CONNS"))
_FCGI_GET_VALUES = struct.pack(">BBHHBx", 1, 9, 0, len(_FCGI_NAMES), 0) + _FCGI_NAMES
_FCGI_ANSWERS = {10: "FCGI_GET_VALUES_RESULT", 11: "FCGI_UNKNOWN_TYPE"}


def _fcgi_whole(reply: bytes) -> bool:
    return len(reply) >= 8 and len(reply) >= 8 + int.from_bytes(reply[4:6], "big") + reply[6]


def _fcgi_pairs(body: bytes) -> dict[str, str]:
    """FastCGI name-value pairs: each length one byte, or four with the top bit set."""
    pairs: dict[str, str] = {}
    at = 0

    def size() -> int:
        nonlocal at
        wide = body[at] >> 7
        at += 4 if wide else 1
        return int.from_bytes(body[at - 4:at], "big") & 0x7FFFFFFF if wide else body[at - 1]

    with contextlib.suppress(IndexError):
        while at < len(body) and len(pairs) < 8:
            name_size, value_size = size(), size()
            name, value = body[at:at + name_size], body[at + name_size:at + name_size + value_size]
            at += name_size + value_size
            pairs[clean(name.decode("latin-1"), 40)] = clean(value.decode("latin-1"), 40)
    return pairs


def fastcgi_answer(ip: str, port: int, timeout: float = 3.0) -> dict | None:
    """What a FastCGI server answers FCGI_GET_VALUES with, or None if nothing FastCGI did."""
    reply = _exchange(ip, port, _FCGI_GET_VALUES, _fcgi_whole, timeout)
    if not _fcgi_whole(reply) or reply[0] != 1 or reply[1] not in _FCGI_ANSWERS:
        return None
    if reply[2:4] != b"\x00\x00":                # management records go to request 0
        return None
    body = reply[8:8 + int.from_bytes(reply[4:6], "big")]
    return {"record": _FCGI_ANSWERS[reply[1]],
            "values": _fcgi_pairs(body) if reply[1] == 10 else {}}


def inspect_fastcgi(ip: str, result: PortResult, hostname: str | None = None,
                    timeout: float = 3.0) -> None:
    """Fill in ``result.fastcgi`` for one open FastCGI port."""
    result.fastcgi = fastcgi_answer(ip, result.port, timeout)
    if result.fastcgi:
        result.service = "fastcgi"


# --- Debuggers -------------------------------------------------------------------
#
# Node's --inspect and Chrome's remote debugging take a debugger from anyone who reaches
# them, and a debugger runs code. Both say what they are at /json/version first.

DEVTOOLS_PORTS = {9222, 9229}
_DEVTOOLS_BROWSER = re.compile(rb'"Browser"\s*:\s*"([^"]{1,80})"')


def devtools_version(ip: str, port: int, timeout: float = 3.0) -> str | None:
    """What a Node.js or Chrome debugger calls itself (``node.js/v24.18.0``), if one answers.

    The Host header is the address, as both turn names away against DNS rebinding.
    """
    head, _, body = _http_get(ip, port, "/json/version", timeout, None,
                              False).partition(b"\r\n\r\n")
    browser = _DEVTOOLS_BROWSER.search(body)
    if re.match(rb"HTTP/\d\.\d 200", head) and browser and b'"Protocol-Version"' in body:
        return clean(browser[1].decode("utf-8", "replace"), 80)
    return None


def inspect_devtools(ip: str, result: PortResult, hostname: str | None = None,
                     timeout: float = 3.0) -> None:
    """Fill in ``result.devtools``, and the version it gives, for one open debugger port."""
    browser = devtools_version(ip, result.port, timeout)
    if browser:
        result.devtools = {"browser": browser}
        node = re.fullmatch(r"node\.js/v(\d[\w.]*)", browser)
        result.version = result.version or (f"Node.js {node[1]}" if node
                                             else browser.replace("/", " ", 1))


# --- AMQP ------------------------------------------------------------------------
#
# A broker says nothing until a client names the protocol. RabbitMQ then opens with
# Connection.Start, whose server properties name the product and its version, and
# RedScan hangs up before any login.

AMQP_PORTS = {5672}
_AMQP_0_9_1 = b"AMQP\x00\x00\x09\x01"


def _amqp_whole(reply: bytes) -> bool:
    return len(reply) >= 7 and len(reply) >= 8 + int.from_bytes(reply[3:7], "big")


def _amqp_property(payload: bytes, name: bytes) -> str | None:
    """A long-string server property, found by its length-prefixed name and type S."""
    found = re.search(re.escape(bytes([len(name)]) + name) + rb"S(.{4})", payload, re.S)
    if not found:
        return None
    value = payload[found.end():found.end() + int.from_bytes(found[1], "big")]
    return clean(value.decode("utf-8", "replace"), 40) or None


def amqp_version(ip: str, port: int, timeout: float = 3.0) -> str | None:
    """``RabbitMQ 3.12.4``, from the Connection.Start an AMQP 0-9-1 broker opens with."""
    reply = _exchange(ip, port, _AMQP_0_9_1, _amqp_whole, timeout)
    if not _amqp_whole(reply) or reply[0] != 1 or reply[7:11] != b"\x00\x0a\x00\x0a":
        return None                                  # not a method frame, not Connection.Start
    payload = reply[7:7 + int.from_bytes(reply[3:7], "big")]
    product, version = _amqp_property(payload, b"product"), _amqp_property(payload, b"version")
    return f"{product} {version}" if product and version else None


def inspect_amqp(ip: str, result: PortResult, hostname: str | None = None,
                 timeout: float = 3.0) -> None:
    """Fill in the version an AMQP broker gives before any login."""
    result.version = result.version or amqp_version(ip, result.port, timeout)


# --- RTSP ------------------------------------------------------------------------
#
# Cameras stream over RTSP. One that describes its stream to a DESCRIBE with no
# credentials lets anyone watch; one that answers 401 wants a login first. Most cameras
# check the login before the path, so asking for / is enough to tell, and no stream is
# opened. shortcut: only / is asked, so an open camera that answers 404 there reads as
# unknown; ask the vendors' usual paths if that turns out to matter.

RTSP_PORTS = {554}


def _rtsp_whole(reply: bytes) -> bool:
    head, gap, body = reply.partition(b"\r\n\r\n")
    length = _LENGTH.search(head)
    return bool(gap) and (not length or len(body) >= int(length[1]))


def rtsp_open(ip: str, port: int, timeout: float = 3.0) -> dict | None:
    """What ``DESCRIBE rtsp://ip:port/`` with no credentials gets: ``open`` True for a
    stream description, False for a 401, None for anything else, and the Server header."""
    host = f"[{ip.partition('%')[0]}]" if ":" in ip else ip
    request = (f"DESCRIBE rtsp://{host}:{port}/ RTSP/1.0\r\nCSeq: 1\r\nUser-Agent: RedScan\r\n"
               "Accept: application/sdp\r\n\r\n").encode("ascii", "replace")
    head, _, body = _exchange(ip, port, request, _rtsp_whole, timeout).partition(b"\r\n\r\n")
    status = re.match(rb"RTSP/1\.0 (\d{3})", head)
    server = re.search(rb"(?im)^server:[ \t]*([^\r\n]{1,80})", head)
    facts = {"server": clean(server[1].decode("latin-1"), 40)} if server else {}
    if status and status[1] == b"401":
        return {"open": False, **facts}
    if status and status[1] == b"200" and re.match(rb"\s*v=0", body):    # an SDP description
        return {"open": True, **facts}
    return None


def inspect_rtsp(ip: str, result: PortResult, hostname: str | None = None,
                 timeout: float = 3.0) -> None:
    """Fill in ``result.rtsp``, and the server it names, for one open RTSP port."""
    result.rtsp = rtsp_open(ip, result.port, timeout)
    if result.rtsp and result.rtsp.get("server"):
        result.version = result.version or result.rtsp["server"]


def warm_tls() -> None:
    """Build the TLS contexts before any thread needs one: catch_warnings is not thread-safe.

    Call it from one thread before inspecting from several, as several hosts at once do.
    """
    with contextlib.suppress(ValueError):
        for kind in ("any", "trust", "name", "legacy"):
            _tls_context(kind)


def inspect_ports(target: Target, results: Iterable[PortResult],
                  timeout: float = 3.0, rate: float | None = None) -> None:
    """Inspect, concurrently, every open port we know how to talk to, and the ones
    nothing is known about, in case they speak TLS or HTTP.

    ``rate`` caps the new connections a second, as it does for the scan before it.
    """
    results = [r for r in results if r.is_open]
    jobs = [(inspect_port, r) for r in results if (
        r.port in HTTP_PORTS or r.port in TLS_PORTS or r.service in _STARTTLS
        or (r.banner or "").startswith("HTTP/") or unrecognised(r))]
    jobs += [(inspect_ssh, r) for r in results if speaks_ssh(r)]
    jobs += [(inspect_vnc, r) for r in results if speaks_vnc(r)]
    jobs += [(inspect_smb, r) for r in results if r.port in SMB_PORTS]
    jobs += [(inspect_ftp, r) for r in results if r.service == "ftp"]
    jobs += [(inspect_adb, r) for r in results if r.port in ADB_PORTS]
    jobs += [(inspect_x11, r) for r in results if r.port in X11_PORTS]
    jobs += [(inspect_datastore, r) for r in results if r.port in DATASTORE_PORTS]
    jobs += [(inspect_docker, r) for r in results if r.port in DOCKER_PORTS]
    jobs += [(inspect_socks, r) for r in results if r.port in SOCKS_PORTS]
    jobs += [(inspect_rdp, r) for r in results if r.port in RDP_PORTS]
    jobs += [(inspect_rsync, r) for r in results
             if r.port in RSYNC_PORTS or (r.banner or "").startswith("@RSYNCD:")]
    jobs += [(inspect_ldap, r) for r in results if r.port in LDAP_PORTS | LDAPS_PORTS]
    jobs += [(inspect_nfs, r) for r in results if r.port in NFS_PORTS]
    jobs += [(inspect_mssql, r) for r in results if r.port in MSSQL_PORTS]
    jobs += [(inspect_dns, r) for r in results if r.port in DNS_PORTS]
    jobs += [(inspect_registry, r) for r in results if r.port in REGISTRY_PORTS]
    jobs += [(inspect_fastcgi, r) for r in results if r.port in FASTCGI_PORTS]
    jobs += [(inspect_devtools, r) for r in results if r.port in DEVTOOLS_PORTS]
    jobs += [(inspect_amqp, r) for r in results if r.port in AMQP_PORTS]
    jobs += [(inspect_rtsp, r) for r in results if r.port in RTSP_PORTS]
    if not jobs:
        return
    warm_tls()
    pacer = Pacer(rate) if rate else None

    def run(job) -> None:
        _pacing.pacer = pacer                # what _connect waits on, on this thread
        with contextlib.suppress(Exception):     # an odd reply costs one fact, not the scan
            job[0](target.ip, job[1], target.hostname, timeout)

    with ThreadPoolExecutor(max_workers=min(16, len(jobs))) as pool:
        try:
            list(pool.map(run, jobs))
        finally:
            pool.shutdown(wait=False, cancel_futures=True)


# --- Host discovery -----------------------------------------------------------

MAX_SWEEP = 4096        # addresses, a /20 or a /116: a bigger subnet is nearly always a typo
SWEEP_WORKERS = 64      # each one is a ping process, not a socket


def parse_subnet(spec: str) -> ipaddress.IPv4Network | ipaddress.IPv6Network:
    """A subnet such as ``192.168.1.0/24`` or ``fd00::/120``; host bits are dropped.

    An IPv6 /64 holds 2**64 addresses, so a sweep only finds hosts in the small
    ranges people number by hand. SLAAC and privacy addresses are out of its reach.
    """
    try:
        network = ipaddress.ip_network(spec.strip(), strict=False)
    except ValueError as exc:
        raise ValueError(f"bad subnet {spec!r}: {exc}") from None
    if network.num_addresses > MAX_SWEEP:
        smallest = network.max_prefixlen - MAX_SWEEP.bit_length() + 1
        raise ValueError(f"{network} is {network.num_addresses:,} addresses; "
                         f"a sweep stops at {MAX_SWEEP:,} (a /{smallest})")
    return network


@dataclass(slots=True)
class Host:
    """One address from a sweep, and whether it answered."""

    ip: str
    pong: Pong
    name: str | None = None


def discover_hosts(ips: Iterable[str], timeout_ms: int = 1200,
                   workers: int = SWEEP_WORKERS) -> Iterator[Host]:
    """Ping every address concurrently, yielding each one as it answers or gives up."""
    def check(ip: str) -> Host:
        pong = icmp_ping(ip, 0, timeout_ms)
        name = _reverse_dns(ip) if pong.alive else None
        return Host(ip, pong, clean(name) if name else None)   # a PTR record is remote text

    ips = list(ips)
    if not ips:
        return
    pool = ThreadPoolExecutor(max_workers=max(1, min(workers, len(ips))))
    try:
        for future in as_completed([pool.submit(check, ip) for ip in ips]):
            yield future.result()
    finally:
        pool.shutdown(wait=False, cancel_futures=True)


def parse_ports(spec: str) -> list[int]:
    """Parse '22,80,1000-2000,web,top' into a sorted list of unique ports."""
    spec = (spec or "").strip().lower()
    if not spec or spec in {"top", "default"}:
        return list(TOP_PORTS)
    if spec in {"full", "all"}:
        return list(range(1, 65536))
    found: set[int] = set()
    for chunk in re.split(r"[,\s]+", spec):
        if not chunk:
            continue
        if chunk in {"top", "default"}:
            found.update(TOP_PORTS)
            continue
        if chunk in {"full", "all"}:
            found.update(range(1, 65536))
            continue
        if chunk in PORT_GROUPS:
            found.update(PORT_GROUPS[chunk])
            continue
        if "-" in chunk:
            lo_s, _, hi_s = chunk.partition("-")
            try:
                lo, hi = int(lo_s), int(hi_s)
            except ValueError as exc:
                raise ValueError(f"bad port range: {chunk!r}") from exc
            if lo > hi:
                lo, hi = hi, lo
            if not (1 <= lo <= 65535 and 1 <= hi <= 65535):
                raise ValueError(f"ports must be 1-65535: {chunk!r}")
            found.update(range(lo, hi + 1))
        else:
            try:
                port = int(chunk)
            except ValueError as exc:
                raise ValueError(f"bad port: {chunk!r} (groups: top, full, "
                                 f"{', '.join(PORT_GROUPS)})") from exc
            if not 1 <= port <= 65535:
                raise ValueError(f"ports must be 1-65535: {port}")
            found.add(port)
    return sorted(found)


def port_spec(ports: Iterable[int]) -> str:
    """Ports written the way parse_ports reads them back: '22,80,1000-2000'."""
    spans: list[list[int]] = []
    for port in sorted(set(ports)):
        if spans and port == spans[-1][1] + 1:
            spans[-1][1] = port
        else:
            spans.append([port, port])
    return ",".join(str(lo) if lo == hi else f"{lo}-{hi}" for lo, hi in spans)


def guess_os(ttl: int | None) -> str:
    """A rough OS hint from the reply TTL.

    Hosts start a packet at 64, 128 or 255 and every router knocks one off, so
    the nearest starting value above the TTL we saw gives both a family guess
    and a hop count.
    """
    if ttl is None:
        return "unknown"
    for initial, family in ((64, "Linux / Unix"), (128, "Windows"),
                            (255, "network gear")):
        if ttl <= initial:
            hops = initial - ttl
            return f"{family}, ~{hops} hop{'' if hops == 1 else 's'} away"
    return "unknown"


def local_ip(ipv6: bool = False) -> str | None:
    """The address this machine would use to reach the outside world.

    Connecting a UDP socket only picks a route, so nothing is sent. Without a route,
    IPv4 falls back to loopback and IPv6 gives None.
    """
    kind, far = (socket.AF_INET6, "2001:4860:4860::8888") if ipv6 else (socket.AF_INET,
                                                                         "8.8.8.8")
    try:
        sock = socket.socket(kind, socket.SOCK_DGRAM)
    except OSError:                          # no IPv6 stack at all
        return None
    try:
        sock.connect((far, 80))
        return sock.getsockname()[0]
    except OSError:
        return None if ipv6 else "127.0.0.1"
    finally:
        sock.close()
