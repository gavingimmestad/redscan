"""UDP probes: ask a few well-known UDP services a question they will answer.

UDP has no handshake, so a port only shows as open when the service replies. An ICMP
port-unreachable, which a connected socket sees as a refused or reset connection,
means closed. Silence means open|filtered: nothing listening and a firewall dropping
the packet look the same from here.

Every question is a harmless read: a DNS lookup of example.com, an NTP time request,
an SNMP read of the system description, a NetBIOS name query, an SSDP search, an mDNS
service listing, a memcached ``version`` and the capabilities question an IPMI client
asks a BMC before it logs in.
"""

from __future__ import annotations

import random
import re
import socket
import struct
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Callable, Iterable, Iterator

from .net import PortResult, clean, family

UDP_TIMEOUT = 1.5     # seconds per port, across both tries


def _labels(*parts: bytes) -> bytes:
    return b"".join(bytes([len(part)]) + part for part in parts) + b"\0"


def _dns_header(txid: int, flags: int, questions: int = 1) -> bytes:
    return struct.pack(">HHHHHH", txid, flags, questions, 0, 0, 0)


# --- DNS (53) ------------------------------------------------------------------

def dns_query(txid: int) -> bytes:
    """``example.com A`` with recursion desired, which an open resolver will chase."""
    return _dns_header(txid, 0x0100) + _labels(b"example", b"com") + struct.pack(">HH", 1, 1)


def dns_reply(data: bytes, txid: int) -> dict | None:
    if len(data) < 12:
        return None
    reply_id, flags, _, answers = struct.unpack(">HHHH", data[:8])
    if reply_id != txid or not flags & 0x8000:
        return None
    recursion = bool(flags & 0x0080) and flags & 0x000F == 0 and answers > 0
    return {"banner": "recursive resolver" if recursion else
            f"DNS, recursion {'refused' if not flags & 0x0080 else 'offered'}, rcode {flags & 15}",
            "recursion": recursion}


# --- NTP (123) -----------------------------------------------------------------

def ntp_query(txid: int) -> bytes:
    return b"\x1b" + bytes(47)          # version 3, client mode


def ntp_reply(data: bytes, txid: int) -> dict | None:
    if len(data) < 48 or data[0] & 7 != 4:   # mode 4 is a server's answer
        return None
    version, stratum = (data[0] >> 3) & 7, data[1]
    return {"banner": f"NTPv{version}, stratum {stratum}", "version": f"NTPv{version}"}


# --- SNMP (161) ----------------------------------------------------------------

_SYS_DESCR = bytes.fromhex("06082b06010201010100")     # the OID 1.3.6.1.2.1.1.1.0


def snmp_query(txid: int) -> bytes:
    """SNMPv2c GET of sysDescr.0 with the community string everyone ships: public."""
    varbind = b"\x30\x0c" + _SYS_DESCR + b"\x05\x00"
    pdu = b"\x02\x04" + txid.to_bytes(4, "big") + b"\x02\x01\x00\x02\x01\x00" \
        + b"\x30" + bytes([len(varbind)]) + varbind
    body = b"\x02\x01\x01" + b"\x04\x06public" + b"\xa0" + bytes([len(pdu)]) + pdu
    return b"\x30" + bytes([len(body)]) + body


def snmp_reply(data: bytes, txid: int) -> dict | None:
    if not data.startswith(b"\x30") or b"public" not in data[:24]:
        return None
    description = "SNMP"
    at = data.find(_SYS_DESCR)
    if at >= 0 and data[at + len(_SYS_DESCR):at + len(_SYS_DESCR) + 1] == b"\x04":
        i = at + len(_SYS_DESCR) + 1
        length = data[i] if i < len(data) else 0
        i += 1
        if length & 0x80:                   # long form: the next n bytes hold the length
            size = length & 0x7F
            length, i = int.from_bytes(data[i:i + size], "big"), i + size
        description = clean(data[i:i + length].decode("utf-8", "replace")) or "SNMP"
    return {"banner": description, "community": "public"}


# --- NetBIOS name service (137) --------------------------------------------------

def netbios_query(txid: int) -> bytes:
    """A node status query for ``*``: every name the machine has registered."""
    return _dns_header(txid, 0) + b"\x20CK" + b"A" * 30 + b"\x00" + struct.pack(">HH", 0x21, 1)


def netbios_reply(data: bytes, txid: int) -> dict | None:
    if len(data) < 57 or not data[2] & 0x80 or struct.unpack(">H", data[:2])[0] != txid:
        return None
    names = []
    for k in range(data[56]):
        entry = data[57 + 18 * k:75 + 18 * k]
        if len(entry) < 18:
            break
        names.append((clean(entry[:15].decode("ascii", "replace")).strip(), entry[15],
                      bool(entry[16] & 0x80)))
    host = next((name for name, suffix, group in names if suffix == 0 and not group), None)
    domain = next((name for name, suffix, group in names if suffix == 0 and group), None)
    banner = "NetBIOS" + (f" name {host}" if host else "")
    banner += f", workgroup {domain}" if domain else ""
    return {"banner": banner, "name": host, "workgroup": domain}


# --- SSDP (1900) -----------------------------------------------------------------

def ssdp_query(txid: int) -> bytes:
    return (b"M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\n"
            b"MAN: \"ssdp:discover\"\r\nMX: 1\r\nST: ssdp:all\r\n\r\n")


def ssdp_reply(data: bytes, txid: int) -> dict | None:
    if not data.startswith(b"HTTP/1.1 200"):
        return None
    server = re.search(rb"(?im)^server:[ \t]*(.+?)\r?$", data)
    return {"banner": clean(server[1].decode("latin-1")) if server else "SSDP"}


# --- mDNS (5353) -----------------------------------------------------------------

def mdns_query(txid: int) -> bytes:
    """List the services on offer, asking for a unicast answer (the QU bit)."""
    return (_dns_header(txid, 0) + _labels(b"_services", b"_dns-sd", b"_udp", b"local")
            + struct.pack(">HH", 12, 0x8001))


def mdns_reply(data: bytes, txid: int) -> dict | None:
    if len(data) < 12 or not data[2] & 0x80:
        return None
    answers = struct.unpack(">H", data[6:8])[0]
    return {"banner": f"mDNS, {answers} service record{'' if answers == 1 else 's'}"}


# --- memcached (11211) -------------------------------------------------------------

def memcached_query(txid: int) -> bytes:
    return struct.pack(">HHHH", txid, 0, 1, 0) + b"version\r\n"


def memcached_reply(data: bytes, txid: int) -> dict | None:
    body = data[8:]
    if not body.startswith(b"VERSION "):
        return None
    version = clean(body[8:].split(b"\r\n", 1)[0].decode("ascii", "replace"), 20)
    return {"banner": f"VERSION {version}", "version": f"memcached {version}"}


# --- IPMI (623) --------------------------------------------------------------------

# Get Channel Authentication Capabilities, outside any session: what every IPMI client
# asks a BMC first. The RMCP header, an IPMI 1.5 session header with no auth, then the
# message to the BMC (0x20) about the current channel (0x8E: 0x0E, plus 0x80 for the
# IPMI 2.0 answer) at administrator level, with both checksums.
_IPMI_ASK = bytes.fromhex("0600ff07" "00000000000000000009" "2018c88100388e04b5")


def ipmi_query(txid: int) -> bytes:
    return _IPMI_ASK


def ipmi_reply(data: bytes, txid: int) -> dict | None:
    if len(data) < 14 or data[:4] != b"\x06\x00\xff\x07":
        return None
    start = 14 + (16 if data[4] else 0)      # an auth code sits after the session id, if any
    # rqAddr, netFn, checksum, rsAddr, rqSeq, command, completion code, channel, then
    # the auth types, the login status and the extended capabilities
    message = data[start:]
    if len(message) < 11 or message[5] != 0x38 or message[6] != 0:
        return None
    auth, login, extended = message[8], message[9], message[10]
    ipmi2 = bool(auth & 0x80 and extended & 0x02)
    anonymous = bool(login & 0x01)           # no user name and no password
    return {"banner": f"IPMI {'2.0' if ipmi2 else '1.5'}"
                      + (", anonymous login enabled" if anonymous else ""),
            "ipmi2": ipmi2, "anonymous": anonymous}


Probe = tuple[str, Callable[[int], bytes], Callable[[bytes, int], dict | None]]
UDP_PROBES: dict[int, Probe] = {
    53: ("domain", dns_query, dns_reply),
    123: ("ntp", ntp_query, ntp_reply),
    137: ("netbios-ns", netbios_query, netbios_reply),
    161: ("snmp", snmp_query, snmp_reply),
    1900: ("ssdp", ssdp_query, ssdp_reply),
    623: ("ipmi", ipmi_query, ipmi_reply),
    5353: ("mdns", mdns_query, mdns_reply),
    11211: ("memcached", memcached_query, memcached_reply),
}

_GONE = (ConnectionResetError, ConnectionRefusedError)   # ICMP port unreachable


def probe_udp(ip: str, port: int, timeout: float = UDP_TIMEOUT, tries: int = 2) -> PortResult:
    """Ask one UDP service its question, twice if the first goes unanswered.

    Any reply at all means open, since a connected socket only hears from the address
    it asked. The reply's facts land in ``probe`` and its gist in ``banner``.
    """
    service, ask, understand = UDP_PROBES[port]
    txid = random.randrange(1, 0x7FFF)
    sock = socket.socket(family(ip), socket.SOCK_DGRAM)
    try:
        sock.connect((ip, port))
        for _ in range(tries):
            sent = time.perf_counter()
            sock.send(ask(txid))
            sock.settimeout(timeout / tries)
            try:
                data = sock.recv(4096)
            except socket.timeout:
                continue
            latency = round((time.perf_counter() - sent) * 1000, 2)
            try:
                facts = understand(data, txid) or {}
            except Exception:                   # a reply it can't read still means open
                facts = {}
            return PortResult(port, "open", service, latency, facts.pop("banner", None),
                              version=facts.pop("version", None), proto="udp", probe=facts)
    except _GONE:
        return PortResult(port, "closed", service, proto="udp")
    except OSError:
        pass
    finally:
        sock.close()
    return PortResult(port, "open|filtered", service, proto="udp")


def scan_udp(ip: str, ports: Iterable[int] = tuple(UDP_PROBES),
             timeout: float = UDP_TIMEOUT) -> Iterator[PortResult]:
    """Probe each UDP service at once, yielding results as they come in."""
    ports = [port for port in ports if port in UDP_PROBES]
    if not ports:
        return
    pool = ThreadPoolExecutor(max_workers=len(ports))
    try:
        for future in as_completed([pool.submit(probe_udp, ip, port, timeout) for port in ports]):
            yield future.result()
    finally:
        pool.shutdown(wait=False, cancel_futures=True)
