"""The SSH audit: reading a server's KEXINIT and judging what it offers."""

from __future__ import annotations

import contextlib
import io
import json
import os
import socket
import struct
import threading
import time

import pytest
from rich.console import Console

from redscan import audit, exports, net
from redscan.net import PortResult, Target
from redscan.theme import THEME
from redscan.ui import ScanView

LAN = Target(raw="127.0.0.1", ip="127.0.0.1")
WAN = Target(raw="8.8.8.8", ip="8.8.8.8")

# What OpenSSH 9.9 offers out of the box.
MODERN = {
    "kex": ["mlkem768x25519-sha256", "sntrup761x25519-sha512", "curve25519-sha256",
            "curve25519-sha256@libssh.org", "ecdh-sha2-nistp256", "diffie-hellman-group16-sha512",
            "diffie-hellman-group14-sha256", "ext-info-s", "kex-strict-s-v00@openssh.com"],
    "hostkey": ["rsa-sha2-512", "rsa-sha2-256", "ecdsa-sha2-nistp256", "ssh-ed25519"],
    "ciphers": ["chacha20-poly1305@openssh.com", "aes128-ctr", "aes256-ctr",
                "aes128-gcm@openssh.com", "aes256-gcm@openssh.com"],
    "macs": ["umac-64-etm@openssh.com", "umac-128-etm@openssh.com",
             "hmac-sha2-256-etm@openssh.com", "hmac-sha2-512-etm@openssh.com",
             "hmac-sha1-etm@openssh.com", "umac-64@openssh.com", "hmac-sha2-256", "hmac-sha1"],
    "compression": ["none", "zlib@openssh.com"],
}
# Something left over from 2012.
OLD = {
    "kex": ["diffie-hellman-group-exchange-sha256", "diffie-hellman-group-exchange-sha1",
            "diffie-hellman-group14-sha1", "diffie-hellman-group1-sha1"],
    "hostkey": ["ssh-rsa", "ssh-dss"],
    "ciphers": ["aes128-ctr", "aes128-cbc", "3des-cbc", "arcfour256", "blowfish-cbc"],
    "macs": ["hmac-md5", "hmac-sha1", "hmac-sha1-96", "hmac-sha2-256-etm@openssh.com"],
    "compression": ["none"],
}


def name_list(names: list[str]) -> bytes:
    data = ",".join(names).encode()
    return struct.pack(">I", len(data)) + data


def kexinit(offer: dict, s2c: dict | None = None) -> bytes:
    """A KEXINIT payload. ``s2c`` overrides the server-to-client lists."""
    s2c = s2c or {}
    lists = [offer["kex"], offer["hostkey"]]
    for key in ("ciphers", "macs", "compression"):
        lists += [offer[key], s2c.get(key, offer[key])]
    lists += [[], []]                                   # languages
    return (b"\x14" + os.urandom(16) + b"".join(name_list(names) for names in lists)
            + b"\x00" + b"\x00\x00\x00\x00")


def packet(payload: bytes) -> bytes:
    padding = 8 - (len(payload) + 5) % 8 + 4
    return struct.pack(">IB", len(payload) + padding + 1, padding) + payload + bytes(padding)


@contextlib.contextmanager
def ssh_server(reply: bytes, banner: bytes = b"SSH-2.0-OpenSSH_9.9\r\n", chunk: int = 0):
    """A server that greets, hears the client's version line, then sends ``reply``,
    ``chunk`` bytes at a time if asked."""
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen(8)
    heard: list[bytes] = []

    def run() -> None:
        while True:
            try:
                conn, _ = server.accept()
            except OSError:
                return
            with conn, contextlib.suppress(OSError):
                conn.sendall(banner)
                conn.settimeout(2)
                heard.append(conn.recv(256))
                for start in range(0, len(reply), chunk or len(reply) or 1):
                    conn.sendall(reply[start:start + (chunk or len(reply))])
                    if chunk:
                        time.sleep(0.005)
                time.sleep(0.2)

    threading.Thread(target=run, daemon=True).start()
    try:
        yield server.getsockname()[1], heard
    finally:
        server.close()


# --- Reading the KEXINIT ------------------------------------------------------

def test_a_kexinit_is_read_and_both_directions_are_folded_together():
    lists = net.parse_kexinit(kexinit(MODERN, s2c={"ciphers": ["aes256-ctr", "3des-cbc"]}))
    assert lists["kex"] == MODERN["kex"] and lists["hostkey"] == MODERN["hostkey"]
    assert lists["ciphers"] == MODERN["ciphers"] + ["3des-cbc"]
    assert set(lists) == {"kex", "hostkey", "ciphers", "macs", "compression"}


@pytest.mark.parametrize("payload", [
    b"",
    b"\x15" + bytes(40),                                       # not message 20
    kexinit(MODERN)[:30],                                      # cut short
    b"\x14" + bytes(16) + struct.pack(">I", 10_000) + b"abc",  # a list longer than the packet
])
def test_anything_but_a_whole_kexinit_is_refused(payload):
    with pytest.raises(ValueError):
        net.parse_kexinit(payload)


def test_names_that_are_not_printable_ascii_are_dropped_and_lists_are_capped():
    offer = dict(MODERN, kex=["curve25519-sha256", "evil\x1b[31m", "", "x" * 65]
                 + [f"k{n}" for n in range(100)])
    kex = net.parse_kexinit(kexinit(offer))["kex"]
    assert kex[0] == "curve25519-sha256" and len(kex) == 64
    assert not any("\x1b" in name or len(name) > 64 for name in kex)


def test_the_algorithms_are_read_from_a_live_server_after_our_version_line():
    with ssh_server(packet(kexinit(OLD))) as (port, heard):
        lists = net.ssh_algorithms("127.0.0.1", port)
    assert lists["hostkey"] == ["ssh-rsa", "ssh-dss"]
    assert heard[0] == net.SSH_IDENT and heard[0].startswith(b"SSH-2.0-RedScan_")


def test_lines_before_the_version_string_are_skipped():
    with ssh_server(packet(kexinit(MODERN)),
                    banner=b"Authorised users only\r\nSSH-2.0-OpenSSH_9.9\r\n") as (port, _):
        assert net.ssh_algorithms("127.0.0.1", port)["kex"] == MODERN["kex"]


def test_a_kexinit_split_across_reads_is_put_back_together():
    # 134 chunks, 5 ms apart: a busy macOS runner oversleeps each gap past the default 3 s
    with ssh_server(packet(kexinit(MODERN)), chunk=7) as (port, _):
        assert net.ssh_algorithms("127.0.0.1", port, timeout=15.0)["macs"] == MODERN["macs"]


@pytest.mark.parametrize("reply", [
    b"",                                                       # hangs up
    struct.pack(">IB", 10_000_000, 4) + bytes(64),             # claims a 10 MB packet
    packet(b"\x15" + bytes(40)),                               # some other message
    packet(kexinit(MODERN))[:40],                              # stops halfway
])
def test_a_server_that_does_not_send_a_kexinit_gives_none_quickly(reply):
    with ssh_server(reply) as (port, _):
        started = time.perf_counter()
        assert net.ssh_algorithms("127.0.0.1", port, timeout=1.0) is None
    assert time.perf_counter() - started < 1.6


@pytest.mark.parametrize("result,expected", [
    (PortResult(22, "open", "ssh", banner="SSH-2.0-OpenSSH_9.9"), True),
    (PortResult(2222, "open", "ssh", banner="SSH-1.99-OpenSSH_3.9"), True),
    (PortResult(22, "open", "ssh"), True),                       # --no-banner
    (PortResult(22, "open", "ssh", banner="SSH-1.5-1.2.27"), False),  # protocol 1 only
    (PortResult(22, "open", "ssh", banner="HTTP/1.1 400"), False),
    (PortResult(22, "closed", "ssh"), False),
])
def test_only_ssh_2_servers_are_asked(result, expected):
    assert net.speaks_ssh(result) is expected


# --- Judging it ---------------------------------------------------------------

def ssh_ids(offer: dict, target: Target = LAN) -> list[str]:
    result = PortResult(22, "open", "ssh", ssh=offer)
    return [f.id for f in audit.analyze(target, [result]) if f.id.startswith("ssh-")]


def test_a_stock_modern_openssh_trips_nothing():
    assert ssh_ids(MODERN) == []


def test_an_old_server_trips_every_rule_and_names_what_it_offers():
    findings = {f.id: f for f in audit.analyze(LAN, [PortResult(22, "open", "ssh", ssh=OLD)])}
    assert set(findings) >= {"ssh-weak-kex", "ssh-weak-cipher", "ssh-weak-mac",
                             "ssh-weak-hostkey", "ssh-terrapin"}
    assert findings["ssh-weak-kex"].detail == ("Offered: diffie-hellman-group-exchange-sha1, "
                                               "diffie-hellman-group14-sha1, "
                                               "diffie-hellman-group1-sha1.")
    assert findings["ssh-weak-cipher"].detail == ("Offered: aes128-cbc, 3des-cbc, arcfour256, "
                                                  "blowfish-cbc.")
    assert findings["ssh-weak-mac"].detail == "Offered: hmac-md5, hmac-sha1-96."
    assert "aes128-cbc with hmac-sha2-256-etm@openssh.com" in findings["ssh-terrapin"].detail


def test_severity_rises_on_the_internet():
    lan = {f.id: f.severity for f in audit.analyze(LAN, [PortResult(22, "open", "ssh", ssh=OLD)])}
    wan = {f.id: f.severity for f in audit.analyze(WAN, [PortResult(22, "open", "ssh", ssh=OLD)])}
    assert lan["ssh-weak-cipher"] == "low" and wan["ssh-weak-cipher"] == "medium"


@pytest.mark.parametrize("ciphers,macs,strict,open_to_it", [
    (["chacha20-poly1305@openssh.com"], ["hmac-sha2-256"], False, True),
    (["chacha20-poly1305@openssh.com"], ["hmac-sha2-256"], True, False),
    (["aes128-cbc"], ["hmac-sha2-256-etm@openssh.com"], False, True),
    (["aes128-cbc"], ["hmac-sha2-256"], False, False),          # CBC alone is not enough
    (["aes128-ctr"], ["hmac-sha2-256-etm@openssh.com"], False, False),
    (["aes256-gcm@openssh.com"], ["hmac-sha2-256"], False, False),
])
def test_terrapin_needs_an_affected_mode_and_no_strict_kex(ciphers, macs, strict, open_to_it):
    kex = ["curve25519-sha256"] + (["kex-strict-s-v00@openssh.com"] if strict else [])
    offer = dict(MODERN, kex=kex, ciphers=ciphers, macs=macs)
    assert ("ssh-terrapin" in ssh_ids(offer)) is open_to_it


def test_sha1_hmacs_and_64_bit_umac_are_not_flagged():
    assert "ssh-weak-mac" not in ssh_ids(dict(MODERN, macs=["hmac-sha1", "umac-64@openssh.com",
                                                            "hmac-sha1-etm@openssh.com"]))


def test_the_new_rules_are_listed():
    assert {"ssh-weak-kex", "ssh-weak-cipher", "ssh-weak-mac", "ssh-weak-hostkey",
            "ssh-terrapin"} <= set(audit.RULES)


# --- End to end ---------------------------------------------------------------

def test_a_scan_reads_the_algorithms_and_the_export_keeps_them(tmp_path):
    with ssh_server(packet(kexinit(OLD))) as (port, _):
        result = net.probe_port("127.0.0.1", port, timeout=1.0)
        net.inspect_ports(LAN, [result])
    assert result.service == "ssh" and result.ssh["hostkey"] == ["ssh-rsa", "ssh-dss"]
    view = ScanView(target=LAN, total=1)
    view.record(result)
    scan = exports.HostScan(LAN, view, audit.analyze(LAN, [result]))
    path = tmp_path / "scan.json"
    exports.export_scans(Console(file=io.StringIO(), theme=THEME), [scan], json_path=str(path),
                         audited=True)
    saved = json.loads(path.read_text())
    assert saved["open_ports"][0]["ssh"]["ciphers"] == OLD["ciphers"]
    assert "ssh-weak-hostkey" in {finding["id"] for finding in saved["findings"]}
