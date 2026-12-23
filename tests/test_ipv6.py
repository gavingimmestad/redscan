"""IPv6: resolving, scanning, pinging and reporting addresses with colons in them."""

from __future__ import annotations

import io
import json
import socket
import subprocess
import threading
import time
from contextlib import contextmanager

import pytest
from rich.console import Console

from redscan import cli, compare, exports, net, udp
from redscan.audit import Finding
from redscan.net import Host, Pong, PortResult, Target
from redscan.theme import THEME
from redscan.ui import ScanView


def _loopback6() -> bool:
    try:
        with socket.socket(socket.AF_INET6) as sock:
            sock.bind(("::1", 0))
        return True
    except OSError:
        return False


needs_ipv6 = pytest.mark.skipif(not _loopback6(), reason="no IPv6 loopback here")


@contextmanager
def service6(payload: bytes = b"", answer=None):
    """A TCP service on ::1. ``answer(request)`` replies to what the client sent."""
    server = socket.socket(socket.AF_INET6)
    server.bind(("::1", 0))
    server.listen(8)
    heard: list[bytes] = []

    def run() -> None:
        while True:
            try:
                conn, _ = server.accept()
            except OSError:
                return
            with conn:
                try:
                    if payload:
                        conn.sendall(payload)
                    if answer:
                        conn.settimeout(2)
                        request = conn.recv(4096)
                        heard.append(request)
                        conn.sendall(answer(request))
                    time.sleep(0.05)
                except OSError:
                    pass

    threading.Thread(target=run, daemon=True).start()
    try:
        yield server.getsockname()[1], heard
    finally:
        server.close()


def free_port6() -> int:
    with socket.socket(socket.AF_INET6) as sock:
        sock.bind(("::1", 0))
        return sock.getsockname()[1]


def console() -> Console:
    return Console(file=io.StringIO(), theme=THEME, width=120)


# --- Names and addresses ------------------------------------------------------

def test_an_ipv6_literal_resolves_to_itself():
    for spelling in ("::1", "[::1]", " 0:0::1 "):
        target = net.resolve(spelling)
        assert target.ip == "::1" and target.hostname is None and target.is_private


def fake_addresses(monkeypatch, *addresses: str) -> None:
    def getaddrinfo(host, port, family=0, type=0, *rest):
        return [(net.family(ip), socket.SOCK_STREAM, 6, "", (ip, 0)) for ip in addresses]
    monkeypatch.setattr(net.socket, "getaddrinfo", getaddrinfo)
    monkeypatch.setattr(net, "_reverse_dns", lambda ip, deadline=1.5: None)


def test_a_name_with_both_kinds_of_address_is_scanned_over_ipv4(monkeypatch):
    fake_addresses(monkeypatch, "2001:db8::5", "192.0.2.5")
    assert net.resolve("dual.example").ip == "192.0.2.5"
    assert net.resolve("dual.example", ipv6=True).ip == "2001:db8::5"
    assert net.resolve("dual.example", ipv6=True).hostname == "dual.example"


def test_a_name_with_only_an_ipv6_address_uses_it(monkeypatch):
    fake_addresses(monkeypatch, "2001:db8::6")
    assert net.resolve("v6only.example").ip == "2001:db8::6"


def test_asking_for_ipv6_from_a_name_without_one_is_an_error(monkeypatch):
    fake_addresses(monkeypatch, "192.0.2.7")
    with pytest.raises(ValueError, match="no IPv6 address"):
        net.resolve("v4only.example", ipv6=True)


@pytest.mark.parametrize("ip,port,shown", [
    ("10.0.0.5", 22, "10.0.0.5:22"),
    ("::1", 22, "[::1]:22"),
    ("2001:db8::1", "443", "[2001:db8::1]:443"),
])
def test_endpoints_put_ipv6_addresses_in_brackets(ip, port, shown):
    assert net.endpoint(ip, port) == shown


def test_addresses_of_both_kinds_sort_without_a_type_error():
    mixed = ["fd00::2", "10.0.0.9", None, "10.0.0.10", "::1"]
    assert sorted(mixed, key=net.address_order) == ["10.0.0.9", "10.0.0.10", "::1",
                                                     "fd00::2", None]


# --- Subnets ------------------------------------------------------------------

def test_an_ipv6_subnet_can_be_swept_when_it_is_small():
    network = net.parse_subnet("fd00::1234/120")
    assert str(network) == "fd00::1200/120"
    assert net.parse_subnet("fd00::/116").num_addresses == net.MAX_SWEEP


@pytest.mark.parametrize("spec,smallest", [("fd00::/115", "/116"), ("fe80::/64", "/116"),
                                           ("10.0.0.0/19", "/20")])
def test_a_subnet_too_big_to_sweep_names_the_largest_that_is_not(spec, smallest):
    with pytest.raises(ValueError, match=f"stops at 4,096 \\(a {smallest}\\)"):
        net.parse_subnet(spec)


# --- Ping ---------------------------------------------------------------------

def canned_ping(monkeypatch, output: str, code: int = 0, windows: bool = True) -> list:
    monkeypatch.setattr(net, "IS_WINDOWS", windows)
    monkeypatch.setattr(net, "program", lambda name: name)      # Linux has no ping.exe to find
    commands: list = []

    def run(command, **kwargs):
        commands.append(command)
        return subprocess.CompletedProcess(command, code, output, "")

    monkeypatch.setattr(net.subprocess, "run", run)
    return commands


@pytest.mark.parametrize("line,latency", [
    ("Reply from ::1: time<1ms ", 1.0),
    ("Reply from 2001:db8::1: time=12ms", 12.0),
    ("Antwort von 2001:db8::1: Zeit=12ms", 12.0),
    ("Ответ от 2001:db8::1: время=12мс", 12.0),
])
def test_a_windows_ipv6_reply_has_no_ttl_and_still_counts(monkeypatch, line, latency):
    canned_ping(monkeypatch, f"\nPinging 2001:db8::1 with 32 bytes of data:\n{line}\n\n"
                             "Ping statistics for 2001:db8::1:\n"
                             "    Packets: Sent = 1, Received = 1, Lost = 0 (0% loss),\n")
    pong = net.icmp_ping("2001:db8::1")
    assert pong.alive and pong.latency_ms == latency and pong.ttl is None


@pytest.mark.parametrize("output,code", [
    ("Request timed out.\n\n    Packets: Sent = 1, Received = 0, Lost = 1 (100% loss),\n", 1),
    ("Reply from 2001:db8::1: Destination host unreachable.\n\n"
     "    Packets: Sent = 1, Received = 1, Lost = 0 (0% loss),\n", 0),
    ("    Packets: Sent = 1, Received = 0, Lost = 1 (100% loss),\n", 0),
])
def test_a_windows_ipv6_ping_without_a_reply_is_not_alive(monkeypatch, output, code):
    canned_ping(monkeypatch, output, code)
    assert not net.icmp_ping("2001:db8::1").alive


def test_a_linux_ipv6_reply_is_read(monkeypatch):
    canned_ping(monkeypatch, "64 bytes from ::1: icmp_seq=1 ttl=64 time=0.05 ms\n", windows=False)
    pong = net.icmp_ping("::1")
    assert (pong.latency_ms, pong.ttl) == (0.05, 64)


def test_macos_pings_ipv6_with_ping6(monkeypatch):
    monkeypatch.setattr(net.platform, "system", lambda: "Darwin")
    monkeypatch.setattr(net, "IS_WINDOWS", False)
    assert net._ping_command("2001:db8::1", 1000)[0] == "ping6"
    assert net._ping_command("192.0.2.1", 1000)[0] == "ping"


@needs_ipv6
@pytest.mark.skipif(not net.IS_WINDOWS, reason="loopback ping6 rights vary on Unix runners")
def test_the_real_ping_binary_reaches_ipv6_loopback():
    assert net.icmp_ping("::1", timeout_ms=2000).alive


# --- Scanning -----------------------------------------------------------------

@needs_ipv6
def test_an_ipv6_port_is_scanned_banner_and_all():
    with service6(b"SSH-2.0-OpenSSH_9.9\r\n") as (port, _):
        result = net.probe_port("::1", port, timeout=1.0)
    assert (result.state, result.service, result.version) == ("open", "ssh", "OpenSSH 9.9")


@needs_ipv6
def test_a_closed_ipv6_port_is_closed():
    assert net.probe_port("::1", free_port6()).state == "closed"


@needs_ipv6
def test_tcp_ping_works_over_ipv6():
    with service6() as (port, _):
        assert net.tcp_ping("::1", port).alive


@needs_ipv6
def test_an_ipv6_web_server_is_asked_with_the_address_in_brackets():
    page = b"HTTP/1.1 200 OK\r\nServer: nginx/1.27.0\r\nContent-Type: text/html\r\n\r\n" \
           b"<title>v6 home</title>"
    with service6(answer=lambda request: page) as (port, heard):
        result = PortResult(port, "open", "http", banner="HTTP/1.1 200 OK")
        net.inspect_port("::1", result, timeout=2.0)
    assert result.http["title"] == "v6 home" and result.version == "nginx 1.27.0"
    assert b"\r\nHost: [::1]\r\n" in heard[-1]


@needs_ipv6
def test_a_udp_service_answers_over_ipv6():
    server = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    server.bind(("::1", 0))
    port = server.getsockname()[1]

    def answer() -> None:
        data, peer = server.recvfrom(512)
        server.sendto(data[:8] + b"VERSION 1.6.21\r\n", peer)

    threading.Thread(target=answer, daemon=True).start()
    try:
        original = udp.UDP_PROBES[11211]
        udp.UDP_PROBES[port] = original
        result = udp.probe_udp("::1", port, timeout=2.0)
    finally:
        udp.UDP_PROBES.pop(port, None)
        server.close()
    assert result.state == "open" and result.version == "memcached 1.6.21"


@needs_ipv6
def test_quiet_output_brackets_an_ipv6_address(monkeypatch, capsys):
    with service6() as (port, _):
        assert cli.main(["::1", "-p", str(port), "-q", "--no-audit"]) == 0
    assert capsys.readouterr().out.split() == [f"[::1]:{port}"]


# --- Reports ------------------------------------------------------------------

def test_sarif_locations_stay_valid_uris_for_ipv6():
    finding = Finding("exposed-ssh", "low", 22, "SSH exposed", "", "fix", "T1021.004", None)
    log = exports.sarif_log(Target("2001:db8::1", "2001:db8::1"), [finding])
    location = log["runs"][0]["results"][0]["locations"][0]
    assert location["physicalLocation"]["artifactLocation"]["uri"] == "2001%3Adb8%3A%3A1/tcp/22"
    assert location["logicalLocations"][0]["fullyQualifiedName"] == "[2001:db8::1]:22/tcp"


def test_a_sweep_of_both_kinds_of_subnet_exports_in_order(tmp_path):
    hosts = [Host("fd00::2", Pong(0, 1.0)), Host("10.0.0.3", Pong(0, 1.0)),
             Host("10.0.0.2", Pong(0, 1.0))]
    path = tmp_path / "hosts.json"
    assert exports.export_hosts(console(), "10.0.0.0/29, fd00::/125", hosts, True,
                                str(path), None)
    assert [host["ip"] for host in json.loads(path.read_text())["hosts"]] == [
        "10.0.0.2", "10.0.0.3", "fd00::2"]


def test_a_diff_matches_hosts_of_both_kinds(tmp_path):
    def export(name: str, hosts: list[tuple[str, list[int]]]) -> str:
        scans = []
        for ip, ports in hosts:
            view = ScanView(target=Target(ip, ip), total=10)
            for port in ports:
                view.record(PortResult(port, "open", "x"))
            view.done = view.total
            scans.append(exports.HostScan(Target(ip, ip), view))
        path = tmp_path / name
        exports.export_scans(console(), scans, json_path=str(path))
        return str(path)

    old = export("old.json", [("10.0.0.2", [22]), ("fd00::2", [22])])
    new = export("new.json", [("fd00::2", [22, 443]), ("10.0.0.2", [22])])
    diff = compare.do_diff(console(), old, new)
    assert diff["opened"] == [443] and diff["closed"] == []
