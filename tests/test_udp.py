"""Tests for the UDP probes: the questions, the answers, real sockets, and the audit."""

from __future__ import annotations

import io
import json
import socket
import struct
import threading
from contextlib import contextmanager

import pytest
from rich.console import Console

from redscan import audit, cli, compare, exports, udp, ui
from redscan.net import PortResult, Target
from redscan.theme import THEME

LAN = Target(raw="10.0.0.5", ip="10.0.0.5")
WAN = Target(raw="8.8.8.8", ip="8.8.8.8")


# --- The questions are well formed ------------------------------------------------

def test_dns_query_asks_for_example_com_with_recursion():
    packet = udp.dns_query(0x1234)
    assert struct.unpack(">HHHHHH", packet[:12]) == (0x1234, 0x0100, 1, 0, 0, 0)
    assert packet[12:] == b"\x07example\x03com\x00\x00\x01\x00\x01"


def ber_lengths_add_up(packet: bytes) -> bool:
    """Walk the SNMP packet's nested sequences and check every length matches."""
    def walk(data: bytes) -> bool:
        i = 0
        while i < len(data):
            tag, length = data[i], data[i + 1]
            body = data[i + 2:i + 2 + length]
            if len(body) != length:
                return False
            if tag in (0x30, 0xA0) and not walk(body):
                return False
            i += 2 + length
        return True
    return walk(packet)


def test_snmp_query_is_valid_ber_with_the_public_community():
    packet = udp.snmp_query(0x7ABC)
    assert ber_lengths_add_up(packet)
    assert b"\x04\x06public" in packet and (0x7ABC).to_bytes(4, "big") in packet


def test_netbios_query_asks_for_node_status():
    packet = udp.netbios_query(7)
    assert len(packet) == 12 + 34 + 4 and packet.endswith(b"\x00\x21\x00\x01")


def test_memcached_query_has_the_udp_frame_header():
    assert udp.memcached_query(9) == b"\x00\x09\x00\x00\x00\x01\x00\x00version\r\n"


# --- The answers are understood -----------------------------------------------------

def dns_answer(txid: int, flags: int, answers: int) -> bytes:
    return struct.pack(">HHHHHH", txid, flags, 1, answers, 0, 0)


def test_a_resolver_that_answers_is_recursive():
    facts = udp.dns_reply(dns_answer(5, 0x8180, 1), 5)
    assert facts == {"banner": "recursive resolver", "recursion": True}


@pytest.mark.parametrize("flags, answers", [(0x8100, 0), (0x8185, 0), (0x8182, 0)])
def test_a_resolver_that_refuses_is_not(flags, answers):
    assert udp.dns_reply(dns_answer(5, flags, answers), 5)["recursion"] is False


def test_a_dns_reply_to_someone_else_is_ignored():
    assert udp.dns_reply(dns_answer(6, 0x8180, 1), 5) is None
    assert udp.dns_reply(b"short", 5) is None


def test_ntp_reply_gives_version_and_stratum():
    assert udp.ntp_reply(bytes([0x24, 2]) + bytes(46), 0) == {"banner": "NTPv4, stratum 2",
                                                               "version": "NTPv4"}
    assert udp.ntp_reply(bytes([0x1b]) + bytes(47), 0) is None        # a client, not a server


def snmp_answer(description: bytes) -> bytes:
    if len(description) < 128:
        value = b"\x04" + bytes([len(description)]) + description
    else:
        value = b"\x04\x82" + len(description).to_bytes(2, "big") + description
    return b"\x30\x82\x00\x00\x02\x01\x01\x04\x06public\xa2\x00" + udp._SYS_DESCR + value


def test_snmp_reply_reads_the_system_description():
    facts = udp.snmp_reply(snmp_answer(b"Linux nas 6.1.0 #1 SMP x86_64"), 0)
    assert facts == {"banner": "Linux nas 6.1.0 #1 SMP x86_64", "community": "public"}


def test_snmp_reply_with_a_long_description_and_control_characters():
    facts = udp.snmp_reply(snmp_answer(b"Cisco IOS \x1b[2J" + b"x" * 200), 0)
    assert facts["banner"].startswith("Cisco IOS [2J") and "\x1b" not in facts["banner"]


def netbios_answer(txid: int, *names: tuple[bytes, int, int]) -> bytes:
    head = struct.pack(">HHHHHH", txid, 0x8400, 0, 1, 0, 0) + b"\x20" + b"A" * 32 + b"\x00"
    head += struct.pack(">HHIH", 0x21, 1, 0, 1 + 18 * len(names)) + bytes([len(names)])
    return head + b"".join(name.ljust(15) + bytes([suffix]) + struct.pack(">H", flags)
                           for name, suffix, flags in names)


def test_netbios_reply_names_the_machine_and_its_workgroup():
    facts = udp.netbios_reply(netbios_answer(3, (b"NAS", 0x20, 0x0400), (b"NAS", 0, 0x0400),
                                             (b"WORKGROUP", 0, 0x8400)), 3)
    assert facts["banner"] == "NetBIOS name NAS, workgroup WORKGROUP"


def test_ssdp_and_memcached_and_mdns_replies():
    assert udp.ssdp_reply(b"HTTP/1.1 200 OK\r\nSERVER: Linux/5.4 UPnP/1.0 miniupnpd/2.1\r\n\r\n",
                          0) == {"banner": "Linux/5.4 UPnP/1.0 miniupnpd/2.1"}
    assert udp.memcached_reply(b"\x00\x09\x00\x00\x00\x01\x00\x00VERSION 1.6.21\r\n", 9) == \
        {"banner": "VERSION 1.6.21", "version": "memcached 1.6.21"}
    assert udp.mdns_reply(struct.pack(">HHHHHH", 0, 0x8400, 0, 3, 0, 0), 0)["banner"] == \
        "mDNS, 3 service records"


# --- Real sockets -------------------------------------------------------------------

@contextmanager
def udp_service(answer=None):
    """A UDP service on loopback. ``answer(question)`` returns the reply, or None for silence."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", 0))
    sock.settimeout(0.1)
    stop = threading.Event()

    def run():
        while not stop.is_set():
            try:
                question, peer = sock.recvfrom(4096)
            except (socket.timeout, ConnectionResetError):
                continue
            except OSError:
                return
            reply = answer(question) if answer else None
            if reply:
                sock.sendto(reply, peer)

    worker = threading.Thread(target=run, daemon=True)
    worker.start()
    try:
        yield sock.getsockname()[1]
    finally:
        stop.set()
        worker.join()
        sock.close()


def as_probe(monkeypatch, port: int, real_port: int) -> None:
    """Point the probe for ``real_port`` at a test service listening on ``port``."""
    monkeypatch.setitem(udp.UDP_PROBES, port, udp.UDP_PROBES[real_port])


def test_a_service_that_answers_is_open_with_what_it_said(monkeypatch):
    def memcached(question):
        return question[:8] + b"VERSION 1.6.21\r\n"

    with udp_service(memcached) as port:
        as_probe(monkeypatch, port, 11211)
        result = udp.probe_udp("127.0.0.1", port, timeout=1.0)
    assert (result.state, result.proto, result.service) == ("open", "udp", "memcached")
    assert result.banner == "VERSION 1.6.21" and result.version == "memcached 1.6.21"
    assert result.latency_ms is not None


def test_a_reply_it_cannot_parse_still_means_open(monkeypatch):
    with udp_service(lambda question: b"\x00garbage") as port:
        as_probe(monkeypatch, port, 53)
        result = udp.probe_udp("127.0.0.1", port, timeout=1.0)
    assert result.state == "open" and result.banner is None and result.probe == {}


def test_a_reader_that_trips_still_means_open(monkeypatch):
    def trips(data, txid):
        raise IndexError("a reply shorter than it said")

    with udp_service(lambda question: b"\x00garbage") as port:
        monkeypatch.setitem(udp.UDP_PROBES, port, ("dns", udp.dns_query, trips))
        result = udp.probe_udp("127.0.0.1", port, timeout=1.0)
    assert result.state == "open" and result.probe == {}


def test_silence_is_open_or_filtered(monkeypatch):
    with udp_service() as port:
        as_probe(monkeypatch, port, 123)
        result = udp.probe_udp("127.0.0.1", port, timeout=0.4)
    assert result.state == "open|filtered"


def test_nothing_listening_is_closed(monkeypatch):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    as_probe(monkeypatch, port, 123)
    assert udp.probe_udp("127.0.0.1", port, timeout=0.6).state == "closed"


def test_a_question_is_asked_again_when_the_first_goes_unanswered(monkeypatch):
    heard = []

    def second_time_lucky(question):
        heard.append(question)
        return question[:8] + b"VERSION 1\r\n" if len(heard) == 2 else None

    with udp_service(second_time_lucky) as port:
        as_probe(monkeypatch, port, 11211)
        assert udp.probe_udp("127.0.0.1", port, timeout=1.0).state == "open"
    assert len(heard) == 2


def test_scan_udp_only_probes_ports_it_knows():
    assert list(udp.scan_udp("127.0.0.1", [9])) == []


# --- The audit ----------------------------------------------------------------------

def open_udp(port: int, banner: str | None = None, **facts) -> PortResult:
    return PortResult(port, "open", udp.UDP_PROBES[port][0], 1.0, banner, proto="udp", probe=facts)


def findings(target, *results):
    return [(f.id, f.severity, f.port, f.proto) for f in audit.analyze(target, results)]


def test_an_open_resolver_matters_on_the_internet():
    assert findings(WAN, open_udp(53, recursion=True)) == [("udp-open-resolver", "high", 53, "udp")]
    assert findings(LAN, open_udp(53, recursion=True)) == [("udp-open-resolver", "info", 53, "udp")]
    assert findings(WAN, open_udp(53, recursion=False)) == []


def test_every_udp_rule_fires_on_its_service():
    got = {f[0] for f in findings(WAN, *(open_udp(port) for port in (137, 161, 1900, 5353, 11211)))}
    assert got == {"exposed-netbios", "snmp-public-community", "exposed-ssdp", "exposed-mdns",
                   "exposed-memcached-udp"}


def test_udp_results_never_trip_tcp_rules():
    """11211/tcp is the unauthenticated-datastore rule; 11211/udp is its own."""
    assert [f[0] for f in findings(LAN, open_udp(11211))] == ["exposed-memcached-udp"]


def test_the_snmp_finding_quotes_what_the_device_said():
    found = audit.analyze(LAN, [open_udp(161, "Linux nas 6.1")])
    assert "It answered: Linux nas 6.1." in found[0].detail


def test_silent_udp_ports_are_not_judged():
    silent = PortResult(161, "open|filtered", "snmp", proto="udp")
    assert audit.analyze(WAN, [silent]) == []


# --- Where UDP shows up -----------------------------------------------------------------

def view_with_udp() -> ui.ScanView:
    view = ui.ScanView(target=LAN, total=1)
    view.record(PortResult(22, "open", "ssh", 1.0))
    view.udp = [open_udp(53, "recursive resolver", recursion=True),
                PortResult(123, "open|filtered", "ntp", proto="udp"),
                PortResult(161, "closed", "snmp", proto="udp")]
    return view


def render(renderable, width: int = 140) -> str:
    console = Console(file=io.StringIO(), theme=THEME, width=width, record=True)
    console.print(renderable)
    return console.export_text()


def test_the_report_lists_udp_after_tcp_and_tallies_it():
    out = render(ui.scan_summary(LAN, view_with_udp()))
    assert out.index("22/tcp") < out.index("53/udp") and "123/udp" not in out
    assert "3 UDP services probed: 1 open, 1 closed, 1 silent (open|filtered)." in out


def test_findings_name_their_protocol():
    out = render(ui.findings_table(audit.analyze(LAN, [open_udp(53, recursion=True)])))
    assert "53/udp" in out


def test_do_scan_probes_udp_only_when_asked(monkeypatch):
    def tcp(*args, **kwargs):
        yield PortResult(22, "open", "ssh", 1.0)

    monkeypatch.setattr(cli, "scan_ports", tcp)
    monkeypatch.setattr(cli, "scan_udp", lambda ip: iter([open_udp(53)]))
    console = Console(file=io.StringIO(), theme=THEME, width=120)
    assert cli.do_scan(console, LAN, [22], 10, 0.1, True).udp == []
    assert [r.port for r in cli.do_scan(console, LAN, [22], 10, 0.1, True, udp=True).udp] == [53]


def test_quiet_mode_prints_udp_ports_with_their_protocol(monkeypatch, capsys):
    def tcp(*args, **kwargs):
        yield PortResult(22, "open", "ssh", 1.0)

    monkeypatch.setattr(cli, "scan_ports", tcp)
    monkeypatch.setattr(cli, "scan_udp", lambda ip: iter([open_udp(161)]))
    cli.do_scan(Console(file=io.StringIO(), quiet=True, theme=THEME), LAN, [22], 10, 0.1, True,
                udp=True)
    assert capsys.readouterr().out == "10.0.0.5:22\n10.0.0.5:161/udp\n"


def test_exports_carry_udp(tmp_path):
    view = view_with_udp()
    found = audit.analyze(LAN, view.open_ports + view.udp_open)
    console = Console(file=io.StringIO(), theme=THEME, width=120)
    exports.export_results(console, LAN, view, str(tmp_path / "a.json"), str(tmp_path / "a.csv"),
                       str(tmp_path / "a.sarif"), found, junit_path=str(tmp_path / "a.xml"),
                       markdown_path=str(tmp_path / "a.md"), audited=True)
    data = json.loads((tmp_path / "a.json").read_text(encoding="utf-8"))
    assert [(r["port"], r["state"]) for r in data["udp"]] == [(53, "open"), (123, "open|filtered"),
                                                             (161, "closed")]
    assert [r["port"] for r in data["open_ports"]] == [22]          # baselines stay TCP
    csv_text = (tmp_path / "a.csv").read_text(encoding="utf-8")
    assert "10.0.0.5,53,udp,open,domain" in csv_text
    sarif = (tmp_path / "a.sarif").read_text(encoding="utf-8")
    assert "10.0.0.5/udp/53" in sarif
    assert "udp-open-resolver on 53/udp" in (tmp_path / "a.xml").read_text(encoding="utf-8")
    assert "| 53/udp |" in (tmp_path / "a.md").read_text(encoding="utf-8")


def test_a_baseline_ignores_udp_and_a_diff_keeps_udp_findings(tmp_path):
    view = view_with_udp()
    found = audit.analyze(LAN, view.open_ports + view.udp_open)
    path = tmp_path / "a.json"
    exports.export_results(Console(file=io.StringIO()), LAN, view, str(path), None, findings=found)
    assert compare.load_baseline(Console(file=io.StringIO()), str(path)) == [
        ("10.0.0.5", {22}, None)]
    exported = compare.load_exports(Console(file=io.StringIO()), str(path))[0]["findings"]
    assert ("udp-open-resolver", "udp") in {(f.id, f.proto) for f in exported}


def test_an_export_with_an_unknown_protocol_is_refused(tmp_path):
    path = tmp_path / "bad.json"
    path.write_text(json.dumps({"target": {"ip": "10.0.0.5"}, "open_ports": [], "findings": [
        {"id": "x", "severity": "low", "port": 1, "proto": "sctp"}]}), encoding="utf-8")
    assert compare.load_exports(Console(file=io.StringIO()), str(path)) is None


def test_the_flag_parses():
    assert cli.build_parser().parse_args(["-U", "10.0.0.5"]).udp
