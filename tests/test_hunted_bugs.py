"""Bugs found by hunting for them in 2.7.0: odd replies, Ctrl+C late in a scan, odd exports."""

from __future__ import annotations

import io
import json
import socket
import threading
import time
import xml.etree.ElementTree as ET

import pytest
from rich.console import Console
from test_git_exposed import HOME, inspected, site

from redscan import audit, cli, compare, exports, net, pci, ui
from redscan.audit import Finding
from redscan.net import PortResult, Target
from redscan.theme import THEME

LAN = Target(raw="10.0.0.5", ip="10.0.0.5")
OTHER = Target(raw="10.0.0.6", ip="10.0.0.6")


def make_console(width: int = 160) -> Console:
    return Console(file=io.StringIO(), theme=THEME, width=width, record=True)


def probed(*headers: str, body: bytes = b"", status: str = "200 OK") -> dict:
    """What http_probe makes of one canned reply."""
    ours, theirs = socket.socketpair()
    with ours, theirs:
        head = "\r\n".join([f"HTTP/1.1 {status}", *headers])
        theirs.sendall(head.encode("latin-1") + b"\r\n\r\n" + body)
        theirs.shutdown(socket.SHUT_WR)
        return net.http_probe(ours, "10.0.0.5", 2)


def ids(http: dict, tls: dict | None = None) -> set[str]:
    result = PortResult(8080, "open", "http", tls=tls, http=http)
    return {finding.id for finding in audit.analyze(LAN, [result])}


# --- Odd replies --------------------------------------------------------------

def test_a_long_cookie_keeps_its_attributes_and_not_its_value():
    http = probed(f"Set-Cookie: session={'s' * 3000}; Path=/; Secure; HttpOnly; SameSite=Lax")
    assert http["cookies"][0].endswith("; Path=/; Secure; HttpOnly; SameSite=Lax")
    assert len(http["cookies"][0]) < 300
    assert not {"http-cookie-not-secure", "http-cookie-no-httponly"} & ids(http)


def test_a_basic_prompt_is_found_behind_other_prompts():
    http = probed("WWW-Authenticate: Negotiate", "WWW-Authenticate: NTLM",
                  'WWW-Authenticate: Basic realm="x"', status="401 Unauthorized")
    assert "http-basic-auth-cleartext" in ids(http)


def test_a_long_security_policy_is_read_to_its_end():
    policy = "default-src 'self'; " + "img-src https://cdn.example.test; " * 9 + "frame-ancestors 'none'"
    missing = {f.id: f for f in audit.analyze(LAN, [PortResult(8080, "open", "http", http=probed(
        "Content-Type: text/html", f"Content-Security-Policy: {policy}", body=HOME))])}
    assert "X-Frame-Options" not in missing["http-missing-headers"].detail


@pytest.mark.parametrize("header", [
    "Content-Type: text/html; charset=undefined",     # both are real Python codecs that
    "Content-Type: text/html; charset=idna",          # raise when asked to decode
])
def test_an_odd_header_does_not_lose_the_page(header):
    http = probed(header, body=b"<title>caf\xe9 \xff</title>")
    assert http["status"] == 200 and http["title"].startswith("caf")


def test_an_absurd_length_does_not_lose_the_page():
    assert probed("Content-Type: text/html", "Content-Length: " + "9" * 5000, body=b"hi")["status"] == 200


def test_a_title_can_always_be_written_to_a_file():
    http = probed("Content-Type: text/html; charset=unicode_escape",
                  body=rb"<title>x \ud800 \ufffe y</title>")
    assert http["title"] == "x y"
    ET.fromstring(f"<t>{http['title']}</t>".encode())


def test_a_dripping_server_cannot_outlast_the_deadline():
    listener = socket.create_server(("127.0.0.1", 0))

    def drip() -> None:
        peer, _ = listener.accept()
        with peer:
            try:
                for _ in range(2000):
                    peer.sendall(b"x")
                    time.sleep(0.002)
            except OSError:
                pass

    threading.Thread(target=drip, daemon=True).start()
    with listener:
        started = time.monotonic()
        net._exchange("127.0.0.1", listener.getsockname()[1], b"hi", lambda reply: False, 0.3)
        assert time.monotonic() - started < 1.5


def test_plain_http_on_a_kubelet_port_is_still_audited(request, monkeypatch):
    port = site(request, {"/": (200, HOME, b""), "/.git/HEAD": (200, b"ref: refs/heads/main\n", b"")})
    monkeypatch.setattr(net, "OPEN_APIS", {port: net.OPEN_APIS[10250]})
    monkeypatch.setattr(net, "TLS_PORTS", {port})
    monkeypatch.setitem(net.SERVICES, port, "kubelet")
    result = inspected(port)
    assert result.http and "http-git-exposed" in {f.id for f in audit.analyze(LAN, [result])}


# --- Names and addresses ------------------------------------------------------

def test_a_reverse_name_cannot_steer_the_terminal(monkeypatch):
    monkeypatch.setattr(net, "REVERSE_DNS", True)
    monkeypatch.setattr(net.socket, "gethostbyaddr", lambda ip: ("evil\x1b[2J.lan", [], [ip]))
    assert net.resolve("127.0.0.1").reverse == "evil[2J.lan"


def test_a_name_with_other_letters_is_sent_the_way_dns_spells_it(monkeypatch):
    monkeypatch.setattr(net.socket, "getaddrinfo",
                        lambda *a, **k: [(socket.AF_INET, 0, 0, "", ("10.0.0.5", 0))])
    monkeypatch.setattr(net, "_reverse_dns", lambda ip: None)
    assert net.resolve("bücher.example").hostname == "xn--bcher-kva.example"


@pytest.mark.parametrize("ip, private", [("100.100.1.1", True), ("100.63.0.1", False),
                                         ("192.168.1.1", True), ("8.8.8.8", False), ("::1", True)])
def test_tailscale_and_carrier_addresses_are_not_the_internet(ip, private):
    assert Target(raw=ip, ip=ip).is_private is private


def test_an_open_docker_api_is_a_missing_login():
    found = [Finding("exposed-docker-api", "critical", 2375, "t", "d", "f")]
    assert [req.id for req, _ in pci.pci_gaps(found, False)] == ["2.2.7", "7.3.3", "8.3.1"]


# --- Ctrl+C while hosts are being inspected -----------------------------------

def finish(view: ui.ScanView) -> None:
    for port in view.ports:
        view.record(PortResult(port, "open", "http", 1.0))


def test_ctrl_c_late_in_one_host_keeps_its_ports(monkeypatch, tmp_path):
    def interrupted(*args, **kwargs):
        raise KeyboardInterrupt

    monkeypatch.setattr(cli, "build_console", lambda *a, **k: make_console())
    monkeypatch.setattr(cli, "resolve_or_report", lambda console, host, ipv6=False: LAN)
    monkeypatch.setattr(cli, "scan_ports", lambda ip, ports, **k: (
        PortResult(port, "open", "http", 1.0) for port in ports))
    monkeypatch.setattr(cli, "inspect_ports", interrupted)
    out = tmp_path / "scan.json"
    assert cli.main(["10.0.0.5", "-p", "80,81", "--json", str(out)]) == 130
    saved = json.loads(out.read_text(encoding="utf-8"))
    assert [port["port"] for port in saved["open_ports"]] == [80, 81]
    assert "risk" not in saved                       # nothing was inspected, so nothing is scored


def test_ctrl_c_late_in_several_hosts_keeps_the_finished_ones(monkeypatch, tmp_path):
    def collect(view, *args):
        finish(view)
        if view.target is LAN:
            assert args[-1].wait(5)                  # still inspecting when Ctrl+C comes

    real_wait, calls = cli.wait, []

    def wait(*args, **kwargs):
        calls.append(1)
        if len(calls) == 1:
            raise KeyboardInterrupt
        return real_wait(*args, **kwargs)

    monkeypatch.setattr(cli, "wait", wait)
    monkeypatch.setattr(cli, "collect", collect)
    monkeypatch.setattr(cli, "build_console", lambda *a, **k: make_console())
    monkeypatch.setattr(cli, "resolve_or_report",
                        lambda console, host, ipv6=False: LAN if host == LAN.ip else OTHER)
    out = tmp_path / "scan.json"
    assert cli.main([LAN.ip, OTHER.ip, "-p", "80", "--json", str(out)]) == 130
    assert LAN.ip in out.read_text(encoding="utf-8")


# --- Reports ------------------------------------------------------------------

def test_a_long_host_name_does_not_push_out_the_numbers():
    hosts = []
    for number in (1, 2):
        target = Target(raw="x", ip=f"203.0.113.{number}",
                        reverse=f"ec2-203-0-113-{number}.eu-central-1.compute.amazonaws.com")
        view = ui.ScanView(target=target, total=1, ports=[23])
        finish(view)
        hosts.append((view, [Finding("exposed-telnet", "high", 23, "t", "d", "f")]))
    console = make_console(80)
    console.print(ui.network_panel(hosts))
    text = console.export_text()
    assert all(head in text for head in ("HOST", "OPEN", "FINDINGS", "WORST", "RISK"))
    assert text.count("/100") == 2


def test_markdown_without_an_audit_does_not_claim_no_findings():
    scans = [exports.HostScan(target, ui.ScanView(target=target, total=0), [])
             for target in (LAN, OTHER)]
    row = next(line for line in exports.markdown_page(scans).splitlines() if "10.0.0.5" in line)
    assert row.count("-") == 2


def test_an_empty_rule_name_is_an_error():
    with pytest.raises(SystemExit) as stopped:
        cli.main(["--explain", ""])
    assert stopped.value.code == 2


def test_the_menu_counts_the_ports_it_scans():
    assert f"the {len(net.TOP_PORTS)} common ports" in cli.MENU[0][2]


# --- Export files -------------------------------------------------------------

def saved(tmp_path, name: str, **more) -> str:
    path = tmp_path / name
    path.write_text(json.dumps({"target": {"ip": LAN.ip}, "scanned": 2, "queued": 2,
                                "ports_queued": "22,23", "open_ports": [], "findings": [],
                                **more}), encoding="utf-8")
    return str(path)


RISK = {"risk": {"score": 0, "level": "low"}}
SNMP = {"id": "snmp-public-community", "severity": "high", "port": 161, "proto": "udp"}
TELNET = {"id": "exposed-telnet", "severity": "medium", "port": 23}


@pytest.mark.parametrize("one, other", [
    ({**RISK, "udp": [{"port": 161}], "findings": [SNMP]}, RISK),             # only one used -U
    ({**RISK, "open_ports": [{"port": 23}], "findings": [TELNET]},
     {"open_ports": [{"port": 23}]}),                                         # only one audited
])
def test_what_one_scan_never_looked_at_is_neither_new_nor_resolved(tmp_path, one, other):
    paths = saved(tmp_path, "one.json", **one), saved(tmp_path, "other.json", **other)
    for old, new in (paths, paths[::-1]):
        diff = compare.do_diff(make_console(), old, new)
        assert diff["new_findings"] == [] and diff["resolved_findings"] == []


def test_a_udp_finding_both_scans_looked_for_still_counts(tmp_path):
    udp = {**RISK, "udp": [{"port": 161}]}
    diff = compare.do_diff(make_console(), saved(tmp_path, "old.json", **udp),
                           saved(tmp_path, "new.json", **udp, findings=[SNMP]))
    assert [finding.id for finding in diff["new_findings"]] == ["snmp-public-community"]


@pytest.mark.parametrize("encoding", ["utf-8-sig", "utf-16"])
def test_an_export_redirected_by_powershell_can_be_read(tmp_path, encoding):
    path = tmp_path / "base.json"
    path.write_text(json.dumps({"open_ports": [{"port": 22}]}), encoding=encoding)
    assert compare.load_exports(make_console(), str(path))[0]["ports"].keys() == {22}


@pytest.mark.parametrize("text", [pytest.param("[" * 200_000, id="nested"), '{"open_ports":[{"port":1e999}]}',
                                  '{"open_ports":[],"scanned":"a","queued":"a"}'])
def test_a_broken_export_is_refused(tmp_path, text):
    path = tmp_path / "bad.json"
    path.write_text(text, encoding="utf-8")
    console = make_console()
    assert compare.load_exports(console, str(path)) is None
    assert "not a RedScan --json export" in console.export_text()
