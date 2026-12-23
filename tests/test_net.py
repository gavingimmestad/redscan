"""Tests for the engine: real sockets on loopback, and canned output from ping."""

from __future__ import annotations

import os
import re
import socket
import subprocess
import threading
import time
from contextlib import contextmanager
from pathlib import Path

import pytest

from redscan import net


def free_port() -> int:
    """A port nothing is listening on, because we just stopped listening on it."""
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


@contextmanager
def service(payload: bytes | None = b"", wait_for_request: bool = False):
    """A real listening service on loopback. ``payload=None`` stays silent."""
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen(16)

    def run() -> None:
        while True:
            try:
                conn, _ = server.accept()
            except OSError:
                return
            with conn:
                try:
                    if wait_for_request:
                        conn.settimeout(1)
                        conn.recv(512)
                    if payload:
                        conn.sendall(payload)
                    time.sleep(0.05 if payload else 1.2)
                except OSError:
                    pass

    threading.Thread(target=run, daemon=True).start()
    try:
        yield server.getsockname()[1]
    finally:
        server.close()


# --- Banners ------------------------------------------------------------------

@pytest.mark.parametrize("sent,shown", [
    (b"SSH-2.0-OpenSSH_9.6\r\n", "SSH-2.0-OpenSSH_9.6"),
    (b"\r\n\r\n220 ready\r\nsecond line", "220 ready"),
    (b"220 \x1b[31mred\x1b[0m", "220 [31mred[0m"),
    (b"220 \xc2\x9b31m tail", "220 31m tail"),
    (b"220 \xe2\x80\xaeesrever", "220 esrever"),
    (b"220 \xe2\x80\x8bhidden", "220 hidden"),
    (b"\x00\x01\x02\xff\xfe\x80\x81", None),
    ("x".encode() * 400, "x" * 96),
])
def test_only_clean_text_survives_from_a_banner(sent, shown):
    with service(sent) as port:
        result = net.probe_port("127.0.0.1", port, timeout=1.0)
    assert result.state == "open"
    assert result.banner == shown


# --- Probing ------------------------------------------------------------------

def test_a_closed_port_is_reported_as_closed_and_quickly():
    """Windows used to retry for two seconds, past the default timeout: "filtered"."""
    started = time.perf_counter()
    result = net.probe_port("127.0.0.1", free_port())
    assert result.state == "closed"
    assert time.perf_counter() - started < 0.5


def test_only_open_ports_pay_for_an_os_service_lookup(monkeypatch):
    """getservbyport costs more than the probe itself on Windows, on all 65,535 ports."""
    asked = []
    monkeypatch.setattr(net, "service_name", lambda port: asked.append(port) or "looked-up")
    closed = free_port()
    assert net.probe_port("127.0.0.1", closed).service != "looked-up"
    assert asked == []
    with service(b"x") as port:
        assert net.probe_port("127.0.0.1", port).service == "looked-up"
    assert asked == [port]


def test_a_listening_port_is_open_with_its_banner():
    with service(b"220 hello\r\n") as port:
        result = net.probe_port("127.0.0.1", port)
    assert result.is_open and result.banner == "220 hello" and result.latency_ms is not None


def test_a_silent_service_is_open_with_no_banner():
    with service(None) as port:
        result = net.probe_port("127.0.0.1", port)
    assert result.is_open and result.banner is None


def test_grabbing_can_be_turned_off():
    with service(b"220 hello\r\n") as port:
        assert net.probe_port("127.0.0.1", port, grab=False).banner is None


def test_http_ports_are_asked_a_question_before_listening(monkeypatch):
    with service(b"HTTP/1.1 200 OK\r\nServer: x\r\n\r\n", wait_for_request=True) as port:
        monkeypatch.setattr(net, "HTTP_PORTS", {port})
        assert net.probe_port("127.0.0.1", port).banner == "HTTP/1.1 200 OK"


def test_tcp_ping_measures_an_open_port():
    with service(b"x") as port:
        pong = net.tcp_ping("127.0.0.1", port, seq=7)
    assert pong.alive and pong.seq == 7


def test_tcp_ping_says_refused_plainly_and_quickly():
    """The monitor's latency column is eleven wide, so no paragraph from the OS."""
    started = time.perf_counter()
    pong = net.tcp_ping("127.0.0.1", free_port())
    assert not pong.alive and pong.error == "refused"
    assert time.perf_counter() - started < 0.5


# --- Scanning -----------------------------------------------------------------

def test_a_scan_reports_every_port_exactly_once():
    with service(b"x") as open_port:
        closed = free_port()
        results = list(net.scan_ports("127.0.0.1", [open_port, closed], workers=4, timeout=0.5))
    assert {r.port: r.state for r in results} == {open_port: "open", closed: "closed"}


def test_an_empty_port_list_scans_nothing():
    assert list(net.scan_ports("127.0.0.1", [])) == []


def test_abandoning_a_scan_does_not_wait_for_the_queue(monkeypatch):
    """This is Ctrl+C on a full sweep, which used to sit there finishing the scan."""
    ran = []

    def slow_probe(ip, port, timeout, grab):
        ran.append(port)
        time.sleep(0.02)
        return net.PortResult(port, "filtered", "x")

    monkeypatch.setattr(net, "probe_port", slow_probe)
    scan = net.scan_ports("127.0.0.1", range(1, 5001), workers=2)
    next(scan)
    started = time.perf_counter()
    scan.close()
    assert time.perf_counter() - started < 0.5
    time.sleep(0.1)
    assert len(ran) < 100


# --- Reading ping's output ----------------------------------------------------

def canned_ping(monkeypatch, output: str, code: int = 0, windows: bool = True) -> dict:
    monkeypatch.setattr(net, "IS_WINDOWS", windows)
    monkeypatch.setattr(net, "program", lambda name: name)      # Linux has no ping.exe to find
    captured: dict = {}

    def run(command, **kwargs):
        captured.update(kwargs)
        return subprocess.CompletedProcess(command, code, output, "")

    monkeypatch.setattr(net.subprocess, "run", run)
    return captured


@pytest.mark.parametrize("line,latency,ttl", [
    ("Reply from 8.8.8.8: bytes=32 time=12ms TTL=117", 12.0, 117),
    ("Reply from 127.0.0.1: bytes=32 time<1ms TTL=128", 1.0, 128),
    ("Antwort von 8.8.8.8: Bytes=32 Zeit=12ms TTL=117", 12.0, 117),
    ("R\u00e9ponse de 8.8.8.8\u00a0: octets=32 temps=12 ms TTL=117", 12.0, 117),
    ("Respuesta desde 8.8.8.8: bytes=32 tiempo=12ms TTL=117", 12.0, 117),
    ("\u041e\u0442\u0432\u0435\u0442 \u043e\u0442 8.8.8.8: \u0447\u0438\u0441\u043b\u043e \u0431\u0430\u0439\u0442=32 \u0432\u0440\u0435\u043c\u044f=12\u043c\u0441 TTL=117", 12.0, 117),
    ("\u6765\u81ea 8.8.8.8 \u7684\u56de\u590d: \u5b57\u8282=32 \u65f6\u95f4=12ms TTL=117", 12.0, 117),
])
def test_a_windows_reply_is_read_in_any_language(monkeypatch, line, latency, ttl):
    canned_ping(monkeypatch, f"\nPinging 8.8.8.8 with 32 bytes of data:\n{line}\n")
    pong = net.icmp_ping("8.8.8.8", seq=3)
    assert (pong.alive, pong.latency_ms, pong.ttl, pong.seq) == (True, latency, ttl, 3)


@pytest.mark.parametrize("line", [
    "Reply from 10.0.0.1: Destination host unreachable.",
    "Antwort von 10.0.0.1: Zielhost nicht erreichbar.",
    "R\u00e9ponse de 10.0.0.1\u00a0: H\u00f4te de destination inaccessible.",
    "Reply from 10.0.0.1: TTL expired in transit.",
])
def test_windows_exit_zero_without_an_echo_reply_is_not_alive(monkeypatch, line):
    """Windows exits 0 on these, and they are translated. Only the TTL can be trusted."""
    canned_ping(monkeypatch, line, code=0)
    assert not net.icmp_ping("10.0.0.1").alive


def test_a_timed_out_ping_is_not_alive(monkeypatch):
    canned_ping(monkeypatch, "Request timed out.\n", code=1)
    pong = net.icmp_ping("10.0.0.1")
    assert not pong.alive and pong.error == "no reply"


def test_a_linux_reply_is_read(monkeypatch):
    canned_ping(monkeypatch, "64 bytes from 8.8.8.8: icmp_seq=1 ttl=117 time=12.3 ms\n\n"
                             "1 packets transmitted, 1 received, 0% packet loss\n", windows=False)
    pong = net.icmp_ping("8.8.8.8")
    assert (pong.latency_ms, pong.ttl) == (12.3, 117)


def test_a_linux_host_that_stays_silent_is_not_alive(monkeypatch):
    canned_ping(monkeypatch, "1 packets transmitted, 0 received, 100% packet loss\n",
                code=1, windows=False)
    assert not net.icmp_ping("8.8.8.8").alive


def test_undecodable_ping_output_cannot_fail_the_reply(monkeypatch):
    captured = canned_ping(monkeypatch, "Reply: bytes=32 time=1ms TTL=5")
    net.icmp_ping("8.8.8.8")
    assert captured["errors"] == "replace"


def test_the_real_ping_binary_reaches_loopback():
    pong = net.icmp_ping("127.0.0.1", timeout_ms=2000)
    assert pong.alive and pong.ttl


# --- Names --------------------------------------------------------------------

def test_a_name_that_does_not_exist_is_reported_in_plain_words(monkeypatch):
    def getaddrinfo(*args, **kwargs):
        raise socket.gaierror(11001, "getaddrinfo failed")       # what Windows says
    monkeypatch.setattr(net.socket, "getaddrinfo", getaddrinfo)
    with pytest.raises(ValueError) as said:
        net.resolve("nas.lna")
    assert str(said.value) == ("could not find 'nas.lna': check the spelling, "
                               "and that this computer is online")


def test_an_address_resolves_to_itself():
    target = net.resolve("127.0.0.1")
    assert target.ip == "127.0.0.1" and target.hostname is None and target.is_private


def test_a_name_is_kept_alongside_its_address():
    target = net.resolve("localhost")
    assert target.ip == "127.0.0.1" and target.hostname == "localhost"


@pytest.mark.parametrize("host", ["", "   ", "a..b", "a" * 70 + ".com", "does-not-exist.invalid"])
def test_a_bad_name_is_a_readable_error(host):
    with pytest.raises(ValueError):
        net.resolve(host)


def test_a_slow_reverse_lookup_cannot_hold_up_the_start(monkeypatch):
    """gethostbyaddr ignores socket timeouts: this sat for 5s on any address with no PTR."""
    answered = threading.Event()

    def slow(ip):
        answered.wait(5)
        return ("late.example", [], [ip])

    monkeypatch.setattr(net.socket, "gethostbyaddr", slow)
    started = time.perf_counter()
    assert net._reverse_dns("10.0.0.5", deadline=0.1) is None
    assert time.perf_counter() - started < 1.0
    answered.set()


def test_a_reverse_lookup_that_answers_in_time_is_used(monkeypatch):
    monkeypatch.setattr(net.socket, "gethostbyaddr", lambda ip: ("router.lan", [], [ip]))
    assert net._reverse_dns("10.0.0.5") == "router.lan"


def test_a_failed_reverse_lookup_is_just_no_name(monkeypatch):
    def nope(ip):
        raise socket.herror(1, "not found")

    monkeypatch.setattr(net.socket, "gethostbyaddr", nope)
    assert net._reverse_dns("10.0.0.5") is None


# --- Port specs and the OS guess ----------------------------------------------

@pytest.mark.parametrize("spec,expected", [
    ("22", [22]),
    ("22,80,443", [22, 80, 443]),
    ("80,22,80", [22, 80]),
    ("1-3", [1, 2, 3]),
    ("3-1", [1, 2, 3]),
    ("22 80", [22, 80]),
    ("1-2,5", [1, 2, 5]),
])
def test_port_specs_parse(spec, expected):
    assert net.parse_ports(spec) == expected


@pytest.mark.parametrize("ports", [[22], [443, 22, 80, 22], list(range(1, 1025)) + [3306, 8080],
                                   list(net.TOP_PORTS), list(range(1, 65536))])
def test_a_port_spec_reads_back_as_the_same_ports(ports):
    assert net.parse_ports(net.port_spec(ports)) == sorted(set(ports))


def test_a_port_spec_folds_runs_into_ranges():
    assert net.port_spec([80, 22, 23, 24, 443, 444]) == "22-24,80,443-444"
    assert net.port_spec(range(1, 65536)) == "1-65535"


def test_top_and_full_are_what_they_say():
    assert net.parse_ports("top") == list(net.TOP_PORTS) and len(net.TOP_PORTS) == 98
    assert net.parse_ports("") == list(net.TOP_PORTS)
    assert net.parse_ports("full") == list(range(1, 65536))
    assert 22 in net.parse_ports("top,60000") and 60000 in net.parse_ports("top,60000")


def test_groups_mix_with_everything_else():
    assert net.parse_ports("mail") == [25, 110, 143, 465, 587, 993, 995]
    assert net.parse_ports("MAIL, 24-26,22") == [22, 24, 25, 26, 110, 143, 465, 587, 993, 995]
    assert set(net.parse_ports("web")) == net.HTTP_PORTS


@pytest.mark.parametrize("group", net.PORT_GROUPS)
def test_every_group_holds_real_ports_in_order(group):
    ports = net.PORT_GROUPS[group]
    assert list(ports) == sorted(set(ports)) and 1 <= ports[0] and ports[-1] <= 65535


def test_a_mistyped_group_lists_the_real_ones():
    with pytest.raises(ValueError, match="web, mail, db, remote, files"):
        net.parse_ports("webb")


@pytest.mark.parametrize("spec", ["abc", "0", "65536", "70000", "1-70000", "0-5", "5-", "-5", "1-2-3"])
def test_impossible_port_specs_are_refused(spec):
    with pytest.raises(ValueError):
        net.parse_ports(spec)


@pytest.mark.parametrize("ttl,expected", [
    (None, "unknown"), (64, "Linux / Unix, ~0 hops away"), (63, "Linux / Unix, ~1 hop away"),
    (128, "Windows, ~0 hops away"), (117, "Windows, ~11 hops away"),
    (255, "network gear, ~0 hops away"),
])
def test_the_os_guess(ttl, expected):
    assert net.guess_os(ttl) == expected


# --- Host discovery -----------------------------------------------------------

def test_parse_subnet_drops_host_bits():
    assert str(net.parse_subnet(" 192.168.1.77/24 ")) == "192.168.1.0/24"


@pytest.mark.parametrize("spec", ["192.168.1.0/33", "300.1.1.0/24", "fe80::/129", "nope/24"])
def test_parse_subnet_refuses_nonsense(spec):
    with pytest.raises(ValueError, match="bad subnet"):
        net.parse_subnet(spec)


def test_parse_subnet_refuses_a_sweep_that_would_take_all_day():
    assert net.parse_subnet("10.0.0.0/20").num_addresses == net.MAX_SWEEP
    with pytest.raises(ValueError, match="stops at"):
        net.parse_subnet("10.0.0.0/19")


def test_discover_hosts_pings_every_address_and_names_the_live_ones(monkeypatch):
    alive = {"10.0.0.2": 3.0, "10.0.0.5": 9.0}
    monkeypatch.setattr(net, "icmp_ping", lambda ip, seq, timeout_ms: net.Pong(
        seq, alive.get(ip), ttl=64 if ip in alive else None))
    looked_up = []
    monkeypatch.setattr(net, "_reverse_dns",
                        lambda ip: looked_up.append(ip) or f"box\x1b[31m-{ip[-1]}.lan")
    ips = [str(ip) for ip in net.parse_subnet("10.0.0.0/29").hosts()]
    hosts = {h.ip: h for h in net.discover_hosts(ips, workers=4)}
    assert sorted(hosts) == ips                       # every address reported once
    assert {ip for ip, h in hosts.items() if h.pong.alive} == set(alive)
    assert sorted(looked_up) == sorted(alive)         # no PTR lookups for the silent ones
    assert hosts["10.0.0.2"].name == "box[31m-2.lan"  # escape stripped from remote text
    assert hosts["10.0.0.3"].name is None


def test_discover_hosts_with_nothing_to_do():
    assert list(net.discover_hosts([])) == []


# --- Rate limiting ------------------------------------------------------------

def test_pacer_spaces_starts_across_threads():
    pacer = net.Pacer(200)                       # one every 5 ms
    starts = []
    lock = threading.Lock()

    def go():
        pacer.wait()
        with lock:
            starts.append(time.perf_counter())

    threads = [threading.Thread(target=go) for _ in range(10)]
    # Measured from before the first thread, not from the first append: a thread can be
    # scheduled late after its slot, which shrank the spread and made this flaky.
    # perf_counter: Windows' monotonic clock only moves every 15.6 ms.
    began = time.perf_counter()
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert max(starts) - began >= 9 * 0.005 * 0.9


@pytest.mark.parametrize("rate", [20.0, None])
def test_the_audit_keeps_to_the_rate_as_well(monkeypatch, rate):
    starts = []
    lock = threading.Lock()

    def refused(address, timeout=None):
        with lock:
            starts.append(time.perf_counter())
        raise ConnectionRefusedError

    monkeypatch.setattr(net.socket, "create_connection", refused)
    redis = [net.PortResult(6379, "open", "redis") for _ in range(6)]   # a connection each
    began = time.perf_counter()
    net.inspect_ports(net.Target(raw="127.0.0.1", ip="127.0.0.1"), redis, 1.0, rate=rate)
    assert len(starts) == 6
    if rate:
        assert max(starts) - began >= 5 * 0.05 * 0.9
    else:
        assert max(starts) - min(starts) < 0.2


def test_a_probe_that_trips_costs_its_own_fact_and_nothing_more(monkeypatch):
    def trips(ip, result, hostname=None, timeout=3.0):
        raise IndexError("a reply shorter than it said")

    def answers(ip, result, hostname=None, timeout=3.0):
        result.version = "fine"

    monkeypatch.setattr(net, "unrecognised", lambda result: False)
    monkeypatch.setattr(net, "MSSQL_PORTS", {1433})
    monkeypatch.setattr(net, "DNS_PORTS", {53})
    monkeypatch.setattr(net, "inspect_mssql", trips)
    monkeypatch.setattr(net, "inspect_dns", answers)
    results = [net.PortResult(1433, "open", "mssql"), net.PortResult(53, "open", "domain")]
    net.inspect_ports(net.Target(raw="127.0.0.1", ip="127.0.0.1"), results, 1.0)
    assert [r.version for r in results] == [None, "fine"]


def test_a_rate_limited_scan_still_finds_everything_and_takes_its_time():
    ports = [free_port() for _ in range(8)]
    started = time.perf_counter()
    results = list(net.scan_ports("127.0.0.1", ports, timeout=0.3, grab=False, rate=40))
    assert sorted(r.port for r in results) == sorted(ports)
    assert time.perf_counter() - started >= 7 / 40 * 0.9


def test_a_rate_limit_trims_the_worker_pool(monkeypatch):
    sizes = []
    real = net.ThreadPoolExecutor
    monkeypatch.setattr(net, "ThreadPoolExecutor",
                        lambda max_workers: sizes.append(max_workers) or real(max_workers))
    scan = net.scan_ports("127.0.0.1", [free_port()] * 50, workers=400, timeout=0.2,
                          grab=False, rate=5)
    next(scan)                                   # the pool exists once a result is in
    scan.close()
    assert sizes == [6]                          # ceil(5 * 1.2): enough to keep 5/s busy


# --- Naming services from their banners ---------------------------------------

@pytest.mark.parametrize("port,banner,expected", [
    (2222, "SSH-2.0-OpenSSH_9.9p1", "ssh"),             # a stray finds its name
    (443, "SSH-2.0-OpenSSH_9.9p1", "ssh"),              # the banner beats the port
    (22, "SSH-2.0-OpenSSH_9.9p1", "ssh"),
    (2121, "220 (vsFTPd 3.0.5)", "ftp"),
    (2121, "220-FileZilla Server 1.8.0", "ftp"),
    (2525, "220 mail.example.test ESMTP Postfix", "smtp"),
    (465, "220 mail.example.test ESMTP", "smtps"),      # a more specific label stays
    (1110, "+OK Dovecot ready.", "pop3"),
    (1143, "* OK [CAPABILITY IMAP4rev1] Dovecot ready.", "imap"),
    (5901, "RFB 003.008", "vnc"),
    (8080, "HTTP/1.1 200 OK", "http-proxy"),            # web ports keep their labels
    (32400, "HTTP/1.1 401 Unauthorized", "plex"),
])
def test_identify_names_the_service_from_its_banner(port, banner, expected):
    assert net.identify(port, banner) == expected


def test_identify_without_a_banner_falls_back_to_the_port(monkeypatch):
    monkeypatch.setattr(net.socket, "getservbyport", lambda *a: (_ for _ in ()).throw(OSError()))
    assert net.identify(22, None) == "ssh"
    assert net.identify(40000, None) == "unknown"
    assert net.identify(40000, "220 hello") == "unknown"   # a 220 alone proves nothing


def test_an_ssh_server_on_an_odd_port_is_called_ssh():
    with service(b"SSH-2.0-OpenSSH_9.9\r\n") as port:
        assert net.probe_port("127.0.0.1", port).service == "ssh"


@pytest.mark.skipif(not net.IS_WINDOWS, reason="only Windows looks in the current folder first")
def test_a_program_planted_in_this_folder_is_never_the_one_that_runs(tmp_path, monkeypatch):
    """Nor one beside redscan.exe: with a full path, Windows doesn't look around."""
    tools = tmp_path / "tools"
    tools.mkdir()
    for folder, name in ((tmp_path, "ping"), (tmp_path, "powershell"), (tmp_path, "mine"),
                         (tools, "mine"), (tools, "ping")):
        (folder / f"{name}.exe").write_bytes(b"")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("PATH", os.pathsep.join(["", ".", str(tools)]))
    system = os.path.join(os.environ["SystemRoot"], "System32").lower()
    for name in ("ping", "powershell", "netsh", "arp", "schtasks", "taskkill", "cmd"):
        assert net.program(name).lower().startswith(system)
    assert net.program("mine") == str(tools / "mine.exe")
    with pytest.raises(FileNotFoundError):
        net.program("nowhere")


def test_no_program_is_started_by_its_bare_name():
    folder = Path(net.__file__).parent
    code = "".join(path.read_text("utf-8") for path in folder.rglob("*.py"))
    started = re.findall(r'(?:run|Popen)\(\s*\["([^"]+)"', code)
    assert started == [] and re.findall(r'return \["(\w+)"', code) == ["ping6", "ping", "ping"]
