"""Tests for product and version detection, and for web page titles."""

from __future__ import annotations

import io
import socket
import threading

import pytest
from rich.console import Console

from redscan import cli, exports, net, ui
from redscan.net import PortResult, Target
from redscan.theme import THEME

from test_net import service

TARGET = Target(raw="10.0.0.5", ip="10.0.0.5")


@pytest.mark.parametrize("banner, version", [
    ("SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5", "OpenSSH 9.6p1"),
    ("SSH-2.0-OpenSSH_for_Windows_9.5", "OpenSSH for_Windows_9.5"),
    ("SSH-2.0-dropbear_2022.83", "Dropbear 2022.83"),
    ("SSH-2.0-libssh_0.10.6", "libssh 0.10.6"),
    ("SSH-2.0-Cisco-1.25", "Cisco 1.25"),
    ("SSH-2.0-mod_sftp", "mod_sftp"),
    ("220 (vsFTPd 3.0.5)", "vsftpd 3.0.5"),
    ("220 ProFTPD 1.3.8b Server (Debian) [::ffff:10.0.0.5]", "ProFTPD 1.3.8b"),
    ("220-FileZilla Server 1.8.1", "FileZilla Server 1.8.1"),
    ("220 Microsoft FTP Service", "Microsoft FTP"),
    ("220 mail.example.com ESMTP Exim 4.96 Sat, 29 Nov 2026", "Exim 4.96"),
    ("220 mail.example.com ESMTP Postfix (Ubuntu)", "Postfix"),
    ("220 mx Microsoft ESMTP MAIL Service ready", "Microsoft Exchange"),
    ("* OK [CAPABILITY IMAP4rev1] Dovecot (Ubuntu) ready.", "Dovecot"),
    ("RFB 003.008", "RFB 003.008"),
])
def test_banners_name_their_product(banner, version):
    assert net.product(banner) == version


@pytest.mark.parametrize("banner", [None, "", "HTTP/1.1 200 OK", "+OK", "220 ready"])
def test_banners_that_say_nothing_name_nothing(banner):
    assert net.product(banner) is None


def test_a_hostile_banner_cannot_smuggle_controls_into_the_version():
    assert net.product("SSH-2.0-OpenSSH_9.6\x1b[31m") == "OpenSSH 9.6"


@pytest.mark.parametrize("header, version", [
    ("nginx/1.24.0 (Ubuntu)", "nginx 1.24.0"),
    ("Apache/2.4.58 (Ubuntu)", "Apache 2.4.58"),
    ("Microsoft-IIS/10.0", "Microsoft-IIS 10.0"),
    ("nginx", "nginx"),
    ("cloudflare", "cloudflare"),
    ("   ", None),
    (None, None),
    ("(none)", None),
])
def test_server_headers_name_their_product(header, version):
    assert net.server_product(header) == version


def test_probe_port_records_the_version_its_banner_gives():
    with service(b"SSH-2.0-OpenSSH_9.6p1 Debian\r\n") as port:
        result = net.probe_port("127.0.0.1", port)
    assert result.version == "OpenSSH 9.6p1"


# --- Page titles ----------------------------------------------------------------

def answer(response: bytes, close: bool = True) -> tuple[dict | None, bytes]:
    """Run http_probe against a socket pair whose far end sends ``response``."""
    near, far = socket.socketpair()
    heard = []

    def serve():
        heard.append(far.recv(4096))
        far.sendall(response)
        if close:
            far.close()

    worker = threading.Thread(target=serve)
    worker.start()
    try:
        return net.http_probe(near, "example.test", timeout=2), b"".join(heard)
    finally:
        worker.join()
        near.close()
        far.close()


PAGE = (b"HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\n\r\n"
        b"<html><head><TITLE lang=en>  Router &amp; Modem\n login </TITLE></head></html>")


def test_the_probe_is_a_get_and_reads_the_title():
    http, heard = answer(PAGE)
    assert heard.startswith(b"GET / HTTP/1.1\r\n")
    assert http["status"] == 200 and http["title"] == "Router & Modem login"


def test_a_title_in_another_charset_is_decoded():
    page = (b"HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=iso-8859-1\r\n\r\n"
            b"<title>Caf\xe9</title>")
    assert answer(page)[0]["title"] == "Café"


def test_an_unknown_charset_falls_back_to_utf8():
    page = (b"HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=x-made-up\r\n\r\n"
            b"<title>ok</title>")
    assert answer(page)[0]["title"] == "ok"


@pytest.mark.parametrize("page", [
    b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"title\": 1}",
    b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<html>no title here</html>",
    b"HTTP/1.1 204 No Content\r\n\r\n",
])
def test_no_title_means_none(page):
    assert answer(page)[0]["title"] is None


def test_a_title_cannot_carry_control_characters():
    page = (b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n"
            b"<title>a\x1b[2Jb&#27;c</title>")
    title = answer(page)[0]["title"]
    assert "\x1b" not in title and title.startswith("a[2Jb")


def test_a_server_that_keeps_the_connection_open_does_not_hold_the_probe():
    """It stops at Content-Length rather than waiting out the timeout."""
    page = (b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 12\r\n\r\n"
            b"<html></html>")
    import time
    started = time.monotonic()
    http, _ = answer(page, close=False)
    assert http["title"] is None and time.monotonic() - started < 1.5


def test_the_web_server_names_itself_when_the_banner_did_not():
    result = PortResult(80, "open", "http", banner="HTTP/1.1 200 OK",
                        http={"status": 200, "headers": {"server": "nginx/1.24.0"}})
    net._note_version(result)
    assert result.version == "nginx 1.24.0"
    ssh = PortResult(22, "open", "ssh", version="OpenSSH 9.6p1",
                     http={"status": 200, "headers": {"server": "x/1"}})
    net._note_version(ssh)
    assert ssh.version == "OpenSSH 9.6p1"


# --- Where they show up ---------------------------------------------------------

def render(renderable, width: int = 140) -> str:
    console = Console(file=io.StringIO(), theme=THEME, width=width, record=True)
    console.print(renderable)
    return console.export_text()


def test_the_port_table_shows_versions_and_prefers_a_title_to_a_status_line():
    out = render(ui.port_table([
        PortResult(22, "open", "ssh", 1.0, "SSH-2.0-OpenSSH_9.6p1", version="OpenSSH 9.6p1"),
        PortResult(80, "open", "http", 1.0, "HTTP/1.1 200 OK", version="nginx 1.24.0",
                   http={"status": 200, "headers": {}, "title": "[b]Welcome[/b]"}),
    ]))
    assert "VERSION" in out and "OpenSSH 9.6p1" in out and "nginx 1.24.0" in out
    assert "[b]Welcome[/b]" in out and "HTTP/1.1 200 OK" not in out


def test_no_version_column_when_nothing_has_one():
    assert "VERSION" not in render(ui.port_table([PortResult(80, "open", "http", 1.0)]))


def test_the_scan_inspects_before_it_reports_and_only_when_asked(monkeypatch):
    inspected = []
    def one_open_port(*args, **kwargs):
        yield PortResult(80, "open", "http", 1.0)

    monkeypatch.setattr(cli, "scan_ports", one_open_port)
    monkeypatch.setattr(cli, "inspect_ports",
                        lambda target, ports, rate=None: inspected.append(ports))
    console = Console(file=io.StringIO(), theme=THEME, width=120)
    cli.do_scan(console, TARGET, [80], 10, 0.1, True)
    assert inspected == []
    cli.do_scan(console, TARGET, [80], 10, 0.1, True, inspect=True)
    assert [r.port for r in inspected[0]] == [80]


def test_exports_carry_versions_and_titles(tmp_path):
    view = ui.ScanView(target=TARGET, total=1)
    view.record(PortResult(80, "open", "http", 1.0, "HTTP/1.1 200 OK", version="nginx 1.24.0",
                           http={"status": 200, "headers": {}, "title": "=cmd()"}))
    console = Console(file=io.StringIO(), theme=THEME, width=120)
    exports.export_results(console, TARGET, view, str(tmp_path / "a.json"), str(tmp_path / "a.csv"),
                       markdown_path=str(tmp_path / "a.md"))
    import csv
    import json
    data = json.loads((tmp_path / "a.json").read_text(encoding="utf-8"))
    assert data["open_ports"][0]["version"] == "nginx 1.24.0"
    assert data["open_ports"][0]["http"]["title"] == "=cmd()"
    row = next(csv.DictReader((tmp_path / "a.csv").open(encoding="utf-8")))
    assert row["version"] == "nginx 1.24.0" and row["title"] == "'=cmd()"
    assert "`nginx 1.24.0`" in (tmp_path / "a.md").read_text(encoding="utf-8")
