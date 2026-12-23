"""The window: who may talk to it, and that its buttons are the commands they say they are."""

import http.client
import json
import re
import subprocess
import sys
import threading
import time
import types

import pytest

from redscan import app, cli
from redscan.opsec import cli as commands, store


@pytest.fixture
def window(monkeypatch):
    server, address = app.serve()
    threading.Thread(target=server.serve_forever, daemon=True).start()
    ran = []

    def start(self, argv, job):
        ran.append(argv)
        return {"code": 0, "data": {}, "text": ""}
    monkeypatch.setattr(app.Window, "_start", start)

    def ask(method, path, body=None, **headers):
        connection = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=10)
        sent = {"X-Redscan": server.window.key} | {
            name.replace("_", "-"): value for name, value in headers.items()}
        connection.request(method, path, None if body is None else json.dumps(body),
                           {name: value for name, value in sent.items() if value is not None})
        reply = connection.getresponse()
        return reply.status, reply.read(), reply.headers
    ask.ran, ask.address, ask.server = ran, address, server
    yield ask
    server.shutdown()
    server.server_close()


def test_it_answers_this_computer_only(window):
    assert window.server.server_address[0] == "127.0.0.1"
    assert re.fullmatch(r"http://127\.0\.0\.1:\d+/#key=[\w-]{40,}", window.address)


def test_without_the_key_nothing_runs(window):
    asked = {"tool": "checkup"}
    for key in (None, "", "x", window.server.window.key[:-1], "\xe9"):
        assert window("POST", "/api/run", asked, X_Redscan=key)[0] == 403
    assert window.ran == []
    assert window("POST", "/api/run", asked)[0] == 200 and window.ran == [
        ["checkup", "--json", "-"]]


def test_a_site_that_points_its_name_here_gets_nothing(window):
    for host in ("evil.example", f"evil.example:{window.server.server_port}", "127.0.0.1",
                 f"localhost:{window.server.server_port}"):
        assert window("GET", "/", Host=host)[0] == 404
        assert window("POST", "/api/run", {"tool": "checkup"}, Host=host)[0] == 403
    assert window.ran == []


def test_the_page_may_load_only_its_own_files_and_holds_no_key(window):
    for path in ("/", "/app.js", "/app.css", "/icon.svg"):
        status, body, headers = window("GET", path, X_Redscan=None)
        assert status == 200 and window.server.window.key.encode() not in body
        assert "default-src 'none'" in headers["Content-Security-Policy"]
        assert "frame-ancestors 'none'" in headers["Content-Security-Policy"]
        assert headers["Cross-Origin-Resource-Policy"] == "same-origin"
    for path in ("/../app.py", "/web/app.js", "/app.py", "/%2e%2e/app.py", "/?x"):
        assert window("GET", path)[0] == 404


def test_the_page_puts_nothing_in_as_html():
    script = (app.WEB / "app.js").read_text("utf-8")
    assert not re.search(r"innerHTML|outerHTML|insertAdjacentHTML|document\.write|eval\(", script)


@pytest.mark.parametrize("body", [{}, {"tool": "format"}, {"tool": ["x"]}, {"tool": "link"},
                                  {"tool": "link", "values": {"url": "--json"}},
                                  {"tool": "link", "values": {"url": "  "}},
                                  {"tool": "scan", "values": {"target": "x", "ports": "1;calc"}},
                                  {"tool": "name", "values": {"mac": "x", "name": "y"}}, [], 3,
                                  {"tool": "link", "values": {"url": "a" * 70_000}}])
def test_what_it_does_not_know_is_refused(window, body):
    status, said, _ = window("POST", "/api/run", body)
    assert status == 400 and json.loads(said)["error"] and window.ran == []


def test_a_password_never_reaches_a_command_line(window, monkeypatch):
    monkeypatch.setattr(app, "times_leaked", lambda password: 3 if password == "hunter2" else 0)
    status, said, _ = window("POST", "/api/run", {"tool": "password",
                                                  "values": {"password": "hunter2"}})
    assert json.loads(said)["data"] == {"leaked": 3} and window.ran == []


SAMPLE = {"file": "C:\\some folder\\a.csv", "folder": "C:\\some folder", "check": True,
          "choice": "1-1024", "text": "example.com"}


@pytest.mark.parametrize("tool", [tool for tool in app.TOOLS
                                  if tool.name not in ("password", "ping")],
                         ids=lambda tool: tool.name)
def test_every_button_is_a_command_the_terminal_takes(tool):
    argv = app.words(tool, {field.name: SAMPLE[field.kind] for field in tool.fields})
    if tool.name == "scan":
        args = cli.build_parser().parse_intermixed_args(argv)
        assert args.targets == ["example.com"] and args.ports == "1-1024" and args.json == "-"
        return
    assert argv[0] == tool.name
    args = commands._parser(tool.name).parse_args(argv[1:])
    assert not tool.json or args.json == "-"


def test_ping_is_the_terminals_ping():
    [tool] = [tool for tool in app.TOOLS if tool.name == "ping"]
    args = cli.build_parser().parse_args(app.words(tool, {"target": "mail", "count": "20"}))
    assert (args.ping_only, args.targets, args.count, args.tcp_ping) == (True, ["mail"], 20, None)
    args = cli.build_parser().parse_args(app.words(tool, {"target": "example.com", "port": "443"}))
    assert args.tcp_ping == 443 and args.json == "-"
    for bad in ({"target": ""}, {"target": "--nuke"}, {"target": "x", "count": "0"}):
        with pytest.raises(ValueError):
            app.words(tool, bad)


def test_ping_answers_the_window():
    said = app.Window().run({"tool": "ping", "values": {"target": "127.0.0.1", "count": "4"}})
    assert said["data"]["sent"] == 4 and len(said["data"]["replies"]) == 4
    said = app.Window().run({"tool": "ping", "values": {"target": "127.0.0.1", "port": "x"}})
    assert said["code"] and said["data"] is None and said["text"]


def test_only_the_look_from_outside_starts_by_itself(window):
    tools = json.loads(window("POST", "/api/tools", {})[1])["tools"]
    assert [tool["name"] for tool in tools if tool["auto"]] == ["exposed"]


def test_a_double_click_opens_the_window_and_a_terminal_the_menu(monkeypatch):
    ran = []
    monkeypatch.setattr(commands, "main", lambda argv: ran.append(argv) or 0)
    monkeypatch.setattr(cli, "interactive", lambda console, args: ran.append("menu") or 0)
    assert not cli.double_clicked()                             # never when it runs from source
    cli.main([])
    monkeypatch.setattr(cli, "double_clicked", lambda: True)
    cli.main([])
    assert ran == ["menu", ["app"]]


def test_a_real_command_answers_the_window(monkeypatch):
    said = app.Window().run({"tool": "link", "values": {"url": "https://paypal.com@evil.ru/?a=1&b"}})
    assert said["code"] == 1 and "evil.ru" in json.dumps(said["data"])
    said = app.Window().run({"tool": "mail", "values": {"path": str(store.HOME / "none.eml")}})
    assert said["code"] == 2 and said["data"] is None and "none.eml" in said["text"]


def test_a_command_can_be_stopped():
    window = app.Window()
    done = []
    running = threading.Thread(target=lambda: done.append(window.run(
        {"tool": "scan", "values": {"target": "192.0.2.1", "ports": "1-65535"}, "job": "7"})))
    running.start()
    while not window.jobs and running.is_alive():
        pass
    assert window.stop({"job": "7"}) == {"stopped": True}
    running.join(10)
    assert not running.is_alive() and done[0]["code"] != 0 and not window.jobs


def test_stopping_a_command_stops_what_it_started_too():
    # Most checks ask PowerShell, and one that is stopped shouldn't leave it running.
    child = "import time; print('up', flush=True); time.sleep(20)"
    job = subprocess.Popen([sys.executable, "-c", "import subprocess, sys; "
                            f"subprocess.run([sys.executable, '-c', {child!r}])"],
                           stdout=subprocess.PIPE, start_new_session=True)
    job.stdout.readline()
    window = app.Window()
    window.jobs["7"] = job
    window.stop({"job": "7"})
    since = time.monotonic()
    job.communicate()
    assert time.monotonic() - since < 10


def test_a_computer_that_slept_finds_its_window_still_working(monkeypatch):
    clock, rounds = [0.0], []

    def sleep(seconds):
        rounds.append(clock[0])
        clock[0] += 36_000 if len(rounds) == 5 else seconds
    monkeypatch.setattr(app, "time", types.SimpleNamespace(monotonic=lambda: clock[0], sleep=sleep))
    # A window that is closed twenty rounds later.
    monkeypatch.setattr(app, "_open", lambda address: types.SimpleNamespace(
        poll=lambda: 0 if len(rounds) > 25 else None))
    app.run()
    assert len(rounds) == 26


def test_another_account_on_this_computer_gets_nothing_even_with_the_key(window, monkeypatch,
                                                                         tmp_path):
    table = tmp_path / "tcp"
    monkeypatch.setattr(app, "LINKS", table)
    monkeypatch.setattr(app.os, "getuid", lambda: 1000, raising=False)
    port = window.server.server_port
    for uid, status in ((1000, 200), (1001, 403), (0, 403)):
        connection = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        connection.connect()
        mine = connection.sock.getsockname()[1]
        table.write_text(
            "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  "
            "timeout inode\n"
            f"   0: 0100007F:{port:04X} 0100007F:{mine:04X} 01 00000000:00000000 00:00000000 "
            "00000000  1000        0 1 1 0 20 4 0 10 -1\n"
            f"   1: 0100007F:{mine:04X} 0100007F:{port:04X} 01 00000000:00000000 00:00000000 "
            f"00000000  {uid}        0 2 1 0 20 4 0 10 -1\n")
        connection.request("POST", "/api/alive", "{}", {"X-Redscan": window.server.window.key})
        assert connection.getresponse().status == status
