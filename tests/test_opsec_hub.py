"""The hub, the daily watch, and the three commands that look around now."""

import json
import os
import time
import types
from datetime import datetime, timedelta

import pytest

from redscan import cli, net
from redscan.opsec import checkup, cli as commands, connections, devices, guard, hacked, hub, store
from redscan.opsec.base import Check

FINE = Check("ok", "Firewall", "on")
WRONG = Check("fix", "SSH key", "~/.ssh/id has no passphrase", "ssh-keygen -p")
TRAP = Check("bad", "thing (app)", "changed since Maker signed it")
ASKED = Check("look", "Thing (app)", "not signed", "Turn it off.")


@pytest.fixture
def parts(monkeypatch):
    parts = {"pc": lambda: [FINE, WRONG], "startup": lambda: [ASKED]}
    monkeypatch.setattr(checkup, "parts", lambda: parts)
    monkeypatch.setattr(guard, "is_on", lambda: False)
    return parts


def broken():
    raise OSError("Windows took too long to answer")


# --- hub -------------------------------------------------------------------------------

def test_the_hub_shows_every_area_and_what_to_fix_first(parts, capsys):
    hub.remember("exposed", [Check("fix", "Port 445 (smb)", "open to the whole internet", "Close.")])
    parts["startup"] = lambda: [ASKED, TRAP]
    assert cli.main(["hub"]) == 1
    said = capsys.readouterr().out
    assert "This computer            2 to fix, 1 to look at" in said
    assert "Seen from the internet   1 to fix" in said and "Your passwords           never" in said
    first = said.partition("Fix first:")[2]
    assert first.index("thing (app)") < first.index("SSH key") < first.index("Port 445")
    assert "Thing (app): not signed" not in first


def test_the_hub_says_what_is_new_since_last_time_only(parts, capsys):
    cli.main(["hub"])
    assert "New since" not in capsys.readouterr().out                   # nothing to compare with
    parts["startup"] = lambda: [ASKED, TRAP]
    cli.main(["hub"])
    new = capsys.readouterr().out.partition("New since")[2].partition("Fix first")[0]
    assert "thing (app)" in new and "SSH key" not in new
    cli.main(["hub"])
    assert "New since" not in capsys.readouterr().out


def test_a_part_that_fails_once_is_not_all_new_the_next_time(parts, capsys):
    cli.main(["hub"])
    whole, parts["startup"] = parts["startup"], broken
    cli.main(["hub"])
    assert "took too long" in capsys.readouterr().out
    parts["startup"] = whole
    cli.main(["hub"])
    assert "New since" not in capsys.readouterr().out


def test_an_old_result_asks_to_be_looked_at_again(monkeypatch):
    now = datetime(2026, 12, 22, 9)
    kept = {"logins": {"when": f"{now - timedelta(days=91):%Y-%m-%d %H:%M}", "checks": []},
            "exposed": {"when": f"{now - timedelta(days=1):%Y-%m-%d %H:%M}", "checks": []},
            "devices": {"when": "nonsense", "checks": [{}]}}
    rows = {row["name"]: row for row in hub.build({}, {}, {}, "", kept, None, now)["areas"]}
    assert rows["logins"]["state"] == "look" and "91 days ago, time to" in rows["logins"]["when"]
    assert rows["exposed"]["state"] == "ok" and rows["exposed"]["when"] == "yesterday"
    assert rows["devices"]["state"] == "never" and "guard" not in rows


@pytest.mark.parametrize("text", ["", "{", "[]", "{\"parts\": 3}", "{\"parts\": [\"pc\"], "
                                  "\"checks\": [{\"part\": \"x\"}], \"when\": \"\"}"])
def test_a_damaged_memory_is_an_empty_one(parts, home, text):
    home.mkdir()
    for name in ("hub", "checkup", "guard"):
        (home / f"{name}.json").write_text(text)
    assert cli.main(["hub"]) == 1 and cli.main(["guard", "run"]) == 0


def test_the_hub_saves_as_json(parts, tmp_path):
    out = tmp_path / "hub.json"
    cli.main(["hub", "--json", str(out)])
    said = json.loads(out.read_text("utf-8"))
    assert said["command"] == "hub" and [row["name"] for row in said["todo"]] == ["SSH key"]


# --- guard -----------------------------------------------------------------------------

def test_the_daily_watch_notes_then_tells_only_what_is_new(parts, monkeypatch, capsys):
    told = []
    monkeypatch.setattr(commands, "on_windows", lambda: True)
    monkeypatch.setattr(guard, "powershell", lambda script, given: told.append(given) or
                        {"shown": True})
    assert cli.main(["guard", "run"]) == 0 and not told
    assert cli.main(["guard", "run"]) == 0 and not told
    parts["pc"] = lambda: [FINE, WRONG, Check("ok", "Network", "Cafe is treated as public")]
    assert cli.main(["guard", "run"]) == 0 and not told                  # fine, so no news
    parts["startup"] = lambda: [ASKED, Check("ok", "New app (app)", "Some Maker")]
    assert cli.main(["guard", "run"]) == 1
    assert "1 new thing on" in told[0]["title"] and "New app (app)" in told[0]["text"]
    assert cli.main(["guard", "run"]) == 0 and len(told) == 1


def test_looking_at_the_hub_does_not_hide_news_from_the_watch(parts, monkeypatch):
    monkeypatch.setattr(commands, "on_windows", lambda: False)
    cli.main(["guard", "run"])
    parts["startup"] = lambda: [ASKED, TRAP]
    cli.main(["hub"])
    assert cli.main(["guard", "run"]) == 1


def test_a_time_that_is_none_is_refused_before_anything_is_set(monkeypatch, capsys):
    monkeypatch.setattr(commands, "on_windows", lambda: True)
    monkeypatch.setattr(guard, "powershell", lambda *_: pytest.fail("it asked Windows"))
    for at in ("25:00", "noon", "9:5", "12:00; calc"):
        assert cli.main(["guard", "on", "--at", at]) == 2
    assert "isn't a time" in capsys.readouterr().out


def test_the_task_is_set_up_with_the_time_as_data(parts, monkeypatch, capsys):
    asked = []
    monkeypatch.setattr(commands, "on_windows", lambda: True)
    monkeypatch.setattr(guard, "powershell", lambda script, given: asked.append(given) or
                        {"added": True})
    assert cli.main(["guard", "on", "--at", "18:30"]) == 0
    assert asked[0]["at"] == "18:30" and asked[0]["arguments"].endswith("guard run")
    assert "Every day at 18:30" in capsys.readouterr().out and store.load("guard")
    monkeypatch.setattr(guard, "powershell", lambda script, given: {"added": False})
    assert cli.main(["guard", "on"]) == 2


# --- connections -----------------------------------------------------------------------

def row(name, path, to="93.184.215.14", port=443):
    return {"name": name, "path": path, "to": to, "port": port}


APPS = "C:\\Apps\\"


def test_programs_are_judged_by_who_made_them_and_where_they_run():
    rows = [row("good.exe", APPS + "good.exe"), row("good.exe", APPS + "good.exe", "2606:4700::1"),
            row("home.exe", APPS + "home.exe", "192.168.1.9"), row("me.exe", APPS + "me.exe", "::1"),
            row("mapped.exe", APPS + "mapped.exe", "::ffff:10.0.0.2"),
            row("own.exe", APPS + "own.exe"), row("cut.exe", APPS + "cut.exe"),
            row("dl.exe", "C:\\Users\\jo\\Downloads\\dl.exe"),
            row("powershell.exe", "C:\\Windows\\powershell.exe"),
            row("mine.exe", APPS + "mine.exe", port=3333), row("System", "")]
    signed = {APPS + name: ("Valid", "Maker") for name in ("good.exe", "mine.exe")} | {
        APPS + "own.exe": ("NotSigned", ""), APPS + "cut.exe": ("HashMismatch", "Maker"),
        "C:\\Users\\jo\\Downloads\\dl.exe": ("Valid", "Maker"),
        "C:\\Windows\\powershell.exe": ("Valid", "Microsoft Windows")}
    checks, talks = connections.judge(rows, signed)
    assert {check.name: check.state for check in checks} == {
        "cut.exe": "bad", "dl.exe": "look", "mine.exe": "look", "own.exe": "look",
        "powershell.exe": "look", "System": "info", "good.exe": "ok"}
    assert checks[0].name == "cut.exe" and checks[-1].name == "good.exe"
    assert talks["good.exe"] == ["[2606:4700::1]:443", "93.184.215.14:443"]


def test_connections_are_told_with_where_they_go(monkeypatch, capsys):
    monkeypatch.setattr(commands, "on_windows", lambda: True)
    monkeypatch.setattr(connections, "powershell", lambda script: [row("own.exe", APPS + "own.exe")])
    monkeypatch.setattr(connections, "signatures", lambda paths: {})
    assert cli.main(["connections"]) == 0
    said = capsys.readouterr().out
    assert "own.exe: not signed" in said and "It talks to 93.184.215.14:443" in said


# --- devices ---------------------------------------------------------------------------

WINDOWS = """
Interface: 192.168.1.20 --- 0x3
  Internet Address      Physical Address      Type
  192.168.1.1           a4-11-62-00-00-01     dynamic
  192.168.1.7           da-a1-19-00-00-02     dynamic
  192.168.1.255         ff-ff-ff-ff-ff-ff     static
  224.0.0.22            01-00-5e-00-00-16     static
  172.17.0.2            a4-11-62-00-00-09     dynamic
"""
LINUX = """IP address       HW type     Flags       HW address            Mask     Device
192.168.1.1      0x1         0x2         a4:11:62:00:00:01     *        wlan0
192.168.1.9      0x1         0x0         00:00:00:00:00:00     *        wlan0
"""
MAC = "? (192.168.1.1) at a4:11:62:0:0:1 on en0 ifscope [ethernet]\n" \
      "? (192.168.1.8) at (incomplete) on en0 ifscope [ethernet]\n"


@pytest.fixture
def network(monkeypatch):
    said = {"table": WINDOWS}
    monkeypatch.setattr(net, "local_ip", lambda ipv6=False: "192.168.1.20")
    monkeypatch.setattr(devices, "_table", lambda: said["table"])
    monkeypatch.setattr(net, "discover_hosts", lambda ips, timeout_ms: [
        net.Host("192.168.1.1", net.Pong(0, 1.0), "router.lan")])
    return said


@pytest.mark.parametrize("table", [WINDOWS, LINUX, MAC])
def test_the_router_is_found_in_every_systems_table(network, table):
    network["table"] = table
    found = {device.mac: device for device in devices.sweep()}
    assert found["a4:11:62:00:00:01"].name == "router.lan"
    assert len(found) == (2 if table == WINDOWS else 1)


def test_a_device_is_new_once_and_can_be_named(network, capsys):
    assert cli.main(["devices"]) == 0                       # the first look: nothing is new yet
    said = capsys.readouterr().out
    assert "router.lan: 192.168.1.1" in said and "2 devices" in said and "phones do" in said
    network["table"] = WINDOWS + "  192.168.1.30   a4-11-62-00-00-03   dynamic\n"
    assert cli.main(["devices"]) == 1
    assert " ?   No name: new: 192.168.1.30, a4:11:62:00:00:03" in capsys.readouterr().out
    assert cli.main(["devices", "--name", "A4-11-62-00-00-03", "Printer"]) == 0
    assert cli.main(["devices"]) == 0 and "ok   Printer: 192.168.1.30" in capsys.readouterr().out
    assert cli.main(["devices", "--name", "a4:11:62:00:00:99", "Ghost"]) == 2


def test_another_network_does_not_make_everything_new(network):
    cli.main(["devices"])
    network["table"] = "  192.168.1.50   a4-11-62-00-00-50   dynamic\n"
    assert cli.main(["devices"]) == 0


@pytest.mark.parametrize("mine", ["127.0.0.1", "93.184.215.14"])
def test_only_a_home_network_is_asked(network, monkeypatch, mine):
    monkeypatch.setattr(net, "local_ip", lambda ipv6=False: mine)
    monkeypatch.setattr(net, "discover_hosts", lambda *_: pytest.fail("it swept"))
    assert cli.main(["devices"]) == 2


# --- hacked ----------------------------------------------------------------------------

def test_first_steps_come_first_and_the_evidence_is_kept(parts, monkeypatch, tmp_path, capsys):
    parts["startup"] = lambda: [TRAP]
    came = tmp_path / "Downloads"
    (came / "deep").mkdir(parents=True)
    (came / "deep" / "new.exe").write_bytes(b"MZ")
    (came / "old.exe").write_bytes(b"MZ")
    (came / "letter.txt").write_text("hi")
    monkeypatch.setattr(hacked, "places", lambda: [came, tmp_path / "none"])
    monkeypatch.setattr(hacked, "on_windows", lambda: False)
    out = tmp_path / "stick"
    out.mkdir()
    assert cli.main(["hacked", "--to", str(out)]) == 1
    said = capsys.readouterr().out
    assert said.index("Cut it off") < said.index("thing (app)")
    assert f"{came / 'deep'}: 1 new, and nothing proves who made it: new.exe" in said
    assert "letter.txt" not in said
    folder, = (path for path in out.iterdir() if path.is_dir())
    kept = json.loads((folder / "evidence.json").read_text("utf-8"))
    assert {os.path.basename(program["path"]) for program in kept["programs"]} == {
        "new.exe", "old.exe"} and len(kept["programs"][0]["sha256"]) == 64
    capsys.readouterr()
    assert cli.main(["seal", str(folder)]) == 0 and "Nothing has changed" in capsys.readouterr().out


def test_parts_of_programs_and_shortcuts_to_them_are_not_new_programs(tmp_path):
    for name in ("Local/App/lib.js", "Local/App/lib.dll", "Roaming/Start Menu/App.lnk",
                 "Downloads/invoice.js", "Local/App/app.exe"):
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_bytes(b"")
    found, _ = hacked.recent([tmp_path], 1)
    assert {path.name for path in found} == {"invoice.js", "app.exe"}


def test_only_recent_programs_count_and_a_huge_folder_is_given_up_on(tmp_path, monkeypatch):
    (tmp_path / "a.exe").write_bytes(b"MZ")
    assert hacked.recent([tmp_path], 1) == ([tmp_path / "a.exe"], True)
    assert hacked.recent([tmp_path], -1) == ([], True)
    assert hacked.recent([tmp_path], 1, seconds=-1) == ([], False)


@pytest.fixture
def stick(parts, monkeypatch, tmp_path):
    """Where the evidence goes, on a computer with one empty Downloads folder."""
    (tmp_path / "Downloads").mkdir()
    monkeypatch.setattr(hacked, "places", lambda: [tmp_path / "Downloads"])
    monkeypatch.setattr(hacked, "on_windows", lambda: False)
    out = tmp_path / "stick"
    out.mkdir()
    return out


def test_downloads_are_searched_before_time_runs_out(tmp_path, monkeypatch):
    for name in ("Downloads", "Desktop", "Local"):
        (tmp_path / name).mkdir()
        (tmp_path / name / f"{name}.exe").write_bytes(b"MZ")
    clock = iter(range(100))
    monkeypatch.setattr(hacked, "time", types.SimpleNamespace(
        time=time.time, monotonic=lambda: next(clock)))
    found, all_read = hacked.recent([tmp_path / name for name in ("Downloads", "Desktop", "Local")],
                                    1, seconds=1.5)
    assert [path.name for path in found] == ["Downloads.exe"] and not all_read


def test_a_search_cut_short_is_never_told_as_a_whole_one(stick, monkeypatch, capsys):
    monkeypatch.setattr(hacked, "recent", lambda *_: ([], False))
    cli.main(["hacked", "--to", str(stick)])
    assert "new programs: " in capsys.readouterr().out


def test_every_new_program_is_judged_however_many_there_are(stick, monkeypatch, capsys):
    came = [stick.parent / "Downloads" / f"{number}.exe" for number in range(650)]
    for path in came:
        path.write_bytes(b"MZ")
    monkeypatch.setattr(hacked, "recent", lambda *_: (came, True))
    monkeypatch.setattr(hacked, "on_windows", lambda: True)
    monkeypatch.setattr(hacked, "powershell", lambda script: {})
    monkeypatch.setattr(hacked.connections, "look", lambda: ([], {}))
    monkeypatch.setattr(hacked, "signatures", lambda paths: {
        path: ("NotSigned", "") if path.endswith("649.exe") else ("Valid", "Maker")
        for path in paths})
    cli.main(["hacked", "--to", str(stick)])
    said = capsys.readouterr().out
    assert "1 new, and nothing proves who made it: 649.exe" in said and "new programs: " not in said
    folder, = (path for path in stick.iterdir() if path.is_dir())
    assert len(json.loads((folder / "evidence.json").read_text("utf-8"))["programs"]) == 650


def test_programs_windows_would_not_judge_are_not_called_unsigned(stick, monkeypatch, capsys):
    came = stick.parent / "Downloads" / "a.exe"
    came.write_bytes(b"MZ")
    monkeypatch.setattr(hacked, "on_windows", lambda: True)
    monkeypatch.setattr(hacked, "powershell", lambda script: {})
    monkeypatch.setattr(hacked.connections, "look", lambda: ([], {}))
    monkeypatch.setattr(hacked, "signatures", lambda paths: broken())
    cli.main(["hacked", "--to", str(stick)])
    said = capsys.readouterr().out
    assert "signatures: Windows took too long" in said and "nothing proves" not in said


def test_a_place_that_cannot_hold_the_evidence_is_told_before_the_search(stick, monkeypatch, capsys):
    monkeypatch.setattr(hacked, "collect", lambda days: pytest.fail("it looked first"))
    assert cli.main(["hacked", "--to", str(stick / "gone")]) == 2
    assert "gone" in capsys.readouterr().out


def test_a_program_that_comes_and_goes_is_news_once(parts, capsys):
    for command, new in ((["guard", "run"], "own.exe"), (["hub"], "New since")):
        parts["connections"] = lambda: []
        cli.main(command)
        told = []
        for online in (True, False, True):
            parts["connections"] = lambda online=online: [Check("look", "own.exe", "not signed")] \
                if online else []
            capsys.readouterr()
            cli.main(command)
            told.append(new in capsys.readouterr().out)
        assert told == [True, False, False], command


def test_a_dangerous_program_that_comes_back_is_news_again(parts):
    parts["connections"] = lambda: []
    cli.main(["guard", "run"])
    told = []
    for online in (True, False, True):
        parts["connections"] = lambda online=online: [TRAP] if online else []
        told.append(cli.main(["guard", "run"]))
    assert told == [1, 0, 1]


def test_turning_the_watch_on_again_hides_no_news(parts, monkeypatch):
    monkeypatch.setattr(commands, "on_windows", lambda: True)
    monkeypatch.setattr(guard, "powershell", lambda script, given: {"added": True, "shown": True})
    cli.main(["guard", "on"])
    parts["startup"] = lambda: [ASKED, TRAP]
    cli.main(["guard", "on", "--at", "18:30"])
    assert cli.main(["guard", "run"]) == 1


def test_an_answer_that_cannot_be_kept_is_still_given(parts, network, monkeypatch, capsys):
    monkeypatch.setattr(commands, "on_windows", lambda: True)
    monkeypatch.setattr(connections, "powershell", lambda script: [row("own.exe", APPS + "own.exe")])
    monkeypatch.setattr(connections, "signatures", lambda paths: {})
    monkeypatch.setattr(store, "save", lambda *_: broken())
    assert cli.main(["connections"]) == 0 and "own.exe: not signed" in capsys.readouterr().out
    assert cli.main(["devices"]) == 0 and "router.lan" in capsys.readouterr().out
    assert cli.main(["hub"]) == 1 and "SSH key" in capsys.readouterr().out
