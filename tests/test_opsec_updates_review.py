"""Outdated programs, backups, website permissions, and the questions no program can answer."""

import json
import os
import re
import sqlite3
import subprocess
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from test_app import window  # noqa: F401  the app's server, asked over HTTP

from redscan import app, cli
from redscan.opsec import backup, checkup, cli as commands, hub, places, review, sites, store, updates

NOW = datetime(2026, 12, 22, 12, 0)


# --- updates ---------------------------------------------------------------------------

def table(*rows, headings=("Name", "Id", "Version", "Available")):
    widths = [max(len(row[n]) for row in (headings, *rows)) + 1 for n in range(4)]
    lines = ["".join(cell.ljust(width) for cell, width in zip(row, widths)).rstrip()
             for row in (headings, *rows)]
    return "\r\n".join([lines[0], "-" * sum(widths), *lines[1:]])


def test_it_reads_winget_in_any_language_and_past_its_spinner():
    rows = [("WinRAR 7.13 (64-bit)", "RARLab.WinRAR", "7.13.0", "7.30.0"),
            ("Notepad++ (64-bit x64)", "Notepad++.Notepad++", "8.9.3", "8.9.9.1")]
    said = "\r   - \r   \\ \r" + table(*rows, headings=("Name", "ID", "Version", "Verf\xfcgbar"))
    said += "\r\n2 Aktualisierungen verf\xfcgbar.\r\n"
    assert [tuple(row) for row in updates.read(said)] == rows


def test_a_second_table_has_columns_of_its_own():
    said = table(("App", "Maker.App", "1.0", "2.0")) + "\r\n1 upgrades available.\r\n\r\n" \
        "The following packages need explicit targeting:\r\n" \
        + table(("Another program", "Other.Program", "3.0", "4.0")) + "\r\n"
    assert [row.id for row in updates.read(said)] == ["Maker.App", "Other.Program"]


def test_a_wide_name_does_not_shift_the_columns():
    # Six columns wide on the terminal, three characters in the text.
    said = "Name     Id        Version Available\r\n" + "-" * 40 + \
        "\r\n\u5fae\u4fe1\u7248   Ten.Chat  1.0     2.0\r\n"
    assert updates.read(said) == [("\u5fae\u4fe1\u7248", "Ten.Chat", "1.0", "2.0")]


def test_programs_that_open_things_from_the_internet_come_first():
    checks = updates.judge([updates.Update("Aardvark", "Some.Tool", "1", "2"),
                            updates.Update("WinRAR", "RARLab.WinRAR", "7.13", "7.30"),
                            updates.Update("Roblox", "Roblox.Roblox", "Unknown", "0.747"),
                            updates.Update("Chrome", "Google.Chrome", "< 140", "141")])
    assert [(check.state, check.name) for check in checks] == [
        ("fix", "WinRAR"), ("info", "Aardvark"), ("info", "Chrome"), ("info", "Roblox")]
    assert checks[0].fix == "winget upgrade --id RARLab.WinRAR --exact"
    assert checks[2].fix == checks[3].fix == ""           # it may be the newest one already


def winget(monkeypatch, out, code=0):
    monkeypatch.setattr(updates, "program", lambda name: f"{name}.exe")
    monkeypatch.setattr(updates.subprocess, "run", lambda *a, **k: subprocess.CompletedProcess(
        a[0], code, out.encode("utf-8"), b""))


def test_updates_tells_the_hub_in_one_line(monkeypatch, capsys):
    monkeypatch.setattr(commands, "on_windows", lambda: True)
    winget(monkeypatch, table(*((f"App {n}", f"Mozilla.App{n}", "1.0", "2.0") for n in range(5))))
    assert cli.main(["updates", "--json", "-"]) == 1
    assert len(json.loads(capsys.readouterr().out)["checks"]) == 5
    [kept] = store.load("hub")["updates"]["checks"]
    assert "5 that open" in kept["said"] and "App 0, App 1, App 2 and 2 more" in kept["said"]


def test_when_winget_fails_it_does_not_say_all_is_well(monkeypatch, capsys):
    monkeypatch.setattr(commands, "on_windows", lambda: True)
    winget(monkeypatch, "Failed when searching source: winget\r\n", 0x8a15000f)
    assert cli.main(["updates"]) == 2
    assert "Failed when searching source" in capsys.readouterr().out
    for listed in (table(("App", "Maker.App", "1", "2"), headings=("All", "in", "one", "column"))
                   .replace("Maker.App", "an id?"), "Name Id\r\n" + "-" * 40 + "\r\nApp Maker.App"):
        winget(monkeypatch, listed, 0)                      # a list, but none that can be read
        assert cli.main(["updates"]) == 2
        assert "No program is out of date" not in capsys.readouterr().out

    def nowhere(name):
        raise FileNotFoundError
    monkeypatch.setattr(updates, "program", nowhere)
    assert cli.main(["updates"]) == 2
    assert "Microsoft Store" in capsys.readouterr().out
    assert "updates" not in store.load("hub")


@pytest.mark.parametrize("code", [0x8a150014, 0x8a15002b])
def test_nothing_out_of_date_is_good_news_and_not_a_failure(monkeypatch, capsys, code):
    monkeypatch.setattr(commands, "on_windows", lambda: True)
    winget(monkeypatch, "No installed package found matching input criteria.\r\n", code)
    assert cli.main(["updates"]) == 0
    assert "No program is out of date" in capsys.readouterr().out
    assert store.load("hub")["updates"]["checks"] == []


def test_only_a_programs_id_reaches_the_terminal(monkeypatch):
    ran = []
    monkeypatch.setattr(updates.subprocess, "Popen", lambda argv, **k: ran.append(argv))
    for bad in ("a & calc", "a|b", "--all", "%PATH%", "a b", "", None, 5, "a\nb", 'a"b', "a^b"):
        with pytest.raises(ValueError):
            updates.install(bad)
    assert ran == []
    updates.install("Notepad++.Notepad++")
    assert ran[0][ran[0].index("--id") + 1] == "Notepad++.Notepad++"


# --- backup ----------------------------------------------------------------------------

HOME = {"Desktop": r"C:\Users\jo\OneDrive\Desktop", "Documents": r"C:\Users\jo\OneDrive\Documents"}
AT_HOME = {"Desktop": r"C:\Users\jo\Desktop", "Documents": r"C:\Users\jo\Documents"}


def states(**said):
    base = {"folders": AT_HOME, "onedrive": [], "syncing": False, "history": "", "tools": [],
            "shield": 1}
    return {check.name: check.state for check in
            backup.judge(base | said, NOW.replace(tzinfo=timezone.utc))}


def ticks(days):
    since = NOW.replace(tzinfo=timezone.utc) - timedelta(days=days)
    return str(int((since - datetime(1601, 1, 1, tzinfo=timezone.utc)).total_seconds()) * 10**7)


def test_no_copy_anywhere_is_something_to_fix():
    assert states()["Copies of your files"] == "fix"


def test_onedrive_counts_only_while_it_runs_and_for_what_is_in_it():
    drive = [r"C:\Users\jo\OneDrive"]
    assert states(folders=HOME, onedrive=drive, syncing=True) == {
        "OneDrive": "ok", "Ransomware protection": "ok"}
    assert states(folders=HOME, onedrive=drive)["OneDrive"] == "fix"
    assert states(folders=HOME | {"Pictures": r"D:\Pictures"}, onedrive=drive,
                  syncing=True)["Copies of your files"] == "look"
    beside = {"Desktop": r"C:\Users\jo\OneDrive - old\Desktop"}       # not the one that syncs
    assert states(folders=beside, onedrive=drive, syncing=True)["Copies of your files"] == "fix"


def test_file_history_counts_when_it_ran_lately():
    assert states(history=ticks(2)) == {"File History": "ok", "Ransomware protection": "ok"}
    late = states(history=ticks(90))
    assert late["File History"] == "fix" and late["Copies of your files"] == "fix"
    for never in ("nonsense", "0", "", None):
        assert states(history=never) == {"Copies of your files": "fix", "Ransomware protection": "ok"}


def test_ransomware_protection_is_your_call_and_no_answer_is_no_pass():
    assert states(shield=0)["Ransomware protection"] == "look"
    assert states(shield=None)["Ransomware protection"] == "unknown"


# --- sites -----------------------------------------------------------------------------

def test_it_lists_what_sites_were_allowed_and_nothing_else(tmp_path):
    profile = tmp_path / "chrome" / "Default"
    profile.mkdir(parents=True)
    (profile / "Preferences").write_text(json.dumps({"safebrowsing": {"enabled": False}, "profile": {
        "content_settings": {"exceptions": {
            "notifications": {"https://news.example:443,*": {"setting": 1},
                              "https://no.example:443,*": {"setting": 2}},
            "media_stream_camera": {"https://[*.]meet.example:443,*": {"setting": 1}},
            "media_stream_mic": {"https://meet.example:443,*": {"setting": 1}},
            "popups": {"https://pop.example:443,*": {"setting": 1}}}}}}), "utf-8")
    fox = tmp_path / "firefox" / "abc.default"
    fox.mkdir(parents=True)
    base = sqlite3.connect(fox / "permissions.sqlite")
    base.execute("CREATE TABLE moz_perms (origin TEXT, type TEXT, permission INTEGER)")
    base.executemany("INSERT INTO moz_perms VALUES (?, ?, ?)", [
        ("https://chat.example^userContextId=1", "desktop-notification", 1),
        ("https://no.example", "geo", 2), ("https://x.example", "cookie", 1)])
    base.commit()
    base.close()
    checks = sites.look({"Chrome": tmp_path / "chrome", "Firefox": tmp_path / "firefox"})
    assert [(check.state, check.name, check.said) for check in checks] == [
        ("fix", "Warnings about dangerous sites (Chrome)", "turned off"),
        ("look", "meet.example (Chrome)", "can use your camera, use your microphone"),
        ("look", "news.example (Chrome)", "can send you notifications"),
        ("look", "chat.example (Firefox)", "can send you notifications")]
    assert [path.name for path in fox.iterdir()] == ["permissions.sqlite"]


def test_a_broken_profile_does_not_hide_the_others(tmp_path):
    for name, text in (("One", "{"), ("Two", '{"profile": []}'), ("Three", json.dumps({"profile": {
            "content_settings": {"exceptions": {"geolocation": {
                "http://a.example:80,*": {"setting": 1}}}}}}))):
        (tmp_path / name).mkdir()
        (tmp_path / name / "Preferences").write_text(text, "utf-8")
    assert [(check.state, check.name) for check in sites.look({"Edge": tmp_path})] == [
        ("unknown", "What sites may do (Edge)"), ("look", "http://a.example:80 (Edge)")]


def test_no_permission_at_all_is_said_and_not_left_blank(monkeypatch, capsys):
    monkeypatch.setattr(sites, "look", lambda: [])
    assert cli.main(["sites"]) == 0 and "No website may" in capsys.readouterr().out


# --- review ----------------------------------------------------------------------------

def test_each_question_is_asked_until_it_is_answered(monkeypatch, capsys):
    said = iter(["y", "N", "s", "", *[""] * 50])
    asked = []
    monkeypatch.setattr("builtins.input", lambda text: asked.append(text) or next(said))
    assert cli.main(["review"]) == 0                    # the no was one that is up to you
    assert len(asked) == len(review.QUESTIONS)
    out = capsys.readouterr().out
    assert "Second step on your email: you said yes" in out and "Codes by text message" in out
    assert "Password manager" not in out
    asked.clear()
    cli.main(["review"])
    assert len(asked) == len(review.QUESTIONS) - 3
    asked.clear()
    cli.main(["review", "--again"])
    assert len(asked) == len(review.QUESTIONS)


def test_stopping_halfway_keeps_the_answers_and_tells_the_hub(monkeypatch):
    said = iter(["n"])

    def stop(text):
        try:
            return next(said)
        except StopIteration:
            raise KeyboardInterrupt from None
    monkeypatch.setattr("builtins.input", stop)
    assert cli.main(["review"]) == 130
    assert [check["name"] for check in store.load("hub")["review"]["checks"]] == [
        "Second step on your email", "Questions to answer"]


def test_a_no_reaches_the_hub_and_json_never_asks(monkeypatch, capsys):
    monkeypatch.setattr("builtins.input", lambda text: pytest.fail("it asked"))
    review.answer("mail", "no")
    assert cli.main(["review", "--json", "-"]) == 1
    data = json.loads(capsys.readouterr().out)
    assert data["questions"][0]["answer"] == "no" and not data["questions"][0]["due"]
    built = hub.build({}, {}, {}, "", store.load("hub"), None, datetime.now())
    assert [one["name"] for one in built["todo"]] == ["Second step on your email"]


def test_an_old_answer_is_asked_for_again():
    review.answer("mail", "yes")
    now = datetime.now()
    assert "mail" not in [one.id for one in review.due(now)]
    assert "mail" in [one.id for one in review.due(now + timedelta(days=review.DAYS + 1))]


def test_damaged_answers_count_as_none():
    store.save("review", {"mail": "yes", "bank": {"answer": "maybe"}, "gone": {"answer": "yes"},
                          "lock": {"answer": "yes", "when": "soon"}})
    assert len(review.due(NOW)) == len(review.QUESTIONS)
    for key, said in (("mail", "maybe"), ("nothing", "yes"), (None, "yes"), ("mail", None)):
        with pytest.raises(ValueError):
            review.answer(key, said)


# --- places ----------------------------------------------------------------------------

def test_every_page_belongs_to_a_fix_that_some_check_gives():
    folder = Path(places.__file__).parent
    code = "".join(path.read_text("utf-8") for path in folder.glob("*.py")
                   if path.name != "places.py")
    joined = re.sub(r'"\s*\n\s*f?"', "", code)               # strings that go on on the next line
    missing = [phrase for phrase, _ in places.PLACES if phrase not in joined]
    assert missing == []


def test_only_pages_from_the_list_open(monkeypatch):
    opened = []
    monkeypatch.setattr(places.os, "startfile", opened.append, raising=False)
    for bad in (-1, len(places.PLACES), "0", None, True, 1.0, "calc.exe"):
        with pytest.raises(ValueError):
            places.show(bad)
    assert opened == []
    places.show(0)
    assert opened == ["ms-settings:network-wifisettings"]
    monkeypatch.setenv("SystemRoot", "C:\\Windows")
    places.show([page for _, page in places.PLACES].index("netplwiz.exe"))
    assert opened[1] == os.path.join("C:\\Windows", "System32", "netplwiz.exe")   # and no other one


def test_the_checkup_has_the_new_parts(monkeypatch):
    monkeypatch.setattr(checkup, "on_windows", lambda: True)
    assert {"sites", "backup"} <= checkup.parts().keys()


# --- the app's side of them ------------------------------------------------------------

def test_the_app_keeps_each_answer_and_tells_the_hub():
    window = app.Window()
    assert all(one["due"] for one in window.review({})["questions"])
    said = window.answer({"id": "mail", "answer": "no"})
    assert said["questions"][0]["answer"] == "no"
    kept = store.load("hub")["review"]["checks"]
    assert [check["name"] for check in kept] == ["Second step on your email", "Questions to answer"]
    with pytest.raises(ValueError):
        window.answer({"id": "mail", "answer": "perhaps"})


def test_answers_that_come_at_once_are_all_kept(window):  # noqa: F811
    codes = []

    def say(one):
        codes.append(window("POST", "/api/answer", {"id": one.id, "answer": "yes"})[0])
    together = [threading.Thread(target=say, args=(one,)) for one in review.QUESTIONS]
    for thread in together:
        thread.start()
    for thread in together:
        thread.join()
    assert codes == [200] * len(review.QUESTIONS) and review.due(datetime.now()) == []


def test_the_app_opens_only_the_pages_on_its_list(window, monkeypatch):  # noqa: F811
    opened = []
    monkeypatch.setattr(places.os, "startfile", opened.append, raising=False)
    page = json.loads(window("POST", "/api/tools", {})[1])["places"].index("Device encryption")
    for headers in ({"X_Redscan": None}, {"Host": "evil.example"}):
        assert window("POST", "/api/show", {"place": page}, **headers)[0] == 403
    assert window("POST", "/api/show", {"place": "calc.exe"})[0] == 400
    assert opened == []
    assert window("POST", "/api/show", {"place": page})[0] == 200
    assert opened == ["ms-settings:deviceencryption"]


@pytest.fixture
def listed(window, monkeypatch):  # noqa: F811
    """The app after it listed one update, and what it started since."""
    started = []
    monkeypatch.setattr(updates.subprocess, "Popen", lambda argv, **k: started.append(argv))
    checks = updates.judge([updates.Update('WinRAR" & calc', "RARLab.WinRAR", "7.13", "7.30"),
                            updates.Update("Game", "Some.Game", "Unknown", "2")])
    monkeypatch.setattr(app.Window, "_start", lambda self, argv, job: {
        "code": 1, "text": "", "data": {"checks": [check._asdict() for check in checks]}})
    assert window("POST", "/api/run", {"tool": "updates"})[0] == 200
    return started


def test_no_other_page_can_start_an_update(window, listed):  # noqa: F811
    asked = {"id": "RARLab.WinRAR"}
    for headers in ({"X_Redscan": None}, {"X_Redscan": "guess"}, {"Host": "evil.example"},
                    {"Host": f"localhost:{window.server.server_port}"}):
        assert window("POST", "/api/update", asked, **headers)[0] == 403
    assert window("GET", "/api/update?id=RARLab.WinRAR")[0] == 404
    assert listed == []


def test_only_an_update_that_redscan_listed_can_be_started(window, listed):  # noqa: F811
    for other in ("Other.Program", "rarlab.winrar", "Some.Game", "RARLab.WinRAR --force", "", None,
                  ["RARLab.WinRAR"]):
        assert window("POST", "/api/update", {"id": other})[0] == 400
    assert listed == []
    assert window("POST", "/api/update", {"id": "RARLab.WinRAR"})[0] == 200
    # The name, which its maker chose, is nowhere in it.
    assert [argv[1:] for argv in listed] == [["/k", "winget", "upgrade", "--id", "RARLab.WinRAR",
                                              "--exact", "--source", "winget"]]


def test_before_it_looked_there_is_nothing_to_update(window, monkeypatch):  # noqa: F811
    monkeypatch.setattr(updates.subprocess, "Popen", lambda *a, **k: pytest.fail("it started one"))
    assert window("POST", "/api/update", {"id": "RARLab.WinRAR"})[0] == 400
