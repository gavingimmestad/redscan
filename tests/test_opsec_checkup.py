"""Every check of this computer in one go, and what is new since the last."""

import json

import pytest

from redscan import cli
from redscan.opsec import checkup
from redscan.opsec.base import Check

FINE = Check("ok", "Firewall", "on")
WRONG = Check("fix", "SSH key", "~/.ssh/id has no passphrase", "ssh-keygen -p")
ASKED = Check("look", "Thing (app)", "not signed", "Turn it off.")


@pytest.fixture
def parts(monkeypatch):
    parts = {"pc": lambda: [FINE, WRONG], "startup": lambda: [ASKED]}
    monkeypatch.setattr(checkup, "parts", lambda: parts)
    return parts


def test_only_what_needs_a_look_is_shown_and_the_worst_part_sets_the_exit(parts, capsys):
    assert cli.main(["checkup"]) == 1
    said = capsys.readouterr().out
    assert "FIX  SSH key" in said and "Thing (app)" in said and "Firewall" not in said
    assert "1 to fix, 1 to look at, 1 fine" in said
    parts["pc"] = lambda: [FINE]
    assert cli.main(["checkup"]) == 0


@pytest.mark.parametrize("error, told", [
    (OSError("Windows took too long to answer"), "took too long"), (KeyError("roots"), "KeyError")])
def test_a_part_that_fails_is_told_and_costs_only_itself(parts, capsys, error, told):
    def broken():
        raise error
    parts |= {"pc": broken}
    assert cli.main(["checkup"]) == 2
    said = capsys.readouterr().out
    assert told in said and "Thing (app)" in said


def test_a_later_checkup_tells_what_is_new(parts, tmp_path, capsys):
    saved = str(tmp_path / "before.json")
    assert cli.main(["checkup", "--json", saved]) == 1
    capsys.readouterr()
    assert cli.main(["checkup", "--since", saved]) == 0             # the same, so nothing to say
    assert "Nothing new" in capsys.readouterr().out
    parts["startup"] = lambda: [ASKED, Check("ok", "New thing (service)", "Some Maker")]
    parts["pc"] = lambda: [FINE]
    assert cli.main(["checkup", "--since", saved]) == 1
    said = capsys.readouterr().out
    assert "New" in said and "New thing (service): Some Maker" in said
    assert "Gone" in said and "~/.ssh/id" in said and "Thing (app): not signed" not in said


def test_a_number_that_grows_each_day_is_nothing_new(parts, tmp_path):
    saved = str(tmp_path / "before.json")
    parts["pc"] = lambda: [Check("ok", "Windows updates", "the last one is 8 days old")]
    cli.main(["checkup", "--json", saved])
    parts["pc"] = lambda: [Check("ok", "Windows updates", "the last one is 9 days old")]
    assert cli.main(["checkup", "--since", saved]) == 0
    parts["pc"] = lambda: [Check("fix", "Windows updates", "nothing for 46 days")]
    assert cli.main(["checkup", "--since", saved]) == 1


def test_a_part_that_failed_then_is_not_all_new_now(parts, tmp_path, capsys):
    saved = str(tmp_path / "before.json")

    def broken():
        raise OSError("no answer")
    parts["startup"] = broken
    cli.main(["checkup", "--json", saved])
    parts["startup"] = lambda: [ASKED]
    capsys.readouterr()
    assert cli.main(["checkup", "--since", saved]) == 0
    assert "startup" in capsys.readouterr().out                     # told that it can't compare


@pytest.mark.parametrize("text", ["{", "[]", '{"command": "link", "checks": []}', None])
def test_only_a_saved_checkup_can_be_compared_with(parts, tmp_path, capsys, text):
    path = tmp_path / "x.json"
    if text is not None:
        path.write_text(text)
    assert cli.main(["checkup", "--since", str(path)]) == 2
    assert "x.json" in capsys.readouterr().out


def test_what_listens_is_part_of_it():
    said = {"listening": [{"address": "0.0.0.0", "port": 22, "program": "sshd"},
                          {"address": "0.0.0.0", "port": 50001, "program": "odd"}]}
    assert [check.name for check in checkup.listeners(said)] == [
        "odd listens on ports that change", "sshd listens on 22"]
