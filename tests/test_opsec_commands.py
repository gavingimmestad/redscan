"""The checks of files, links and this computer, as commands beside the scanner."""

import io
import json

import pytest
from rich.console import Console

from redscan import cli
from redscan.opsec import COMMANDS, cli as commands
from redscan.theme import THEME

SECRET = "ghp_" + "a1B2c3D4e5" * 3 + "f6G7h8"        # in halves, so this file holds no secret


@pytest.fixture(autouse=True)
def no_words(monkeypatch, tmp_path):
    monkeypatch.setattr(commands, "WORDS", tmp_path / "no-such-list")


def test_a_command_runs_from_redscan(tmp_path, capsys):
    (tmp_path / "notes.txt").write_text(f"token {SECRET}")
    assert cli.main(["check", str(tmp_path)]) == 1
    said = capsys.readouterr().out
    assert "GitHub token" in said and SECRET not in said
    assert cli.main(["link", "https://paypal.com@evil.ru/"]) == 1
    assert "evil.ru" in capsys.readouterr().out


def test_every_command_has_help_and_is_listed_in_redscans(capsys):
    listed = cli.build_parser().format_help()
    for name in COMMANDS:
        with pytest.raises(SystemExit) as end:
            cli.main([name, "--help"])
        assert end.value.code == 0 and f"redscan {name}" in capsys.readouterr().out
        assert f"\n  {name} " in listed, name


def test_a_machine_called_mail_can_still_be_scanned(monkeypatch, capsys):
    asked = []
    monkeypatch.setattr(cli, "resolve", lambda host, ipv6=False: asked.append(host) or
                        (_ for _ in ()).throw(ValueError("no such host")))
    assert cli.main(["-p", "25", "mail"]) == 2 and asked == ["mail"]
    with pytest.raises(SystemExit):
        cli.main(["mail", "-p", "25"])
    assert "redscan -p 25 mail" in capsys.readouterr().err


def test_a_mistyped_option_gets_one_line_and_a_guess(capsys):
    with pytest.raises(SystemExit) as end:
        cli.main(["check", ".", "--word", "x", "--jsn", "y"])
    said = capsys.readouterr().err
    assert end.value.code == 2 and "did you mean --json?" in said and len(said.splitlines()) < 4


def test_json_goes_to_a_file_or_alone_to_standard_output(tmp_path, capsysbinary):
    out = tmp_path / "out.json"
    assert cli.main(["link", "https://paypal.com@evil.ru/", "--json", str(out)]) == 1
    said = json.loads(out.read_text("utf-8"))
    assert said["command"] == "link" and "bad" in {check["state"] for check in said["checks"]}
    capsysbinary.readouterr()
    (tmp_path / "a").mkdir()
    (tmp_path / "a" / "notes.txt").write_text(f"token {SECRET}")
    assert cli.main(["check", str(tmp_path / "a"), "--json", "-"]) == 1
    captured = capsysbinary.readouterr()
    found = json.loads(captured.out)
    assert [leak["kind"] for leak in found["leaks"]] == ["secret"]
    assert SECRET.encode() not in captured.out
    assert b"GitHub token" in captured.err


def test_the_menu_reaches_the_checks(monkeypatch, tmp_path):
    (tmp_path / "notes.txt").write_text(f"token {SECRET}")
    typed = iter(["f", str(tmp_path), "l", "https://paypal.com@evil.ru/", "q"])
    ran = []
    monkeypatch.setattr(commands, "main", lambda argv: ran.append(argv) or 0)
    monkeypatch.setattr(cli, "ask", lambda console, prompt, default="": next(typed))
    console = Console(file=io.StringIO(), theme=THEME, width=100)
    assert cli.interactive(console, cli.build_parser().parse_args([])) == 0
    assert ran == [["check", str(tmp_path)], ["link", "https://paypal.com@evil.ru/"]]
