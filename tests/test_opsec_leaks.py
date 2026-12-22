"""What checking a folder or a repository finds, and what it leaves alone."""

import subprocess

import pytest

from redscan.opsec import cli
from redscan.opsec.leaks import check, scan_text

# Built from halves, so that this file holds nothing that looks like a secret.
GITHUB = "ghp_" + "a1B2c3D4e5" * 3 + "f6G7h8"
KEY = "-----BEGIN OPENSSH " + "PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmU=\n"


def found(text: str, words=()) -> list[tuple[str, str]]:
    return [(leak.kind, leak.what) for leak in scan_text(text, "f", words)]


@pytest.mark.parametrize("text, name", [
    (GITHUB, "GitHub token"), ("AKIA" + "Q7RSTUVWXYZ23456", "AWS key"), (KEY, "private key"),
    (KEY.replace("\n", "\\n"), "private key"),
    ("postgres://jo:" + "hunter22@db.corp.net/x", "login in a web address"),
    ("api_key = " + '"9f8e7d6c5b4a"', "password or key in the code"),
    ('{"password": ' + '"correct4horse"}', "password or key in the code"),
])
def test_a_secret_is_named_and_never_shown(text, name):
    (kind, what), = found(text)
    assert kind == "secret" and what.startswith(name)
    assert "hunter22" not in what and "9f8e7" not in what and GITHUB[:10] not in what


@pytest.mark.parametrize("text", [
    'password = "changeme123"', "password = os.environ['DB_PASSWORD_1']", 'api_key="<your key 1>"',
    "https://user:${TOKEN}@host/", "AKIA" + "IOSFODNN7EXAMPLE", "git@github.com:a/b.git",
    "1234+jo@users.noreply.github.com", "you@example.com", "icon@2x.png",
    "chacha20-poly1305@openssh.com", "C:\\Users\\Public\\x", "/home/runner/work", "/api/users/42/x",
    "Baspringfield",
])
def test_placeholders_and_look_alikes_are_left_alone(text):
    assert found(text, ["Springfield"]) == []


def test_personal_details_are_found():
    assert found("mail jo.doe@corp.net", ()) == [("personal", "email jo.doe@corp.net")]
    assert found(r"open('C:\\Users\\jdoe\\x')") == [("personal", "account name in a path: jdoe")]
    assert found("/Users/jdoe/x") == [("personal", "account name in a path: jdoe")]
    assert found("I live in springfield.", ["Springfield"]) == [("personal", "your word: Springfield")]


def git(folder, *args):
    subprocess.run(["git", "-C", str(folder), "-c", "user.name=Jo", "-c", "user.email=jo@corp.net",
                    "-c", "commit.gpgsign=false", *args], check=True, capture_output=True)


@pytest.fixture
def repo(tmp_path):
    git(tmp_path, "init")
    (tmp_path / ".gitignore").write_text(".env\n")
    (tmp_path / ".env").write_text(GITHUB)
    (tmp_path / "a.py").write_text(f"x = 1\ntoken = '{GITHUB}'\n")
    git(tmp_path, "add", ".")
    git(tmp_path, "commit", "-m", "one")
    (tmp_path / "a.py").write_text("x = 1\n")
    git(tmp_path, "commit", "-am", "two")
    return tmp_path


def test_a_deleted_secret_is_still_found_in_the_history(repo):
    leaks, looked = check(repo)
    said = {leak.what.split(" ghp")[0]: leak.where for leak, _ in leaks}
    assert said["GitHub token"].startswith("a.py in commit ")
    assert said["Jo <jo@corp.net> on 2 commits"] == "commit history"
    assert looked == {"files": 2, "history": True, "unread": []}      # .env is ignored, so unread


def test_a_tracked_env_file_is_flagged_and_one_leak_is_told_once(repo):
    (repo / "b.py").write_text(f"{GITHUB}\n{GITHUB}\n")
    git(repo, "add", "-f", ".env", "b.py")
    leaks, _ = check(repo)
    secrets = [(leak.what.split(" ghp")[0], leak.where, count) for leak, count in leaks
               if leak.kind == "secret"]
    assert secrets == [("a file that usually holds secrets", ".env", 1),
                       ("GitHub token", ".env:1", 3)]


def test_history_git_cannot_read_is_reported(repo):
    for item in (repo / ".git" / "objects").glob("??/*"):
        item.chmod(0o600)
        item.unlink()
    assert [where for where, _ in check(repo)[1]["unread"]] == ["commit history"]


def test_a_plain_folder_is_walked_and_powershell_text_is_read(tmp_path):
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "x.js").write_text(GITHUB)
    (tmp_path / "out.txt").write_text(GITHUB, "utf-16")
    leaks, looked = check(tmp_path)
    assert [leak.where for leak, _ in leaks] == ["out.txt:1"] and not looked["history"]


def test_the_command_prints_no_secret_and_exits_1(repo, capsys, tmp_path_factory):
    words = tmp_path_factory.mktemp("w") / "words"
    words.write_text("# mine\nSpringfield\n")
    (repo / "about.md").write_text("Springfield")
    assert cli.main(["check", str(repo), "--words", str(words)]) == 1
    said = capsys.readouterr().out
    assert "your word: Springfield" in said and GITHUB not in said and "every commit" in said
    assert cli.main(["check", str(repo / "gone")]) == 2


def test_control_characters_never_reach_the_terminal(capsys):
    cli.say("a\x1b[31mb\u202ec\r")
    assert capsys.readouterr().out == "a?[31mb?c?\n"


def test_clean_writes_a_copy_and_never_over_a_file(tmp_path, capsys):
    from test_opsec_metadata import jpeg
    photo = tmp_path / "a.jpg"
    photo.write_bytes(jpeg())
    assert cli.main(["clean", str(photo)]) == 0
    assert photo.read_bytes() == jpeg() and b"iPhone" not in (tmp_path / "a.clean.jpg").read_bytes()
    assert cli.main(["clean", str(photo)]) == 1 and "already there" in capsys.readouterr().out
