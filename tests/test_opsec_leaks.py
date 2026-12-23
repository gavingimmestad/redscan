"""What checking a folder or a repository finds, and what it leaves alone."""

import io
import subprocess
import tarfile
import zipfile

import pytest

from redscan.opsec import cli, leaks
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


@pytest.mark.parametrize("name, token", [
    ("DigitalOcean token", "dop_v1_" + "0a1b2c3d" * 8), ("SendGrid key", "SG." + "aB3" * 7 + "x."
                                                         + "aB3d" * 10 + "xyz"),
    ("Telegram bot token", "123456789:AA" + "Hx3" * 11), ("Google OAuth secret", "GOCSPX-" + "aB3d" * 7),
    ("Azure storage key", "AccountKey=" + "aB3/" * 21 + "ab=="), ("Shopify token", "shpat_" + "0a1b" * 8),
    ("Vault token", "hvs." + "aB3d" * 7), ("Tailscale key", "tskey-auth-" + "kAB12cD3-" + "aB3d" * 6),
    ("Docker Hub token", "dckr_pat_" + "aB3" * 9), ("Groq key", "gsk_" + "aB3d" * 13),
    ("age private key", "AGE-SECRET-KEY-1" + "QPZRY9X8" * 7 + "GF"),
    ("Databricks token", "dapi" + "0a1b" * 8),
])
def test_more_kinds_of_token_are_known(name, token):
    (kind, what), = found(f"x = {token}\n")
    assert kind == "secret" and what.startswith(name) and token not in what


def test_what_is_in_an_archive_is_looked_at_too(tmp_path):
    from test_opsec_metadata import jpeg
    with zipfile.ZipFile(tmp_path / "a.zip", "w") as pack:
        pack.writestr("src/notes.txt", f"token {GITHUB}")
        pack.writestr("src/.env", "A=1")
        pack.writestr("me.jpg", jpeg())
        pack.writestr("fine.txt", "hello")
    with tarfile.open(tmp_path / "b.tar.gz", "w:gz") as pack:
        data = b"write to jo.doe@corp.net"
        entry = tarfile.TarInfo("read.me")
        entry.size = len(data)
        pack.addfile(entry, io.BytesIO(data))
    (tmp_path / "c.7z").write_bytes(b"7z\xbc\xaf\x27\x1c")
    (tmp_path / "d.zip").write_bytes(b"PK\x03\x04 and then nothing")
    found, looked = check(tmp_path)
    assert {(leak.kind, leak.where) for leak, _ in found} == {
        ("secret", "a.zip/src/notes.txt:1"), ("secret", "a.zip/src/.env"),
        ("hidden", "a.zip/me.jpg"), ("personal", "b.tar.gz/read.me:1")}
    assert [where for where, _ in looked["unread"]] == ["c.7z", "d.zip"]


def test_an_archive_in_an_archive_is_never_passed_over_in_silence(tmp_path):
    with zipfile.ZipFile(tmp_path / "a.zip", "w") as pack:
        pack.writestr("in/b.zip", b"PK")
        pack.writestr("notes.txt", f"token {GITHUB}")
    found, looked = check(tmp_path)
    assert [leak.kind for leak, _ in found] == ["secret"] and "in/b.zip" in looked["unread"][0][1]


def test_an_archive_that_unpacks_to_too_much_is_told_and_not_read(tmp_path, monkeypatch):
    monkeypatch.setattr(leaks, "MAX_UNPACKED", 3000)
    with zipfile.ZipFile(tmp_path / "a.zip", "w", zipfile.ZIP_DEFLATED) as pack:
        for number in range(5):
            pack.writestr(f"{number}.txt", "a" * 1000)
    assert "too much" in check(tmp_path)[1]["unread"][0][1]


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


def test_a_repository_cannot_have_git_fetch_with_a_program_of_its_choice(repo, tmp_path_factory):
    """One that says a file of it is elsewhere, and names the program that would get it."""
    proof = tmp_path_factory.mktemp("proof") / "ran"
    for item in (repo / ".git" / "objects").glob("??/*"):
        if subprocess.run(["git", "-C", str(repo), "cat-file", "-t", item.parent.name + item.name],
                          capture_output=True).stdout == b"blob\n":
            item.chmod(0o600)
            item.unlink()
    for name, value in (("core.repositoryformatversion", "1"), ("remote.origin.promisor", "true"),
                        ("extensions.partialClone", "origin"),
                        ("remote.origin.url", "ssh://example.invalid/x"),
                        ("core.sshCommand", f"echo ran > '{proof.as_posix()}' #")):
        git(repo, "config", name, value)
    assert [where for where, _ in check(repo)[1]["unread"]] == ["commit history"]
    assert not proof.exists()


def test_a_submodule_cannot_have_git_run_its_own_diff_program(tmp_path, tmp_path_factory):
    proof, part = tmp_path_factory.mktemp("proof") / "ran", tmp_path / "part"
    part.mkdir()
    for folder in (part, tmp_path):
        git(folder, "init")
    for text in ("one", "two"):
        (part / "f").write_text(text)
        for folder in (part, tmp_path):
            git(folder, "add", ".")
            git(folder, "commit", "-m", text)
    git(tmp_path, "config", "diff.submodule", "diff")
    git(part, "config", "diff.external", f"echo ran > '{proof.as_posix()}' #")
    assert check(tmp_path)[1]["history"] and not proof.exists()


def test_git_opens_no_window_of_its_own(repo, monkeypatch):
    """The app has no console, so without the flag Windows would show one for every git."""
    flags = []

    class Watched(subprocess.Popen):
        def __init__(self, command, **given):
            flags.append(given.get("creationflags", 0))
            super().__init__(command, **given)
    monkeypatch.setattr(leaks.subprocess, "Popen", Watched)
    check(repo)
    assert flags and set(flags) == {getattr(subprocess, "CREATE_NO_WINDOW", 0)}
