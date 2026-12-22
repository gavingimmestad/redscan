"""The computer's settings and the breach check, without a Windows or a network to ask."""

import base64
import hashlib
import io
import os

import pytest

from redscan import app
from redscan.opsec import (access, backup, cli, connections, guard, hacked, hijack, password, pc,
                           startup)
from redscan.opsec.base import powershell

GOOD = {"firewall": [{"name": "Public", "on": "True"}], "antivirus": True, "antivirus_age": 0,
        "disk": 1, "networks": [{"name": "Cafe", "kind": "Public"}], "rdp_off": 1, "uac": 1,
        "secure_boot": 1, "smb1": None, "patch_age": 7, "tamper": True, "guard": "1 2", "lsa": 2,
        "weak": {"autologon": None, "wdigest": None, "installer": [None, None], "guest": False,
                 "blank": [], "smartscreen": [None, None]}}


def states(**changed) -> dict[str, str]:
    return {check.name: check.state for check in pc.windows_checks(GOOD | changed)}


def test_a_well_set_up_pc_passes():
    assert set(states().values()) == {"ok"}


@pytest.mark.parametrize("changed, name", [
    ({"firewall": [{"name": "Public", "on": "False"}]}, "Firewall"),
    ({"antivirus": False}, "Antivirus"), ({"antivirus_age": 30}, "Antivirus updates"),
    ({"disk": 2}, "Disk encryption"), ({"disk": 5}, "Disk encryption"),
    ({"rdp_off": 0}, "Remote Desktop"), ({"uac": 0}, "Admin prompts (UAC)"),
    ({"secure_boot": 0}, "Secure Boot"), ({"smb1": 2}, "SMBv1"),
    ({"networks": [{"name": "Cafe", "kind": "Private"}]}, "Network"),
    ({"patch_age": 60}, "Windows updates"), ({"tamper": False}, "Tamper protection"),
    ({"guard": "0"}, "Memory integrity"), ({"lsa": 0}, "Password memory (LSA)"),
    ({"lsa": None}, "Password memory (LSA)"), ({"rdp_off": 0, "rdp_nla": 1}, "Remote Desktop"),
])
def test_each_bad_setting_is_told(changed, name):
    assert [found for found, state in states(**changed).items() if state != "ok"] == [name]


@pytest.mark.parametrize("weak, said", [
    ({"autologon": "1"}, "signs in by itself"), ({"wdigest": 1}, "as plain text"),
    ({"installer": [1, 1]}, "as administrator"), ({"guest": True}, "guest"),
    ({"blank": ["kiosk"]}, "kiosk"), ({"smartscreen": ["Off", None]}, "SmartScreen"),
    ({"smartscreen": [None, 0]}, "SmartScreen"),
])
def test_settings_an_intruder_looks_for_are_told_when_they_are_wrong(weak, said):
    wrong = [check for check in pc.windows_checks(GOOD | {"weak": GOOD["weak"] | weak})
             if check.state != "ok"]
    assert len(wrong) == 1 and wrong[0].state in ("fix", "look") and said in wrong[0].said


def test_one_installer_setting_alone_does_nothing():
    assert states(weak=GOOD["weak"] | {"installer": [1, None]})["Weak spots"] == "ok"


def test_remote_desktop_without_a_login_first_is_worse():
    checks = pc.windows_checks(GOOD | {"rdp_off": 0, "rdp_nla": 0})
    assert ["before anyone logs in" in check.said for check in checks
            if check.name == "Remote Desktop"] == [False, True]


@pytest.mark.parametrize("missing", ["firewall", "antivirus", "disk", "rdp_off", "uac",
                                     "secure_boot", "patch_age", "tamper", "guard", "weak"])
def test_no_answer_is_never_a_pass(missing):
    assert list(states(**{missing: None}).values()).count("unknown") == 1


def test_only_what_listens_beyond_this_pc_is_listed():
    assert pc.listening({"listening": [
        {"address": "0.0.0.0", "port": 22, "program": "sshd"},
        {"address": "::", "port": 22, "program": "sshd"},
        {"address": "127.0.0.1", "port": 11434, "program": "ollama"},
        {"address": "::1", "port": 1, "program": "x"},
        {"address": "0.0.0.0", "port": 99, "program": None},
    ]}) == [("sshd", [22]), ("unknown", [99])]


def ssh_key(cipher: bytes) -> str:
    body = b"openssh-key-v1\0" + len(cipher).to_bytes(4, "big") + cipher + bytes(40)
    name = "OPENSSH " + "PRIVATE KEY-----"
    return f"-----BEGIN {name}\n{base64.encodebytes(body).decode()}-----END {name}\n"


def test_unlocked_keys_and_saved_logins_are_found(tmp_path):
    assert [check.state for check in pc.file_checks(tmp_path)] == ["ok"]
    (tmp_path / ".ssh").mkdir()
    (tmp_path / ".ssh" / "open").write_text(ssh_key(b"none"))
    (tmp_path / ".ssh" / "locked").write_text(ssh_key(b"aes256-ctr"))
    (tmp_path / ".ssh" / "known_hosts").write_text("github.com ssh-ed25519 AAAA")
    (tmp_path / ".git-credentials").write_text("https://jo:" + "hunter22@github.com")
    (tmp_path / ".npmrc").write_text("registry=https://registry.npmjs.org/")
    said = [check.said for check in pc.file_checks(tmp_path)]
    assert said == ["~/.ssh/open has no passphrase",
                    "~/.git-credentials holds git logins in plain text"]


def test_only_five_characters_of_the_hash_are_sent(monkeypatch, capsys):
    digest = hashlib.sha1(b"hunter2").hexdigest().upper()
    sent = []

    def urlopen(request, timeout):
        sent.append(request)
        return io.BytesIO(f"{'0' * 35}:0\r\n{digest[5:]}:17043\r\n".encode())

    monkeypatch.setattr(password.urllib.request, "urlopen", urlopen)
    assert password.times_leaked("hunter2") == 17043 and password.times_leaked("other") == 0
    assert sent[0].full_url == password.RANGE + digest[:5]
    assert digest[5:] not in f"{sent[0].full_url}{sent[0].headers}{sent[0].data}"
    monkeypatch.setattr(cli.getpass, "getpass", lambda prompt: "hunter2")
    assert cli.main(["password"]) == 1
    said = capsys.readouterr().out
    assert "17,043 times" in said and "hunter2" not in said


def test_a_site_that_cannot_be_reached_is_not_good_news(monkeypatch, capsys):
    def urlopen(request, timeout):
        raise OSError("offline")
    monkeypatch.setattr(password.urllib.request, "urlopen", urlopen)
    monkeypatch.setattr(cli.getpass, "getpass", lambda prompt: "x")
    assert cli.main(["password"]) == 2 and "offline" in capsys.readouterr().out


# --- SSH, and what shells remember --------------------------------------------------

def test_an_ssh_setup_that_trusts_too_much_is_told(tmp_path):
    ssh = tmp_path / ".ssh"
    ssh.mkdir()
    (ssh / "config").write_text("# StrictHostKeyChecking no\nHost build\n  ForwardAgent yes\n"
                                "Host *\n\tstricthostkeychecking = no\n  User jo\n")
    checks = pc.file_checks(tmp_path)
    assert [(check.state, check.name) for check in checks] == [("look", "SSH config"),
                                                               ("fix", "SSH config")]
    assert "build" in checks[0].said and "in the middle" in checks[1].said
    (ssh / "config").write_text("Host *\n  ForwardAgent yes\n")
    assert [check.state for check in pc.file_checks(tmp_path)] == ["fix"]
    (ssh / "config").write_text("Host *\n  StrictHostKeyChecking accept-new\n  ForwardAgent no\n")
    assert [check.state for check in pc.file_checks(tmp_path)] == ["ok"]


def test_the_keys_that_may_log_in_here_are_listed(tmp_path):
    (tmp_path / ".ssh").mkdir()
    (tmp_path / ".ssh" / "authorized_keys").write_text(
        "# mine\nssh-ed25519 AAAAC3 jo@laptop\n\n"
        'from="10.0.0.0/8",command="echo a b" ssh-rsa AAAAB3 backup job\nssh-ed25519 AAAAC4\n')
    checks = pc.file_checks(tmp_path)
    assert [check.state for check in checks] == ["look"]
    assert checks[0].said == "3 keys can log in here as you: jo@laptop, backup job, no name"


@pytest.mark.parametrize("text, wrong", [
    ("", ["look"]),                                                # passwords are the default
    ("PasswordAuthentication no\n", []),
    ("#PasswordAuthentication no\n", ["look"]),
    ("PasswordAuthentication no\nPasswordAuthentication yes\n", []),        # the first counts
    ("PasswordAuthentication no\nPermitRootLogin yes\n", ["fix"]),
    ("passwordauthentication no\nPermitEmptyPasswords yes\n", ["fix"]),
    ("Match User jo\n  PasswordAuthentication no\n", ["look"]),   # for some, not for all
    ("Include drop/*.conf\nPasswordAuthentication yes\n", []),
    ("PasswordAuthentication no\nUsePAM yes\n", ["look"]),        # asked for another way
    ("PasswordAuthentication no\nUsePAM yes\nKbdInteractiveAuthentication no\n", []),
])
def test_how_the_ssh_server_lets_people_in(tmp_path, text, wrong):
    (tmp_path / "drop").mkdir()
    (tmp_path / "drop" / "50-cloud.conf").write_text("PasswordAuthentication no\n")
    (tmp_path / "sshd_config").write_text(text)
    checks = pc.ssh_server(tmp_path / "sshd_config")
    assert [check.state for check in checks if check.state != "ok"] == wrong and checks


def test_a_secret_typed_in_a_shell_is_found_in_its_history(tmp_path):
    token = "ghp_" + "a1B2c3D4e5" * 3 + "f6G7h8"
    history = tmp_path / "AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine"
    history.mkdir(parents=True)
    (history / "ConsoleHost_history.txt").write_text(f"dir\n$env:GH = '{token}'\n")
    (tmp_path / ".bash_history").write_text("ls\ngit push\nssh jo@corp.net\n")
    checks = pc.file_checks(tmp_path)
    assert [check.state for check in checks] == ["fix"]
    assert "GitHub token" in checks[0].said and token not in checks[0].said


@pytest.mark.parametrize("name, text", [
    (".docker/config.json", '{"auths": {"ghcr.io": {"auth": "am86aHVudGVyMjI="}}}'),
    (".config/gh/hosts.yml", "github.com:\n    oauth_token: gho_abc123\n"),
    ("AppData/Roaming/GitHub CLI/hosts.yml", "github.com:\n    oauth_token: gho_abc123\n"),
    (".kube/config", "users:\n- name: a\n  user:\n    token: abc.def\n"),
    (".cargo/credentials.toml", '[registry]\ntoken = "cio123"\n'),
    (".cache/huggingface/token", "hf_abc"), (".vault-token", "hvs.abc"),
])
def test_other_tools_that_save_logins_in_plain_text(tmp_path, name, text):
    (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
    (tmp_path / name).write_text(text)
    checks = pc.file_checks(tmp_path)
    assert [check.state for check in checks] == ["fix"] and f"~/{name}" in checks[0].said


def test_a_docker_login_kept_by_the_system_is_fine(tmp_path):
    (tmp_path / ".docker").mkdir()
    (tmp_path / ".docker/config.json").write_text('{"auths": {"ghcr.io": {}}, "credsStore": "x"}')
    assert [check.state for check in pc.file_checks(tmp_path)] == ["ok"]


@pytest.mark.skipif(os.name != "nt", reason="PowerShell is Windows' own")
def test_every_question_for_windows_is_one_it_can_read():
    asked = {f"{module.__name__}.{name}": script
             for module in (access, app, backup, connections, guard, hacked, hijack, pc, startup)
             for name, script in vars(module).items()
             if name in ("ASK", "_ASK", "ADD", "TELL", "PICK", "SHORTCUT")}
    assert len(asked) == 11
    wrong = powershell("""
$asked = [Console]::In.ReadToEnd() | ConvertFrom-Json
ConvertTo-Json -Compress @(foreach ($one in $asked.PSObject.Properties) {
  $errors = $null
  [void][Management.Automation.Language.Parser]::ParseInput($one.Value, [ref]$null, [ref]$errors)
  foreach ($error in $errors) { "$($one.Name): $($error.Message)" } })
""", asked)
    assert wrong == []
