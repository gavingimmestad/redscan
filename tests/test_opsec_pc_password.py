"""The computer's settings and the breach check, without a Windows or a network to ask."""

import base64
import hashlib
import io

import pytest

from redscan.opsec import cli, password, pc

GOOD = {"firewall": [{"name": "Public", "on": "True"}], "antivirus": True, "antivirus_age": 0,
        "disk": 1, "networks": [{"name": "Cafe", "kind": "Public"}], "rdp_off": 1, "uac": 1,
        "secure_boot": 1, "smb1": None}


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
])
def test_each_bad_setting_is_told(changed, name):
    assert [found for found, state in states(**changed).items() if state != "ok"] == [name]


@pytest.mark.parametrize("missing", ["firewall", "antivirus", "disk", "rdp_off", "uac",
                                     "secure_boot"])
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
