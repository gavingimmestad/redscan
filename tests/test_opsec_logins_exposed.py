"""A password export, and what the internet sees of an address."""

import json

import pytest

from redscan import cli
from redscan.opsec import exposed, logins

LONG = "correct horse battery staple"


def export(tmp_path, text, encoding="utf-8"):
    path = tmp_path / "export.csv"
    path.write_bytes(text.encode(encoding))
    return path


@pytest.fixture
def leaked(monkeypatch):
    counts = {}
    monkeypatch.setattr(logins, "times_leaked", lambda password: counts.get(password, 0))
    return counts


def test_leaked_reused_and_short_passwords_are_told_and_never_shown(tmp_path, leaked, capsys, home):
    leaked["hunter2hunter2"] = 17
    path = export(tmp_path, "name,url,username,password,note\n"
                  "a,https://www.a.com/login,jo,hunter2hunter2,\n"
                  f"b,https://b.com/,jo,{LONG},\nc,https://c.com/,jo,{LONG},\n"
                  "d,https://d.com/,jo,abc123,\ne,https://e.com/,jo,tenletters,\n"
                  "f,https://f.com/,jo,a fine and long one,\n")
    assert cli.main(["logins", str(path)]) == 1
    said = capsys.readouterr().out
    assert "FIX  a.com (jo): in breaches 17 times" in said
    assert "FIX  b.com (jo), c.com (jo): one password for 2 sites" in said
    assert "FIX  d.com (jo): shorter than 8" in said and " ?   e.com (jo): shorter than 12" in said
    assert "f.com" not in said and "delete export.csv" in said
    kept = (home / "hub.json").read_text()
    for secret in ("hunter2", LONG, "abc123", "tenletters", "a.com", "jo"):
        assert secret not in kept
    for secret in ("hunter2", LONG, "abc123", "tenletters"):
        assert secret not in said


@pytest.mark.parametrize("header, row", [
    ("url,username,password,totp,extra,name,grouping,fav", "https://a.com,jo,abc123,,,A,,0"),
    ("folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,"
     "login_totp", ",,login,A,,,0,\"https://a.com,https://b.a.com\",jo,abc123,"),
    ("Title,Url,Username,Password,OTPAuth,Favorite,Archived,Tags,Notes",
     "A,https://a.com/x,jo,abc123,,false,false,,"),
    ("Account,Login Name,Password,Web Site,Comments", "A,jo,abc123,https://a.com,"),
    ("Title;URL;Username;Password;Notes", "A;https://a.com;jo;abc123;"),
])
def test_the_exports_of_other_managers_are_read(tmp_path, leaked, header, row):
    checks, total = logins.look(export(tmp_path, f"{header}\n{row}\n", "utf-8-sig"))
    assert total == 1 and [check.name for check in checks] == ["a.com (jo)"]


def test_accounts_on_one_site_may_share_and_apps_and_notes_are_understood(tmp_path, leaked):
    path = export(tmp_path, "name,url,username,password\n"
                  f"a,https://mail.a.com,jo,{LONG}\na,https://a.com,sam,{LONG}\n"
                  "app,android://aGFzaA==@com.shop.app/,jo,abc\nnote,,,\n")
    checks, total = logins.look(path)
    assert total == 3 and [check.name for check in checks] == ["com.shop.app (jo)"]


def test_a_login_over_http_is_pointed_out(tmp_path, leaked):
    checks, _ = logins.look(export(tmp_path, f"url,username,password\nhttp://a.com,jo,{LONG}\n"))
    assert [(check.state, check.name) for check in checks] == [("look", "a.com")]


def test_when_nobody_can_say_what_leaked_that_is_told_once(tmp_path, monkeypatch, capsys):
    asked = []

    def refuse(password):
        asked.append(password)
        raise OSError("no internet")
    monkeypatch.setattr(logins, "times_leaked", refuse)
    rows = "".join(f"https://s{n}.com,jo,long enough password {n}\n" for n in range(200))
    path = export(tmp_path, "url,username,password\n" + rows)
    assert cli.main(["logins", str(path)]) == 2
    assert "couldn't ask about 200 of 200 passwords: no internet" in capsys.readouterr().out
    assert len(asked) < 50
    asked.clear()
    assert cli.main(["logins", str(path), "--offline"]) == 0 and not asked


@pytest.mark.parametrize("text", ["name,url\na,https://a.com\n", "", "{\"items\": []}"])
def test_a_file_without_passwords_is_no_all_clear(tmp_path, capsys, text):
    assert cli.main(["logins", str(export(tmp_path, text))]) == 2
    assert "no password column" in capsys.readouterr().out


# --- exposed ---------------------------------------------------------------------------

# As internetdb.shodan.io answered on 22 December 2026 about scanme.nmap.org, holes cut short.
SCANME = {"cpes": ["cpe:/a:openbsd:openssh:6.6.1p1"], "hostnames": ["scanme.nmap.org"],
          "ip": "45.33.32.156", "ports": [22, 80, 123, 9929, 31337],
          "tags": ["self-signed", "cloud"],
          "vulns": ["CVE-2016-2161", "CVE-2024-47252", "CVE-2015-3183", "CVE-2020-1934",
                    "CVE-2016-8743"]}


@pytest.fixture
def internet(monkeypatch):
    pages = {exposed.WHO_AM_I: b"fl=1\nip=45.33.32.156\nts=1\n"}
    asked = []
    monkeypatch.setattr(exposed, "_get", lambda url: asked.append(url) or pages.get(url))
    pages["asked"] = asked
    return pages


def test_open_ports_and_holes_are_told(internet, capsys, home):
    internet[exposed.SEEN + "45.33.32.156"] = json.dumps(SCANME).encode()
    assert cli.main(["exposed"]) == 1
    said = capsys.readouterr().out
    assert " ?   Port 22 (ssh): open to the whole internet" in said and "Port 31337: open" in said
    assert "CVE-2024-47252" in said and "and 1 more" in said
    assert "45.33" not in (home / "hub.json").read_text()


def test_nothing_known_is_fine_and_a_file_share_is_not(internet, capsys):
    assert cli.main(["exposed"]) == 0 and "Shodan has found none" in capsys.readouterr().out
    internet[exposed.SEEN + "45.33.32.156"] = json.dumps(
        SCANME | {"ports": [445], "vulns": [], "tags": ["compromised"]}).encode()
    assert cli.main(["exposed"]) == 1
    said = capsys.readouterr().out
    assert "BAD  Warning: it looks broken into" in said and "FIX  Port 445" in said


def test_only_a_public_address_is_asked_about(internet, capsys):
    for address in ("192.168.1.1", "not/an/address", "../x"):
        assert cli.main(["exposed", address]) == 2
    assert internet["asked"] == []
    assert cli.main(["exposed", "1.1.1.1"]) == 0
    assert internet["asked"] == [exposed.SEEN + "1.1.1.1"]


def test_an_answer_that_makes_no_sense_is_no_all_clear(internet, capsys):
    for page in (b"<html>", b"[]", b"{}"):
        internet[exposed.SEEN + "45.33.32.156"] = page
        assert cli.main(["exposed"]) == 2
    internet[exposed.WHO_AM_I] = b"<html>log in to the Wi-Fi</html>"
    assert cli.main(["exposed"]) == 2 and "find out your address" in capsys.readouterr().out


def test_a_companys_app_and_its_website_are_one_site(tmp_path, leaked):
    path = export(tmp_path, "name,url,username,password\n"
                  f"a,https://www.shop.com/,jo,{LONG}\n,android://aGFzaA==@com.shop.android/,jo,{LONG}\n"
                  "b,https://bank.co.uk/,jo,another long password\n"
                  ",android://aGFzaA==@uk.co.other.app/,jo,another long password\n")
    checks, _ = logins.look(path)
    assert [check.name for check in checks] == ["bank.co.uk (jo), uk.co.other.app (jo)"]
