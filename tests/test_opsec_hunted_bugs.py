"""One test for each bug found in the hunt of 2026-12-21, so none comes back."""

import hashlib
import http.client
import io
import json
import os
import struct
import time
import types
import zipfile
import zlib

import pytest
from test_opsec_file_pc_tools import names, zipped
from test_opsec_leaks import GITHUB, found, git
from test_opsec_links_mail import GOOD, letter, problems, told
from test_opsec_metadata import JFIF, PICTURE, chunk, jpeg, office, saved, segment, tiff

from redscan.opsec import cli, download, extensions, leaks, links, mail, password, pc, startup, wifi
from redscan.opsec.metadata import CannotClean, cleaned, inspect

# --- clean and check: what stays hidden in a file -----------------------------------------


def test_a_real_iphone_photo_gives_its_position(tmp_path):
    table = b"\0\0\0\x15infe\2\0\0\0\0\2\0\0Exif\0" + b"\0\0\0\x24iloc"    # the first "Exif\0\0"
    for name, start in (("a.heic", b"\0\0\0\6Exif\0\0"), ("a.avif", b"\0\0\0\0")):
        data = b"\0\0\0\x18ftypheic" + bytes(20) + table + bytes(9) + start + tiff()
        assert inspect(saved(tmp_path, name, data)) == ["GPS position", "camera: iPhone 14"]


PATH = rb"C:\Users\jodoe\Desk"


@pytest.mark.parametrize("name, part, body, still", [
    ("a.pptx", "ppt/changesInfos/changesInfo1.xml",
     b'<pc:chgData name="jodoe" userId="S::jodoe@corp.net::1" clId="{1}"/>', b'clId="{1}"'),
    ("a.docx", "word/_rels/settings.xml.rels",
     b'<Relationship Id="r1" Target="file:///' + PATH + rb'\R.dotx" TargetMode="External"/>',
     b'Target="R.dotx"'),
    ("a.xlsx", "xl/externalLinks/_rels/externalLink1.xml.rels",
     b'<Relationship Target="file:///' + PATH + rb'\b.xlsx" TargetMode="External"/>',
     b'Target="b.xlsx"'),
    ("a.pptx", "ppt/slides/slide1.xml", b'<p:cNvPr name="Pic" descr="' + PATH + rb'\me.png"/>',
     b'name="Pic"'),
    ("a.xlsx", "xl/workbook.xml", b'<fileSharing readOnlyRecommended="1" userName="jodoe"/>',
     b"readOnly"),
    ("a.xlsx", "xl/revisions/revisionHeaders.xml", b'<header guid="{1}" userName="jodoe"/>', b"{1}"),
    ("a.xlsx", "xl/revisions/userNames.xml", b'<userInfo guid="{1}" name="jodoe" id="-1"/>', b"{1}"),
    ("a.xlsx", "package/services/metadata/core-properties/ab.psmdcp",
     b"<c><dc:creator>jodoe</dc:creator><lastModifiedBy>jodoe</lastModifiedBy></c>", b"creator"),
    ("a.docx", "docProps/core.xml", b"<c><lastModifiedBy>jodoe</lastModifiedBy></c>", b"</c>"),
    ("a.xlsx", "xl/comments1.xml",
     b"<authors><author>jodoe</author></authors><text><r><t>jodoe:</t></r><r><t>fix</t></r></text>",
     b"<t>Author:</t></r><r><t>fix</t>"),
    ("a.docx", "customXml/item1.xml",
     b"<UserInfo><DisplayName>jodoe</DisplayName><AccountId>7</AccountId></UserInfo>", b"UserInfo"),
])
def test_no_name_or_folder_is_left_in_an_office_file(tmp_path, name, part, body, still):
    path = saved(tmp_path, name, office(**{part: body}))
    assert any("jodoe" in fact for fact in inspect(path))
    left = zipfile.ZipFile(io.BytesIO(cleaned(path))).read(part)
    assert b"jodoe" not in left and still in left


def test_a_lock_file_left_by_word_is_told(tmp_path):
    assert "whoever had it open" in inspect(saved(tmp_path, "~$a.docx", b"\x06Jo Doe" + bytes(155)))[0]


def test_the_link_between_a_threaded_comment_and_its_note_stays(tmp_path):
    body = b"<author>tc={AAAA-1}</author>"
    path = saved(tmp_path, "a.xlsx", office(**{"xl/comments1.xml": body}))
    assert zipfile.ZipFile(io.BytesIO(cleaned(path))).read("xl/comments1.xml") == body


def test_a_file_inside_an_office_file_is_cleaned_too(tmp_path):
    inner, name = office(**{"docProps/core.xml": b"<dc:creator>Jo</dc:creator>"}), "word/embeddings/a.xlsx"
    path = saved(tmp_path, "a.docx", office(**{name: inner}))
    assert inspect(path) == [f"author: Jo (in {name})"]
    book = zipfile.ZipFile(io.BytesIO(cleaned(path))).read(name)
    assert b"Jo" not in zipfile.ZipFile(io.BytesIO(book)).read("docProps/core.xml")


@pytest.mark.parametrize("name, body", [
    ("ppt/media/media1.mp4", b"\0\0\0\x18ftypmp42" + b"\xa9xyz\0\x12\x15\xc7+36.2168-081.6746/"),
    ("word/media/image1.tiff", tiff()),
])
def test_what_cannot_be_cleaned_inside_an_office_file_is_refused(tmp_path, name, body):
    path = saved(tmp_path, "a.pptx", office(**{name: body}))
    assert f"GPS position (in {name})" in inspect(path)
    with pytest.raises(CannotClean):
        cleaned(path)


def test_a_jpeg_loses_its_thumbnails(tmp_path):
    small = b"\x11\x22\x33" * 400
    rest = PICTURE + b"\xff\xd9"
    for body in (JFIF + segment(0xE0, b"JFXX\0\x13\x14\x14" + small),
                 segment(0xE0, b"JFIF\0\x01\x01\0\0\x01\0\x01\x14\x14" + small)):
        path = saved(tmp_path, "a.jpg", b"\xff\xd8" + body + rest)
        assert inspect(path) == ["a thumbnail"]
        assert cleaned(path) == b"\xff\xd8" + JFIF + rest


def test_a_picture_keeps_only_the_parts_that_draw_it(tmp_path):
    whole = b"\xff\xd8" + JFIF + segment(0xDB, b"\0table") + PICTURE + b"\xff\xd9"
    odd = segment(0x9C, b"by Jo") + segment(0xEE, b"by Jo")
    assert cleaned(saved(tmp_path, "a.jpg", whole[:2] + odd + whole[2:])) == whole
    png = b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", bytes(13)) + chunk(b"iCCP", b"rgb")
    end = chunk(b"IDAT", b"pixels") + chunk(b"IEND", b"")
    path = saved(tmp_path, "a.png", png + chunk(b"caBX", b"by Jo") + chunk(b"prVW", b"Jo") + end)
    assert inspect(path) == ["content credentials"] and cleaned(path) == png + end
    body = b"VP8 \x04\0\0\0abcd"
    webp = b"RIFF" + struct.pack("<I", 16) + b"WEBP" + body
    path = saved(tmp_path, "a.webp", webp + b"C2PA\x02\0\0\0Jo")
    assert inspect(path) == ["content credentials"] and cleaned(path) == webp


@pytest.mark.parametrize("body", [
    b"%PDF-1.4\n1 0 obj <</Author (Jo Doe (Acme) Ltd)>>",
    b"%PDF-1.3\n1 0 obj\n<</Title 11 0 R /Author 12 0 R>>\nendobj\n12 0 obj\n(Jo Doe (Acme) Ltd)",
])
def test_a_pdf_author_with_brackets_or_kept_elsewhere_is_found(tmp_path, body):
    assert inspect(saved(tmp_path, "a.pdf", body)) == ["author: Jo Doe (Acme) Ltd"]


def test_names_in_less_common_places_are_found(tmp_path):
    author = "Jo\0".encode("utf-16-le")
    exif = b"II*\0\x08\0\0\0\x02\0" + struct.pack("<HHII", 0x010E, 2, 5, 38) \
        + struct.pack("<HHII", 0x9C9D, 1, 6, 43) + bytes(4) + b"home\0" + author
    photo = b"\xff\xd8" + segment(0xE1, b"Exif\0\0" + exif) + PICTURE + b"\xff\xd9"
    for name in ("a.jpg", "a.jfif", "a.jpe", "photo"):
        assert inspect(saved(tmp_path, name, photo)) == ["description: home", "author: Jo"]
    assert "GPS position" in inspect(saved(tmp_path, "a.tif", tiff()))
    video = saved(tmp_path, "a.mov", b"..com.apple.quicktime.model..")
    assert inspect(video) == ["camera"]
    assert inspect(saved(tmp_path, "b.mov", b"\xa9xyz by chance")) == []


def test_a_full_disk_leaves_no_half_a_copy(tmp_path, monkeypatch, capsys):
    photo = saved(tmp_path, "a.jpg", jpeg())
    real = type(photo).open

    def full(self, mode="r", *args, **kwargs):
        file = real(self, mode, *args, **kwargs)
        if "x" in mode:
            file.write(b"half")
            file.close()
            raise OSError(28, "No space left on device")
        return file

    monkeypatch.setattr(type(photo), "open", full)
    assert cli.main(["clean", str(photo)]) == 1 and "No space" in capsys.readouterr().out
    assert not (tmp_path / "a.clean.jpg").exists()


# --- check: secrets ----------------------------------------------------------------------

AWS = "wJalrXUtnFEMI7K7MDENG" + "bPxRfiCYzz9Q3kLmNoT"


@pytest.mark.parametrize("text, what", [
    ("postgres://jo:p%40ss" + "w0rd99@db.corp.net/x", "login in a web address"),
    ("ftp://jo:!Hunter" + "22@files.corp.net/", "login in a web address"),
    ("redis://:hunter" + "22xyz@cache.corp.net:6379/0", "login in a web address"),
    ('password = "Tr0ub4$' + 'dor&3"', "password or key in the code"),
    ('password = "100%' + 'Secure2024"', "password or key in the code"),
    ('password = "Fly' + 'yourkite99"', "password or key in the code"),
    ('SECRET_KEY = "k8#v2x' + '9qzp41mw7rt5"', "password or key in the code"),
    ("  password: Sup3r" + "S3cretPw\n", "password or key in the settings"),
    ("DB_PASSWORD=Sup3r" + "S3cretPw", "password or key in the settings"),
    (f'aws_secret_access_key = "{AWS}"', "AWS secret key"),
    (f"aws_secret_access_key = {AWS}", "AWS secret key"),
    (f"GITHUB_TOKEN={GITHUB}", "GitHub token"),
    ("MTk4NjIyNDgzNDcxOTI1MjQ4" + ".Cl2FMQ.ZnCjm1XVW7vRze4b7Cq4se7kKWs", "Discord bot token"),
    ("https://discord.com/api/v10/webhooks/123456789012345678/" + "aB3" * 22, "Discord webhook"),
    ("xapp-1-A012ABCDEFG" + "-1234567890123-" + "a1b2c3d4" * 8, "Slack token"),
    ("-----BEGIN PGP " + "PRIVATE KEY BLOCK-----\nVersion: GnuPG v2.0.22 (GNU/Linux)\n\nlQOYBF"
     + "abc123/+" * 8, "private key"),
])
def test_a_secret_is_told_once_and_never_shown(text, what):
    (kind, said), = found(text)
    assert kind == "secret" and said.startswith(what) and "w0rd99" not in said


@pytest.mark.parametrize("text", [
    "https://user:${TOKEN}@corp.net/", 'password = "$DB_PASSWORD_1"', 'password="{password1}"',
    "https://jo:changeme@db.corp.net", "https://jo:password@corp.net",
    "password = newPassword2", "password: str = Field1(x)",
    'password = "%(password1)s"', "  password: str", "DB_PASSWORD=$PASSWORD1", "PASSWORD=changeme1",
])
def test_templates_are_not_secrets(text):
    assert found(text) == []


def test_personal_details_are_found_where_they_were_missed():
    for text in ('<a href="mailto:jo.doe@corp.net">', "email:jo.doe@corp.net"):
        assert found(text) == [("personal", "email jo.doe@corp.net")]
    assert found("me@janedoe.com") == [("personal", "email me@janedoe.com")]
    assert found("/mnt/c/Users/jdoe/x") == [("personal", "account name in a path: jdoe")]


def test_a_long_list_of_addresses_is_read_quickly():
    text = "".join(f"{i},jo{i}@corp.net\n" for i in range(50_000))
    start = time.perf_counter()
    last = list(leaks.scan_text(text, "f"))[-1]
    assert last.where == "f:50000" and time.perf_counter() - start < 3


@pytest.fixture
def repo(tmp_path):
    git(tmp_path, "init")
    (tmp_path / "a.txt").write_text("hi\n")
    git(tmp_path, "add", ".")
    git(tmp_path, "commit", "-m", "one")
    return tmp_path


def secrets(root) -> list[str]:
    return [leak.where for leak, _ in leaks.check(root)[0] if leak.kind == "secret"]


def test_a_history_git_will_not_open_is_not_passed_over(repo, monkeypatch, capsys):
    monkeypatch.setenv("GIT_TEST_ASSUME_DIFFERENT_OWNER", "1")
    # GitHub's machines tell git to trust every folder, so leave the machine's own settings out.
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", os.devnull)
    assert cli.main(["check", str(repo)]) == 2 and "history" in capsys.readouterr().out


def test_what_cannot_be_read_is_never_called_clean(tmp_path, monkeypatch, capsys):
    def walk(root, onerror=None):
        if onerror:
            onerror(PermissionError(13, "Access is denied", str(tmp_path / "in")))
        return iter([(str(tmp_path), [], ["x" * 260])])

    monkeypatch.setattr(leaks.os, "walk", walk)
    assert cli.main(["check", str(tmp_path)]) == 2
    said = capsys.readouterr().out
    assert "in: Access is denied" in said and "x: can't be opened" in said


def test_an_ignored_folder_is_read_when_asked_for(repo):
    (repo / ".gitignore").write_text("build/\n")
    (repo / "build").mkdir()
    (repo / "build" / "x.js").write_text(GITHUB)
    assert secrets(repo) == [] and secrets(repo / "build") == ["x.js:1"]


def test_a_real_name_beside_a_hidden_address_is_told(repo):
    for name in ("Jo Doe", "jdoe", "dependabot[bot] x"):
        git(repo, "-c", f"user.name={name}", "-c", "user.email=1+jd@users.noreply.github.com",
            "commit", "--allow-empty", "-m", "x")
    people = [leak.what for leak, _ in leaks.check(repo)[0]]
    assert "Jo Doe <1+jd@users.noreply.github.com> on 1 commit" in people and len(people) == 2


def test_secrets_are_found_wherever_history_hides_them(repo):
    (repo / "s.txt").write_text(f"token {GITHUB}\n", "utf-16")
    (repo / "b.lock").write_text(f"{GITHUB[:-1]}9\n")
    (repo / ".gitattributes").write_text("*.lock -diff\n")
    git(repo, "add", ".")
    git(repo, "commit", "-m", f"use {GITHUB[:-1]}7")
    (repo / "s.txt").unlink()
    (repo / "b.lock").unlink()
    (repo / "c.py").write_text(f"{GITHUB[:-1]}6")
    git(repo, "add", "-A")
    (repo / "c.py").write_text("fixed since")
    assert sorted(where.split(" in commit")[0] for where in secrets(repo)) == [
        "b.lock", "c.py, staged", "s.txt", "the message"]


def test_a_word_list_from_powershell_is_read(tmp_path):
    path = tmp_path / "words"
    path.write_text("Springfield\n", "utf-16")
    assert cli.read_words(path) == ["Springfield"]


# --- mail ----------------------------------------------------------------------------------

def parts(kind: str, *bodies: str) -> str:
    mark = f"b{len(''.join(bodies))}"
    return f'Content-Type: multipart/{kind}; boundary="{mark}"\n\n' \
        + "".join(f"--{mark}\n{body}\n" for body in bodies) + f"--{mark}--\n"


def attached(name: str) -> str:
    return f'Content-Disposition: attachment; filename="{name}"\n\nMZ\n'


@pytest.mark.parametrize("body", [
    parts("mixed", attached("invoice.exe")), parts("mixed", attached("invoice.js")),
    parts("mixed", parts("mixed", attached("invoice.exe"))), attached("invoice.exe"),
    parts("alternative", "Content-Type: text/plain\n\nhi", parts("mixed", attached("invoice.hta"))),
])
def test_an_attachment_that_runs_is_a_trap_wherever_it_is(body):
    data = f"{GOOD}\nMIME-Version: 1.0\n{body}".encode()
    assert [state for state, name in problems(data) if name.startswith("Attachment inv")][0] == "bad"


def test_a_sender_cannot_write_lines_of_their_own(tmp_path, capsys):
    path = saved(tmp_path, "a.eml", b"From: a@evil.ru\nSubject: =?utf-8?Q?x=0Aok___Sender:_fine?=\n\nhi")
    cli.main(["mail", str(path)])
    assert not any(line.startswith("ok") for line in capsys.readouterr().out.splitlines())


def test_a_verdict_inside_quotes_is_not_the_servers():
    forged = GOOD.replace("spf=pass x; dkim=pass y; dmarc=pass (p=REJECT)",
                          'dmarc=fail header.from=paypal.com; spf=pass smtp.mailfrom="dmarc=pass"@e.ru')
    assert ("bad", "Sender") in problems(letter(forged))


@pytest.mark.parametrize("name, borrowed", [
    ("Wells Fargo", True), ("Bank of America", True), ("PayPa1", True), ("\u0420ay\u0420al", True),
    ("PayPalSupport", True), ("Chase", True), ("Apple Support", True),
    ("Chase Miller", False), ("Weekly Market Outlook", False), ("Apple Hill Farm", False),
    ("Discord Club", False),
])
def test_a_borrowed_name_is_told_and_an_ordinary_one_is_not(name, borrowed):
    data = letter(GOOD.replace("PayPal <service@paypal.com>", f"{name} <jo@corp.net>"))
    assert (("bad", "Sender") in problems(data)) == borrowed


def test_one_odd_part_does_not_end_the_whole_check(tmp_path, capsys):
    assert "Passes you on to" in [check.name for check in links.look("https://x.com/?u=https://[")]
    assert ("bad", "Link to paypa1.com: name") in problems(
        letter("From: a:;b@c.d", '<a href="https://paypa1.com">x</a>'))
    mail.look(b'From: a@b.co\nContent-Type: text/plain; charset="a\0b"\n\nhi')
    mail.look(b"From: =?x?q?=00?=\t\xed\xa0\xbd%00=?utf-8?b?:;a@b.c\n\nhi")
    deep = b"From: a@b.co\n"
    for i in range(1500):
        deep += b'Content-Type: multipart/mixed; boundary="%d"\n\n--%d\n' % (i, i)
    assert cli.main(["mail", str(saved(tmp_path, "a.eml", deep))]) in (0, 2)


def test_a_part_too_broken_to_read_is_said_to_be(monkeypatch):
    def broken(part):
        raise IndexError("list index out of range")
    monkeypatch.setattr(mail.EmailMessage, "get_filename", broken)
    assert ("look", "Broken part") in problems(letter(GOOD))


SAFE = "https://nam02.safelinks.protection.outlook.com/?url=https%3A%2F%2Fpaypal.com%2Fx&data=1"


@pytest.mark.parametrize("body, odd", [
    ('<a href="https://evil.ru/">www.paypal.com:443/x</a>', True),
    ('<a href="https://evil.ru/">Sign in at paypal.com</a>', True),
    ('<a href="https://evil.ru/?x=https://paypal.com">paypal.com</a>', True),
    ('<a href="https://xn--mnchen-3ya.de/">m\u00fcnchen.de</a>', False),
    (f'<a href="{SAFE}">https://paypal.com/x</a>', False),
    ('<a href="https://nodejs.org/">Node.js and jo@corp.net</a>', False),
])
def test_text_that_names_another_site_is_told(body, odd):
    said = [name for _, name in problems(letter(GOOD, body)) if name.endswith(": text")]
    assert bool(said) == odd


def test_a_plain_address_without_https_is_a_link():
    assert ("bad", "Link to evil-mail.ru (as www.paypal.com.evil-mail.ru): name") in problems(
        letter(GOOD, "go to www.paypal.com.evil-mail.ru/login", "text/plain"))


# --- link ----------------------------------------------------------------------------------

@pytest.mark.parametrize("host", """outlook.live.com outlook.office.com outlook.office365.com
    teams.cloud.microsoft www.microsoft365.com blog.google store.google googlegroups.com
    googletagmanager.com google-analytics.com m.media-amazon.com dl.dropboxusercontent.com
    githubstatus.com github.githubassets.com discordstatus.com discord.gg cdninstagram.com
    icloud-content.com wellsfargoadvisors.com paypal-community.com apple.stackexchange.com
    microsoft.github.io www.paper-chase.com support.applebees.com login.paper-chase.com
    www.amazon.co.uk amazon.com.au docusign.net paypal.me""".split())
def test_a_real_site_is_not_called_a_fake(host):
    assert told(f"https://{host}/") == []


@pytest.mark.parametrize("host", """stearncommunity.com steamcommunnity.com appleid-verify.com
    chasebank-login.com fedextracking.top m1crosoft.com netfl1x.com 1nstagram.com co1nbase.com
    d\u0131scord.com steamcommunity-trade.com paypal.top chase.online microsoft.xyz paypal.com.co wells-fargo.top bank-of-america.top
    apple.com.evil.ru secure-chase.com paypal.com\u3002evil\u3002ru""".split())
def test_an_imitation_is_told(host):
    assert "Name" in told(f"https://{host}/")


@pytest.mark.parametrize("url", [
    "https://urldefense.com/v3/__https://paypa1.com/x__;!!abc!def$",
    "https://urldefense.proofpoint.com/v2/url?u=https-3A__paypa1.com_x&d=DwMF",
    "https://www.google.com/amp/s/paypa1.com/x", "https://www.google.com/url?q=paypa1.com/x",
    "https://www.google.com/url?q=//paypa1.com/x",
])
def test_a_wrapped_link_is_unwrapped(url):
    assert "Name" in told(url)


@pytest.mark.parametrize("query, left", [
    ("q=caf%E9&utm_source=x", "?q=caf%E9"), ("page42&utm_source=x", "?page42"),
    ("a=1;b&fbclid=x", "?a=1;b"), ("igsh=x", ""),
])
def test_taking_off_tracking_changes_nothing_else(query, left):
    assert links.look(f"https://a.com/p?{query}")[-1].said == f"https://a.com/p{left}"


def test_a_german_name_goes_where_a_browser_goes():
    assert links.look("https://fa\u00df.de/")[0].said == "xn--fa-hia.de"


# --- file ----------------------------------------------------------------------------------

def template(target: str) -> bytes:
    return zipped(**{"word/_rels/settings.xml.rels":
                     f'<Relationship Type="x/attachedTemplate" Target="{target}" '
                     'TargetMode="External"/>'.encode()})


@pytest.mark.parametrize("target, bad", [
    (r"file:///C:\Users\jo\Resume.dotx", False), ("http://evil.ru/a.dotm", True),
    (r"\\evil.ru\a.dotm", True), ("file://evil.ru/a.dotm", True), (r"file:///\\evil.ru\a", True),
])
def test_only_a_template_from_elsewhere_is_a_trap(target, bad):
    assert names("a.docx", template(target)) == ([("bad", "Template")] if bad else [])


def test_a_checksum_is_read_the_way_sites_write_it(tmp_path):
    path, right = saved(tmp_path, "a.bin", b"x"), hashlib.sha256(b"x").hexdigest()
    for given, state in ((f"sha256:{right}", "ok"), (f"{right} *a.bin\n", "ok"),
                         (hashlib.sha1(b"x").hexdigest(), "fix")):
        assert [c.state for c in download.inspect_file(path, given) if c.name == "Checksum"] == [state]


@pytest.mark.parametrize("name, data, found", [
    ("invoice.pdf", b"<html>", [("look", "Contents")]),
    ("photo.jpg", b"@echo off", [("look", "Contents")]),
    ("a.pdf", b"\n%PDF-1.4", []), ("a.zip", b"PK\x05\x06" + bytes(18), []),
    ("photos.zip", zipped(**{"invoice.pdf.exe": b"MZ", "[Content_Types].xml": b""}),
     [("bad", "Name"), ("look", "Archive")]),
    ("a.pdf", b"%PDF-1.4\nstream\n\0/JS \0\nendstream", []),
    ("a.pdf", b"%PDF-1.5\n1 0 obj <</Type /ObjStm>>\nstream\n" + zlib.compress(b"<</S /Launch>>")
     + b"\nendstream", [("look", "PDF")]),
    ("kubectl", b"\x7fELF", []), ("Foo.AppImage", b"\x7fELF", []), ("libc.so.6", b"\x7fELF", []),
    ("photo.jpg", b"\x7fELF", [("bad", "Contents")]),
])
def test_contents_are_judged_as_they_are(name, data, found):
    assert names(name, data) == found


def test_a_damaged_zip_is_told_not_a_crash():
    whole = office(**{"word/_rels/settings.xml.rels": bytes(range(256)) * 9})
    broken = whole[:70] + b"\xff" * 40 + whole[110:]
    assert names("a.docx", broken) == [("look", "Archive")]


# --- The rest ------------------------------------------------------------------------------

def test_a_useless_answer_about_a_password_is_not_good_news(monkeypatch, capsys):
    monkeypatch.setattr(cli.getpass, "getpass", lambda prompt: "x")
    for body in (b"", b"<html>try later</html>"):
        monkeypatch.setattr(password.urllib.request, "urlopen", lambda *a, **k: io.BytesIO(body))
        assert cli.main(["password"]) == 2

    def cut(*args, **kwargs):
        raise http.client.IncompleteRead(b"")
    monkeypatch.setattr(password.urllib.request, "urlopen", cut)
    assert cli.main(["password"]) == 2


def test_settings_that_could_not_be_read_are_not_a_pass(monkeypatch, tmp_path):
    def silent(*args):
        raise OSError("no answer")
    for module in (cli, pc):
        monkeypatch.setattr(module, "on_windows", lambda: True)
    monkeypatch.setattr(pc, "powershell", silent)
    monkeypatch.setattr(cli.Path, "home", lambda: tmp_path)
    assert cli.main(["pc"]) == 2


def test_admin_prompts_set_to_never_are_told():
    checks = {check.name: check.state for check in pc.windows_checks({"uac": 1, "uac_prompt": 0})}
    assert checks["Admin prompts (UAC)"] == "fix"


def test_wifi_that_is_off_is_not_an_empty_list(monkeypatch):
    done = types.SimpleNamespace(returncode=1, stdout=b"The service is not running.\r\n")
    monkeypatch.setattr(wifi.subprocess, "run", lambda *a, **k: done)
    with pytest.raises(OSError, match="not running"):
        wifi.look()


def test_an_extension_is_judged_by_the_profile_that_lets_it_do_most(tmp_path):
    for profile, hosts in (("Default", ["<all_urls>"]), ("Profile 1", [])):
        (tmp_path / profile).mkdir()
        (tmp_path / profile / "Preferences").write_text(json.dumps({"extensions": {"settings": {
            "a": {"path": "x", "manifest": {"name": "A"}, "location": 1,
                  "active_permissions": {"explicit_host": hosts}}}}}))
    assert [check.state for check in extensions.look({"Chrome": tmp_path})[0]] == ["look"]


def test_a_program_without_its_full_path_is_looked_up(monkeypatch):
    full = r"C:\W\System32\tool.exe"
    monkeypatch.setattr(startup, "powershell", lambda ask: [
        {"kind": "task", "name": "a", "command": '"tool.exe" /x', "off": False},
        {"kind": "app", "name": "b", "command": r"C:\W\System32\tool", "off": False}])
    monkeypatch.setattr("shutil.which", lambda path: full)
    monkeypatch.setattr(startup.os.path, "isfile", lambda path: path == full)
    monkeypatch.setattr(startup, "signatures", lambda paths: {full: ("Valid", "Acme")})
    assert [check.state for check in startup.look()[0]] == ["ok", "ok"]


def test_no_link_and_an_old_npm_login(tmp_path, monkeypatch):
    def closed(prompt):
        raise EOFError
    monkeypatch.setattr("builtins.input", closed)
    assert cli.main(["link"]) == 2
    (tmp_path / ".npmrc").write_text("_auth=" + "am86aHVudGVyMjI=")
    assert [check.state for check in pc.file_checks(tmp_path)] == ["fix"]
