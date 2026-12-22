"""Links that lie about where they go, and emails that lie about who sent them."""

import pytest

from redscan.opsec import cli, links, mail


def told(url: str, *states: str) -> list[str]:
    return [check.name for check in links.look(url) if check.state in (states or ("bad", "look"))]


@pytest.mark.parametrize("url, goes_to", [
    ("https://www.paypal.com/signin", "paypal.com (as www.paypal.com)"),
    ("paypal.com.secure-login.ru/x", "secure-login.ru (as paypal.com.secure-login.ru)"),
    ("https://paypal.com@evil.ru/a", "evil.ru"),
    (r"https://evil.ru\@paypal.com", "evil.ru"),                 # a browser reads \ as /
    ("https:evil.ru", "evil.ru"), ("https:///evil.ru/x", "evil.ru"),
    ("ht\ntps://ev\til.ru", "evil.ru"), ("https://%65vil.ru/", "evil.ru"),
    ("https://ｅvil.ru/", "evil.ru"),
    ("https://a.b.co.uk/", "b.co.uk (as a.b.co.uk)"),
    ("https://xn--80ak6aa92e.com/", "xn--80ak6aa92e.com"),
    ("http://2130706433/", "2130706433"), ("http://[::1]:80/", "[::1]"),
])
def test_the_real_destination_comes_first(url, goes_to):
    first = links.look(url)[0]
    assert (first.name, first.said) == ("Goes to", goes_to)


@pytest.mark.parametrize("url, names", [
    ("https://www.paypal.com/signin", []), ("https://accounts.google.co.uk/", []),
    ("https://pineapple.com/", []), ("https://raw.githubusercontent.com/a/b", []),
    ("https://evil.com/@paypal.com", []),
    ("https://paypal-secure.com/", ["Name"]), ("https://paypa1.com/", ["Name"]),
    ("https://rnicrosoft.com/", ["Name"]), ("https://xn--80ak6aa92e.com/", ["Name"]),
    ("https://münchen.de/", ["Letters"]), ("https://paypal.com@evil.ru/", ["Address"]),
    ("http://0x7f.1/", ["Address", "Not encrypted"]), ("https://bit.ly/x", ["Shortened"]),
    ("https://a.com:8443/", ["Port"]), ("https://a.com/setup.exe?x=1", ["Download"]),
    ("javascript:alert(1)", ["Not a web link"]), ("https://a.com:99999/", ["Address"]),
    ("https://", ["Address"]),
])
def test_each_trick_is_named_and_ordinary_links_are_not(url, names):
    assert told(url) == names


def test_a_link_inside_a_link_is_followed_on_paper_only():
    checks = links.look("https://www.google.com/url?q=https%3A%2F%2Fpaypa1.com%2Fx&sa=D")
    assert [check.said for check in checks if check.name == "Goes to"] == [
        "google.com (as www.google.com)", "paypa1.com"]
    nested = "https://a.com/?u="
    assert len(links.look(nested * 50 + "https://b.com")) < 20       # and not for ever


def test_tracking_is_taken_off_and_the_rest_kept():
    checks = links.look("https://a.com/p?id=3&utm_source=mail&fbclid=x&q=a+b#top")
    assert checks[-1].said == "https://a.com/p?id=3&q=a+b#top"
    assert [check.name for check in links.look("https://a.com/p?id=3")] == ["Goes to"]


def letter(headers: str, body: str = "hi", kind: str = "text/html") -> bytes:
    return f"{headers}\nContent-Type: {kind}; charset=utf-8\n\n{body}".encode()


GOOD = ("From: PayPal <service@paypal.com>\nSubject: Receipt\n"
        "Authentication-Results: mx.google.com; spf=pass x; dkim=pass y; dmarc=pass (p=REJECT)")


def problems(data: bytes) -> list[tuple[str, str]]:
    return [(check.state, check.name) for check in mail.look(data)
            if check.state in ("bad", "look")]


def test_a_real_email_passes():
    data = letter(GOOD, '<a href="https://www.paypal.com/x">www.paypal.com</a>')
    assert problems(data) == []
    assert "mx.google.com confirmed it came from paypal.com" in [c.said for c in mail.look(data)]


@pytest.mark.parametrize("headers, found", [
    (GOOD.replace("dmarc=pass", "dmarc=fail"), ("bad", "Sender")),
    ("From: PayPal <service@evil.ru>", ("bad", "Sender")),
    ("From: Support <a@paypal-help.ru>", ("bad", "Sender")),
    ('From: "service@paypal.com" <a@evil.ru>', ("bad", "Sender")),
    ("From: Jo <jo@corp.net>", ("look", "Sender")),
    ("From: Jo <jo@corp.net>\nReply-To: jo@evil.ru", ("look", "Replies")),
    ("Received: from x\nSubject: no sender", ("bad", "Sender")),
])
def test_a_false_sender_is_told(headers, found):
    assert found in problems(letter(headers))


def test_only_the_first_verdict_counts_since_the_sender_can_add_more():
    forged = GOOD.replace("dmarc=pass", "dmarc=fail") \
        + "\nAuthentication-Results: mx.google.com; dmarc=pass"
    assert ("bad", "Sender") in problems(letter(forged))


@pytest.mark.parametrize("body, found", [
    ('<a href="https://evil.ru/x">https://www.paypal.com/x</a>', "Link to evil.ru: text"),
    ('<a href="https://paypa1.com">Sign in</a>', "Link to paypa1.com: name"),
    ('<form action="https://evil.ru"><input name="password"></form>', "Form"),
])
def test_a_trap_in_the_body_is_told(body, found):
    assert found in [name for _, name in problems(letter(GOOD, body))]


def test_links_in_plain_text_and_unclosed_links_are_seen():
    assert ("bad", "Link to paypa1.com: name") in problems(
        letter(GOOD, "go to https://paypa1.com/x.", "text/plain"))
    assert ("bad", "Link to paypa1.com: name") in problems(
        letter(GOOD, "<a href=https://paypa1.com>x"))


def test_attachments_are_judged_by_name_and_contents():
    data = (GOOD + '\nMIME-Version: 1.0\nContent-Type: multipart/mixed; boundary="b"\n\n'
            "--b\nContent-Type: text/plain\n\nhi\n"
            '--b\nContent-Disposition: attachment; filename="invoice.pdf.exe"\n\nMZ\n'
            '--b\nContent-Disposition: attachment; filename="login.html"\n\n<p>\n'
            '--b\nContent-Disposition: attachment; filename="notes.txt"\n\nhi\n--b--\n').encode()
    assert problems(data) == [("bad", "Attachment invoice.pdf.exe"),
                              ("bad", "Attachment login.html")]
    assert any(check.said == "notes.txt" for check in mail.look(data))


def test_a_file_that_is_no_email_is_refused(tmp_path, capsys):
    path = tmp_path / "x.eml"
    path.write_bytes(b"just some words")
    assert cli.main(["mail", str(path)]) == 2 and "isn't a saved email" in capsys.readouterr().out


def test_the_link_command_asks_when_given_none(monkeypatch, capsys):
    monkeypatch.setattr("builtins.input", lambda prompt: "https://paypa1.com/a?b=1&c=2")
    assert cli.main(["link"]) == 1 and "BAD  Name" in capsys.readouterr().out
    assert cli.main(["link", "https://www.paypal.com"]) == 0
