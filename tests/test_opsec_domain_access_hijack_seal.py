"""Faked senders, camera and microphone use, redirected traffic, and folders that changed."""

import base64
import io
import json
import os
from datetime import datetime, timedelta, timezone

import pytest

from redscan.opsec import access, cli, domain, hijack, seal


# --- domain ---------------------------------------------------------------------

def dns(monkeypatch, records: dict, status: int = 0) -> list[str]:
    """Answers in the shape dns.google gave on 2026-12-22. Returns the addresses asked."""
    asked = []
    kinds = {"TXT": 16, "MX": 15, "DS": 43, "CAA": 257}

    def urlopen(request, timeout):
        asked.append(request.full_url)
        given = dict(part.split("=") for part in request.full_url.partition("?")[2].split("&"))
        found = records.get((given["name"], given["type"]))
        said = {"Status": status or (0 if found is not None else 3)}
        if found:
            said["Answer"] = [{"name": given["name"], "type": kinds[given["type"]], "TTL": 60,
                               "data": data} for data in found]
        return io.BytesIO(json.dumps(said).encode())

    monkeypatch.setattr(domain.urllib.request, "urlopen", urlopen)
    return asked


def states(checks) -> dict[str, str]:
    return {check.name: check.state for check in checks}


SAFE = {("a.com", "MX"): ["10 mail.a.com."], ("a.com", "TXT"): ["v=spf1 include:_spf.x.com -all"],
        ("_dmarc.a.com", "TXT"): ["v=DMARC1; p=reject; rua=mailto:d@a.com"]}


def test_a_protected_domain_passes(monkeypatch):
    dns(monkeypatch, SAFE)
    assert states(domain.look("a.com")) == {
        "Fakes": "ok", "Sender list (SPF)": "ok", "Signatures (DKIM)": "info",
        "Receives mail": "info", "Mail on its way (MTA-STS)": "info",
        "DNS answers (DNSSEC)": "info", "Certificates (CAA)": "info"}


def told(checks) -> dict[str, str]:
    return {check.name: check.said for check in checks}


KEY = {bits: "v=DKIM1; k=rsa; p=" + base64.b64encode(bytes(size)).decode()
       for bits, size in ((1024, 162), (2048, 294))}


def test_what_else_guards_a_domain_is_told(monkeypatch):
    dns(monkeypatch, SAFE | {
        ("google._domainkey.a.com", "TXT"): [KEY[2048]], ("_mta-sts.a.com", "TXT"): ["v=STSv1; id=1"],
        ("a.com", "DS"): ["12382 8 2 0EBD"],
        ("a.com", "CAA"): ['0 issue "letsencrypt.org"', '0 issuewild "digicert.com; x=yes"',
                           '0 iodef "mailto:x@a.com"', '0 issue ";"']})
    checks = domain.look("a.com")
    assert {check.state for check in checks if check.name != "Receives mail"} == {"ok"}
    assert "google" in told(checks)["Signatures (DKIM)"]
    assert "digicert.com, letsencrypt.org" in told(checks)["Certificates (CAA)"]


@pytest.mark.parametrize("record, state", [
    (KEY[2048], "ok"), (KEY[1024], "look"), ("v=DKIM1; p=", "info"),           # empty: withdrawn
    ("v=DKIM1; k=ed25519; p=" + "A" * 43 + "=", "ok"), ("k=rsa; p=not base64!", "info"),
])
def test_a_signing_key_is_judged_by_its_length(monkeypatch, record, state):
    dns(monkeypatch, SAFE | {("k1._domainkey.a.com", "TXT"): [record]})
    assert states(domain.look("a.com"))["Signatures (DKIM)"] == state


def test_a_domain_whose_subdomains_can_be_faked_is_told(monkeypatch):
    dns(monkeypatch, SAFE | {("_dmarc.a.com", "TXT"): ["v=DMARC1; p=reject; sp=none"]})
    check = domain.look("a.com")[0]
    assert check.state == "look" and "subdomain" in check.said


def test_a_subdomain_is_judged_by_its_parents_dnssec_and_certificates(monkeypatch):
    dns(monkeypatch, SAFE | {("me.a.com", "TXT"): [], ("a.com", "DS"): ["1 8 2 0E"],
                             ("a.com", "CAA"): ['0 issue "letsencrypt.org"']})
    found = states(domain.look("me.a.com"))
    assert found["DNS answers (DNSSEC)"] == found["Certificates (CAA)"] == "ok"


@pytest.mark.parametrize("dmarc, state", [
    (None, "fix"), (["v=DMARC1; p=none"], "fix"), (["v=DMARC1; p=quarantine"], "ok"),
    (["v=DMARC1;p=REJECT ; pct=20"], "look"), (["v=DMARC1; p=reject", "v=DMARC1; p=none"], "fix"),
    (["v=DMARC1; rua=mailto:x@a.com"], "fix"), (["some other text"], "fix"),
    (['"v=DMARC1; p=rej" "ect"'], "ok"),                    # long records come in pieces
])
def test_only_an_enforced_policy_stops_fakes(monkeypatch, dmarc, state):
    dns(monkeypatch, SAFE | {("_dmarc.a.com", "TXT"): dmarc})
    assert states(domain.look("a.com"))["Fakes"] == state


@pytest.mark.parametrize("spf, state", [
    (["v=spf1 ~all"], "ok"), (["v=spf1 +all"], "fix"), (["v=spf1 all"], "fix"),
    (["v=spf1 ?all"], "look"), (["v=spf1 include:x.com"], "look"), ([], "look"),
    (["v=spf1 redirect=_spf.a.com"], "ok"), (["v=spf1 -all", "v=spf1 ~all"], "fix"),
])
def test_the_sender_list(monkeypatch, spf, state):
    dns(monkeypatch, SAFE | {("a.com", "TXT"): ["google-site-verification=x", *spf]})
    assert states(domain.look("a.com"))["Sender list (SPF)"] == state


def test_with_no_policy_anywhere_the_record_goes_on_the_name_that_was_asked(monkeypatch):
    dns(monkeypatch, {("me.a.com", "TXT"): []})
    assert "_dmarc.me.a.com that" in domain.look("me.a.com")[0].fix


def test_a_subdomain_goes_by_its_parents_policy(monkeypatch):
    dns(monkeypatch, SAFE | {("news.a.com", "TXT"): ["v=spf1 -all"],
                             ("_dmarc.a.com", "TXT"): ["v=DMARC1; p=reject; sp=none"]})
    assert states(domain.look("news.a.com"))["Fakes"] == "fix"


@pytest.mark.parametrize("typed", ["https://www.a.com/x?y", "jo@a.com", " A.COM. ", "a.com:443"])
def test_what_people_paste_is_understood(monkeypatch, typed):
    asked = dns(monkeypatch, SAFE | {("www.a.com", "TXT"): []})
    domain.look(typed)
    assert any("name=_dmarc.a.com&" in url for url in asked)


def test_a_failed_lookup_is_never_a_verdict(monkeypatch, capsys):
    dns(monkeypatch, {}, status=2)
    assert cli.main(["domain", "a.com"]) == 2 and "a.com" in capsys.readouterr().out
    dns(monkeypatch, {})
    assert cli.main(["domain", "nope.com"]) == 2 and "no such domain" in capsys.readouterr().out
    for bad in ("", "localhost", "a b.com", "a.com&type=A"):
        with pytest.raises(ValueError):
            domain.look(bad)


# --- access ---------------------------------------------------------------------

NOW = datetime(2026, 12, 22, 12, tzinfo=timezone.utc)


def ticks(when: datetime) -> int:
    return round((when - datetime(1601, 1, 1, tzinfo=timezone.utc)).total_seconds() * 10**7)


def used(app: str, days: float, what: str = "microphone", stop: int | None = None) -> dict:
    start = ticks(NOW - timedelta(days=days))
    return {"what": what, "app": app, "start": start, "stop": start + 1 if stop is None else stop}


def test_windows_own_clock_is_read_right():
    # 134371665029906163 is a real record; .NET's DateTime.FromFileTimeUtc gives this time.
    assert access.when(134371665029906163).strftime("%Y-%m-%d %H:%M") == "2026-10-22 18:15"


def test_each_app_is_told_once_newest_first():
    discord = r"C:#Users#jo#AppData#Local#Discord#app-1.0.{}#Discord.exe"
    checks, older = access.judge([
        used(discord.format(9201), 20), used(discord.format(9247), 2), used("Zoom_8wekyb3d8bbwe", 1),
        used(discord.format(9247), 3, "webcam"), used("C:#Old#old.exe", 400)], NOW, 30)
    assert [(check.name, check.said.split(" (")[0]) for check in checks] == [
        ("Microphone", "Zoom, 2026-12-21 12:00"), ("Microphone", "Discord, 2026-12-20 12:00"),
        ("Camera", "Discord, 2026-12-19 12:00")]
    assert older == 1


def test_what_is_watching_now_or_from_an_odd_place_stands_out():
    checks, _ = access.judge([used("C:#Program Files#Good#good.exe", 1),
                              used("C:#Program Files#Live#live.exe", 500, "webcam", stop=0),
                              used("C:#Users#jo#Downloads#odd.exe", 1),
                              used("C:#Users#jo#AppData#Local#Temp#x#tmp.exe", 1)], NOW, 30)
    assert {check.said.split(",")[0]: check.state for check in checks} == {
        "live": "look", "odd": "look", "tmp": "look", "good": "info"}
    assert "right now" in checks[0].said


# --- hijack ---------------------------------------------------------------------

CLEAN = {"hosts": "# comment\n127.0.0.1 localhost\n::1 localhost # x\n", "proxy": None,
         "script": None, "dns": [], "roots": [], "listed": 44}


def judged(**changed) -> list[tuple[str, str]]:
    return [(check.name, check.state) for check in hijack.judge(CLEAN | changed)]


def test_an_untouched_pc_passes():
    assert judged() == [("Hosts file", "ok"), ("Proxy", "ok"), ("DNS", "ok"),
                        ("Trusted certificates", "ok")]


@pytest.mark.parametrize("line, state", [
    ("6.6.6.6 www.paypal.com", "bad"), ("6.6.6.6 intranet.example", "look"),
    ("0.0.0.0 ads.example", "info"), ("127.0.0.1 update.microsoft.com", "bad"),
    ("0.0.0.0 definitions.malwarebytes.com", "bad"), ("192.168.1.5 host.docker.internal", "info"),
    ("127.0.0.1 kubernetes.docker.internal", "info"), ("nonsense", "ok"),
])
def test_the_hosts_file(line, state):
    assert judged(hosts=f"\ufeff{line}\n")[0] == ("Hosts file", state)


def test_who_the_traffic_goes_through():
    assert ("Proxy", "look") in judged(proxy="127.0.0.1:8080")
    assert ("Proxy", "look") in judged(script="http://x/p.pac")
    assert ("DNS", "ok") in judged(dns=["1.1.1.1", "2606:4700:4700::1111"])
    assert ("DNS", "ok") in judged(dns=["192.168.1.1"])
    assert ("DNS", "look") in judged(dns=["185.0.0.7"])


def test_added_certificates():
    def root(**changed):
        return {"name": "Corp", "thumbprint": "AA", "key": False, "until": "2035-05-10"} | changed
    assert judged(roots=[root()])[-1] == ("Trusted certificate", "look")
    assert judged(roots=[root(key=True)])[-1] == ("Trusted certificate", "fix")
    # A name proves nothing; Microsoft's own are known by their fingerprints.
    assert judged(roots=[root(name="Microsoft Root")])[-1] == ("Trusted certificate", "look")
    assert judged(roots=[root(thumbprint="7F88CD7223F3C813818C994614A89C99FA3B5247")])[-1] \
        == ("Trusted certificates", "ok")


@pytest.mark.parametrize("missing, name", [("hosts", "Hosts file"), ("listed", "Trusted certificates")])
def test_what_windows_would_not_say_is_unknown(missing, name):
    assert (name, "unknown") in judged(**{missing: None})


# --- seal -----------------------------------------------------------------------

@pytest.fixture
def folder(tmp_path):
    at = tmp_path / "docs"
    (at / "in").mkdir(parents=True)
    (at / "a.txt").write_bytes(b"abc")
    (at / "in" / "b.txt").write_bytes(b"b")
    return at


def test_a_seal_is_a_list_sha256sum_can_check(folder, capsys):
    assert cli.main(["seal", str(folder)]) == 0
    assert (folder.parent / "docs.sha256").read_bytes().decode().splitlines() == [
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad  docs/a.txt",
        "3e23e8160039594a33894f6564e1b1348bbd7a0088d42c4acb73eeaed59c009d  docs/in/b.txt"]
    assert cli.main(["seal", str(folder)]) == 0 and "Nothing has changed" in capsys.readouterr().out


def test_every_kind_of_change_is_told(folder, capsys):
    cli.main(["seal", str(folder)])
    (folder / "a.txt").write_bytes(b"abd")
    os.utime(folder / "a.txt", (0, 0))                      # a faked date fools nothing
    (folder / "in" / "b.txt").rename(folder / "c.txt")
    (folder / "new.txt").write_bytes(b"n")
    capsys.readouterr()
    assert cli.main(["seal", str(folder)]) == 1
    said = capsys.readouterr().out
    for line in ("Changed: a.txt", "Moved: in/b.txt is now c.txt", "New: new.txt"):
        assert line in said
    (folder / "c.txt").unlink()
    assert cli.main(["seal", str(folder)]) == 1 and "Gone: in/b.txt" in capsys.readouterr().out
    assert cli.main(["seal", str(folder), "--renew"]) == 0 and cli.main(["seal", str(folder)]) == 0


def test_a_changed_seal_shows_in_its_code(folder, capsys):
    cli.main(["seal", str(folder)])
    code = capsys.readouterr().out.split("Seal code: ")[1].split()[0]
    cli.main(["seal", str(folder)])
    assert f"Seal code: {code}" in capsys.readouterr().out
    (folder / "a.txt").write_bytes(b"swapped")
    cli.main(["seal", str(folder), "--renew"])
    assert code not in capsys.readouterr().out


def test_what_could_not_be_read_is_not_a_pass(folder, monkeypatch, capsys):
    cli.main(["seal", str(folder)])
    real = seal.digest

    def locked(path):
        if path.name == "a.txt":
            raise PermissionError(13, "Permission denied")
        return real(path)
    monkeypatch.setattr(seal, "digest", locked)
    capsys.readouterr()
    assert cli.main(["seal", str(folder)]) == 2 and "a.txt" in capsys.readouterr().out
    assert cli.main(["seal", str(folder), "--renew"]) == 2          # and the old seal is kept
    monkeypatch.setattr(seal, "digest", real)
    assert cli.main(["seal", str(folder)]) == 0


def test_seal_refuses_what_it_cannot_do(folder, capsys):
    assert cli.main(["seal", str(folder / "a.txt")]) == 2
    (folder.parent / "docs.sha256").write_text("not a seal\n")
    assert cli.main(["seal", str(folder)]) == 2 and "isn't a seal" in capsys.readouterr().out


def test_a_folder_that_cannot_be_opened_is_not_called_gone(folder, monkeypatch, capsys):
    cli.main(["seal", str(folder)])
    real = os.scandir

    def scandir(path):
        if str(path).endswith("in"):
            raise PermissionError(13, "Permission denied", str(path))
        return real(path)
    monkeypatch.setattr(os, "scandir", scandir)
    capsys.readouterr()
    assert cli.main(["seal", str(folder)]) == 2
    said = capsys.readouterr().out
    assert "Not read: in: Permission denied" in said and "Gone" not in said
