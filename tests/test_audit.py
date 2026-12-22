"""The security audit: TLS and HTTP inspection, exposure rules, SARIF, CI gating."""

import contextlib
import io
import json
import socket
import socketserver
import ssl
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

from rich.console import Console

from redscan import audit, cli, exports, net, ui
from redscan.net import PortResult, Target
from redscan.theme import THEME

CERT = Path(__file__).with_name("selfsigned.pem")     # CN=redscan.test, valid until 2126
LAN = Target(raw="127.0.0.1", ip="127.0.0.1")
WAN = Target(raw="8.8.8.8", ip="8.8.8.8")
# A careless web server, with an escape sequence and a C1 control in its banner.
RESPONSE = b"HTTP/1.1 200 OK\r\nServer: Apache/2.4.1 \x1b[31mevil\x9b\r\nContent-Length: 0\r\n\r\n"
TLS_OK = {"version": "TLSv1.3", "cipher": "TLS_AES_256_GCM_SHA384", "bits": 256,
          "subject": "example.test", "issuer": "Some CA", "expires": "2030-01-01",
          "days_left": 900, "trusted": True, "trust_error": None, "verify_code": None,
          "legacy": None}
ALL_HEADERS = {"strict-transport-security": "max-age=63072000",
               "content-security-policy": "default-src 'self'; frame-ancestors 'none'",
               "x-content-type-options": "nosniff"}


class Handler(socketserver.BaseRequestHandler):
    """Answers GET and hangs up on anything else, such as a TLS hello sent in the clear."""

    def handle(self):
        with contextlib.suppress(OSError):
            if self.request.recv(4096).startswith(b"GET "):
                self.request.sendall(RESPONSE)


def ids(target: Target, *results: PortResult) -> list[str]:
    return [finding.id for finding in audit.analyze(target, results)]


def web(port: int, status: int, headers: dict, tls: dict | None = None) -> PortResult:
    return PortResult(port, "open", "http", tls=tls, http={"status": status, "headers": headers})


class AuditTests(unittest.TestCase):
    def serve(self, tls: bool) -> int:
        server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), Handler)
        while server.server_address[1] in audit.PORT_RULES:  # some PCs hand out 27017 and its like
            server.server_close()
            server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), Handler)
        server.daemon_threads = True
        if tls:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(CERT)
            server.socket = context.wrap_socket(server.socket, server_side=True)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return server.server_address[1]

    def test_severity_follows_the_network(self):
        telnet, ssh = PortResult(23, "open", "telnet"), PortResult(22, "open", "ssh")
        lan, wan = audit.analyze(LAN, [ssh, telnet]), audit.analyze(WAN, [ssh, telnet])
        self.assertEqual([(f.port, f.severity) for f in lan], [(23, "high"), (22, "info")])
        self.assertEqual([(f.port, f.severity) for f in wan], [(23, "critical"), (22, "low")])
        self.assertEqual((lan[0].attack, lan[0].cwe), ("T1040", "CWE-319"))
        self.assertEqual(ids(LAN, PortResult(23, "closed", "telnet")), [])

    def test_printers_matter_only_on_the_internet(self):
        for port in (515, 631, 9100, 9107):
            with self.subTest(port=port):
                printer = PortResult(port, "open", "printer")
                lan, wan = audit.analyze(LAN, [printer]), audit.analyze(WAN, [printer])
                self.assertEqual([(f.id, f.severity) for f in lan], [("exposed-printer", "info")])
                self.assertEqual([f.severity for f in wan], ["high"])
        self.assertNotIn(9108, audit.PORT_RULES)

    def test_inspects_a_live_tls_service(self):
        result = PortResult(self.serve(tls=True), "open", "https")
        net.inspect_port("127.0.0.1", result)
        tls = result.tls
        self.assertIn(tls["version"], ("TLSv1.2", "TLSv1.3"))
        self.assertEqual((tls["subject"], tls["issuer"]), ("redscan.test", "RedScan Test Fixture"))
        self.assertEqual((tls["trusted"], tls["verify_code"], tls["legacy"]), (False, 18, None))
        self.assertGreater(tls["days_left"], 0)
        self.assertEqual(result.http["status"], 200)
        # Escape and C1 bytes from the server never reach the terminal.
        self.assertEqual(result.http["headers"]["server"], "Apache/2.4.1 [31mevil")
        found = {f.id: f for f in audit.analyze(LAN, [result])}
        self.assertEqual(set(found), {"tls-self-signed", "http-missing-headers",
                                      "http-version-disclosure"})
        self.assertIn("Strict-Transport-Security", found["http-missing-headers"].detail)

    def test_plain_http_falls_back_from_tls(self):
        result = PortResult(self.serve(tls=False), "open", "http", banner="HTTP/1.1 200 OK")
        net.inspect_ports(LAN, [result])
        self.assertIsNone(result.tls)
        self.assertEqual(result.http["status"], 200)
        self.assertIn("http-cleartext", ids(LAN, result))

    def test_only_talks_to_ports_that_expect_it(self):
        quiet = [PortResult(9100, "open", "jetdirect"),                 # would print our hello
                 PortResult(22, "open", "ssh", banner="SSH-2.0-OpenSSH_9.6"),
                 PortResult(443, "closed", "https")]
        with mock.patch.object(net, "inspect_port") as inspect, \
                mock.patch.object(net, "inspect_ssh") as ssh:
            net.inspect_ports(LAN, quiet)
            inspect.assert_not_called()
            self.assertEqual([call.args[1].port for call in ssh.call_args_list], [22])
            net.inspect_ports(LAN, quiet + [PortResult(8443, "open", "https-alt")])
            self.assertEqual(inspect.call_count, 1)

    def test_http_rules(self):
        self.assertEqual(ids(LAN, web(8080, 200, {})),
                         ["http-cleartext", "http-missing-headers"])
        self.assertNotIn("Strict-Transport-Security",                   # HSTS is HTTPS-only
                         audit.analyze(LAN, [web(8080, 200, {})])[1].detail)
        self.assertEqual(ids(LAN, web(8080, 301, {"location": "https://example.test/"})), [])
        self.assertEqual(ids(LAN, web(8080, 400, {})), [])
        self.assertEqual(ids(LAN, web(8443, 200, ALL_HEADERS, TLS_OK)), [])
        self.assertEqual(ids(LAN, web(8443, 200, ALL_HEADERS | {"x-powered-by": "PHP/8.5"},
                                      TLS_OK)), ["http-version-disclosure"])

    def test_certificate_rules(self):
        def tls_ids(**changes):
            return ids(WAN, PortResult(8443, "open", "https-alt", tls=TLS_OK | changes))

        self.assertEqual(tls_ids(), [])
        self.assertEqual(tls_ids(days_left=-5, trusted=False, verify_code=10), ["tls-expired"])
        self.assertEqual(tls_ids(days_left=10), ["tls-expiring"])
        self.assertEqual(tls_ids(trusted=False, verify_code=62), ["tls-name-mismatch"])
        self.assertEqual(tls_ids(trusted=False, verify_code=20,
                                 trust_error="unable to get local issuer certificate"),
                         ["tls-untrusted"])
        self.assertEqual(tls_ids(legacy="TLSv1"), ["tls-deprecated-protocol"])

    def test_weak_cipher_rule(self):
        def tls_ids(cipher, bits):
            return ids(WAN, PortResult(8443, "open", "https-alt",
                                       tls=TLS_OK | {"cipher": cipher, "bits": bits}))

        for weak in ("RC4-SHA", "DES-CBC3-SHA", "ECDHE-RSA-DES-CBC3-SHA", "NULL-SHA256",
                     "EXP-RC4-MD5", "ADH-AES128-SHA", "AECDH-AES256-SHA"):
            self.assertEqual(tls_ids(weak, 128), ["tls-weak-cipher"], weak)
        self.assertEqual(tls_ids("SOMETHING-ODD", 56), ["tls-weak-cipher"])   # short keys alone
        for fine in ("TLS_AES_256_GCM_SHA384", "ECDHE-RSA-AES128-GCM-SHA256",
                     "TLS_CHACHA20_POLY1305_SHA256"):
            self.assertEqual(tls_ids(fine, 128), [], fine)
        self.assertEqual(tls_ids(None, None), [])                # nothing known, nothing claimed
        finding = audit.analyze(WAN, [PortResult(8443, "open", "https-alt",
                                                 tls=TLS_OK | {"cipher": "RC4-SHA", "bits": 128})])[0]
        self.assertEqual((finding.severity, finding.cwe), ("high", "CWE-327"))
        self.assertIn("RC4-SHA with 128-bit keys", finding.detail)

    def test_remote_text_is_not_rich_markup(self):
        result = web(8080, 200, {"server": "evil/1.0 [/bogus] [bold]x"})
        out = io.StringIO()
        Console(theme=THEME, file=out, width=160).print(
            ui.audit_panel([result], audit.analyze(LAN, [result])))
        self.assertIn("evil/1.0 [/bogus] [bold]x", out.getvalue())

    def test_exports_carry_findings(self):
        view = ui.ScanView(target=WAN, total=1)
        view.record(PortResult(23, "open", "telnet"))
        findings = audit.analyze(WAN, view.open_ports)
        with tempfile.TemporaryDirectory() as tmp:
            exports.export_results(Console(file=io.StringIO()), WAN, view,
                               f"{tmp}/out.json", None, f"{tmp}/out.sarif", findings)
            report = json.loads(Path(tmp, "out.json").read_text(encoding="utf-8"))
            sarif = json.loads(Path(tmp, "out.sarif").read_text(encoding="utf-8"))
        self.assertEqual(report["findings"][0]["id"], "exposed-telnet")
        run = sarif["runs"][0]
        rule, result = run["tool"]["driver"]["rules"][0], run["results"][0]
        self.assertEqual((sarif["version"], result["ruleId"], result["level"]),
                         ("2.1.0", "exposed-telnet", "error"))
        self.assertEqual(rule["properties"]["security-severity"], "9.5")
        self.assertEqual(rule["properties"]["tags"],
                         ["security", "external/cwe/cwe-319", "attack.t1040"])
        self.assertIn("8.8.8.8:23", result["message"]["text"])

    def test_fail_on_gates_the_exit_code(self):
        port = self.serve(tls=False)

        def run(*flags: str) -> int:
            console = Console(file=io.StringIO(), theme=THEME, width=120)
            with mock.patch.object(cli, "build_console", return_value=console), \
                    mock.patch.object(net, "HTTP_PORTS", {port}):
                return cli.main(["127.0.0.1", "-p", str(port), "--no-anim", *flags])

        self.assertEqual(run("--fail-on", "low"), 1)       # cleartext HTTP is low on a LAN
        self.assertEqual(run("--fail-on", "high"), 0)
        self.assertEqual(run(), 0)
        with self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()):
            run("--no-audit", "--fail-on", "low")          # a gate with nothing behind it


def banner(port: int, text: str) -> PortResult:
    return PortResult(port, "open", "x", banner=text)


class BannerTests(unittest.TestCase):
    def test_ssh_protocol_1(self):
        for announced in ("SSH-1.5-OpenSSH_2.9", "SSH-1.99-Cisco-1.25"):
            self.assertIn("ssh-protocol-1", ids(LAN, banner(2222, announced)))
        self.assertNotIn("ssh-protocol-1", ids(LAN, banner(22, "SSH-2.0-OpenSSH_9.9p1")))

    def test_regresshion_version_range(self):
        for version, affected in (("8.4p1", False), ("8.5p1", True), ("9.3p2", True),
                                  ("9.7p1", True), ("9.8p1", False), ("10.0p2", False),
                                  ("9.6", False)):                 # OpenBSD's own build
            with self.subTest(version=version):
                found = ids(WAN, banner(22, f"SSH-2.0-OpenSSH_{version} Ubuntu-3ubuntu13"))
                self.assertEqual("ssh-regresshion" in found, affected)

    def test_regresshion_severity_and_detail(self):
        finding = next(f for f in audit.analyze(WAN, [banner(22, "SSH-2.0-OpenSSH_9.6p1")])
                       if f.id == "ssh-regresshion")
        self.assertEqual((finding.severity, finding.cwe), ("high", "CWE-364"))
        self.assertIn("OpenSSH_9.6p1", finding.detail)

    def test_backdoored_ftp_builds(self):
        for text in ("220 (vsFTPd 2.3.4)", "220 ProFTPD 1.3.3c Server (Debian) [::ffff:10.0.0.5]"):
            with self.subTest(text=text):
                found = [f for f in audit.analyze(LAN, [banner(21, text)])
                         if f.id == "backdoored-release"]
                self.assertEqual([f.severity for f in found], ["critical"])
        for text in ("220 (vsFTPd 2.3.40)", "220 (vsFTPd 3.0.5)", "220 ProFTPD 1.3.3 Server"):
            self.assertNotIn("backdoored-release", ids(LAN, banner(21, text)))

    def test_backdoored_webmin_in_its_server_header(self):
        for server, backdoored in (("MiniServ/1.890", True), ("MiniServ/1.920", True),
                                   ("MiniServ/1.881", False), ("MiniServ/1.930", False),
                                   ("MiniServ/2.105", False)):
            with self.subTest(server=server):
                webmin = web(10000, 200, {"server": server})
                found = [f.severity for f in audit.analyze(LAN, [webmin])
                         if f.id == "backdoored-release"]
                self.assertEqual(found, ["critical"] if backdoored else [])

    def test_exim_versions_with_remote_flaws(self):
        for version, flaws in (("4.89", "WIZard"), ("4.91", "WIZard"), ("4.92", "21Nails"),
                               ("4.86_2", "21Nails"), ("4.94", "21Nails"),
                               ("4.94.1", "21Nails"), ("4.94.2", None), ("4.97.1", None),
                               ("4.100", None)):
            with self.subTest(version=version):
                greeting = f"220 mx.example.test ESMTP Exim {version} Wed, 09 Dec 2026 10:00"
                found = [f for f in audit.analyze(WAN, [banner(25, greeting)])
                         if f.id == "exim-vulnerable"]
                self.assertEqual([f.severity for f in found], ["high"] if flaws else [])
                if flaws:
                    self.assertIn(f"It announces Exim {version.split('_')[0]}, so it has",
                                  found[0].detail)
                    self.assertIn(flaws, found[0].detail)
                    self.assertIn("21Nails", found[0].detail)

    def test_no_banner_no_banner_findings(self):
        self.assertEqual(ids(LAN, PortResult(2222, "open", "x")), [])


def with_cookies(*cookies: str, tls: dict | None = TLS_OK) -> PortResult:
    result = web(8443, 200, ALL_HEADERS, tls)
    result.http["cookies"] = list(cookies)
    return result


class CookieTests(unittest.TestCase):
    def test_well_flagged_cookies_pass(self):
        self.assertEqual(ids(WAN, with_cookies("sid=1; Path=/; Secure; HttpOnly; SameSite=Lax",
                                               "pref=dark; secure; httponly")), [])

    def test_missing_flags_are_named_per_cookie(self):
        found = {f.id: f for f in audit.analyze(WAN, [with_cookies(
            "sid=abc; Path=/; HttpOnly", "theme=dark; Secure", "csrf=x")])}
        self.assertEqual(found["http-cookie-not-secure"].detail, "Set without it: sid, csrf.")
        self.assertEqual(found["http-cookie-not-secure"].severity, "medium")
        self.assertEqual(found["http-cookie-no-httponly"].detail, "Set without it: theme, csrf.")

    def test_secure_is_not_demanded_over_plain_http(self):
        result = web(8080, 200, {}, None)
        result.http["cookies"] = ["sid=1; HttpOnly"]
        self.assertNotIn("http-cookie-not-secure", ids(LAN, result))

    def test_a_flag_in_the_value_does_not_count(self):
        self.assertIn("http-cookie-not-secure", ids(LAN, with_cookies("note=Secure; HttpOnly")))

    def test_a_long_list_is_cut_short(self):
        cookies = [f"c{i}=1; Secure" for i in range(8)]
        detail = next(f.detail for f in audit.analyze(LAN, [with_cookies(*cookies)]))
        self.assertTrue(detail.endswith("c4 and 3 more."))

    def test_the_probe_keeps_every_set_cookie_header(self):
        near, far = socket.socketpair()
        with near, far:
            far.sendall(b"HTTP/1.1 200 OK\r\nSet-Cookie: a=1; Secure\r\n"
                        b"Set-Cookie: b=2\x1b[31m; HttpOnly\r\n\r\n")
            http = net.http_probe(near, "example.test", timeout=1)
        self.assertEqual(http["cookies"], ["a=1; Secure", "b=2[31m; HttpOnly"])


# What a server says: its greeting, then (command prefix, reply) pairs.
TALK = {
    "smtp": (b"220-mx.test hello\r\n220 ESMTP\r\n", {
        b"EHLO ": b"250-mx.test\r\n250 STARTTLS\r\n", b"STARTTLS": b"220 go ahead\r\n"}),
    "ftp": (b"220 FTP ready\r\n", {b"AUTH TLS": b"234 go ahead\r\n"}),
    "pop3": (b"+OK ready\r\n", {b"STLS": b"+OK begin\r\n"}),
    "imap": (b"* OK ready\r\n", {b"a STARTTLS": b"* NOTE\r\na ok begin\r\n"}),
}
TALK["submission"] = TALK["smtp"]
LAST = {service: list(replies)[-1] for service, (_, replies) in TALK.items()}


class StartTLSTests(unittest.TestCase):
    def serve(self, greeting: bytes, replies: dict[bytes, bytes], upgrade: bool = True):
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(CERT)
        heard: list[bytes] = []

        class Talker(socketserver.StreamRequestHandler):
            def handle(self):
                with contextlib.suppress(OSError):
                    self.wfile.write(greeting)
                    for line in self.rfile:
                        heard.append(line)
                        reply = next((r for ask, r in replies.items() if line.startswith(ask)), b"")
                        self.wfile.write(reply)
                        if upgrade and line.startswith((b"STARTTLS", b"AUTH", b"STLS", b"a START")):
                            with context.wrap_socket(self.request, server_side=True) as tls:
                                heard.append(tls.recv(64))      # empty, unless spoken to
                            return

        server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), Talker)
        server.daemon_threads = True
        threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return server.server_address[1], heard

    def inspect(self, service: str, port: int, timeout: float = 3.0) -> PortResult:
        result = PortResult(port, "open", service)
        net.inspect_port("127.0.0.1", result, timeout=timeout)
        return result

    def test_every_protocol_upgrades_and_shows_its_certificate(self):
        self.assertEqual(set(TALK), set(net._STARTTLS))
        for service, talk in TALK.items():
            with self.subTest(service):
                port, heard = self.serve(*talk)
                result = self.inspect(service, port)
                self.assertIs(result.starttls, True)
                self.assertEqual((result.tls["subject"], result.tls["trusted"]),
                                 ("redscan.test", False))
                self.assertIsNone(result.http)
                self.assertFalse([line for line in heard if line.startswith((b"HEAD", b"GET"))])
                self.assertIn("tls-self-signed", ids(LAN, result))
                self.assertNotIn("starttls-refused", ids(LAN, result))

    def test_a_refusal_is_a_finding(self):
        no = {"smtp": b"502 no\r\n", "submission": b"454 not now\r\n", "ftp": b"500 no\r\n",
              "pop3": b"-ERR no\r\n", "imap": b"a BAD no\r\n"}
        for service, (greeting, replies) in TALK.items():
            with self.subTest(service):
                port, _ = self.serve(greeting, replies | {LAST[service]: no[service]},
                                     upgrade=False)
                result = self.inspect(service, port)
                self.assertIs(result.starttls, False)
                self.assertIsNone(result.tls)
                self.assertIn("starttls-refused", ids(LAN, result))

    def test_silence_proves_nothing(self):
        greeting, replies = TALK["smtp"]
        for label, talk in {"no greeting": (b"", {}),
                            "busy": (b"421 too many connections\r\n", {}),
                            "not smtp at all": (b"SSH-2.0-x\r\n", {}),
                            "no answer to STARTTLS": (greeting, replies | {b"STARTTLS": b""}),
                            "busy at STARTTLS": (greeting, replies | {b"STARTTLS": b"421 bye\r\n"}),
                            }.items():
            with self.subTest(label):
                port, _ = self.serve(*talk, upgrade=False)
                result = self.inspect("smtp", port, timeout=0.3)
                self.assertIsNone(result.starttls)
                self.assertNotIn("starttls-refused", ids(LAN, result))

    def test_a_no_after_a_yes_is_not_a_refusal(self):
        failed = ssl.SSLCertVerificationError(1, "bad certificate")
        failed.verify_code, failed.verify_message = 18, "self-signed certificate"
        with mock.patch.object(net, "_tls_connect", side_effect=[failed, net.StartTLSRefused()]):
            self.assertIs(self.inspect("smtp", 25).starttls, True)

    def test_an_endless_reply_is_given_up_on(self):
        port, _ = self.serve(b"220-x\r\n" * 20000, {}, upgrade=False)
        self.assertIsNone(self.inspect("smtp", port, timeout=0.5).starttls)

    def test_nothing_is_said_to_a_service_that_greets_wrongly(self):
        port, heard = self.serve(b"HTTP/1.1 400 Bad Request\r\n", {}, upgrade=False)
        self.inspect("ftp", port, timeout=0.3)
        self.assertEqual(heard, [])

    def test_mail_and_ftp_are_inspected_wherever_they_are(self):
        with mock.patch.object(net, "inspect_port") as inspect:
            net.inspect_ports(LAN, [PortResult(2525, "open", "smtp"),
                                    PortResult(22, "open", "ssh")])
            self.assertEqual([call.args[1].port for call in inspect.call_args_list], [2525])


class RuleListTests(unittest.TestCase):
    def run_main(self, *argv: str, results=()) -> tuple[int, str]:
        console = Console(file=io.StringIO(), theme=THEME, width=200, record=True)
        view = ui.ScanView(target=LAN, total=len(results))
        for result in results:
            view.record(result)
        with mock.patch.object(cli, "build_console", return_value=console), \
                mock.patch.object(cli, "do_scan", return_value=view), \
                mock.patch.object(cli, "inspect_ports"):
            return cli.main(list(argv)), console.export_text()

    def test_every_rule_is_listed_once_under_its_own_id(self):
        defined = [value for value in vars(audit).values() if isinstance(value, audit.Rule)]
        self.assertEqual(set(audit.RULES.values()), {*defined, *audit.PORT_RULES.values()})
        self.assertTrue(all(key == rule.id for key, rule in audit.RULES.items()))

    def test_list_rules_prints_them_all_without_scanning(self):
        code, text = self.run_main("--list-rules")
        self.assertEqual(code, 0)
        for rule in audit.RULES.values():
            self.assertIn(rule.id, text)
            self.assertIn(rule.title, text)

    def test_explain_says_everything_about_any_rule_without_scanning(self):
        for rule in audit.RULES.values():
            code, text = self.run_main("--explain", rule.id.upper())
            self.assertEqual(code, 0)
            said = " ".join(text.split())
            for part in (rule.title, rule.why, rule.fix, rule.attack or "", f"--ignore {rule.id}"):
                self.assertIn(" ".join(part.split()), said)

    def test_explaining_a_misspelt_rule_suggests_the_right_one(self):
        with contextlib.redirect_stderr(io.StringIO()) as said, self.assertRaises(SystemExit):
            cli.main(["--explain", "ssh-terapin"])
        self.assertIn("did you mean ssh-terrapin?", said.getvalue())

    def test_every_rule_says_why_it_matters(self):
        self.assertEqual([rule.id for rule in audit.RULES.values() if not rule.why], [])

    def test_an_ignored_rule_reaches_neither_the_gate_nor_the_exports(self):
        telnet = PortResult(23, "open", "telnet")
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder, "out.json")
            argv = ("127.0.0.1", "-p", "23", "--fail-on", "high", "--json", str(path))
            self.assertEqual(self.run_main(*argv, results=[telnet])[0], 1)
            code, text = self.run_main(*argv, "--ignore", "EXPOSED-TELNET", results=[telnet])
            self.assertEqual(code, 0)
            self.assertIn("1 finding ignored: exposed-telnet", text)
            self.assertEqual(json.loads(path.read_text(encoding="utf-8"))["findings"], [])

    def test_other_rules_still_count(self):
        results = [PortResult(23, "open", "telnet"), PortResult(22, "open", "ssh")]
        code, text = self.run_main("127.0.0.1", "--fail-on", "high", "--ignore", "exposed-ssh",
                                   "--ignore", "tls-expired", results=results)
        self.assertEqual(code, 1)
        self.assertIn("1 finding ignored: exposed-ssh", text)

    def test_a_mistyped_rule_is_refused(self):
        for value in ("exposed-sssh", "exposed-ssh,nope", ",", ""):
            with self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()):
                cli.main(["127.0.0.1", "--ignore", value])

    def test_ignoring_does_not_leak_between_parses(self):
        parser = cli.build_parser()
        parser.parse_args(["h", "--ignore", "exposed-ssh"])
        self.assertEqual(parser.parse_args(["h"]).ignore, [])


if __name__ == "__main__":
    unittest.main()
