"""``redscan app``: all of redscan in a window, with buttons.

The window is a browser without its bars, on a page this computer serves to itself. Every button
runs the same command as the terminal would and shows what ``--json`` gives, so there is one
place where each check is made. Only pings are sent from here, to show each reply as it comes.
Other websites and other computers can't use the page: it only answers on 127.0.0.1, to requests
that name it by that address and carry the window's own key.
"""

from __future__ import annotations

import contextlib
import json
import os
import re
import secrets
import shutil
import signal
import subprocess
import sys
import threading
import time
import webbrowser
from collections import deque
from datetime import datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import NamedTuple

from . import __version__, net
from .exports import pings_payload
from .opsec import hacked, hub, places, review, store, updates
from .opsec.base import NO_WINDOW, on_windows, powershell
from .opsec.password import times_leaked

WEB = Path(__file__).with_name("web")
FILES = {"/": ("index.html", "text/html"), "/app.css": ("app.css", "text/css"),
         "/app.js": ("app.js", "text/javascript"), "/icon.svg": ("icon.svg", "image/svg+xml")}
POLICY = ("default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; "
          "connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
BETWEEN = 1.0               # seconds from one ping to the next
QUIET = 180.0               # seconds; a browser lets a minimised window speak once a minute
FROZEN = getattr(sys, "frozen", False)
LINKS = Path("/proc/net/tcp")   # Linux lists every connection here, with whose it is


class Field(NamedTuple):
    name: str
    label: str
    kind: str = "text"      # text, file, folder, choice, check or secret
    hint: str = ""
    needed: bool = True
    option: str = ""        # the command's option for it; without one it is an argument
    choices: tuple[tuple[str, str], ...] = ()
    value: str = ""         # what is filled in already


class Tool(NamedTuple):
    name: str
    group: str
    title: str
    about: str
    button: str
    fields: tuple[Field, ...] = ()
    windows: bool = False
    json: bool = True
    auto: bool = False      # opening its page starts it
    part: bool = False      # the full checkup has it too, so the menu tucks it away


_DESKTOP = Path.home() / "Desktop"          # OneDrive can have moved it
CHECK, HERE, OUT, MINE = "Is this safe?", "This computer", "Network and accounts", "Your files"
TOOLS = (
    Tool("link", CHECK, "Link", "See where a link really goes, without opening it.", "Check link",
         (Field("url", "Link", hint="Right-click the link, copy it, and paste it here"),)),
    Tool("mail", CHECK, "Email", "Find out whether an email is a trap. In Gmail: open it, the "
         "three dots, Download message.", "Check email",
         (Field("path", "Saved email (.eml)", "file"),)),
    Tool("file", CHECK, "Download", "See whether a file is what it claims to be. It is never run.",
         "Check file", (Field("path", "File", "file"),
                        Field("sum", "Checksum from its website", needed=False, option="--sha256",
                              hint="Only if the site gives one"))),
    Tool("domain", CHECK, "Sender or website", "See whether anyone can send fake email from a "
         "domain.", "Check domain", (Field("name", "Domain or email address",
                                           hint="example.com"),)),
    Tool("password", CHECK, "Password", "See whether a password is in a known breach. It isn't "
         "sent anywhere: only 5 characters of its fingerprint are.", "Check password",
         (Field("password", "Password", "secret"),)),
    Tool("checkup", HERE, "Full checkup", "Every check of this computer at once. It changes "
         "nothing.", "Check this computer"),
    Tool("connections", HERE, "Internet connections", "Which programs are talking to the internet "
         "right now, and who made them.", "Look now", windows=True),
    Tool("updates", HERE, "Outdated programs", "Which programs have a newer version, the risky "
         "ones first. It asks Microsoft's winget.", "Look for updates", windows=True),
    Tool("backup", HERE, "Backups", "Whether your files would survive a theft, a dead disk or "
         "ransomware.", "Look now", windows=True, part=True),
    Tool("sites", HERE, "Website permissions", "Which websites may notify you, or use your camera, "
         "microphone or location.", "Look now", part=True),
    Tool("startup", HERE, "Startup programs", "What starts with Windows, and who made it.",
         "Look now", windows=True, part=True),
    Tool("extensions", HERE, "Browser extensions", "What each extension in your browsers is "
         "allowed to see.", "Look now", part=True),
    Tool("access", HERE, "Camera and microphone", "Which programs used them, or your location, "
         "and when.", "Look now", windows=True, part=True),
    Tool("hijack", HERE, "Redirected traffic", "Whether something sends your traffic elsewhere or "
         "could read it.", "Look now", windows=True, part=True),
    Tool("wifi", HERE, "Saved Wi-Fi", "Which networks this computer remembers and shouldn't.",
         "Look now", windows=True, part=True),
    Tool("pc", HERE, "Security settings", "Firewall, antivirus, updates, encryption and saved "
         "logins.", "Look now", part=True),
    Tool("ping", OUT, "Ping", "See whether something answers, how fast, and when it drops out. It "
         "goes on until you stop it.", "Ping",
         (Field("target", "Address", hint="192.168.1.1 or example.com"),
          Field("port", "Port", needed=False,
                hint="Only for something that ignores pings. A website has 443"))),
    Tool("scan", OUT, "Port scanner", "Find open ports on something you own, with what is wrong "
         "and how to fix it. Only scan what is yours or what you may.", "Scan",
         (Field("target", "Address", hint="192.168.1.1, or 192.168.1.0/24 to list a network"),
          Field("ports", "Ports", "choice", needed=False, option="-p", choices=(
              ("", "The usual ones"), ("1-1024", "1 to 1024"),
              ("1-65535", "All of them (slow)"))),
          Field("own", "Or your own ports", needed=False, option="-p",      # the last -p counts
                hint="22, 80, 8000-8100, or a kind: web, db, mail, remote"))),
    Tool("devices", OUT, "Devices on your Wi-Fi", "What is on your home network, and what wasn't "
         "there last time.", "Look around"),
    Tool("exposed", OUT, "Seen from outside", "What the whole internet can see of your address. "
         "Opening this page asks Cloudflare for your address and Shodan about it.", "Look me up",
         auto=True),
    Tool("review", OUT, "Accounts and phone", "What no program can see. Your answers stay on this "
         "computer.", ""),
    Tool("logins", OUT, "Saved passwords", "Which of your passwords have leaked, are used twice or "
         "are too short. Export them from your browser or password manager as CSV first, and "
         "delete that file afterwards.", "Check passwords",
         (Field("path", "Export (.csv)", "file"),
          Field("offline", "Don't ask Have I Been Pwned", "check", needed=False,
                option="--offline"))),
    Tool("check", MINE, "Before you share", "What a folder or git repo gives away: passwords, "
         "names, places in photos.", "Check folder", (Field("path", "Folder", "folder"),)),
    Tool("clean", MINE, "Clean a photo", "Make a copy of a photo or Office file without its hidden "
         "location, camera and names.", "Make a clean copy",
         (Field("path", "Photo or document", "file"),), json=False),
    Tool("code", MINE, "Code project", "Known holes in a project's packages, and mistakes in its "
         "GitHub workflows.", "Check project", (Field("path", "Project folder", "folder"),)),
    Tool("seal", MINE, "Seal a folder", "Take every file's fingerprint. Do it again later to see "
         "what changed.", "Seal or compare", (Field("path", "Folder", "folder"),), json=False),
    Tool("hacked", "", "Lockdown", "What to do first, and the evidence kept before "
         "it's gone.", "Save the evidence",
         (Field("to", "Save what this computer shows now in", "folder", option="--to",
                hint="A USB stick is best. It takes about a minute, and changes nothing.",
                value=str(_DESKTOP if _DESKTOP.is_dir() else Path.home())),)),
)
_BY_NAME = {tool.name: tool for tool in TOOLS}

PICK = r"""
$folder = [Console]::In.ReadToEnd() | ConvertFrom-Json
Add-Type -AssemblyName System.Windows.Forms
$front = New-Object Windows.Forms.Form -Property @{ TopMost = $true; ShowInTaskbar = $false }
$box = if ($folder) { New-Object Windows.Forms.FolderBrowserDialog }
       else { New-Object Windows.Forms.OpenFileDialog }
$done = $box.ShowDialog($front) -eq 'OK'
$path = if (-not $done) { '' } elseif ($folder) { $box.SelectedPath } else { $box.FileName }
$front.Dispose()
ConvertTo-Json @{ path = $path }
"""
SHORTCUT = r"""
$said = [Console]::In.ReadToEnd() | ConvertFrom-Json
$at = Join-Path ([Environment]::GetFolderPath('Desktop')) 'RedScan.lnk'
$link = (New-Object -ComObject WScript.Shell).CreateShortcut($at)
$link.TargetPath = $said.program
$link.Arguments = $said.arguments
$link.WorkingDirectory = $said.folder
if ($said.icon) { $link.IconLocation = $said.icon }
$link.Save()
ConvertTo-Json @{ path = $at; made = (Test-Path $at) }
"""


def _end(job: subprocess.Popen) -> None:
    """Stop a command and what it started: PowerShell or git would go on for minutes."""
    if on_windows():
        subprocess.run([net.program("taskkill"), "/T", "/F", "/PID", str(job.pid)], capture_output=True,
                       stdin=subprocess.DEVNULL, creationflags=NO_WINDOW)
    else:
        with contextlib.suppress(ProcessLookupError):
            os.killpg(job.pid, signal.SIGKILL)


def words(tool: Tool, values: dict) -> list[str]:
    """The command line for what was filled in. Nothing typed can become an option."""
    options, rest = [], []
    for field in tool.fields:
        value = values.get(field.name, "")
        if field.kind == "check":
            options += [field.option] if value is True else []
            continue
        value = str(value).strip().strip('"')               # Windows copies paths in quotes
        if not value:
            if field.needed:
                raise ValueError(f"{field.label} is empty")
        elif value.startswith("-"):
            raise ValueError(f"{field.label} can't start with a dash")
        elif field.choices and value not in dict(field.choices):
            raise ValueError(f"{field.label} can't be {value}")
        elif field.option:
            options += [field.option, value]
        else:
            rest.append(value)
    if tool.name == "scan":                                 # and a machine may be called mail
        if "/" not in rest[0] or "-p" in options:
            options += ["--html", str(store.HOME / "last-scan.html")]
        return [*options, "--json", "-", *rest]
    return [tool.name, *options, *(["--json", "-"] if tool.json else []), *rest]


class Pings:
    """Pings of one address, for as long as the page asks for the next."""

    def __init__(self, values: dict) -> None:
        typed, port = (str(values.get(name, "")).strip() for name in ("target", "port"))
        if not typed:
            raise ValueError("Address is empty")
        host, named = net.split_target(typed)
        if "/" in host:
            raise ValueError("A ping goes to one address. Port scanner lists a whole network")
        if port and not (port.isdecimal() and 1 <= int(port) <= 65535):
            raise ValueError("Port has to be a number from 1 to 65535")
        self.port = int(port) if port else named
        self.target = net.resolve(host)
        self.stats, self.watch, self.due = net.PingStats(), net.OutageWatch(), 0.0
        self.replies: deque[net.Pong] = deque(maxlen=60)
        self.outages: list[dict] = []

    def next(self) -> dict:
        # The wait is here and not on the page: a browser slows the clock of a window that is
        # minimised or behind another one, which is where one that pings all day would be.
        time.sleep(max(0.0, self.due - time.monotonic()))
        self.due = time.monotonic() + BETWEEN
        ip, seq = self.target.ip, self.stats.sent + 1
        pong = net.tcp_ping(ip, self.port, seq) if self.port else net.icmp_ping(ip, seq)
        self.stats.add(pong)
        self.replies.append(pong)
        event = self.watch.observe(pong)
        if event == "offline":
            since = datetime.now() - timedelta(seconds=self.watch.downtime)
            self.outages.append({"at": f"{since:%H:%M:%S}", "lasted": None})
        elif event == "online":
            self.outages[-1]["lasted"] = round(self.watch.downtime)
        ttl = next((pong.ttl for pong in reversed(self.replies) if pong.ttl), None)
        return pings_payload(self.target, self.stats, self.replies, self.port) | {
            "down": self.watch.down, "outages": self.outages,
            "kind": net.guess_os(ttl) if ttl else ""}


class Window:
    """What one window may ask for."""

    def __init__(self) -> None:
        self.key = secrets.token_urlsafe(32)
        self.heard = time.monotonic()
        self.jobs: dict[str, subprocess.Popen] = {}
        self.pings: Pings | None = None
        self.answering = threading.RLock()      # each question asks in a thread of its own
        self.listed: set[str] = set()           # the updates it showed, and so may start

    def tools(self, asked: dict) -> dict:
        return {"version": __version__, "browse": on_windows(), "steps": hacked.STEPS,
                "places": [phrase for phrase, _ in places.PLACES], "tools": [
            tool._asdict() | {"fields": [field._asdict() for field in tool.fields]}
            for tool in TOOLS if on_windows() or not tool.windows]}

    def _start(self, argv: list[str], job: str) -> dict:
        store.HOME.mkdir(mode=0o700, parents=True, exist_ok=True)
        program = [sys.executable] if FROZEN else [sys.executable, "-m", "redscan"]
        running = subprocess.Popen(
            [*program, *argv], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, creationflags=NO_WINDOW, start_new_session=True,
            cwd=None if FROZEN else WEB.parents[1],
            env=os.environ | {"NO_COLOR": "1", "PYTHONIOENCODING": "utf-8", "COLUMNS": "120"})
        self.jobs[job] = running
        try:
            out, told = running.communicate()
        finally:
            self.jobs.pop(job, None)
        try:
            data = json.loads(out)
        except ValueError:
            data = None
        text = out if data is None and out.strip() else told
        return {"code": running.returncode, "data": data if isinstance(data, dict) else None,
                "text": text.decode("utf-8", "replace").strip()}

    def run(self, asked: dict) -> dict:
        name, values = asked.get("tool"), asked.get("values") or {}
        job = str(asked.get("job", ""))
        if name == "hub":
            return self._start(["hub", "--json", "-"], job)
        if name == "guard":
            return self._start(["guard", "on" if values.get("on") is True else "off"], job)
        if name == "name":
            mac, called = str(values.get("mac")), str(values.get("name", "")).strip()
            if not re.fullmatch(r"([0-9a-f]{2}:){5}[0-9a-f]{2}", mac) or not called \
                    or called.startswith("-"):
                raise ValueError("that name can't be used")
            return self._start(["devices", "--name", mac, called], job)
        tool = _BY_NAME[name]
        if name == "password":                  # never on a command line, where others can read it
            if not values.get("password"):
                raise ValueError("Password is empty")
            return {"code": 0, "data": {"leaked": times_leaked(str(values["password"]))},
                    "text": ""}
        said = self._start(words(tool, values), job)
        if name == "updates":
            self.listed = updates.ids((said["data"] or {}).get("checks", []))
        return said

    def ping(self, asked: dict) -> dict:
        """The next ping: the first of a new run when it says what to ping."""
        if "values" in asked:
            self.pings = Pings(asked["values"])
        if not self.pings:
            raise ValueError("no ping is running")
        return self.pings.next()

    def stop(self, asked: dict) -> dict:
        running = self.jobs.get(str(asked.get("job", "")))
        if running:
            _end(running)
        return {"stopped": bool(running)}

    def pick(self, asked: dict) -> dict:
        return powershell(PICK, asked.get("kind") == "folder", timeout=900)

    def report(self, asked: dict) -> dict:
        page = store.HOME / "last-scan.html"
        return {"opened": page.exists() and webbrowser.open(page.as_uri())}

    def review(self, asked: dict) -> dict:
        with self.answering:
            return review.look(datetime.now())

    def answer(self, asked: dict) -> dict:
        with self.answering:
            review.answer(asked["id"], asked["answer"])
            hub.remember("review", review.checks(datetime.now()))
            return self.review(asked)

    def show(self, asked: dict) -> dict:
        places.show(asked["place"])
        return {}

    def update(self, asked: dict) -> dict:
        if asked["id"] not in self.listed:
            raise ValueError("that isn't one of the updates listed here. Look again")
        updates.install(asked["id"])
        return {}

    def alive(self, asked: dict) -> dict:
        return {}

    ASKS = {"tools": tools, "run": run, "ping": ping, "stop": stop, "pick": pick,
            "report": report, "review": review, "answer": answer, "show": show,
            "update": update, "alive": alive}


class Handler(BaseHTTPRequestHandler):
    window: Window

    def _is_us(self) -> bool:
        # Another site can point its own name at 127.0.0.1, but its requests still carry that name.
        return self.headers.get("Host") == f"127.0.0.1:{self.server.server_port}" \
            and self._is_yours()

    def _is_yours(self) -> bool:
        """Whether the program asking runs under your account. The key is on the browser's command
        line, which Linux shows to every account.

        shortcut: a Mac shows it too and has no such list; hand the key over in a file if anyone
        shares a Mac with people they don't trust.
        """
        if not LINKS.exists():
            return True
        theirs, ours = f":{self.client_address[1]:04X}", f":{self.server.server_port:04X}"
        return any(row[1].endswith(theirs) and row[2].endswith(ours) and row[7] == str(os.getuid())
                   for row in map(str.split, LINKS.read_text().splitlines()[1:]))

    def _answer(self, code: int, kind: str, body: bytes) -> None:
        self.send_response(code)
        for name, value in (("Content-Type", f"{kind}; charset=utf-8"),
                            ("Content-Length", str(len(body))), ("Cache-Control", "no-store"),
                            ("Content-Security-Policy", POLICY), ("Referrer-Policy", "no-referrer"),
                            ("X-Content-Type-Options", "nosniff"),
                            ("Cross-Origin-Resource-Policy", "same-origin")):
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def _json(self, code: int, said: dict) -> None:
        self._answer(code, "application/json", json.dumps(said).encode("utf-8"))

    def do_GET(self) -> None:
        name, kind = FILES.get(self.path, ("", ""))
        if not self._is_us() or not name:
            return self._answer(404, "text/plain", b"not here")
        self._answer(200, kind, (WEB / name).read_bytes())

    def do_POST(self) -> None:
        size = self.headers.get("Content-Length") or "0"
        # Read first, whoever asks: an answer sent over unread words is cut off on its way.
        body = self.rfile.read(min(int(size), 65537)) if size.isdecimal() else b""
        key = self.headers.get("X-Redscan", "")
        if not self._is_us() or not secrets.compare_digest(key.encode("utf-8", "replace"),
                                                           self.window.key.encode()):
            return self._json(403, {"error": "this window's key is missing or wrong"})
        ask = Window.ASKS.get(self.path.removeprefix("/api/"))
        try:
            asked = json.loads(body) if len(body) <= 65536 else None
            if ask is None or not isinstance(asked, dict):
                return self._json(400, {"error": "that isn't something to ask"})
            self.window.heard = time.monotonic()
            self._json(200, ask(self.window, asked))
        except (KeyError, TypeError, ValueError) as error:
            self._json(400, {"error": str(error) if isinstance(error, ValueError)
                             else "that isn't something to ask"})
        except (BrokenPipeError, ConnectionError):          # the window closed while it ran
            pass
        except OSError as error:
            self._json(502, {"error": str(error)})

    def log_message(self, *_: object) -> None:
        """Nothing: what you check is nobody's business, not even a log's."""


def serve() -> tuple[ThreadingHTTPServer, str]:
    """The server, and the address with its key. After the # it is never sent anywhere."""
    window = Window()
    server = ThreadingHTTPServer(("127.0.0.1", 0), type("Page", (Handler,), {"window": window}))
    server.daemon_threads = True
    server.window = window
    return server, f"http://127.0.0.1:{server.server_port}/#key={window.key}"


def _browser() -> str | None:
    """A browser that can show a page as a window of its own."""
    if on_windows():
        import winreg

        for name in ("msedge.exe", "chrome.exe", "brave.exe"):
            for hive in (winreg.HKEY_LOCAL_MACHINE, winreg.HKEY_CURRENT_USER):
                try:
                    path = winreg.QueryValue(
                        hive, rf"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\{name}")
                except OSError:
                    continue
                if os.path.isfile(path):
                    return path
        return None
    for name in ("google-chrome", "chromium", "chromium-browser", "microsoft-edge", "brave-browser",
                 "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
                 "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge"):
        if shutil.which(name):
            return shutil.which(name)
    return None


def _open(address: str) -> subprocess.Popen | None:
    browser = _browser()
    if not browser:
        webbrowser.open(address)
        return None
    # A profile of its own: no extension of yours can read the page, and it ends with the window.
    return subprocess.Popen(
        [browser, f"--app={address}", f"--user-data-dir={store.HOME / 'window'}",
         "--no-first-run", "--no-default-browser-check", "--disable-extensions",
         "--window-size=1180,940"],
        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def add_shortcut() -> str:
    """An icon on the desktop that opens the window without a terminal."""
    quiet = Path(sys.executable).with_name("pythonw.exe")
    icon = WEB.parents[1] / "assets" / "redscan.ico"
    said = powershell(SHORTCUT, {
        "program": sys.executable if FROZEN or not quiet.exists() else str(quiet),
        "arguments": "app" if FROZEN else "-m redscan app",
        "folder": str(Path.home() if FROZEN else WEB.parents[1]),
        "icon": sys.executable if FROZEN else str(icon) if icon.exists() else ""})
    if not said["made"]:
        raise OSError("Windows wouldn't add the icon")
    return said["path"]


def run() -> None:
    """Open the window, and stay until it is closed."""
    server, address = serve()
    threading.Thread(target=server.serve_forever, daemon=True).start()
    shown, opened = _open(address), time.monotonic()
    try:
        while time.monotonic() - server.window.heard < QUIET:
            before = time.monotonic()
            time.sleep(0.5)
            if time.monotonic() - before > 30:      # the computer slept, and the window with it
                server.window.heard = time.monotonic()
            if shown and shown.poll() is not None:
                if time.monotonic() - opened > 8:
                    break
                shown = None        # a RedScan window was open already, and took this page in
    finally:
        for job in list(server.window.jobs.values()):
            _end(job)
        server.shutdown()
