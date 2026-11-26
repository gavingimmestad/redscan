<p align="center">
  <img src="assets/redscan.png" alt="RedScan" width="128" height="128">
</p>

<h1 align="center">RedScan</h1>

<p align="center">
  <strong>An unreasonably good looking port scanner and IP pinger for the terminal.</strong><br>
  Live radar sweep, plasma-lit banner, banner grabbing, a braille latency oscilloscope —
  in angry red, or in five palettes that will not sit still.<br>
  And when a host goes offline, a warhead falls out of the sky.<br>
  Then it audits what it found, mapped to MITRE ATT&CK and CWE.
</p>

<p align="center">
  <img alt="version" src="https://img.shields.io/badge/version-1.6.0-E8102B?style=for-the-badge&labelColor=2B0509">
  <img alt="python" src="https://img.shields.io/badge/python-3.10%2B-C81E3A?style=for-the-badge&labelColor=2B0509">
  <img alt="platform" src="https://img.shields.io/badge/windows%20%7C%20linux%20%7C%20macos-FF3B2E?style=for-the-badge&labelColor=2B0509">
  <img alt="license" src="https://img.shields.io/badge/license-MIT-8B0000?style=for-the-badge&labelColor=2B0509">
</p>

<p align="center">
  <a href="https://github.com/gavingimmestad/redscan/releases/latest/download/redscan.exe"><strong>⬇ Download redscan.exe for Windows</strong></a>
  &nbsp;·&nbsp; <a href="https://github.com/gavingimmestad/redscan/releases/latest">all releases</a>
</p>

<p align="center">
  <img src="assets/screenshot.png" alt="RedScan sweeping all 65,535 ports with the live dashboard" width="760">
</p>

<p align="center">
  <img src="assets/nuke.gif" alt="An ASCII warhead drops out of a cloud deck onto a host, then a shockwave and a mushroom cloud, ending on the word OFFLINE" width="760"><br>
  <em>What the ping monitor does when a target stops answering. Every glyph is ASCII.</em>
</p>

```
██████╗ ███████╗██████╗ ███████╗ ██████╗ █████╗ ███╗   ██╗
██╔══██╗██╔════╝██╔══██╗██╔════╝██╔════╝██╔══██╗████╗  ██║
██████╔╝█████╗  ██║  ██║███████╗██║     ███████║██╔██╗ ██║
██╔══██╗██╔══╝  ██║  ██║╚════██║██║     ██╔══██║██║╚██╗██║
██║  ██║███████╗██████╔╝███████║╚██████╗██║  ██║██║ ╚████║
╚═╝  ╚═╝╚══════╝╚═════╝ ╚══════╝ ╚═════╝╚═╝  ╚═╝╚═╝  ╚═══╝
         PORT SCANNER  ::  IP PINGER  ::  RECON
```

---

## Why

Because `nmap` output is grey, and a tool you look at for ten minutes at a time
should be worth looking at. RedScan does the same honest work — TCP connect
scanning, ICMP latency, service fingerprints — behind a dashboard that updates
live in a single shade of angry red. Or, if you would rather it did not, in a
palette whose hues rotate while you watch.

## Features

| | |
|---|---|
| **Live scan dashboard** | Radar sweep header, ember-gradient progress bar, a coverage strip that fills as the port list burns down, and open ports that appear the instant they answer |
| **88 curated ports** | The ports that actually tell you something, named — `ssh`, `smb`, `redis`, `mongodb`, `plex`, `rabbitmq-ui` and friends |
| **Full 65,535 sweep** | 400 concurrent socket workers by default, thousands of ports per second on a LAN |
| **Banner grabbing** | Service fingerprints pulled straight off the socket, with a real `HEAD` request on HTTP-ish ports. Services that introduce themselves (SSH, FTP, SMTP, POP3, IMAP, VNC) are named by what they say, so SSH on 2222 shows as `ssh` |
| **Security audit** | A threat needle swings up its gauge, overshoots and settles on a 0-100 score. Every open port is checked against 35 rules; each finding carries a severity, a MITRE ATT&CK technique, a CWE and a fix. Severity depends on scope: SMB on a LAN is `low`, SMB on the internet is `critical` |
| **TLS inspection** | Protocol and cipher, certificate subject, issuer and expiry, chain trust, hostname match, and whether the server still accepts TLS 1.0/1.1. SMTP, IMAP, POP3 and FTP are asked to upgrade with STARTTLS and judged the same way |
| **HTTP header audit** | Cookies without `Secure` or `HttpOnly`, missing HSTS, CSP, `X-Content-Type-Options` and clickjacking protection, cleartext HTTP with no redirect, version-leaking `Server` headers |
| **CI gate** | `--fail-on high` exits 1 when a finding is that severe; `--sarif` writes SARIF 2.1.0 for code-scanning dashboards, and `--junit` a JUnit XML report that Jenkins, GitLab and Azure DevOps show as test results |
| **Ping monitor** | Live ICMP latency with per-reply heat bars, a braille oscilloscope trace (two replies per character, four levels per row, spikes drawn as strokes, lost replies as red crosses), loss, jitter and a TTL-based OS guess |
| **Host discovery** | Give it a subnet instead of a host and it pings every address in it at once, on a live radar scope: a beam turns, and every host that answers lands as a blip at its own bearing, nearer the middle the faster it replied. Then it lists who answered with reverse DNS and an OS guess. Up to a /20 per sweep |
| **TCP ping** | Latency to a single port, for the many networks where ICMP is dropped on the floor |
| **No admin needed** | No raw sockets anywhere — ICMP goes through the system `ping`, everything else is a plain TCP connect |
| **Baselines** | `--baseline` compares a scan with an earlier `--json` export and shows every port that has opened or closed since |
| **Exports** | `--json` and `--csv` for when the pretty version has to become a ticket, `--markdown` for the ticket itself, and `--html` for a self-contained report page in the same palette as the terminal |
| **Interactive menu** | Double-click the `.exe` and it asks what you want instead of printing usage and vanishing |
| **Offline alarm** | When a host that was answering stops, a warhead drops out of the clouds: one white-out, a shockwave that flattens the skyline, a mushroom cloud, fallout. Computed fresh in pure ASCII, scaled to your terminal and painted in your palette |
| **Six palettes** | Red by default. `--trip` picks one of five psychedelic ones, where the banner is lit by a moving plasma field, the radar grows three comet heads, borders breathe and every hue rotates in real time |

## Install

### Grab the executable

Download [`redscan.exe`](https://github.com/gavingimmestad/redscan/releases/latest/download/redscan.exe)
from the [latest release](https://github.com/gavingimmestad/redscan/releases/latest)
and run it. It is a single self-contained file: no Python, no dependencies,
nothing to install.

- **Double-click it** for the interactive menu.
- **Or run it from a terminal** in the download folder:
  `.\redscan.exe 192.168.1.1` (every command under [Usage](#usage) works the same way).

The exe is not code-signed, so the first launch may show a Windows SmartScreen
prompt: choose *More info* → *Run anyway*.

### Run from source

```bash
git clone https://github.com/gavingimmestad/redscan.git
cd redscan
pip install -r requirements.txt
python -m redscan
```

## Usage

The examples call it `redscan`; with the downloaded exe that is `.\redscan.exe`,
and from source it is `python -m redscan`.

```bash
redscan                             # interactive menu
redscan 192.168.1.1                 # scan the 88 curated ports
redscan example.com -p 1-1024       # scan a range
redscan 10.0.0.5 -p full            # all 65,535 ports
redscan 10.0.0.5 -p web,mail        # groups: web, mail, db, remote, files
redscan 10.0.0.5 -p full -x 9100,515   # everything but the printers
redscan 10.0.0.5 -p 1-1024 --rate 50  # gently: fifty ports a second
redscan 8.8.8.8 --ping-only -c 0    # continuous ping monitor, Ctrl+C to stop
redscan 8.8.8.8 --ping-only -c 60 --csv pings.csv   # a minute of latency, kept
redscan router.lan -P -p top        # ping first, then scan
redscan 10.0.0.5 --tcp-ping 443     # latency to one port, no ICMP
redscan 192.168.1.0/24              # find the hosts on a subnet
redscan 192.168.1.0/24 --csv hosts.csv   # ...and keep the list
redscan scanme.nmap.org --json out.json --csv ports.csv
redscan 10.0.0.5 --baseline out.json  # what opened and closed since then
redscan --diff monday.json friday.json # the same, between two saved scans, no network
redscan 10.0.0.5 --html report.html   # the results as a page you can send someone
redscan 10.0.0.5 --markdown report.md   # ...or as Markdown, ready for a ticket
redscan --net-info                  # this machine's addresses
redscan --trip 192.168.1.1          # same scan, considerably less red
redscan --nuke                      # preview what happens when a target goes offline
redscan --palette vapor             # pick a specific palette
redscan --list-palettes             # see them all first
redscan 10.0.0.5 --fail-on high --sarif findings.sarif   # gate a pipeline
redscan 10.0.0.5 --fail-on high --junit audit.xml        # ...and show it as test results
redscan 10.0.0.5 --ignore exposed-ssh,tls-self-signed    # leave out accepted risks
redscan --list-rules                # every audit rule, with its id
```

### Finding hosts

Give a subnet in CIDR form and RedScan sweeps it instead of scanning ports:
every address is pinged, 64 at a time, and the ones that answer are listed with
their reverse DNS name and a TTL-based OS guess. While it runs, a radar scope
turns beside the list: each host is a blip whose bearing is its last octet and
whose range is its round-trip time, so the closest machines crowd the middle and
the slow ones sit out on the rim. Host bits are fine
(`192.168.1.77/24` sweeps `192.168.1.0/24`), and a sweep stops at 4,096 addresses
so a mistyped `/8` cannot start sixteen million pings. Menu entry `9` offers this
machine's own /24. Hosts that drop ICMP, which includes Windows on a public
network profile, will not show up.

`--json` and `--csv` work here too, writing one row per host that answered.

### When a target goes offline

The ping monitor drops a warhead on any target that goes dark, and logs a line
saying when, and another when it comes back. It tries not to cry wolf:

- It takes **three unanswered pings in a row**. One lost packet is weather.
- The target must have **answered at least once**. A host that never replied has
  not gone anywhere; more often than not that is a firewall eating ICMP.
- Each outage gets **one detonation**, and the alarm re-arms when the host returns.

It plays on the alternate screen, so your scrollback is untouched and the dashboard
comes straight back, and the flash fades out once rather than strobing. `--no-anim`
keeps the log lines and skips the show, as does piping the output somewhere. To see
it without taking anything down, run `redscan --nuke`, with `--trip` if you want it
in colours no explosion has ever been.

### Watching for change

Save a scan with `--json`, and later runs with `--baseline` say what moved:
ports that are newly open, and ports that were open and no longer are. Only
ports scanned both times count, so a baseline of a full sweep compared against
a top-ports scan will not report thousands of ports as closed. A scan cut short
is not compared at all. With `--json` as well, the new export records the
changes under `changes_since_baseline`. The baseline file is read before the
scan starts, so a wrong path fails in a second rather than after a full sweep.

Add `--fail-on-change` and the exit code says it too, which turns a scheduled
scan into an alarm:

```bash
redscan 10.0.0.5 -p full --baseline known-good.json --fail-on-change || notify-me
```

`--diff OLD NEW` does the same between two exports you already have, without
sending a packet, and compares their findings too: what is new and what has been
fixed. With `--fail-on`, only *new* findings count, so a pipeline can live with a
known `exposed-ssh` and still fail the day Redis turns up. Exports record how many
ports were scanned but not which, so compare scans of the same port list; RedScan
warns when the counts differ, when either scan was cut short, and when the two
files are about different hosts. The files are treated as untrusted: names and
details from them are shown as plain text.

```bash
redscan --diff last-week.json today.json --fail-on high   # only new trouble fails
```

### Palettes

```
  acid *  ██████████████████████  purple into magenta into molten yellow
kaleido *  ██████████████████████  the full spectrum, spinning hard
    oil *  ██████████████████████  iridescent oil slick on wet asphalt
      red  ██████████████████████  the original: ash, blood, crimson, ember, flare
  ultra *  ██████████████████████  blacklight: UV violet and electric mint
  vapor *  ██████████████████████  vaporwave: indigo, hot pink, pool-water cyan
```

`*` marks the palettes that move. Their hues rotate continuously, so the same
colour asked for a second apart comes back different — which is what drives the
plasma-lit logo, the scrolling gradients, the breathing borders and the
rippling coverage strip. `red` is still the default and still perfectly still.

Press `8` in the interactive menu to repaint mid-session, or answer `random`
there to be surprised. Nothing about the *data* changes with the palette: glyph
heights, counts and progress mean exactly the same thing in every one of them.

### Options

| Flag | Meaning |
|---|---|
| `-p, --ports` | `22,80,443`, `1-1024`, a group (`top`, `full`, `web`, `mail`, `db`, `remote`, `files`), or any mix |
| `-x, --exclude` | Ports to leave out, same syntax as `--ports` |
| `-P, --ping` | Ping the target before scanning |
| `--ping-only` | Ping and skip the scan |
| `-c, --count` | Ping count, `0` for continuous (default `4`) |
| `-i, --interval` | Seconds between pings (default `1.0`) |
| `--tcp-ping PORT` | Measure latency to a TCP port instead of ICMP |
| `-w, --workers` | Concurrent socket workers (default `400`) |
| `-t, --timeout` | Per-port connect timeout in seconds (default `0.6`) |
| `--rate N` | At most N new connections per second, for links or IDSes that object to bursts (default: no limit) |
| `--timeout-ms` | Ping timeout in milliseconds (default `1200`) |
| `--no-banner` | Skip banner grabbing (faster, quieter) |
| `--no-anim` | Skip the startup and detonation animations |
| `--nuke` | Preview the offline alarm and exit; touches no network |
| `--palette NAME` | `red`, `acid`, `vapor`, `oil`, `ultra` or `kaleido` |
| `--trip` | Pick a random psychedelic palette |
| `--list-palettes` | Show every palette and exit |
| `--no-audit` | Skip the security audit (no TLS/HTTP probing of open ports) |
| `--fail-on SEVERITY` | Exit `1` if any finding is `critical`, `high`, `medium`, `low` or `info` or worse |
| `--ignore RULES` | Audit rules to leave out everywhere: panel, exports, SARIF and `--fail-on`. What was ignored is still named in one line |
| `--list-rules` | Show every audit rule, its id and its severities, and exit |
| `--json`, `--csv` | Write results to disk (JSON includes TLS details and findings). With `--ping-only`, every reply and the run's statistics; with a subnet, the hosts that answered |
| `--sarif` | Write findings as SARIF 2.1.0 |
| `--junit` | Write the audit as JUnit XML: every open port is a test case, and findings at `--fail-on` or worse (all of them without it) are failures. A scan cut short is an error, never a pass |
| `--html` | Write the scan, audit and baseline changes as one self-contained web page |
| `--markdown` | Write the same as Markdown, with everything the target sent kept inside code spans |
| `--baseline FILE` | Compare with an earlier `--json` export; the changes go into the new JSON too |
| `--fail-on-change` | With `--baseline` or `--diff`, exit `1` if any port opened or closed |
| `--diff OLD NEW` | Compare two `--json` exports, ports and findings, without scanning. `--fail-on` then fails only on new findings |
| `--net-info` | Show local addresses and exit |

### Reading the results

| State | Meaning |
|---|---|
| `OPEN` | The TCP handshake completed |
| `closed` | The host actively refused — something is listening on that address, just not on that port |
| `filtered` | Silence until timeout, which usually means a firewall dropped the packet |

## Security audit

<p align="center">
  <img src="assets/audit.png" alt="RedScan audit of a deliberately misconfigured lab host" width="760">
</p>

<p align="center"><em>A deliberately misconfigured lab host on 127.0.0.1.</em></p>

After the scan, RedScan inspects what answered and rules on it, then sums it up as a
**threat score** from 0 to 100: each critical finding weighs 40, high 18, medium 7,
low 2 and info nothing, so one critical alone reads `HIGH`. The levels are
`ALL QUIET`, `GUARDED`, `ELEVATED`, `HIGH` and `SEVERE`. In a terminal the needle
swings up to it first (`--no-anim` skips that), and the score goes into the `--json`
export under `threat` and at the top of the `--markdown` findings.


- **Exposure rules** flag services that should not be reachable - Telnet, SMB, RDP,
  databases, unauthenticated data stores, the Docker API and more.
- **TLS** is checked with a verifying handshake against this machine's trust store,
  then a second one capped at TLS 1.1 to catch deprecated protocols. A handshake that
  settles on RC4, DES, 3DES, a NULL, EXPORT or anonymous suite, or keys under 128 bits, is flagged.
- **STARTTLS** is asked of SMTP, submission, IMAP, POP3 and FTP services, on any port
  their banner gave them away on. A service that says no is flagged; one that never
  answers is not, since silence proves nothing.
- **HTTP** gets one `HEAD /` and its response headers are judged, cookies included:
  a cookie with no `HttpOnly`, or with no `Secure` on an HTTPS service, is flagged by name.
- **Banners** are read for what they admit to: SSH protocol 1, OpenSSH releases hit
  by regreSSHion (CVE-2024-6387), and the backdoored vsftpd 2.3.4 and ProFTPD 1.3.3c.
  These cost nothing extra, since the banner was grabbed during the scan, and run on
  any port, so SSH on 2222 is judged the same as SSH on 22.

It only talks to ports where TLS, HTTP or STARTTLS is expected (web ports, implicit-TLS
ports, mail and FTP services, anything that already answered in HTTP), so it never sends a handshake to something
like a raw print server. Port rules go by the service that normally lives on a port:
they report exposure, not confirmed vulnerabilities. Version rules
cannot see distribution backports, so treat them as a reason to check the package.

## Build the executable yourself

```powershell
pip install -r requirements-dev.txt
python tools/make_icon.py      # regenerate the radar icon (optional)
./build.ps1
```

The one-file binary lands in `dist/redscan.exe`, with the radar icon and a
Windows version resource read from `redscan/__init__.py`. `build.ps1` runs under
both Windows PowerShell 5.1 and PowerShell 7. On Linux or macOS:

```bash
pip install -r requirements-dev.txt
pyinstaller --onefile --name redscan --console --collect-all rich run_redscan.py
```

### Releases

GitHub Actions builds and smoke-tests the exe on every push. Pushing a version
tag publishes it:

```bash
git tag v1.0.1 && git push origin v1.0.1
```

The workflow builds `redscan.exe` on Windows, runs it against `127.0.0.1`, and
attaches it to a GitHub release for that tag.

## Layout

```
redscan/
├── redscan/
│   ├── theme.py     palettes, hue spin, gradients, plasma, Rich theme
│   ├── banner.py    the oversized logo, the radar sweep, the ripple rule
│   ├── nuke.py      the offline alarm: warhead, shockwave, mushroom cloud
│   ├── net.py       resolution, ICMP/TCP ping, threaded scanning, host discovery,
│   │                TLS/HTTP inspection
│   ├── audit.py     exposure, TLS and HTTP rules mapped to ATT&CK and CWE
│   ├── ui.py        every panel, table, scope, gauge and radar
│   └── cli.py       arguments, palette selection, interactive menu, exports
├── tests/           548 tests, including real sockets on loopback
├── tools/
│   ├── make_icon.py renders assets/redscan.ico with no image libraries
│   └── make_demo.py renders the detonation to assets/nuke.gif, no terminal needed
├── run_redscan.py   PyInstaller entry point
├── build.ps1        one-file Windows build
└── .github/workflows/build.yml   CI build, v* tags publish a release
```

## Tests

```bash
pip install -r requirements-dev.txt
python -m pytest
```

Most of the UI suite runs twice, once on a still palette and once on a moving
one, asserting on the information rather than the colours: a high dot on the
oscilloscope has to mean a slow reply no matter what hue it happens to be.

## Scan only what you are allowed to scan

Port scanning hosts you do not own or have written permission to test is, in a
lot of places, illegal, and in most of the rest it is a quick way to get your
address blocked. Point RedScan at your own machines, your own network, or a host
that explicitly invites it such as `scanme.nmap.org`.

## License

MIT — see [LICENSE](LICENSE).
