# Changelog

## 2.2.0 - 2026-12-02

Faster runs over several hosts, and two audit checks that confirm instead of guess.
Nothing from 2.1.0 changes meaning, so scripts and exports keep working.

### Added
- **Data store logins**: Redis gets a `PING`, Memcached a `version` and MongoDB a
  `listDatabases` (the database names are thrown away), each a request that needs a
  login when one is set. One that does as asked is flagged `datastore-no-login` (`high`
  on a LAN, `critical` on the internet) instead of the port-number guess
  `unauthenticated-datastore`. One that asks for a login, or turns outside clients
  away, is reported as `exposed-database`. The verdict is saved under `datastore` in
  `--json`, and Memcached's reply fills in its version.
- **End of life**: `eol-software` flags Apache httpd, nginx, PHP, OpenSSL and IIS
  versions, read from `Server` and `X-Powered-By` headers, whose release branch no longer
  gets security fixes upstream. The dates are built in (endoflife.date, 2026-12-02).
  50 rules in all.

### Changed
- Several hosts are scanned at once, up to eight, and reported in the order they were
  given. Together they keep to `--workers` and `--rate`. Three hosts with the top ports
  took 1.7s instead of 4.0s. `-P` and `--tcp-ping` still go one host at a time.
- A version of PHP 8.1 or older in `X-Powered-By` now also trips `eol-software`.

### Fixed
- `-q` printed nothing for open ports or live hosts when stdout was a terminal. It only
  worked through a pipe.
- CI runs the tests on Linux (Python 3.10 and 3.13) and macOS as well as Windows, and
  on `feat/` branches.

## 2.1.0 - 2026-11-30

The audit looks at more, and RedScan reaches more hosts. Nothing from 2.0.0 changes
meaning, so scripts and exports keep working.

### Added
- **IPv6**: addresses work anywhere IPv4 ones do, bracketed or not (`::1`, `[::1]`).
  A name with both kinds of address is still scanned over IPv4. `-6`/`--ipv6` picks its
  IPv6 one, and a name with only an IPv6 address uses that. Subnets up to a /116 can be
  swept, and pings, TCP pings and the UDP probes all work over IPv6. `-q` and the
  reports write IPv6 endpoints as `[2001:db8::5]:22`.
- **Service detection on unlisted ports**: an open port that sent no banner, on a
  number RedScan has no name for, gets a TLS handshake and then a `GET /`, two seconds
  each at most. It is renamed `https`, `tls` or `http` when one works, and audited like
  any other web port. Raw print ports (515, 9100-9107) are never sent anything.
- **SSH algorithm audit**: RedScan reads the list of algorithms an SSH server offers
  (its KEXINIT) and hangs up before any key is exchanged. Five new rules:
  `ssh-weak-kex`, `ssh-weak-cipher`, `ssh-weak-mac`, `ssh-weak-hostkey` and
  `ssh-terrapin` (CVE-2023-48795). A stock OpenSSH 9.x trips none of them. The offer
  is saved under `ssh` in `--json`.
- Two HTTP rules: `http-basic-auth-cleartext`, a Basic password prompt served without
  TLS, and `http-directory-listing`, a page titled `Index of /` or
  `Directory listing for /`. 48 rules in all.
- `pyproject.toml`, so `pipx install git+https://github.com/gavingimmestad/redscan.git`
  puts a `redscan` command on the PATH.
- `--net-info` shows this machine's IPv6 address.

### Changed
- Tables no longer end their lines in padding, so copied and piped output has no
  trailing spaces.
- `--list-rules` leaves out the ATT&CK and CWE column on terminals narrower than 110
  columns.
- `--json` records the `WWW-Authenticate` header among the HTTP headers it keeps.
- The exporters moved from `cli.py` to `exports.py`, and reading exports back for
  `--baseline` and `--diff` to `compare.py`.

## 2.0.0 - 2026-11-29

A new look and several new ways to scan. The output is plain text now, and some flags
and export fields have changed; see **Changed** and **Removed** before upgrading a
script.

### Added
- **Several hosts per run**: give more than one target, read them from a file with
  `-iL FILE` (`-` for stdin), or give a subnet with `-p` to sweep it and then scan the
  hosts that answered. `--all-hosts` scans every address in the subnet instead. The run
  ends with a one-line summary, and every export covers every host.
- **UDP probes** with `-U`: DNS, NTP, NetBIOS, SNMP, SSDP, mDNS and memcached, each
  asked a question it answers. Six new audit rules (41 in all): `udp-open-resolver`,
  `snmp-public-community`, `exposed-ssdp`, `exposed-memcached-udp`, `exposed-netbios`
  and `exposed-mdns`.
- **Versions and page titles**: a VERSION column from banners (OpenSSH, Dropbear,
  vsftpd, ProFTPD, Exim, Postfix, Dovecot and others) and from web servers' `Server`
  headers, and each web page's `<title>` in the INFO column. Both go into the JSON,
  CSV and Markdown exports.
- `--watch SECONDS` scans the same hosts on an interval and reports the ports that
  opened and closed between passes. It works with `--fail-on-change` and `-q`.
- `-q`/`--quiet` prints only results, one per line: `host:port` for open ports, an
  address per live host, a summary line for pings. Errors still reach stderr.
- `--color auto|always|never`. `auto` honours `NO_COLOR`.

### Changed
- The terminal output is plain: a report header, borderless tables, one progress line
  during a scan, ping replies one per line as the system `ping` prints them, and the
  audit as a list under a one-line headline. Colours are named ANSI colours, so they
  follow the terminal's scheme.
- The 0-100 audit score is a **risk score** with levels `none`, `low`, `medium`, `high`
  and `critical`. It is saved in `--json` as `risk`, not `threat`.
- The HTTP probe is a `GET`, not a `HEAD`, read as far as the page title (64 KB at most).
- Open ports are inspected before the scan report prints, so the report can show what
  inspection learned.
- `-p` defaults to unset, which means `top`. A subnet given alone still lists its live
  hosts; a subnet with `-p` is now scanned.
- CSV exports of open ports start with `host` and `port`, then `proto`, `state`,
  `service`, `version`, `latency_ms`, `title` and `banner`.
- `--baseline` and `--diff` read exports of several hosts and match hosts up by address.
- `--nuke` arms the detonation for a ping run; it no longer plays unless asked for.
  On its own it still previews it.
- Menu entry `8` finds hosts (it was `9`).

### Removed
- The ASCII logo and startup animation, the boxed panels, the gradient text, the radar
  scope and the animated threat gauge.
- The palettes: `--palette`, `--trip` and `--list-palettes`.
- `--no-anim` does nothing now; it is still accepted so that 1.x scripts keep working.

## 1.7.0 - 2026-11-26

### Added
- **Radar scope** for host discovery: a beam turns with a fading wake while the sweep
  runs, and each host that answers lands as a labelled blip, its bearing its place in
  the subnet and its range its round-trip time, so the fastest hosts crowd the middle.
  Blips flare as the beam passes, stacked hosts show as one marked blip, and a still
  copy goes into the closing report.
- **Threat gauge**: the audit is scored from 0 to 100 (critical 40, high 18, medium 7,
  low 2) and rated `ALL QUIET`, `GUARDED`, `ELEVATED`, `HIGH` or `SEVERE`. In a terminal
  its needle swings up, overshoots and settles before the verdict prints. The score goes
  into the audit panel, the HTML report, `--json` (`threat`) and `--markdown`.
- **Latency oscilloscope**: the ping monitor and its summary trace latency in braille,
  two replies per character and four levels per row, with spikes drawn as strokes and
  lost replies marked with a red cross.

### Removed
- The one-row latency sparkline, which the oscilloscope replaces.

## 1.6.0 - 2026-11-26

### Added
- `--diff OLD NEW` compares two `--json` exports without scanning: ports that opened
  and closed, findings that are new and findings that are gone. With `--fail-on`, only
  new findings fail, so a pipeline can accept a known risk and still catch a new one.
  The files are read as untrusted input.
- `--junit FILE` writes the audit as JUnit XML for CI test reports. Every open port is
  a test case; findings at `--fail-on` or worse are failures, and a scan cut short is
  an error rather than a pass.
- A rule for weak TLS ciphers, `tls-weak-cipher`: RC4, DES, 3DES, NULL, EXPORT and
  anonymous suites, or keys under 128 bits. 35 rules in all.

### Changed
- `--fail-on-change` works with `--diff` as well as `--baseline`.

### Fixed
- The changes panel shows service names as text, never as Rich markup.

## 1.5.0 - 2026-11-24

### Added
- **STARTTLS inspection**: SMTP, submission, IMAP, POP3 and FTP services are asked to
  upgrade, and the certificate and protocol they offer are audited like any other. A
  service that refuses is the new rule `starttls-refused`. 34 rules in all.
- `--markdown FILE` writes the scan, audit and baseline changes for a ticket or a wiki,
  with everything the target sent kept inside code spans.
- `--ignore RULES` leaves accepted risks out of the audit, exports and `--fail-on`;
  `--list-rules` shows every rule and its id.
- Port groups: `web`, `mail`, `db`, `remote` and `files`, anywhere a port is accepted.
- `--ping-only` exports with `--json` and `--csv`, reply by reply, as do the menu's pings.

### Changed
- `--ping-only` refuses `--sarif`, `--html`, `--markdown` and `--fail-on`, which it used
  to accept and ignore.

## 1.4.0 - 2026-11-20

### Added
- `--rate N` caps new connections per second, without leaving Ctrl+C waiting.
- Services are named by what their banners say, so SSH on 2222 shows as `ssh`;
  likewise FTP, SMTP, POP3, IMAP and VNC.
- Two audit rules for cookies set without `Secure` (on HTTPS) or `HttpOnly`,
  naming each cookie. 33 rules in all.
- `--fail-on-change` makes `--baseline` exit 1 when any port opened or closed.
- Subnet sweeps export with `--json` and `--csv`.

## 1.3.0 - 2026-11-20

### Added
- **Host discovery**: give a subnet such as `192.168.1.0/24` instead of a host and
  every address is pinged at once; the ones that answer are listed with reverse DNS
  and an OS guess. Capped at a /20. Menu entry `9` offers this machine's /24.
- **Baselines**: `--baseline FILE` compares a scan with an earlier `--json` export and
  shows which ports are newly open and which have closed. The changes also go into
  the new JSON export.
- **HTML report**: `--html FILE` writes the scan, audit and baseline changes as one
  self-contained page in the current palette.
- **Banner rules** in the audit: SSH protocol 1, OpenSSH releases affected by
  regreSSHion (CVE-2024-6387), and the backdoored vsftpd 2.3.4 and ProFTPD 1.3.3c.
  31 rules in all.
- `-x, --exclude PORTS` leaves ports out of a scan, with the same syntax as `--ports`.

## 1.2.0 - 2026-11-12

### Added
- **Security audit** after every scan: 28 rules over 41 ports, each finding with a
  severity, a MITRE ATT&CK technique, a CWE and a fix. Severity depends on whether
  the target is on a private or a public address. `--no-audit` turns it off.
- **TLS inspection**: protocol, cipher, certificate subject, issuer and expiry,
  chain trust, hostname match, and whether TLS 1.0/1.1 is still accepted.
- **HTTP security-header audit**: missing HSTS, CSP, `X-Content-Type-Options` and
  clickjacking protection, cleartext HTTP with no redirect, version-leaking headers.
- `--sarif FILE` writes findings as SARIF 2.1.0.
- `--fail-on SEVERITY` exits 1 when a finding is that severe or worse, for CI.
- `--json` output now includes findings and TLS/HTTP details.

## 1.1.0

### Added
- Six colour palettes, five of them animated: `--palette`, `--trip`,
  `--list-palettes`, and a repaint entry in the interactive menu.
- An offline alarm in the ping monitor: a detonation animation when a target that
  was answering goes dark. `--nuke` previews it.

### Fixed
- Service banners can no longer crash the output or steer the terminal.
- Ctrl+C works everywhere and keeps what the scan had found.
- Closed ports are reported as closed on Windows, and much faster.
- Failed exports are reported instead of crashing; CSV cells can no longer be formulas.
- The menu no longer spins forever on closed input; impossible flag values are refused.
- Ping only trusts real echo replies, in any system language.
- Survives the terminal being resized to almost nothing.

## 1.0.0

- First release: TCP port scanner and IP pinger with a Rich terminal UI,
  JSON/CSV export and a standalone Windows exe.
