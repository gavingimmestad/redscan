# RedScan

A port scanner and pinger for the terminal that also audits what it finds. The same command
checks [your files, links and computer](#files-links-and-this-computer): what a repo would give
away, which of its packages have known holes, whether an email is a trap, and what has changed on
this PC. Pure Python on top of [Rich](https://github.com/Textualize/rich). It uses no raw
sockets, so it runs without admin rights on Windows, Linux and macOS.

`redscan app` puts all of it [in a window](#the-app), with buttons:

![The app's overview: three things to fix, what is new since last week, and where each area stands](assets/app.png)

Or in the terminal:

```
$ redscan 192.168.1.20 -p 445,2222,6379,8080 -U
Scan report for 192.168.1.20 (nas.lan), private address

PORT       STATE  SERVICE     LATENCY  VERSION           INFO
445/tcp    open   smb          0.3 ms
2222/tcp   open   ssh          0.2 ms  OpenSSH 9.6p1     SSH-2.0-OpenSSH_9.6p1 Ubuntu-…
6379/tcp   open   redis        0.1 ms
8080/tcp   open   http-proxy   0.2 ms  nginx 1.24.0      Synology DiskStation
11211/udp  open   memcached    0.1 ms  memcached 1.6.21  VERSION 1.6.21

4 ports in 1.02s: 4 open, 0 closed, 0 filtered.
8 UDP services probed: 1 open, 3 closed, 4 silent (open|filtered).

Audit: 8 findings (3 medium, 3 low, 2 info), risk 27/100 (medium)

MEDIUM   2222/tcp  OpenSSH version affected by regreSSHion (CVE-2024-6387)
                   ssh-regresshion
                   It announces OpenSSH_9.6p1; 8.5p1 to 9.7p1 allow unauthenticated
                   code execution on glibc Linux. Distributions often backport the fix
                   without changing this number, so check the package.
                   Fix: Upgrade to OpenSSH 9.8p1 or later; until then LoginGraceTime 0
                   closes the race.
                   T1190, CWE-364
...
```

- Scans the 98 ports worth checking by default, or any list, range, group, or all 65,535.
- Grabs banners and names services by what they say, so SSH on 2222 shows up as `ssh`. A
  silent port it has no name for is asked whether it speaks TLS or HTTP, so a web app on
  4180 shows up as `http` and gets audited. Reads product versions from banners, the
  greeting MySQL and MariaDB send, SQL Server's answer to a PRELOGIN, a DNS server's
  answer for `version.bind`, the Connection.Start a RabbitMQ broker opens AMQP with, and
  `Server` headers (`OpenSSH 9.6p1`, `MariaDB 10.11.6`, `SQL Server 2019 15.0.2000`,
  `dnsmasq 2.80`, `nginx 1.24.0`), and the title of every web page it finds.
- Probes eight UDP services with `-U`: DNS, NTP, NetBIOS, SNMP, IPMI, SSDP, mDNS and
  memcached.
- Audits every open port against 88 rules. Each finding has a severity, a fix, and MITRE
  ATT&CK and CWE ids. [The audit](#the-audit) covers each check in full; in short:
  - **Encryption**: TLS certificates, protocols and ciphers, STARTTLS on mail and FTP, and
    the algorithms SSH servers offer.
  - **Missing logins**: databases, message brokers, VNC, Docker, Jupyter, Grafana, cameras,
    Kubernetes kubelets, Ollama and others that let anyone in.
  - **Web servers**: security headers, cookies, and `.git`, `.env` or Spring Boot actuators
    left in the open.
  - **Windows and file sharing**: SMBv1, SMB signing, Remote Desktop without NLA, open LDAP
    directories, anonymous FTP, rsync and NFS.
  - **Old software**: versions past their end of life, or with known holes or backdoors.
- Lays the audit out on the MITRE ATT&CK matrix as an attack path: which of the 14
  tactics the findings open, in the order an intrusion moves through them, with the
  worst severity at each step. It closes every audit, in the terminal and in HTML and
  Markdown reports, and is saved as `attack_path` in `--json`.
- Says which PCI DSS 4.0.1 requirements the findings bear on, with `--pci`, for hosts that
  handle card payments.
- Ends with a plan: the fixes in the order that takes the most risk off, the score left
  after each, and how many it takes to get out of "high". Each TLS port gets a grade from
  A to F, in the spirit of SSL Labs.
- Pings over ICMP or TCP, with loss, jitter, a latency chart and a TTL-based OS guess.
- Scans several hosts in one run, from the command line, a file, or a subnet: it finds
  the live hosts first, then scans each one.
- Works over IPv6 as well as IPv4: addresses, names, small subnets, pings and UDP.
- Compares a scan with an earlier one or two saved scans with each other, or keeps
  scanning on an interval and reports ports as they open and close.
- Writes JSON, CSV, Markdown, HTML, SARIF and JUnit, and sets exit codes for CI.
- Has [27 commands](#files-links-and-this-computer) for the rest of your security: secrets in
  a repo, holes in its packages, downloads, links, emails, domains, and this computer.

## Install

Windows: download `redscan.exe` from the
[latest release](https://github.com/gavingimmestad/redscan/releases/latest). It is one
self-contained file. Double-click it for [the app](#the-app), or run it from a terminal. It is not
code-signed, so SmartScreen may ask first (*More info*, then *Run anyway*).

With Python 3.10 or newer, on any system, `pipx` (or `pip`) puts a `redscan` command
on your PATH:

```bash
pipx install git+https://github.com/gavingimmestad/redscan.git
redscan --help
```

Or from a checkout, without installing:

```bash
git clone https://github.com/gavingimmestad/redscan.git
cd redscan
pip install -r requirements.txt
python -m redscan --help
```

## Try it safely

From a checkout, the demo lab runs badly set up stand-in services on your own machine,
reachable from nowhere else:

```bash
python tools/demo_lab.py        # leave it running, then in another terminal:
python -m redscan 127.0.0.1 -p 21,23,2375,6379,8080,8443 --html report.html
```

## Usage

```bash
redscan                               # interactive menu
redscan 192.168.1.1                   # the 98 common ports
redscan http://10.0.0.5:8080/login    # a pasted address scans the port it names
redscan example.com -p 1-1024         # a range
redscan 10.0.0.5 -p full              # all 65,535 ports
redscan 10.0.0.5 -p web,mail          # groups: web, mail, db, remote, files
redscan 10.0.0.5 -p full -x 9100,515  # everything except the printer ports
redscan 10.0.0.5 -p 1-1024 --rate 50  # at most 50 new connections a second
redscan 10.0.0.5 -q                   # just host:port lines, for scripts
redscan web1 web2 10.0.0.7            # several hosts, eight at a time
redscan -iL hosts.txt --json run.json # targets from a file
redscan 192.168.1.0/24 -p top         # find the live hosts, then scan each
redscan 10.0.0.5 -U                   # TCP, then the UDP services
redscan 2001:db8::5                   # IPv6 addresses work anywhere IPv4 ones do
redscan example.com -6                # a name's IPv6 address instead of its IPv4 one

redscan 8.8.8.8 --ping-only -c 0      # ping until Ctrl+C
redscan 10.0.0.5 --tcp-ping 443       # latency to one port, for when ICMP is dropped
redscan router.lan -P                 # ping first, then scan
redscan 192.168.1.0/24                # find the hosts on a subnet

redscan 10.0.0.5 --json scan.json     # save a scan
redscan 10.0.0.5 --json - | jq .findings   # or pipe it on; the report goes to stderr
redscan 10.0.0.5 --baseline scan.json # what opened and closed since then
redscan --diff old.json new.json      # compare two saved scans, no network
redscan 10.0.0.5 --watch 300          # rescan every 5 minutes, print what moved
redscan 10.0.0.5 --html report.html   # a report page to send someone
redscan 10.0.0.5 --fail-on high --sarif findings.sarif   # gate a pipeline
redscan -iL hosts.txt --ignore tls-self-signed@10.0.0.7:8443   # accept one risk, one place
redscan 10.0.0.5 --pci                # the card payment (PCI DSS) rules it may miss
redscan --list-rules                  # every audit rule and its id
redscan --explain kubelet-no-auth     # what one rule means and how to fix it
```

Run with no arguments, RedScan shows a menu. It takes the same targets as the command line
and offers the last one again, so Enter repeats it. **Find hosts** followed by a scan covers
the hosts it found, and **Save report** keeps the last scan as a web page. The letters below
those run [the checks of files, links and this computer](#files-links-and-this-computer).

Port states:

| State | Meaning |
|---|---|
| `open` | The TCP handshake completed |
| `closed` | The host refused the connection: it is up, nothing listens on that port |
| `filtered` | No answer before the timeout, usually a firewall dropping the packet |

### Finding hosts

Give a subnet in CIDR form and RedScan pings every address in it, 64 at a time, then
lists the hosts that answered with their reverse DNS name and an OS guess from the TTL.
Host bits are fine (`192.168.1.77/24` sweeps `192.168.1.0/24`). A sweep stops at 4,096
addresses (a /20), so a mistyped `/8` cannot start sixteen million pings. Hosts that drop
ICMP won't show up, and that includes Windows machines on a public network profile.

### IPv6

An IPv6 address can go anywhere an IPv4 one can, bracketed or not: `::1`, `[::1]`,
`2001:db8::5`. A name that has both kinds of address is scanned over IPv4, and over
IPv6 with `-6`; a name that only has an IPv6 address is scanned over that either way.
In `-q` output and in reports an IPv6 endpoint is written `[2001:db8::5]:22`.

Subnets work too, within the same 4,096-address limit, which for IPv6 is a /116. That
covers the ranges people number by hand. It can't find hosts that picked their own
address in a /64 (SLAAC and privacy addresses), because a /64 has 2^64 of them. Give
those hosts by address or name instead. Windows doesn't print a TTL for IPv6 ping
replies, so there is no OS guess for them.

### UDP

UDP has no handshake, so a UDP port only shows as open when the service replies. `-U`
asks eight services a question each of them answers, once and then once more if the
first goes unanswered:

| Port | Service | Question |
|---|---|---|
| 53 | DNS | an `A` lookup of example.com, with recursion desired |
| 123 | NTP | a client time request |
| 137 | NetBIOS | a node status query, which returns the machine's names |
| 161 | SNMP | a v2c read of `sysDescr` with the community string `public` |
| 623 | IPMI | Get Channel Authentication Capabilities, which a client asks a BMC before it logs in |
| 1900 | SSDP | an `ssdp:all` search |
| 5353 | mDNS | a unicast query for the services on offer |
| 11211 | memcached | `version` |

An ICMP port-unreachable means `closed`, and silence means `open|filtered`, because a
firewall dropping the packet and nothing listening look the same from outside. The
report lists the UDP services that answered after the TCP ports, with a tally of the
rest. Eight audit rules cover them: a DNS server that resolves for anyone, SNMP that
answers to `public`, SSDP, memcached, NetBIOS and mDNS that answer at all, and a BMC
that answers IPMI (`exposed-ipmi`) or lets anyone log in with no name or password
(`ipmi-anonymous`). Facing the internet, each of these is a DDoS reflector, an
information leak or worse. On a LAN most of them are normal and rate `info`. SNMP with
`public`, memcached over UDP and IPMI still rate `medium` there, and anonymous IPMI
`high`.

UDP results are saved under `udp` in `--json` and as rows with `proto` set to `udp` in
CSV. Baselines and diffs compare TCP ports only, though `--diff` still reports UDP
findings that came or went.

### Several hosts

Give more than one target, or a file of them with `-iL` (one or more per line, `#`
starts a comment, `-` reads standard input), and RedScan scans up to eight hosts at a
time, prints each host's report in the order the hosts were given, and ends by adding them
up: the hosts ranked worst first, the problems two or more of them share, and a line for the
whole run. The hosts scanned at once share `--workers` and `--rate`, so the
run as a whole keeps to both. With `-P` or `--tcp-ping` the hosts go one at a time
instead, so each one's ping replies can print as they arrive. A host that appears twice
is scanned once. A target that can't be resolved is reported and skipped, and the exit
code is then `2` unless something more important happened.

A subnet with `-p` is swept first, and only the hosts that answered get port scanned.
`--all-hosts` scans every address instead, for networks where hosts drop ping. A subnet
on its own, with no `-p`, only lists its live hosts.

With several hosts, `--json` writes `{"redscan": ..., "hosts": [...]}` with one entry
per host in the single-host format, CSV gets a row per open port with a `host` column
(it always has one), JUnit gets a test suite per host, SARIF one run with every result
(a rule rated differently on two hosts takes the worse rating, and each result keeps its
own level), and the HTML and Markdown reports a section per host, which HTML ranks worst
first. The shared problems are in both reports, and in JSON as `shared_findings`. `--baseline` and
`--diff` match hosts up by address. A host the baseline has never seen counts every open
port as new.

### Ping

Replies print one per line, as with the system `ping`, followed by loss, min/avg/max
latency, jitter, the TTL, and a braille chart of latency over time once there are ten or
more replies. If a host that was answering misses three pings in a row, RedScan logs
that it went offline, and logs again when it comes back. One lost packet does not count,
and neither does a host that never answered, which is more often a firewall than an
outage.

`--nuke` adds an ASCII detonation over the terminal when that happens. `redscan --nuke`
on its own previews it without touching the network.

### Baselines, diffs and watching

Save a scan with `--json`, and later runs with `--baseline` report the ports that are
newly open and the ones that were open and no longer are. Only ports scanned both times
count, so a full-sweep baseline compared with a top-ports scan won't report thousands of
closed ports, and a port open now that the baseline never tried is listed apart rather
than called new. Exports record the ports they tried under `ports_queued` (as
`1-1024,3306`); one from before 2.3.0 only has the count. A scan cut short is not
compared. With `--json` as well, the changes are recorded under `changes_since_baseline`.
`--fail-on-change` exits 1 if anything moved:

```bash
redscan 10.0.0.5 -p full --baseline known-good.json --fail-on-change || notify-me
```

`--watch SECONDS` scans the same hosts again and again. The first pass prints the full
report, compared with `--baseline` if you give one; after that each pass prints one line,
or the ports that opened and closed since the pass before. Exports are rewritten after
every pass, so `--json` always holds the latest. With `--fail-on-change` the watch ends
with exit code 1 the first time anything moves, and with `-q` it prints `+host:port` and
`-host:port` lines, so either can feed a script:

```bash
redscan 10.0.0.0/28 -p top --watch 600 --fail-on-change || notify-me
```

`--diff OLD NEW` compares two exports you already have, ports and findings both, without
sending a packet. Ports, and findings on them, that only one of the two scans tried are
left out and listed. Findings are only compared when both scans were audited. With
`--fail-on`, only findings that are new in `NEW` count, so a pipeline can accept a known
`exposed-ssh` and still fail the day Redis turns up. Export files are treated as untrusted
input.

### Options

| Flag | Meaning |
|---|---|
| `-p, --ports` | `22,80,443`, `1-1024`, a group (`top`, `full`, `web`, `mail`, `db`, `remote`, `files`), or a mix. Default `top`, or the ports the targets name (`10.0.0.5:8080`) |
| `-x, --exclude` | Ports to leave out, same syntax |
| `-U, --udp` | Probe the eight UDP services as well |
| `-iL FILE` | Read more targets from a file, `-` for standard input |
| `-n, --no-dns` | Skip reverse DNS: faster, and reports name no machines |
| `-6, --ipv6` | Scan names over IPv6. Without it a name with both kinds of address is scanned over IPv4 |
| `--all-hosts` | With a subnet, scan every address instead of only the ones that answer ping |
| `-P, --ping` | Ping before scanning |
| `--ping-only` | Ping and skip the scan |
| `-c, --count` | Pings to send, `0` for no limit (default `4`) |
| `-i, --interval` | Seconds between pings (default `1.0`) |
| `--tcp-ping PORT` | Ping a TCP port instead of using ICMP |
| `-w, --workers` | Concurrent connections, shared by the hosts scanned at once (default `400`) |
| `-t, --timeout` | Connect timeout per port, in seconds (default `0.6`) |
| `--rate N` | At most N new connections a second, across every host, the audit's own included (default: no limit) |
| `--timeout-ms` | Ping timeout in milliseconds (default `1200`) |
| `--no-banner` | Don't grab banners |
| `--no-audit` | Don't inspect or audit the open ports: no TLS handshakes or HTTP requests, so no web versions or titles either |
| `--ignore RULES` | Audit rules to leave out of the output, the exports and `--fail-on`. `rule@port`, `rule@host` or `rule@host:port` (`[::1]:22` for IPv6) leaves a rule out there only. A host matches by address, by the name it was given or by its reverse DNS name |
| `--list-rules` | List the audit rules and exit |
| `--explain RULE` | Show what one audit rule means, how to fix it, and its ATT&CK, CWE and PCI DSS references, and exit |
| `--pci` | Also list the PCI DSS 4.0.1 requirements the findings bear on |
| `--fail-on SEVERITY` | Exit 1 if a finding is at least `critical`, `high`, `medium`, `low` or `info` |
| `--json`, `--csv` | Write the results. With `--ping-only`, every reply; with a subnet, the live hosts |
| `--sarif` | Write findings as SARIF 2.1.0 |
| `--junit` | Write the audit as JUnit XML: one test case per open port, failures at `--fail-on` or worse |
| `--html` | Write the report as one web page, for a phone, a desktop or paper. It loads nothing and runs no script |
| `--markdown` | Write the report as Markdown, with everything the target sent inside code spans |
| `--baseline FILE` | Compare with an earlier `--json` export |
| `--watch SECONDS` | Scan again every SECONDS and report what opened and closed, until Ctrl+C |
| `--fail-on-change` | With `--baseline`, `--diff` or `--watch`, exit 1 if any port opened or closed |
| `--diff OLD NEW` | Compare two `--json` exports without scanning |
| `-q, --quiet` | Print results only: `host:port` per open port, an address per live host, one summary line for pings. Errors still go to stderr |
| `--color WHEN` | `auto` (default, honours `NO_COLOR`), `always` or `never` |
| `--nuke` | Play the detonation when a pinged host goes offline; on its own, preview it |
| `--net-info` | Show this machine's addresses and exit |

Any export can be written to standard output by giving `-` as its file. The report then
goes to stderr, so the pipe carries only the export. One export at a time can do this,
and not with `-q`, which uses standard output itself. Under `--watch` each pass writes
its export again, so the pipe gets one per pass, which `jq` reads as a stream.

Ctrl+C while open ports are being inspected keeps what was found: it is shown and exported,
marked as cut short, with no risk score.

Exit codes: `0` success, `1` a `--fail-on` or `--fail-on-change` gate tripped or an
export failed, `2` bad input (unresolvable host, bad port list, unreadable baseline),
`130` interrupted.

## The audit

After a scan, RedScan looks more closely at what answered:

- **Exposure rules** go by the service that normally lives on a port: Telnet, SMB, RDP,
  databases, data stores that often run without a login, the Docker API and so on. They
  report exposure, not a confirmed vulnerability. Severity depends on where the target
  is (100.64.0.0/10, used by Tailscale and carrier NAT, counts as a LAN): SMB on a LAN is
  `low`, SMB on the internet is `critical`, and a printer (515, 631, 9100 to 9107) is
  `info` on a LAN, where it belongs, and `high` on the internet, where printers get made to
  print spam. Where RedScan can ask the service itself (data stores, VNC, NFS, ADB, X11,
  Docker and SOCKS, below), a confirmed answer that it lets anyone in takes the place of
  the guess.
- **TLS** is checked with a verifying handshake against this machine's trust store, then
  again capped at TLS 1.1 to catch deprecated protocols. RC4, DES, 3DES, NULL, EXPORT and
  anonymous suites, and keys under 128 bits, are flagged. So is a certificate with an
  RSA key under 2048 bits (`tls-weak-key`), or signed with MD2, MD5 or SHA-1
  (`tls-weak-signature`), unless it signed itself, which `tls-self-signed` covers. These
  two are read from the certificate itself and saved as `rsa_bits` and `weak_signature`
  under `tls` in `--json`.
- **STARTTLS** is requested from SMTP, submission, IMAP, POP3 and FTP services, on any
  port their banner showed up on. A service that says no is flagged. One that never
  answers is not, since silence proves nothing.
- **HTTP** gets one `GET /`, read as far as the page title and never past 64 KB. The
  response headers and cookies are checked: missing HSTS, CSP, `X-Content-Type-Options`
  and frame protection, cleartext with no redirect, `Server` headers that give away a
  version, cookies without `Secure` or `HttpOnly`, and a Basic password prompt over
  plain HTTP. A page titled `Index of /` or `Directory listing for /` is flagged as a
  directory listing. Then comes one `GET /.git/HEAD`, with the same Host header: a body
  that is a git HEAD (`ref: refs/heads/main`, or a commit id) means the repository, its
  history and whatever was ever committed to it can be downloaded, and is flagged
  `http-git-exposed` (`medium` on a LAN, `high` on the internet). Sites that answer
  every path with their home page don't count. The HEAD is saved as `git_head` under
  `http` in `--json`. After it, one `GET /.env`: a body that reads as settings
  (`DB_PASSWORD=...`) from its first line is flagged `http-dotenv-exposed` (`high` on a
  LAN, `critical` on the internet). Only the names it sets are kept, as `dotenv` under
  `http`, never the values. Last, one `GET /actuator`: a Spring Boot actuator that lists
  `heapdump`, `env`, `configprops`, `logfile`, `shutdown`, `gateway` or another endpoint
  that hands out secrets or takes orders is flagged `spring-actuator-exposed` (`high` on
  a LAN, `critical` on the internet). Out of the box it lists only `health`. The list is
  saved as `actuator` under `http`.
- **Jupyter**: a web server that looks like Jupyter, by Tornado's `Server` header, a
  redirect to `/tree` or `/lab`, or Jupyter in its title, is asked `GET /api/kernels` as
  well. A list of kernels, given without a token, is flagged `jupyter-no-token` (`high`
  on a LAN, `critical` on the internet): anyone there can run code.
- **Grafana**: a web server that looks like Grafana, by its title or a redirect to
  `/login`, is asked `GET /api/health` for its version, which is saved as `app` under
  `http` and checked for end of life even behind nginx. Grafana 8.0.0 to 8.3.0, short of
  the patch releases that fixed it, is flagged `grafana-file-read` (CVE-2021-43798,
  `high` on a LAN, `critical` on the internet): it hands any file to anyone. Once it is
  known to be Grafana, it is asked `GET /api/search?limit=1` with no login: a list of
  dashboards means anonymous access is on, flagged `grafana-anonymous` (`medium` on a
  LAN, `high` on the internet), since anyone can then query its data sources through it.
- **Jenkins** stamps its version on every response, the login page included, in an
  `X-Jenkins` header. Weekly releases before 2.442 and LTS releases before 2.426.3 are
  flagged `jenkins-file-read` (CVE-2024-23897, `high` on a LAN, `critical` on the
  internet): their CLI hands anyone the first lines of any file on the controller, and
  whoever may read Jenkins whole files.
- **Banners** are checked for SSH protocol 1, OpenSSH releases affected by regreSSHion
  (CVE-2024-6387), and the backdoored vsftpd 2.3.4 and ProFTPD 1.3.3c. `Server` headers
  are checked for Apache 2.4.49 and 2.4.50, flagged `apache-path-traversal`
  (CVE-2021-41773 and CVE-2021-42013, `high` on a LAN, `critical` on the internet), and
  Webmin 1.890 to 1.920, whose SourceForge downloads carried a backdoor
  (CVE-2019-15107). An SMTP greeting from Exim before 4.94.2, the mail server on most
  cPanel hosts, is flagged `exim-vulnerable` for 21Nails, and 4.87 to 4.91 for the
  Return of the WIZard (CVE-2019-10149) as well. A DNS server on 53 is asked for
  `version.bind`, and dnsmasq before 2.83, the DNS server in many home routers, is
  flagged `dnsmasq-vulnerable` for DNSpooq (and before 2.78, CVE-2017-14491). Version
  rules can't see distribution backports, so treat a hit as a reason to check the
  package.
- **End of life**: a `Server` or `X-Powered-By` header that names Apache httpd, nginx,
  PHP, OpenSSL, IIS or Boa, or a MySQL, MariaDB, MongoDB, PostgreSQL, SQL Server,
  Grafana, Node.js, RabbitMQ or ZooKeeper version the scan read, on a release branch
  that no longer gets security fixes upstream is flagged `eol-software`, with the day
  each branch ended (nginx 1.18 on 2021-04-20, PHP 7.4 on 2022-11-28, IIS 8.5 with
  Windows Server 2012 R2 on 2023-10-10, MySQL 8.0 on 2026-04-30, SQL Server 2016 on
  2026-07-14). RabbitMQ goes by its community support, which ends each branch within a
  year of its release. Boa, the web server in many cameras and DVRs, has had no release
  since 2005, so any Boa is flagged. Azure SQL, which says it is 12.0.2000 (2014)
  whatever it runs, is never flagged. The dates come from
  [endoflife.date](https://endoflife.date) and are built in, so nothing is looked up. A
  branch released after this version of RedScan is never flagged. Distributions backport
  fixes too, so here also a hit means check the package.
- **SSH** servers list every algorithm they will use before anyone logs in. RedScan
  sends its version line, reads that list and hangs up. It flags SHA-1 key exchange,
  CBC, RC4, 3DES and Blowfish ciphers, MD5 and truncated MACs, DSA and SHA-1 RSA host
  keys, and servers open to Terrapin (CVE-2023-48795): ones that offer
  chacha20-poly1305, or CBC with an encrypt-then-MAC MAC, without strict key exchange.
  HMAC-SHA1 and `umac-64` are not flagged, because stock OpenSSH offers both and
  neither can be forged in practice. A stock OpenSSH 9.x trips none of these. The
  offer is saved under `ssh` in `--json`.
- **Data stores** on their usual ports get one request that needs a login when one is
  set: Redis (6379) a `PING`, Memcached (11211) a `version`, MongoDB (27017, 27018) a
  `listDatabases`, whose database names are thrown away unread, Elasticsearch (9200) a
  `GET /` over HTTPS and then HTTP, and an MQTT broker (1883) a `CONNECT` with no user
  name and a random client id, so no real client is ever pushed off. PostgreSQL (5432)
  gets a startup message for `postgres` with no password, and RedScan hangs up if asked
  for one, as psql does, which PostgreSQL does not log. InfluxDB (8086) gets a
  `SHOW DATABASES`, which 1.x answers without a login unless `auth-enabled` is set.
  Kibana (5601) gets a search of its saved objects: one that answers without a login
  opens Elasticsearch's data to anyone, and one that asks for a login settles nothing,
  since that is how Kibana should look. Prometheus (9090) is asked for its build,
  `GET /api/v1/status/buildinfo`: one that answers without a login hands anyone its
  metrics and the targets it scrapes, a map of the network behind it, and one that asks
  for a login settles nothing, since Cockpit, a login page, also takes 9090. ZooKeeper
  (2181) gets a session with no login that asks `getChildren /` and then closes, and
  `srvr`, the one four-letter word it allows by default, for its version. CouchDB
  (5984) gets a `GET /_session`, which names the roles of whoever asks: `_admin` for a
  caller with no login is the admin party 1.x and 2.x start in. etcd (2379) is asked for
  its version, then for a count of its keys at the gateway that version serves, so no
  key or value ever comes back. One that does as asked is flagged `datastore-no-login` (`high` on a LAN, `critical` on the internet)
  in place of the guess the port number made. One that asks for a login, or turns
  outside clients away as Redis's protected mode does, is reported as an exposed
  database, or as `exposed-mqtt` for a broker, whose login crosses 1883 in the clear.
  Any other reply leaves the guess as it was. The verdict is saved under `datastore` in
  `--json`, and the version Elasticsearch, OpenSearch, Memcached, InfluxDB, Prometheus,
  ZooKeeper or a PostgreSQL that let it in gives fills in the report's version column.
  MongoDB is also asked `buildInfo`, which it answers before any login, for its version.
- **VNC** servers list the ways they let a viewer in before anyone logs in. RedScan
  reads that list from any port that introduces itself as `RFB`, and hangs up without
  picking one, so no password is tried. A server that offers the type None is flagged
  `vnc-no-password` (`high` on a LAN, `critical` on the internet) in place of
  `exposed-vnc`. Tight, TLS and VeNCrypt can still turn out to ask for nothing a step
  further in, which RedScan does not go, so those leave `exposed-vnc` as it was. The
  list is saved under `vnc` in `--json`.
- **SMB** on 445 gets the negotiate that opens every session, before any login: once for
  SMB 2.0.2 to 3.1.1, to see the dialect and whether the server requires signing, and
  once offering only SMBv1. `smb-v1` (`high` on a LAN, `critical` on the internet) and
  `smb-signing-not-required` (`medium`, `high`), the opening for relaying logins, sit
  beside `exposed-smb`. Windows 11 24H2 requires signing by default; older Windows and
  many NAS boxes do not. The answers are saved under `smb` in `--json`.
- **RDP** on 3389 gets the connection request every Remote Desktop client opens with,
  offering TLS without Network Level Authentication. A server that requires NLA turns
  it down, which `exposed-rdp` notes. One that goes ahead, or only knows the old RDP
  security, starts a session and shows its login screen to anyone, and is flagged
  `rdp-no-nla` (`medium` on a LAN, `high` on the internet). RedScan hangs up there. The
  answer is saved under `rdp` in `--json`.
- **LDAP** on 389 and 636 (over TLS), and Active Directory's global catalog on 3268 and
  3269, is asked without a bind for its root DSE, which names the directory and is
  public by design, then for two entries at most under that name, with no attributes. A
  server that shows any entry below the top is flagged `ldap-anonymous-read` (`medium`
  on a LAN, `high` on the internet), beside `exposed-ldap` on 389. Active Directory
  refuses by default; OpenLDAP with no access rules does not. The answer is saved under
  `ldap` in `--json`, without the entries.
- **FTP**, on any port whose banner says FTP, is asked to log in as `anonymous`. On a
  yes RedScan says `QUIT` and leaves, without listing or fetching anything, and flags
  `ftp-anonymous` (`medium` on a LAN, `high` on the internet) beside `exposed-ftp`.
  The answer is saved under `ftp` in `--json`.
- **rsync**, on 873 or any port that greets like an rsync daemon, is asked for its list
  of modules, then about each of the first ten by name. A module the daemon opens with
  `@RSYNCD: OK` instead of asking for a password is flagged `rsync-no-auth` (`medium`
  on a LAN, `high` on the internet). RedScan hangs up at that answer, before any file
  moves. Modules left out of the list are not guessed at. The answers are saved under
  `rsync` in `--json`.
- **NFS** on 2049 gets what `showmount -e` asks for: the portmapper on 111 is asked
  where mountd listens, and mountd for the directories it exports and the clients each
  one goes to. Those two ports are asked even when the scan left them out. An export to
  every client (`*`, or no list at all) is flagged `nfs-world-export` (`high` on a LAN,
  `critical` on the internet) in place of `exposed-nfs`. Nothing is mounted. The list
  is saved under `nfs` in `--json`.
- **ADB** on 5555 gets the connect message an `adb` client opens with. A device that
  answers with its own is flagged `adb-no-auth` (`high` on a LAN, `critical` on the
  internet) in place of `exposed-adb`. One that asks for a key keeps `exposed-adb`.
  RedScan hangs up either way and never sends a key, so no shell is opened and no
  prompt appears on the device. The answer is saved under `adb` in `--json`.
- **X11** on 6000 gets a connection setup that brings no credentials. A server that
  answers Success, as one opened up with `xhost +` does, is flagged `x11-no-auth`
  (`high` on a LAN, `critical` on the internet) in place of `exposed-x11`. RedScan
  closes the connection at once. The answer is saved under `x11` in `--json`.
- **Docker** on 2375, and on 2376 over TLS with no client certificate, gets a
  `GET /version` with no credentials. A daemon that answers is open to anyone who
  reaches it, and `exposed-docker-api` says so with the engine and API version it gave,
  which fills the VERSION column too. On 2376 that means the daemon was started with
  `--tls` but not `--tlsverify`: it encrypts and still takes any client, and is flagged
  `docker-api-no-client-cert` (`high` on a LAN, `critical` on the internet). One that
  wants a certificate ends the handshake, and nothing is flagged. The answer is saved
  under `docker` in `--json`.
- **Docker registries** on 5000 are asked for their catalog, `GET /v2/_catalog`, with no
  credentials. One that lists its repositories is flagged `registry-no-auth` (`high` on
  a LAN, `critical` on the internet): anyone can pull its images, and with the stock
  registry's defaults push over them. The first 20 names are saved under `registry` in
  `--json`. A reply without the registry's own header, such as AirPlay's on a Mac,
  settles nothing.
- **FastCGI** on 9000 gets `FCGI_GET_VALUES`, the management record a FastCGI server
  answers before any request, which runs nothing. FastCGI has no login, so one that
  answers, as PHP-FPM does with its limits, is flagged `fastcgi-exposed` (`high` on a
  LAN, `critical` on the internet): anyone who reaches it can have PHP run any file on
  the server with settings of their choosing. The port is renamed `fastcgi`, and the
  answer is saved under `fastcgi` in `--json`.
- **Debuggers** on 9229 and 9222, where Node's `--inspect` and Chrome's remote debugging
  listen, get a `GET /json/version`, with the address as the Host header, since both
  turn names away. One that answers is flagged `debugger-exposed` (`high` on a LAN,
  `critical` on the internet): a debugger runs whatever code it is handed. What it calls
  itself is saved under `devtools` in `--json`, and Node's version fills the VERSION
  column and is checked for end of life.
- **Hadoop YARN and Apache Flink** run whatever job their REST API is handed. A web
  server on 8088 is asked `GET /ws/v1/cluster/info`, and one on 8081, or titled Apache
  Flink, `GET /config`. One that answers with its version, and so with no login, is
  flagged `job-api-no-auth` (`high` on a LAN, `critical` on the internet): anyone could
  run code on the cluster, and botnets look for these to mine on. YARN behind Kerberos
  answers 401 and is left alone. The answer is saved as `job_api` under `http` in
  `--json`, and fills the VERSION column when nothing else did.
- **Ollama, Consul, Nomad and the Kubernetes kubelet** let anyone in when nobody has told
  them otherwise. Each is asked one `GET` on its usual port, and flagged when it answers
  without a login:

  | Port | Service | Asked | Flagged | LAN | Internet |
  |---|---|---|---|---|---|
  | 11434 | Ollama | `/api/version` | `model-server-no-auth` | `medium` | `high` |
  | 8500 | Consul | `/v1/agent/self` | `cluster-api-no-acl` | `high` | `critical` |
  | 4646 | Nomad | `/v1/agent/self` | `cluster-api-no-acl` | `high` | `critical` |
  | 10250 | Kubelet | `/pods` | `kubelet-no-auth` | `high` | `critical` |
  | 10255 | Kubelet, read-only | `/pods` | `kubelet-read-only` | `medium` | `high` |

  A list of pods can hold secrets, so RedScan checks that it is one and keeps none of it.
  The service, and its version where it gave one, are saved as `open_api` under `http` in
  `--json`. One moved to another port is not asked.
- **SOCKS** on 1080 gets a SOCKS5 greeting that offers no login and nothing else. A
  proxy that takes it is flagged `socks-no-auth` (`medium` on a LAN, `critical` on the
  internet) in place of `exposed-proxy`: anyone could relay through it, out to the
  internet or in to the networks behind it. RedScan never asks it for a connection. The
  answer is saved under `socks` in `--json`.
- **Cameras** on 554 get an RTSP `DESCRIBE` for `/` with no credentials. One that
  describes its stream is flagged `rtsp-no-auth` (`medium` on a LAN, `high` on the
  internet) in place of `exposed-rtsp`: anyone who reaches it can watch. One that
  answers 401 keeps `exposed-rtsp` (`info` on a LAN, `high` on the internet), which then
  says it asks for a login. A camera that answers 404 for `/` stays unknown. No stream
  is set up or played. The answer is saved under `rtsp` in `--json`, and the `Server` it
  names fills the VERSION column.

The audit talks to SSH, VNC, SMB, RDP, FTP, rsync and X servers, to LDAP directories,
DNS servers, NFS servers' mountd, adbd, the Docker API, Docker registries, FastCGI
servers, Node.js and Chrome debuggers, SOCKS proxies and RTSP cameras, to Redis,
Memcached, MongoDB, Elasticsearch, Kibana, PostgreSQL, SQL Server, InfluxDB, Prometheus,
ZooKeeper, and MQTT and AMQP brokers, to ports where TLS, HTTP or STARTTLS is expected,
and to open ports that sent no banner and that RedScan has no name for. Those get a TLS
handshake and then a `GET /`, two seconds each at most, and are renamed `https`, `tls`
or `http` when one of them works. Raw print ports (515 and 9100 to 9107) never get
anything, since a printer there would print whatever arrived. `--no-audit` turns all of
this off. The findings add up to a risk score from 0 to 100 (critical 40, high 18,
medium 7, low 2, info 0), shown with the audit and saved in `--json` under `risk`.

### PCI DSS

`--pci` adds a table of the PCI DSS 4.0.1 requirements the findings bear on, such as 2.2.5
(insecure services) for Telnet or 6.3.3 (security patches) for an unpatched OpenSSH. PCI DSS
is the card industry's security standard, and covers hosts that handle card payments or
connect to one that does. Requirements 1.4.2, 1.4.4 and 4.2.1 are about untrusted networks,
so they only count for a public address. `--json` saves the table as `pci_dss`.

This helps you prepare for an assessment. It doesn't replace one: most of the standard is
about things no scan can see, an empty table is not a pass, and the external scans in
requirement 11.3.2 have to come from a PCI Approved Scanning Vendor, which RedScan is not.

## The app

```bash
redscan app                  # everything below, and scans, in a window
redscan app --shortcut       # put an icon for it on the desktop (Windows)
```

The overview says how many things there are to fix, what is new since last time, and how long ago
each area was looked at. The rest is one page for each check, with a box to fill in and a button.
A link, an email or a download gets a plain answer: *Don't trust it*, *Be careful with it* or
*Nothing suspicious found*. **Ping** and **Port scanner** are under *Network and accounts*. A ping
goes on until you stop it, and notes when something stopped answering. **Seen from outside** looks as
soon as you open it; the others wait for their button.

The window is Edge, Chrome or Brave without its bars, in a profile of its own, so none of your
extensions can read it. *Open settings* opens the Windows page where a fix is made. *Update* runs
winget for one of the programs it listed, in a terminal that shows what it does. Besides that and
the daily watch, nothing in it changes your computer's programs or settings.

The page comes from redscan itself, on 127.0.0.1. It only answers that window, which has a key made
for it each time, so other sites and other computers can't use it, and it loads nothing from
anywhere else. Nor can other accounts on this computer, except on a Mac: there someone signed in to
another one could read the key while the window is open. Every button runs the command of the same
name, and **Lockdown** runs `redscan hacked`. It stops when you close the window.
Without one of those browsers it opens in your usual one.

## Files, links and this computer

The other half of RedScan looks at what you have, not at what is on the network. Each check is
a command of its own:

```bash
redscan check my-repo        # what publishing this folder or git repo would give away
redscan code my-repo         # known holes in its packages, and mistakes in its workflows
redscan clean photo.jpg      # a copy without the GPS position, camera and names
redscan seal my-folder       # note every file's fingerprint; later, what changed since

redscan file setup.exe       # is this download what it claims to be?
redscan link                 # where does this link really go? (paste it when asked)
redscan mail message.eml     # is this email a trap?
redscan domain example.com   # can anyone send email that looks like it comes from here?

redscan hub                  # where you stand: every area, what is new, what to fix first
redscan guard on             # a checkup every day by itself, telling you what is new (Windows)
redscan hacked               # what to do first when something is wrong, with evidence kept

redscan connections          # which programs talk to the internet, and who made them (Windows)
redscan devices              # what is on your Wi-Fi, and what wasn't there last time
redscan exposed              # what the whole internet can see of your address
redscan logins export.csv    # which saved passwords leaked, are used twice, or are too short
redscan updates              # which programs are out of date, the risky ones first (Windows)
redscan review               # 15 questions about what no program can see: accounts, phone, money

redscan checkup              # everything below at once, showing only what needs a look
redscan pc                   # how this computer is set up
redscan startup              # what starts with Windows, and who made it (Windows)
redscan extensions           # what your browser extensions can see
redscan sites                # which websites may notify you, or use your camera or location
redscan backup               # whether something keeps a copy of your files (Windows)
redscan access               # what used the camera, microphone or location (Windows)
redscan hijack               # whether something redirects or reads your traffic (Windows)
redscan wifi                 # which saved Wi-Fi networks are a risk (Windows)
redscan password             # whether a password is in a known breach
```

None of them changes your files or settings, and none needs administrator rights, with one
exception: `guard on` adds a scheduled task, and `guard off` takes it out. `clean` and `seal`
write a new file beside the old one, and `hacked` a new folder. What redscan remembers between runs
is in `~/.redscan`; delete it to make it forget.

Six ask the internet something. `password` and `logins` ask Have I Been Pwned without telling it
a password, `domain` asks Google's DNS about the domain you name, `code` sends osv.dev the names
and versions of a project's packages, `exposed` asks Cloudflare for your address and Shodan about
it, and `updates` runs winget, which downloads Microsoft's list of programs.

They exit with 1 when something is wrong, 2 when something couldn't be checked, and 0 otherwise.
`--json FILE` saves what a command found (`app`, `clean`, `seal` and `password` have nothing to
save).
A machine on your network that is called `mail` or `file` can still be scanned: put its name
after an option, as in `redscan -p 25 mail`.

### check

Looks at the files git would publish (or, outside git, every file in the folder), and at every
line any commit ever added, since deleting a secret from a repo leaves it in the history. Commit
messages and staged changes count too.

- **Secrets**: private keys, JWTs, tokens for 22 services (among them AWS, GitHub, GitLab, Slack,
  Discord, Telegram, Google, Azure, Stripe, Anthropic, OpenAI, npm and PyPI), logins in web
  addresses, passwords in code and settings files, and files that usually hold them, such as
  `.env`. They are never printed in full. A password in code or settings needs a digit in it to
  be noticed.
- **Hidden in files**: GPS positions, cameras, authors, companies, comment writers and folder
  paths inside photos, iPhone videos, PDFs and Office files.
- **Personal**: email addresses, account names in paths like `C:\Users\you`, the names and
  emails on commits, and your own words: put your name, school or street in `~/.opsec-words`, one
  a line, or point `--words` at a file.
- **In archives**: all of that inside `.zip`, `.jar`, `.whl`, `.tar.gz` and similar files.

A clean result means none of these patterns matched, not that nothing is there. It doesn't read
text in pictures, look at photos or archives deleted from a repo's history, or read past the first
5 MB of a text file. It says so when an archive has a password, holds another archive, or is a
`.7z` or `.rar`, none of which it opens.

### code

Reads the versions a project has pinned and asks [osv.dev](https://osv.dev) which have known
holes. Each package gets one line: how many holes, how bad the worst is, and the version that
closes them. A package known to be malware is called that. It reads `requirements.txt`,
`poetry.lock`, `uv.lock`, `pdm.lock`, `Pipfile.lock`, `package-lock.json`, `yarn.lock`,
`pnpm-lock.yaml`, `Cargo.lock`, `go.mod`, `Gemfile.lock` and `composer.lock`. The project's own
name isn't sent. Requirements without an exact version are listed, since they can't be checked.

It also reads `.github/workflows` for four mistakes that have let strangers into repositories:

- text anyone can write, such as an issue's title or a branch name, put straight into a command
- a stranger's code fetched into a job that has the repository's secrets
- a token that may change everything (`permissions: write-all`)
- other people's actions used by a tag, which can be moved to new code, and not by a commit

A hole in a package isn't always one in your program: it depends on what you use of it.

### clean

Writes `photo.clean.jpg` beside the original and never changes the original. The new file is
checked before it is saved: if anything would be left in it, nothing is written.

- **JPEG, PNG, WebP**: the pixels aren't recompressed, and the photo stays the right way up.
- **Word, Excel, PowerPoint**: author, company, comment and tracked-change names, the folders of
  the workbook and of linked files, and the same for pictures and Office files packed inside. The
  text is left alone. A video or TIFF inside that gives something away can't be cleaned, so then
  no copy is written. Objects from old Office versions (`.bin`) aren't looked into.
- **HEIC and PDF** are checked but not cleaned: export a JPEG, or clean the document the PDF came
  from.

It can't help with what the picture shows, or with a name you typed in the document.

### seal

`redscan seal folder` writes `folder.sha256` beside the folder, with a SHA-256 for every file. Run
it again and it says which files changed, moved, appeared or went; `--renew` starts over. It also
prints a code for the whole list. Keep that somewhere else: whoever can change the files can change
the list too. `sha256sum -c` reads the same file.

### file, link and mail

- `file` says where a download came from, who signed it, whether its contents match its name,
  whether it runs code, and its SHA-256; `--sha256` compares that with the one its site gives. It
  catches `invoice.pdf.exe`, names written back to front, programs dressed as pictures, Office
  macros and remote templates, PDFs that start programs, and programs or passwords in ZIP files.
  The file is never run. It isn't an antivirus: a clean answer doesn't mean the file is safe.
- `link` reads a link the way a browser does and says which site it really goes to, without
  opening it. It catches `paypal.com.secure-login.ru`, `https://paypal.com@evil.ru`, `paypa1.com`,
  foreign letters that look like ours, bare numbers, shorteners and links wrapped in other links,
  and gives the link back without its tracking. Imitations are caught for about 25 well-known
  names; for the rest, read the site it prints.
- `mail` takes a saved email. In Gmail: open it, the three dots, Download message. It says whether
  your mail server confirmed the sender, and flags borrowed company names, replies that go
  elsewhere, links whose text and target differ, forms, and risky attachments. Outlook's `.msg`
  files aren't read.

### domain

Says whether mail servers are told to refuse fakes of a domain and of its subdomains (DMARC), which
servers may send for it (SPF), whether it signs its mail and with keys of what length (DKIM), and
where its mail goes. It adds whether senders are told to insist on encryption (MTA-STS), whether
its DNS answers are signed (DNSSEC), and who may make certificates for it (CAA). Use it on a domain
you own, or on one an email claims to be from. DKIM keys can only be found by guessing their names,
so it tries 16 common ones, and finding none proves nothing.

### hub and guard

`hub` runs a checkup, puts the last result of `connections`, `updates`, `devices`, `exposed`,
`logins` and `review` beside it with its age, and lists what to fix first. It also says what is new on this computer
since the last time you looked. `guard on` does that every day at noon, or at the time after
`--at`, and shows a notification when something is new: a program that starts by itself, an
extension, a trusted certificate, a key that may log in. A day without news is silent. If the
computer is off at that time, it runs once it is on again.

### connections, devices and exposed

- `connections` lists the programs connected to the internet right now, with the company that
  signed each. It flags those that are unsigned, changed since they were signed, running from
  Downloads or a temporary folder, or using a port that miners and break-in tools like, and
  Windows' own tools that run whatever they are told. Windows doesn't say where its services run
  from, and doesn't show who is at the other end of UDP, which video calls and some browser traffic
  use.
- `devices` asks each of the 254 addresses around yours, so use it at home and not on a network
  that isn't yours. It remembers the hardware address of each device and says which are new.
  `redscan devices --name ADDRESS NAME` gives one a name. Phones make up an address for each
  network, and can change it.
- `exposed` shows what Shodan, which scans the whole internet about once a week, has seen at your
  address: open ports, and known holes in what answers there. Nothing is scanned when you ask. On
  a VPN, a phone or a school's network the address is shared, and so is the answer.

### updates

Lists the programs that winget, Windows' own package manager, knows a newer version of. Those that
open pages, files or calls from strangers come first, such as browsers, mail, archivers and PDF
readers: a hole in one of them can be used from afar. The rest are listed without alarm. Where the
installed version can't be told, it says so. It installs nothing; it gives the command that does.

### backup and sites

- `backup` says whether OneDrive, File History or another backup program copies your files, and
  whether Windows keeps unknown programs from changing your documents. It can't tell whether a copy
  opens; `review` asks you.
- `sites` lists the websites you once allowed to send notifications, or to use your camera,
  microphone or location, in Chrome, Edge, Brave, Vivaldi, Opera and Firefox. Fake virus warnings
  mostly come as notifications. It also says when a browser's warnings about dangerous sites are
  off. Your history isn't read.

### review

Asks what no program can see: whether your email has a second step, where your recovery codes are,
whether you could erase a lost phone, whether your bank tells you about payments. A no comes with
the reason it matters and what to do, and shows in `hub` until it is a yes. Answers are asked for
again after half a year. They stay in `~/.redscan` on this computer.

### logins

Export your passwords from the browser or password manager as CSV, run this, and delete the file.
It says which ones are in known breaches, are used on more than one site, or are shorter than 12
characters. It knows the columns of Chrome, Edge, Firefox, Safari, Bitwarden, 1Password, LastPass,
Dashlane, Proton Pass and KeePass. Passwords are never shown, saved or sent: only the first 5 of
the 40 characters of each one's SHA-1 are, and `--offline` keeps those here too.

### hacked

Prints what to do first, then saves what may be gone tomorrow in a new folder: running programs and
their commands, connections, names looked up, what the antivirus found, a full checkup, and the
programs and scripts that arrived in the last 7 days (`--days`), each with its fingerprint. The
folder is sealed, so you can prove later that nothing in it was changed. It finds what stands out,
not everything: a clean answer is no proof.

### checkup

Runs `pc`, `startup`, `extensions`, `sites`, `backup`, `access`, `hijack` and `wifi` together, in a
few seconds, with what `connections` flags, and shows only what needs fixing or a look. To see what
has changed on the computer:

```bash
redscan checkup --json before.json
redscan checkup --since before.json    # later: only what is new, and what is gone
```

A new program that starts by itself, a new trusted certificate, a new extension, a new key that may
log in, or a new program that takes connections all show up that way, even when nothing else is
wrong with them. With `--since` it exits with 1 when anything is new.

- `pc` reads the firewall, Defender and its tamper protection, the age of the last Windows update,
  disk encryption, Secure Boot, memory integrity, LSA protection, UAC, Remote Desktop, SMBv1,
  whether networks are trusted, and settings an intruder looks for or leaves behind: automatic
  sign-in, passwords kept in memory as text, installers that run as administrator, a guest account,
  accounts without a password, SmartScreen turned off. It lists the programs that listen beyond
  this PC. On any system it also looks for SSH keys without a passphrase, SSH settings that trust
  too much, keys that may log in here, an SSH server that takes passwords, tokens typed into a
  shell and kept in its history, and logins that git, npm, PyPI, AWS, Docker, kubectl, `gh`, cargo,
  Hugging Face and Vault save as plain text.
- `startup` lists startup apps, scheduled tasks and services with the company that signed each, and
  flags those that are unsigned, changed since they were signed, missing, or run a script. Windows'
  own tasks and shared services are left out.
- `extensions` lists what each extension in Chrome, Edge, Brave, Vivaldi, Opera and Firefox is
  allowed to do. It reads their settings only, not your history or passwords.
- `access` lists the programs that used the camera, microphone or location, and when, and flags one
  using it right now or running from Downloads or a temporary folder. Windows keeps the record, and
  programs that run with administrator rights can stay out of it.
- `hijack` looks at what can send your traffic elsewhere: the hosts file, a proxy, DNS servers set
  by hand, and root certificates that didn't come from Microsoft's list. Whoever holds the key of a
  trusted root can read encrypted pages, so one whose key is on this PC is flagged. Antivirus,
  school and work software add roots too: check who it belongs to before removing it.
- `wifi` flags saved networks with no password that this PC joins by itself, hidden ones, and ones
  with outdated security. It never asks Windows for the passwords.

The checks of Linux and macOS are fewer, and only the tests have run them there.

### password

Asks [Have I Been Pwned](https://haveibeenpwned.com/Passwords) without sending the password: only
the first 5 of the 40 characters of its SHA-1 leave this computer, and the match is made here.

## Building the exe

```powershell
pip install -r requirements-dev.txt
./build.ps1
```

The binary lands in `dist/redscan.exe`, with the icon and a version resource read from
`redscan/__init__.py`. On Linux or macOS:

```bash
pyinstaller --onefile --name redscan --console --collect-all rich \
  --add-data redscan/web:redscan/web run_redscan.py
```

GitHub Actions runs the tests and builds the exe on every push. Pushing a `v*` tag
attaches the exe to a release.

## Tests

```bash
pip install -r requirements-dev.txt
python -m pytest
```

1,959 tests. Some of them open real TCP and UDP sockets on loopback, IPv4 and IPv6.

## Layout

```
redscan/
  net.py      resolving, ICMP and TCP ping, the scanner, host discovery, and every probe
              the audit makes over TCP
  udp.py      the UDP probes
  audit.py    the audit rules
  attack.py   the findings on the MITRE ATT&CK matrix
  pci.py      the PCI DSS requirements they bear on
  plan.py     the risk score, what to fix first, and TLS grades
  ui.py       tables and other output
  cli.py      arguments, the menu, and running scans, pings and sweeps
  exports.py  JSON, CSV, SARIF, JUnit and Markdown
  page.py     the web report
  compare.py  reading exports back for --baseline and --diff
  nuke.py     the --nuke animation
  theme.py    output styles
  app.py      the window: a page this computer serves to itself, and who may use it
  web/        that page
  opsec/      the commands for files, links and this computer: one module each, cli.py to run
              them, and base.py for what they share
tests/
tools/
  make_icon.py   draws assets/redscan.ico
  demo_lab.py    badly run stand-in services on 127.0.0.1
  make_demo.py   renders the --nuke animation to a GIF
```

## Only scan what you're allowed to

Scanning hosts you don't own or have permission to test is illegal in many places, and
gets your address blocked in most of the rest. Use RedScan on your own machines and
networks, or on hosts that invite it, such as `scanme.nmap.org`.

## License

MIT, see [LICENSE](LICENSE).
