# Changelog

## 3.2.0 - 2026-12-22

It covers what a checkup couldn't see, and takes you to where a fix is made.

### Added
- **`redscan updates`**: which programs are out of date, those that open things from the internet
  first. The app can update them one by one.
- **`redscan review`**: 15 questions about your accounts, money and phone, with what to do about
  each no. The hub keeps them in view.
- **`redscan backup`**: whether your files would survive a theft, a dead disk or ransomware.
- **`redscan sites`**: which websites may notify you, or use your camera, microphone or location,
  and whether a browser's warnings are off. `checkup` and `guard` include both.
- **Open settings** in the app opens the Windows page that a fix is about.
- **Ping** in the app, beside **Port scanner**, which was called *Scan a device*. As in the terminal's
  menu, it goes on until you stop it, shows each reply as it comes, and says when something stopped
  answering and when it was back. A port in the second box pings that port instead.
- **Your own ports** in the app's port scanner, as in the menu's *Custom scan*.

### Changed
- **Seen from outside** in the app looks as soon as you open it.

### Fixed
- What you were typing in the app was wiped when the overview, or any other check, finished.
- **Security:** a git repository could have `redscan check` run a program: its settings can name one
  for fetching a missing file, or for comparing a submodule. git now fetches nothing and runs neither.
- **Security:** a `powershell.exe`, `ping.exe`, `git.exe` or the like next to `redscan.exe`, or in the
  folder it was started in, ran instead of the real one. They are now started from where they belong.
- Two answers given at once on *Accounts and phone* could lose one, or fail.
- `review` stopped halfway kept your answers, but didn't tell the hub.
- `updates` said that nothing was out of date when it couldn't read winget's list, and `sites`
  said nothing at all when no site was allowed anything or a browser's settings couldn't be read.

## 3.1.0 - 2026-12-22

RedScan has a window now, and looks after a computer instead of only checking it when asked.

### Added
- **`redscan app`**: every check and scan in a window, with buttons and plain answers.
  `--shortcut` puts an icon on the desktop. It answers only that window, on this computer.
- **`redscan hub`**: every area at once, what is new since last time, and what to fix first.
- **`redscan guard on`**: a checkup every day by itself, with a notification when something is new.
- **`redscan hacked`**, or **Lockdown** in the app: what to do first when something is wrong, and
  the evidence in a sealed folder.
- **`redscan connections`**: which programs talk to the internet, and who made them. `checkup`
  includes those that need a look.
- **`redscan devices`**: what is on your network, and what wasn't there last time.
- **`redscan exposed`**: what Shodan has seen at your address.
- **`redscan logins`**: which passwords in a password manager's export have leaked, are used twice
  or are too short.

### Changed
- Double-clicking `redscan.exe` opens the app. The menu is still there in a terminal, with the
  overview and the app in it.
- What redscan remembers between runs is in `~/.redscan`.

## 3.0.0 - 2026-12-22

RedScan now also checks your files, links and computer. The `opsec` tool has moved in as
commands, `redscan check` and thirteen others, with two new ones beside them. Scans work as
before, with one exception: a machine called `check`, `mail`, `file` or another command's name
now has to come after an option, as in `redscan -p 25 mail`.

### Added
- **Fourteen commands from opsec**: `check`, `clean`, `seal`, `file`, `link`, `mail`, `domain`,
  `pc`, `startup`, `extensions`, `access`, `hijack`, `wifi` and `password`. Six are in the menu
  too. Your own word list stays in `~/.opsec-words`.
- **`redscan code`** asks osv.dev for known holes in a project's packages, from twelve kinds of
  lock file, and names the version that closes them. It also reads GitHub workflows for four
  mistakes that let strangers in.
- **`redscan checkup`** runs every check of this computer at once and shows only what needs a
  look. `--since` compares with a saved one: new startup programs, certificates, extensions, keys
  and listening programs.
- **`--json`** on the commands that find something.
- **`pc`** also looks at the age of the last Windows update, tamper protection, memory integrity,
  LSA protection, Remote Desktop without a login first, and six settings intruders look for or
  leave behind. On every system it reads the SSH client's and server's settings, the keys that may
  log in, secrets in shell history, and logins saved by Docker, kubectl, `gh`, cargo, Hugging Face
  and Vault.
- **`domain`** also looks at DKIM keys and their length, MTA-STS, DNSSEC, CAA, and policies that
  leave subdomains open.
- **`check`** opens zip and tar archives, and knows twelve more kinds of token.
- **`extensions`** covers Firefox, and looks where Linux and macOS keep them.

### Changed
- The release job's one third-party action is pinned to a commit, which `redscan code` asked for.

## 2.7.0 - 2026-12-22

The audit now covers AI model servers and cluster software, can speak to a card payment
audit, and says how several hosts add up. The reports, the menu and the help are easier to
use. One thing from 2.6.0 changes meaning: addresses in 100.64.0.0/10, which Tailscale and
carrier NAT use, now count as private.

### Added
- **A web report made for reading**: `--html` used to save the terminal's text on a dark
  page. It now opens with the score on its scale and the plan, with the risk left after each
  fix, then puts every finding beside its fix. A run over several hosts starts with a table
  of them. It fits a phone, follows the light or dark setting, prints, and still loads
  nothing and runs no script.
- **Targets as you have them**: `10.0.0.5:8080`, `[::1]:22` and whole web addresses work on
  the command line, in an `-iL` file and in the menu. A port named that way joins `-p`, or
  stands in for the default. `-iL` also reads the UTF-16 that PowerShell's `>` writes.
- **A menu that remembers**: it offers the last host again, scans the hosts it has just
  found, takes every kind of target the command line does, and saves the last scan as a web
  page. After its first showing it takes one or two lines.
- **Time left**, on scans long enough to wonder about.
- **Several hosts, added up**: a run over more than one host now ends by ranking them, worst
  first, and naming the problems that two or more of them share, most risk first, so one fix
  can be rolled out everywhere it is needed. It is in the terminal and HTML reports. Markdown
  reports list the shared problems with their fixes, and `--json` saves them as
  `shared_findings`.
- **`--pci`** lists the PCI DSS 4.0.1 requirements the findings bear on, 14 of which a scan
  can say something about, with the worst severity and the findings behind each. It is in
  the terminal, HTML and Markdown reports, and saved as `pci_dss` in `--json`. The three
  requirements about traffic from untrusted networks count only for a public address.
  Every audit rule is either mapped or listed as saying nothing about a requirement, and a
  test keeps it that way. The numbers were checked against the PCI Council's
  Self-Assessment Questionnaire D for 4.0.1.
- **Ollama, Consul, Nomad and Kubernetes kubelets** that answer without a login are flagged
  by four new rules: `model-server-no-auth`, `cluster-api-no-acl`, `kubelet-no-auth` and
  `kubelet-read-only`. Their ports, 4646, 8500, 10250, 10255 and 11434, join the default
  scan, which makes 98.
- **`--explain RULE`** shows what one rule means: how it rates, why it matters, how to fix
  it, and its ATT&CK, CWE and PCI DSS references. A misspelt rule gets a suggestion.

### Changed
- A problem on several ports is told once, with its ports listed and any difference between
  them, in the terminal, HTML and Markdown reports. Counts, the score, the plan and the other
  exports still go by port.
- A data store without a login gets the fix for that store and not a list for eleven.
- `--help` is grouped by what you want to do and ends with examples. A wrong option or value
  gets two lines and a suggestion in place of the whole usage text.
- When nothing on a host answers, the report says it may be off or behind a firewall.
- In a terminal, a sweep ends with the command that scans what it found, and an audit with
  the one that explains its first finding.
- Every rule now says why it matters. 23 of them, most about TLS, SSH and HTTP, did not.

### Fixed
- The first request to a web port sent a made-up Host header, which Ollama refuses, so the
  INFO column could say 403 for a server that answers. It sends the address now.
- A long Content-Security-Policy, Set-Cookie or WWW-Authenticate header was cut at 200
  characters before it was judged, so sound sites were told their policy or cookie flags
  were missing. A header sent more than once is now read whole too.
- Ctrl+C while open ports were being inspected threw away the scan. What was found is now
  shown and saved, marked as cut short, and never given a risk score.
- The path of a saved file was broken over two lines on a narrow terminal.
- A target after an option, as in `redscan web1 -p 22 web2`, was refused.
- A negative `--count` pinged for ever.
- `--diff` called findings "no longer found" when the second scan had not been audited, or had
  not tried that UDP port. It also crashed on some broken files, and refused the UTF-16 that
  PowerShell's `>` writes.
- A web page with an unusable charset or an absurd length, or a title with characters XML
  can't hold, lost the port's details or a whole report.
- A Kubernetes or Consul port that speaks plain HTTP was not audited.
- A Docker API without a login was missing from the PCI DSS list.
- A Markdown report made with `--no-audit` said "0 findings" for hosts nobody had audited.
- Names in other alphabets can be scanned, text from reverse DNS is cleaned like any other,
  and a server that trickles its answer can no longer hold up a scan.

## 2.6.0 - 2026-12-14

The audit now says what to do about its findings. Nothing from 2.5.0 changes meaning.

### Added
- **Fix first**: every audit ends with its fixes in the order that takes the most risk
  off, with the risk score left after each. Findings on one port with the same fix are
  one step. The headline counts the fixes it takes to get the score out of "high". The
  terminal shows the top eight; Markdown reports list them all, and `--json` saves them
  as `fix_plan`.
- **TLS grades**: each TLS port gets a letter in the spirit of SSL Labs. A is sound; B
  still accepts TLS 1.0 or 1.1, or has a short key or a SHA-1 or MD5 signature; T has a
  certificate clients will not trust; F has an expired certificate or a broken cipher.
  It leads the TLS table, and `--json` saves the letters as `tls_grades`.
- The demo lab serves its web site over TLS on 8443 too, with a self-signed certificate.

### Changed
- The risk score moved to `redscan.plan`; `redscan.ui` still exports it.

## 2.5.0 - 2026-12-14

The audit now says what its findings add up to. Nothing from 2.4.0 changes meaning.

### Added
- **Attack path**: every audit ends by laying its findings on the MITRE ATT&CK matrix:
  which of the 14 tactics they open, in the order an intrusion moves through them, the
  worst severity at each, and the techniques behind it. HTML and Markdown reports carry
  it too, and `--json` saves it as `attack_path`. Each of the 33 techniques the rules
  cite is filed under the tactics ATT&CK gives it, and a test keeps new rules mapped.
- **`-n` / `--no-dns`** skips reverse DNS, like nmap's `-n`: scans start sooner, and a
  report to share names no machines.
- `tools/demo_lab.py` runs a lab of badly run stand-in services on 127.0.0.1, for demos
  and the sample report.

## 2.4.0 - 2026-12-13

Two more stores are asked how they let people in. Nothing from 2.3.0 changes meaning.
Both checks were tried on real servers: etcd 3.7.4 with auth off and on, CouchDB 2.3.1
with no admin, and CouchDB 3.3.0 with an admin, then with `require_valid_user`.

### Added
- **CouchDB logins**: CouchDB (5984) gets a `GET /_session`, which names the roles of
  whoever asks. The `_admin` role for a caller with no login, the admin party CouchDB 1.x
  and 2.x start in, is flagged `datastore-no-login`, and no admin rights confirm
  `exposed-database`. The `Server` header every reply carries fills the VERSION column,
  unless `server_header_versions` is off, which leaves only the name and still gets asked.
- **etcd logins**: etcd (2379) is asked for its version, which it gives anyone, and then
  for a count of its keys, at the JSON gateway that version serves (`/v3`, `/v3beta` or
  `/v3alpha`). A count, which etcd gives until auth is enabled, is flagged
  `datastore-no-login`. Only the count comes back, never a key or a value.
- 2379 and 5984 join the default ports, now 93, and the `db` group.

## 2.3.0 - 2026-12-09

The audit asks more services how they let people in, instead of guessing from the port
number. It also looks for git repositories and `.env` files in web roots, reads database
versions for end-of-life checks, and reads certificates for short keys and broken
hashes. Diffs and baselines stop calling a port opened or closed when only one of the
scans tried it. Nothing from 2.2.0 changes meaning, so scripts and exports keep working.

### Added
- **Elasticsearch and MQTT logins**: Elasticsearch (9200) gets a `GET /` over HTTPS,
  then HTTP, and an MQTT broker (1883) a `CONNECT` with no user name and a random client
  id. One that lets anyone in is flagged `datastore-no-login`. A broker that wants a
  login is reported as `exposed-mqtt`, since that login crosses 1883 in the clear.
  Elasticsearch and OpenSearch fill in their version.
- **PostgreSQL logins**: PostgreSQL (5432) gets a startup message for `postgres` with no
  password. Trust in pg_hba.conf, which lets it in, is flagged `datastore-no-login`, and
  a password request confirms `exposed-database`. A server that lets it in also gives
  its version, which `eol-software` checks.
- **InfluxDB logins**: InfluxDB (8086) gets a `SHOW DATABASES`. An answer is flagged
  `datastore-no-login`, as 1.x gives one unless `auth-enabled` is set, and a 401 is
  reported as an exposed database. Every reply carries its version, which fills the
  VERSION column.
- **Kibana logins**: Kibana (5601) gets a search of its saved objects. One that answers
  without a login, which opens Elasticsearch's data to anyone, is flagged
  `datastore-no-login`.
- **Prometheus logins**: Prometheus (9090) is asked for its build. One that answers
  without a login, handing anyone its metrics and the targets it scrapes, is flagged
  `datastore-no-login`, and its version fills the VERSION column.
- **VNC with no password**: the security types a VNC server offers are read from any
  port that introduces itself as `RFB`, and RedScan hangs up without picking one.
  Offering None is flagged `vnc-no-password` in place of `exposed-vnc`.
- **SMB**: the negotiate on 445, before any login, shows the dialect, whether signing is
  required and whether SMBv1 is still taken: `smb-v1` and `smb-signing-not-required`.
  When both are dealt with, `exposed-smb` says so instead of asking for them again.
- **Anonymous FTP**: `ftp-anonymous`, when an FTP server lets `anonymous` log in.
  RedScan says `QUIT` straight after and lists nothing.
- **Open rsync modules**: `rsync-no-auth` when an rsync daemon answers `@RSYNCD: OK`
  for a module it lists, instead of asking for a password. RedScan hangs up there,
  before any file moves.
- **ADB with no key**: `adb-no-auth`, in place of `exposed-adb`, when adbd answers a
  connect without asking for a key. No key is sent, so no prompt reaches the device.
- **Open X servers**: `x11-no-auth`, in place of `exposed-x11`, when an X server on 6000
  takes a client that brings no credentials.
- **IPMI**: `-U` asks 623/udp the capabilities question an IPMI client asks a BMC before
  it logs in. A BMC that answers is flagged `exposed-ipmi`, since IPMI 2.0 hands out a
  password hash for any valid user name (CVE-2013-4786), and one with anonymous logins
  on, `ipmi-anonymous`.
- **Docker**: 2375 gets a `GET /version` with no credentials. When the daemon answers,
  `exposed-docker-api` quotes the engine and API version it gave, and the version fills
  the VERSION column.
- **Docker over TLS**: 2376 is asked `GET /version` over TLS with no client certificate.
  A daemon started with `--tls` but not `--tlsverify` answers, and is flagged
  `docker-api-no-client-cert`.
- **Docker registries**: 5000 gets a `GET /v2/_catalog` with no credentials. A registry
  that lists its repositories is flagged `registry-no-auth`: anyone can pull its images,
  and with the stock registry's defaults push over them.
- **FastCGI**: port 9000 is asked `FCGI_GET_VALUES`, which runs nothing. A FastCGI
  server that answers, PHP-FPM most often, is flagged `fastcgi-exposed`: FastCGI has no
  login, so anyone who reaches it can run code.
- **Debuggers**: 9229 and 9222, where Node's `--inspect` and Chrome's remote debugging
  listen, are asked `GET /json/version`. One that answers is flagged `debugger-exposed`,
  since a debugger runs whatever code it is handed. Node's version fills the VERSION
  column, and `eol-software` covers Node.js by major release.
- **Open SOCKS proxies**: `socks-no-auth`, in place of `exposed-proxy`, when a SOCKS5
  proxy on 1080 takes a greeting that offers no login. RedScan never asks it for a
  connection.
- **Remote Desktop without NLA**: `rdp-no-nla` when a server on 3389 goes ahead with a
  client that offered TLS without Network Level Authentication. One that requires NLA
  gets a note in `exposed-rdp` instead.
- **NFS exports for everyone**: `nfs-world-export`, in place of `exposed-nfs`, when
  mountd lists an export for every client, as `showmount -e` would show it. The
  portmapper on 111 and mountd's own port are asked even when the scan left them out.
- **Anonymous LDAP reads**: `ldap-anonymous-read` when a server on 389 or 636, or an
  Active Directory global catalog, shows entries of its directory to a client that never
  bound. RedScan asks for two entries at most, with no attributes, and keeps none of
  them.
- **Git repositories in the web root**: every web server gets one `GET /.git/HEAD`,
  with the same Host header as its `GET /`. A body that is a git HEAD is flagged
  `http-git-exposed`. Sites that answer every path with their home page don't count.
- **.env files in the web root**: every web server also gets one `GET /.env`. A body
  that reads as settings is flagged `http-dotenv-exposed`, `high` on a LAN and
  `critical` on the internet. Only the names it sets are kept, never the values.
- **Spring Boot actuators**: web servers are asked `GET /actuator`. One that lists
  `heapdump`, `env`, `configprops`, `shutdown`, `gateway` or another endpoint that hands
  out secrets or takes orders is flagged `spring-actuator-exposed`.
- **Jupyter with no token**: a web server that looks like Jupyter (Tornado's `Server`
  header, a redirect to `/tree` or `/lab`, or Jupyter in its title) is asked
  `GET /api/kernels`. A list of kernels given without a token is flagged
  `jupyter-no-token`, `high` on a LAN and `critical` on the internet.
- **Grafana**: a web server that looks like Grafana is asked `GET /api/health` for its
  version, which `eol-software` checks even behind nginx. 8.0.0 to 8.3.0, short of the
  patch releases that fixed it, is flagged `grafana-file-read` for CVE-2021-43798, which
  hands any file to anyone. Grafana is also asked for one dashboard with no login, and
  `grafana-anonymous` flags anonymous access, through which anyone can query its data
  sources.
- **MySQL, MariaDB and MongoDB versions**: MySQL and MariaDB's from the greeting they
  send on connect, which also names the service on any port, and MongoDB's from
  `buildInfo`, which it answers before any login. `eol-software` now covers all three,
  with dates from endoflife.date (MySQL 8.0 ended 2026-04-30, MongoDB 4.4 2024-02-29).
- **SQL Server versions**: from its answer to a PRELOGIN, which comes before any login
  (`SQL Server 2019 15.0.2000`). `eol-software` covers SQL Server too: 2016 ended
  2026-07-14. Azure SQL, which always says 12.0.2000, is never flagged.
- **RabbitMQ versions**: 5672 gets the AMQP 0-9-1 protocol header, and the version in
  RabbitMQ's Connection.Start fills the VERSION column. RedScan hangs up before any
  login. `eol-software` covers RabbitMQ by the end of its community support.
- **DNS server versions**: 53 is asked for `version.bind`, which BIND, dnsmasq, unbound
  and most others answer. dnsmasq before 2.83, the DNS server in many home routers, is
  flagged `dnsmasq-vulnerable` for DNSpooq, and before 2.78 also for CVE-2017-14491.
- **Backdoored Webmin**: `backdoored-release` also reads `Server` headers, and flags
  Webmin 1.890 to 1.920 (`MiniServ/1.890`), whose SourceForge downloads carried a
  backdoor (CVE-2019-15107): open to anyone in 1.890, and in the others wherever
  changing expired passwords is turned on.
- **Exim**: `exim-vulnerable` reads SMTP greetings, and flags Exim before 4.94.2 for
  21Nails (CVE-2020-28007 to 28026), and 4.87 to 4.91 for the Return of the WIZard
  (CVE-2019-10149) as well.
- **Jenkins**: the `X-Jenkins` header is kept, and weekly releases before 2.442 or LTS
  before 2.426.3 are flagged `jenkins-file-read` (CVE-2024-23897): their CLI reads any
  file for anyone.
- **Apache path traversal**: a `Server` header naming Apache 2.4.49 or 2.4.50 is flagged
  `apache-path-traversal` (CVE-2021-41773, CVE-2021-42013): files outside the web root
  for anyone, and commands where CGI is on.
- **Boa**: `eol-software` flags a `Server` header naming Boa, the web server in many
  cameras and DVRs, which has had no release since 0.94.14rc21 in 2005.
- **Printers**: `exposed-printer` for LPD (515), IPP (631) and raw printing (9100 to
  9107): `info` on a LAN, `high` on the internet. Nothing is sent to them.
- **Cameras**: a camera on 554 is asked, with an RTSP `DESCRIBE` and no credentials, to
  describe its stream. `rtsp-no-auth` (`medium` on a LAN, `high` on the internet) flags
  one that does, and `exposed-rtsp` (`info` on a LAN, `high` on the internet) covers the
  rest, saying so when the camera wants a login.
- **ZooKeeper**: ZooKeeper (2181) gets a session with no login that asks
  `getChildren /`, and is flagged `datastore-no-login` when it answers. `srvr`, the one
  four-letter word it allows by default, gives its version, which `eol-software` checks:
  3.7 and older have ended.
- **Hadoop YARN and Apache Flink**: a web server on 8088 is asked for YARN's cluster
  info, and one on 8081 or titled Apache Flink for Flink's config. An answer, with no
  login, is flagged `job-api-no-auth` (`high` on a LAN, `critical` on the internet),
  since either runs any job it is handed.
- **Certificates**: `tls-weak-key` for RSA keys under 2048 bits and `tls-weak-signature`
  for MD2, MD5 and SHA-1 signatures, unless the certificate signed itself. 84 rules in
  all.
- `--json` records the ports each scan tried, as `ports_queued` (`22,80,1000-2000`).
- `--ignore` takes `rule@port`, `rule@host` and `rule@host:port` (`[::1]:22` for IPv6),
  to accept a risk in one place without hiding the rule everywhere else. A host
  matches by address, the name it was given, or its reverse DNS name.
- Any export can go to standard output as `-` (`--json - | jq`). The report moves to
  stderr, so the pipe carries only the export.

### Changed
- The default ports add 554, where cameras stream over RTSP, and 9222 and 9229, where
  Chrome's remote debugging and Node's `--inspect` listen: 91 ports, up from 88.
- `--diff` and `--baseline` leave out, and list, ports that only one of the two scans
  tried, and findings on them, rather than calling them opened or closed. This needs
  exports from 2.3.0; older ones compare as before.
- Multi-host SARIF rates a rule by the worst host it turned up on. Before, a rule kept
  the rating of the first host, so one rated low on a LAN host and high on a public one
  read low in code scanning.
- JSON, SARIF, JUnit, HTML and Markdown exports end their lines with LF on Windows too,
  so the same scan writes the same bytes everywhere. CSV keeps CRLF, as RFC 4180 has it.

### Fixed
- `--rate` only paced the port scan. The audit's own connections, TLS handshakes, HTTP
  requests and the login checks, then went out up to 16 at a time. They keep to it now.
- `--rate` let connections start in bursts on Windows, whose monotonic clock only ticks
  every 15.6 ms. It paces with `perf_counter` now.
- A reply that one of the audit's readers or UDP probes tripped over ended the run with
  a traceback, losing every host's report. Now only that one fact is lost.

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
