"""Whether something has redirected this computer's traffic: hosts file, proxy, DNS, certificates."""

from __future__ import annotations

import ipaddress
import re

from .base import Check, powershell
from .links import BRANDS, domain

ASK = r"""
$net = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
$proxy = Get-ItemProperty $net
$ctl = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\SystemCertificates\AuthRoot\AutoUpdate').EncodedCtl
$listed = if ($ctl) { [BitConverter]::ToString($ctl).Replace('-', '') } else { '' }
$roots = @(Get-ChildItem Cert:\LocalMachine\Root, Cert:\CurrentUser\Root |
  Sort-Object Thumbprint -Unique | Where-Object { -not $listed.Contains($_.Thumbprint) } |
  ForEach-Object { @{ name = $_.GetNameInfo('SimpleName', $false); thumbprint = $_.Thumbprint
                      key = [bool]$_.HasPrivateKey; until = $_.NotAfter.ToString('yyyy-MM-dd') } })
$up = @(Get-NetAdapter | Where-Object Status -eq 'Up' | ForEach-Object { $_.InterfaceGuid })
$dns = @(foreach ($guid in $up) { foreach ($ip in 'Tcpip', 'Tcpip6') {
  (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Services\$ip\Parameters\Interfaces\$guid").NameServer } })
$hosts = Get-Content "$env:SystemRoot\System32\drivers\etc\hosts" -Raw
if ((Test-Path "$env:SystemRoot\System32\drivers\etc\hosts") -and $hosts -eq $null) { $hosts = '' }
ConvertTo-Json -Compress -Depth 4 @{
  hosts = if ($hosts -eq $null) { $null } else { "$hosts" }
  proxy = if ($proxy.ProxyEnable) { "$($proxy.ProxyServer)" } else { $null }
  script = $proxy.AutoConfigURL
  dns = @($dns | Where-Object { $_ } | ForEach-Object { $_ -split '[ ,]+' })
  roots = $roots
  listed = if ($listed) { $listed.Length } else { $null } }
"""

# Microsoft's own roots that its published list leaves out, known by fingerprint and not by name.
_MICROSOFT = {"245C97DF7514E7CF2DF8BE72AE957B9E04741E85",      # Time Stamping, 1997
              "7F88CD7223F3C813818C994614A89C99FA3B5247"}      # Authenticode, 1995
_RESOLVERS = {ipaddress.ip_address(ip): name for name, ips in {
    "Cloudflare": "1.1.1.1 1.0.0.1 1.1.1.2 1.0.0.2 1.1.1.3 1.0.0.3 2606:4700:4700::1111 "
                  "2606:4700:4700::1001 2606:4700:4700::1112 2606:4700:4700::1002",
    "Google": "8.8.8.8 8.8.4.4 2001:4860:4860::8888 2001:4860:4860::8844",
    "Quad9": "9.9.9.9 149.112.112.112 2620:fe::fe 2620:fe::9",
    "OpenDNS": "208.67.222.222 208.67.220.220 2620:119:35::35 2620:119:53::53",
    "AdGuard": "94.140.14.14 94.140.15.15 2a10:50c0::ad1:ff 2a10:50c0::ad2:ff",
}.items() for ip in ips.split()}
# Malware blocks these, so that nothing comes to remove it.
_PROTECTS = re.compile(r"(?:^|\.)(?:(?:windowsupdate|update\.microsoft|malwarebytes|kaspersky|avast"
                       r"|avg|bitdefender|eset|mcafee|norton|symantec|sophos|virustotal"
                       r"|defender\.microsoft|wdcp\.microsoft|wd\.microsoft)\.com)$")


def _hosts(text: str) -> list[Check]:
    bad, look, blocked, inside = [], [], 0, []
    for line in text.lstrip("\ufeff").splitlines():
        address, *names = line.partition("#")[0].split() or [""]
        try:
            ip = ipaddress.ip_address(address.partition("%")[0])
        except ValueError:
            continue
        for name in (name.lower().rstrip(".") for name in names):
            if name in ("localhost", "ip6-localhost", "ip6-loopback", "broadcasthost"):
                continue
            nowhere = ip.is_loopback or ip.is_unspecified
            known = any(domain(name) in (f"{brand}.com", *others)
                        for brand, others in BRANDS.items())
            if _PROTECTS.search(name) or (known and not nowhere):
                bad.append(f"{name} to {address}")
            elif nowhere:
                blocked += 1
            elif ip.is_private:
                inside.append(name)
            else:
                look.append(f"{name} to {address}")
    fix = (r"Unless you added it, delete the line from C:\Windows\System32\drivers\etc\hosts "
           "as administrator, and scan for malware.")
    checks = [Check(state, "Hosts file", f"it sends {', '.join(found[:5])}"
                    + (f" and {len(found) - 5} more" if len(found) > 5 else ""), fix)
              for state, found in (("bad", bad), ("look", look)) if found]
    quiet = [f"{blocked} names blocked"] * bool(blocked) \
        + [f"{len(inside)} names on your own network"] * bool(inside)
    if quiet:
        checks.append(Check("info", "Hosts file", ", ".join(quiet)))
    return checks or [Check("ok", "Hosts file", "it redirects nothing")]


def _dns(servers: list[str]) -> Check:
    said, state = [], "ok"
    for server in servers:
        try:
            ip = ipaddress.ip_address(server.partition("%")[0])
        except ValueError:
            continue
        if ip in _RESOLVERS:
            said.append(f"{_RESOLVERS[ip]} ({server})")
        elif ip.is_private or ip.is_loopback:
            said.append(f"{server}, on your own network")
        else:
            said.append(f"{server}, which isn't a well-known one")
            state = "look"
    if not said:
        return Check("ok", "DNS", "your network picks it")
    return Check(state, "DNS", f"set by hand to {', '.join(dict.fromkeys(said))}",
                 "It decides where every name leads. Unless you or your VPN chose it, set DNS "
                 "back to automatic in Settings > Network." if state == "look" else "")


def _roots(roots: list[dict]) -> list[Check]:
    checks = []
    for root in roots:
        if root["thumbprint"].upper() in _MICROSOFT:
            continue
        who = f"{root['name']} was added by a program or a person, until {root['until']}"
        remove = f"certmgr.msc > Trusted Root Certification Authorities ({root['thumbprint']})"
        if root["key"]:
            checks.append(Check("fix", "Trusted certificate",
                                f"{who}, and its private key is on this PC: whoever copies the "
                                "key can pass off sites and programs as genuine here",
                                f"If you don't need what added it, remove it in {remove}."))
        else:
            checks.append(Check("look", "Trusted certificate",
                                f"{who}: its owner can pass off sites as genuine here",
                                "Expected from an employer, a school, an antivirus or a game "
                                f"launcher you use. Otherwise remove it in {remove}."))
    return checks or [Check("ok", "Trusted certificates", "only the ones Microsoft ships")]


def judge(said: dict) -> list[Check]:
    checks = _hosts(said["hosts"]) if said["hosts"] is not None \
        else [Check("unknown", "Hosts file", "it could not be read")]
    through = [text for text in (said["proxy"], said["script"]) if text]
    checks.append(Check("look", "Proxy", f"your web traffic goes through {', '.join(through)}",
                        "Unless your work, school or VPN set it, turn it off in Settings > "
                        "Network > Proxy.") if through else Check("ok", "Proxy", "none"))
    checks.append(_dns(said["dns"] or []))
    return checks + (_roots(said["roots"] or []) if said["listed"] else [
        Check("unknown", "Trusted certificates", "Microsoft's list isn't on this PC to compare")])


def look() -> list[Check]:
    return judge(powershell(ASK))
