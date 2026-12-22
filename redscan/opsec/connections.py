"""Which programs are talking to the internet right now, and who made them."""

from __future__ import annotations

import ipaddress
import ntpath

from .base import LANDING, Check, powershell, signatures
from .startup import _RUNNERS

ASK = r"""
$programs = @{}
Get-CimInstance Win32_Process | ForEach-Object { $programs[[int]$_.ProcessId] = $_ }
ConvertTo-Json -Compress @(Get-NetTCPConnection -State Established, SynSent | ForEach-Object {
  $program = $programs[[int]$_.OwningProcess]
  @{ to = $_.RemoteAddress; port = [int]$_.RemotePort; name = "$($program.Name)"
     path = "$($program.ExecutablePath)" } })
"""

# These come with Windows and are signed, so the signature says nothing about what they do.
_BORROWED = _RUNNERS | {"certutil.exe", "bitsadmin.exe", "installutil.exe", "regasm.exe",
                        "msbuild.exe"}
_ODD_PORTS = {4444: "the usual port of a well-known break-in tool",
              6667: "a chat port that some malware takes orders over",
              3333: "a port that coin miners use", 14444: "a port that coin miners use"}
_STOP = "If you don't know it, end it in Task Manager and scan it with your antivirus."


def _outside(address: str) -> bool:
    ip = ipaddress.ip_address(address.partition("%")[0])
    return (getattr(ip, "ipv4_mapped", None) or ip).is_global


def judge(rows: list[dict], signed: dict[str, tuple[str, str]]
          ) -> tuple[list[Check], dict[str, list[str]]]:
    """One line for each program, and the addresses it talks to under the same name."""
    programs: dict[tuple[str, str], set[tuple[str, int]]] = {}
    for row in rows:
        if _outside(row["to"]):
            programs.setdefault((row["name"] or "unknown", row["path"]), set()).add(
                (row["to"], row["port"]))
    checks, talks = [], {}
    for (name, path), ends in programs.items():
        status, by = signed.get(path, ("", ""))
        odd = sorted({port for _, port in ends} & _ODD_PORTS.keys())
        if not path:
            check = Check("info", name, "Windows doesn't say where it runs from")
        elif status == "HashMismatch":
            check = Check("bad", name, f"changed since {by} signed it: {path}", _STOP)
        elif LANDING.search(path):
            check = Check("look", name, f"runs from a folder where downloads land: {path}", _STOP)
        elif ntpath.basename(path).lower() in _BORROWED:
            check = Check("look", name, "does whatever it was told to, by you or by something "
                                        f"else: {path}", _STOP)
        elif status != "Valid":
            check = Check("look", name, f"not signed, so nothing proves who made it: {path}", _STOP)
        else:
            check = Check("ok", name, by)
        if odd and check.state != "bad":
            check = Check("look", name, f"uses {_ODD_PORTS[odd[0]]} ({odd[0]}): {path or name}",
                          _STOP)
        checks.append(check)
        talks.setdefault(name, []).extend(
            f"[{to}]:{port}" if ":" in to else f"{to}:{port}" for to, port in sorted(ends))
    order = ("bad", "look", "info", "ok")
    return sorted(checks, key=lambda check: (order.index(check.state), check.name.lower())), talks


def look() -> tuple[list[Check], dict[str, list[str]]]:
    rows = powershell(ASK)
    return judge(rows, signatures(sorted({row["path"] for row in rows if row["path"]})))
