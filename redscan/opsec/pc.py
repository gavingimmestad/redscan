"""How this computer is set up. Reads settings and changes none of them."""

from __future__ import annotations

import base64
import re
from pathlib import Path

from .base import Check

# Windows answers all of this without administrator rights. Anything it won't say comes back null.
ASK = r"""
function Reg($path, $name) { (Get-ItemProperty "HKLM:\$path").$name }
$av = Get-MpComputerStatus
$names = @{}; Get-Process | ForEach-Object { $names[[int]$_.Id] = $_.ProcessName }
[ordered]@{
  firewall = @(Get-NetFirewallProfile | ForEach-Object {
    @{ name = $_.Name; on = "$($_.Enabled)" } })
  antivirus = $av.RealTimeProtectionEnabled
  antivirus_age = $av.AntivirusSignatureAge
  disk = (New-Object -ComObject Shell.Application).NameSpace($env:SystemDrive).Self.
    ExtendedProperty('System.Volume.BitLockerProtection')
  networks = @(Get-NetConnectionProfile | ForEach-Object {
    @{ name = $_.Name; kind = "$($_.NetworkCategory)" } })
  rdp_off = Reg 'SYSTEM\CurrentControlSet\Control\Terminal Server' 'fDenyTSConnections'
  uac = Reg 'SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' 'EnableLUA'
  uac_prompt = Reg 'SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' `
    'ConsentPromptBehaviorAdmin'
  secure_boot = Reg 'SYSTEM\CurrentControlSet\Control\SecureBoot\State' 'UEFISecureBootEnabled'
  smb1 = Reg 'SYSTEM\CurrentControlSet\Services\mrxsmb10' 'Start'
  listening = @(Get-NetTCPConnection -State Listen | ForEach-Object {
    @{ address = $_.LocalAddress; port = $_.LocalPort; program = $names[[int]$_.OwningProcess] } })
} | ConvertTo-Json -Depth 4 -Compress
"""


def _verdict(name: str, value, good, yes: str, no: str, fix: str) -> Check:
    """A setting that is right when it is one of ``good``. No answer is never a pass."""
    if value is None:
        return Check("unknown", name, "Windows didn't say")
    return Check("ok", name, yes) if value in good else Check("fix", name, no, fix)


def windows_checks(said: dict) -> list[Check]:
    checks = []
    profiles = said.get("firewall") or []
    off = [profile["name"] for profile in profiles if profile["on"] != "True"]
    checks.append(_verdict("Firewall", not off if profiles else None, (True,), "on everywhere",
                           f"off for {', '.join(off)} networks",
                           "Windows Security > Firewall & network protection: turn each one on."))
    checks.append(_verdict("Antivirus", said.get("antivirus"), (True,), "Defender is watching",
                           "Defender's real-time protection is off",
                           "Turn it on in Windows Security, unless another antivirus runs."))
    age = said.get("antivirus_age")
    if said.get("antivirus") and age is not None and age > 7:
        checks.append(Check("fix", "Antivirus updates", f"{age} days old", "Run Windows Update."))
    # The shell's own numbers: 1 on, 2 off, 3 encrypting, 4 decrypting, 5 suspended, 6 locked.
    checks.append(_verdict("Disk encryption", said.get("disk"), (1, 3, 6), "on",
                           "off or paused, so whoever has the disk can read it",
                           "Settings > Privacy & security > Device encryption. Save the recovery "
                           "key first."))
    checks.append(_verdict("Secure Boot", said.get("secure_boot"), (1,), "on", "off",
                           "Turn it on in the BIOS. Have the disk's recovery key at hand."))
    # "Never notify" leaves UAC itself on and only stops it asking.
    asks = 0 if said.get("uac") and said.get("uac_prompt") == 0 else said.get("uac")
    checks.append(_verdict("Admin prompts (UAC)", asks, (1,), "on", "off",
                           "Search Start for UAC and move the slider up."))
    checks.append(_verdict("Remote Desktop", said.get("rdp_off"), (1,), "off", "on",
                           "Settings > System > Remote Desktop: off, unless you use it."))
    # No such service, or one set to 4 (disabled), both mean SMBv1 is off.
    checks.append(Check("ok", "SMBv1", "off") if said.get("smb1") in (None, 4) else
                  Check("fix", "SMBv1", "on, and WannaCry spread over it",
                        "Windows Features: untick SMB 1.0/CIFS File Sharing Support."))
    for network in said.get("networks") or []:
        if network["kind"] == "Private":
            checks.append(Check("fix", "Network", f"{network['name']} is trusted as private",
                                "Right for home. Anywhere else, set it to Public in Settings > "
                                "Network & internet."))
        else:
            checks.append(Check("ok", "Network", f"{network['name']} is treated as "
                                                 f"{network['kind'].lower()}"))
    return checks


def listening(said: dict) -> list[tuple[str, list[int]]]:
    """Programs that take connections from beyond this PC, firewall allowing, and their ports."""
    programs: dict[str, set[int]] = {}
    for entry in said.get("listening") or []:
        if not entry["address"].startswith("127.") and entry["address"] != "::1":
            programs.setdefault(entry["program"] or "unknown", set()).add(entry["port"])
    return sorted((name, sorted(ports)) for name, ports in programs.items())


# --- Files any system may have ---------------------------------------------------------

def _key_is_locked(text: str) -> bool:
    """Whether an SSH private key needs a passphrase."""
    if "BEGIN OPENSSH PRIVATE KEY" not in text:
        return "ENCRYPTED" in text
    body = base64.b64decode("".join(text.split("-----")[2].split()))
    at = len(b"openssh-key-v1\0")
    size = int.from_bytes(body[at:at + 4], "big")
    return body[at + 4:at + 4 + size] != b"none"


# Files that keep logins in plain text, and what in them is one.
_PLAIN = ((".git-credentials", r"://[^\s:]+:[^\s@]+@", "git logins"),
          (".netrc", r"\bpassword\s+\S", "logins"), ("_netrc", r"\bpassword\s+\S", "logins"),
          (".npmrc", r"_(?:auth|authToken|password)\s*=\s*[^\s$]", "an npm login"),
          (".pypirc", r"(?m)^\s*password\s*[:=]\s*\S", "a PyPI login"),
          (".aws/credentials", r"aws_secret_access_key\s*=\s*\S", "AWS keys"))


def file_checks(home: Path) -> list[Check]:
    checks = []
    for key in sorted((home / ".ssh").glob("*")):
        try:
            text = key.read_text("ascii") if key.is_file() and key.stat().st_size < 65536 else ""
            if "PRIVATE KEY-----" in text and not _key_is_locked(text):
                checks.append(Check("fix", "SSH key", f"~/.ssh/{key.name} has no passphrase",
                                    f'ssh-keygen -p -f "{key}"'))
        except (OSError, ValueError, IndexError):       # not a key, or not one we may read
            continue
    for name, pattern, what in _PLAIN:
        try:
            if re.search(pattern, (home / name).read_text("utf-8", "replace")):
                checks.append(Check("fix", "Saved login", f"~/{name} holds {what} in plain text",
                                    "Move them to the system's credential manager."))
        except OSError:
            continue
    return checks or [Check("ok", "Keys and logins", "none unprotected in the usual places")]
