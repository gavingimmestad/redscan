"""How this computer is set up. Reads settings and changes none of them."""

from __future__ import annotations

import base64
import glob
import os
import re
import socket
from pathlib import Path

from .base import Check, on_windows, powershell
from .leaks import MAX_TEXT, scan_text

# Windows answers all of this without administrator rights. Anything it won't say comes back null.
ASK = r"""
function Reg($path, $name) { (Get-ItemProperty "HKLM:\$path").$name }
$av = Get-MpComputerStatus
$guard = Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard Win32_DeviceGuard
$patched = (Get-HotFix | Where-Object InstalledOn | Sort-Object InstalledOn)[-1].InstalledOn
$logon = 'SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
$installer = 'SOFTWARE\Policies\Microsoft\Windows\Installer'
$users = @(Get-LocalUser | Where-Object Enabled)
$names = @{}; Get-Process | ForEach-Object { $names[[int]$_.Id] = $_.ProcessName }
[ordered]@{
  firewall = @(Get-NetFirewallProfile | ForEach-Object {
    @{ name = $_.Name; on = "$($_.Enabled)" } })
  antivirus = $av.RealTimeProtectionEnabled
  antivirus_age = $av.AntivirusSignatureAge
  tamper = $av.IsTamperProtected
  patch_age = if ($patched) { [int]((Get-Date) - $patched).TotalDays } else { $null }
  guard = "$($guard.SecurityServicesRunning)"
  lsa = Reg 'SYSTEM\CurrentControlSet\Control\Lsa' 'RunAsPPL'
  weak = @{
    autologon = Reg $logon 'AutoAdminLogon'
    wdigest = Reg 'SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' 'UseLogonCredential'
    installer = @((Reg $installer 'AlwaysInstallElevated'),
                  (Get-ItemProperty "HKCU:\$installer").AlwaysInstallElevated)
    guest = [bool]($users | Where-Object { "$($_.SID)" -like '*-501' })
    blank = @($users | Where-Object { -not $_.PasswordRequired } | ForEach-Object { $_.Name })
    smartscreen = @((Reg 'SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer' 'SmartScreenEnabled'),
                    (Reg 'SOFTWARE\Policies\Microsoft\Windows\System' 'EnableSmartScreen')) }
  disk = (New-Object -ComObject Shell.Application).NameSpace($env:SystemDrive).Self.
    ExtendedProperty('System.Volume.BitLockerProtection')
  networks = @(Get-NetConnectionProfile | ForEach-Object {
    @{ name = $_.Name; kind = "$($_.NetworkCategory)" } })
  rdp_off = Reg 'SYSTEM\CurrentControlSet\Control\Terminal Server' 'fDenyTSConnections'
  rdp_nla = Reg 'SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' `
    'UserAuthentication'
  uac = Reg 'SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' 'EnableLUA'
  uac_prompt = Reg 'SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' `
    'ConsentPromptBehaviorAdmin'
  secure_boot = Reg 'SYSTEM\CurrentControlSet\Control\SecureBoot\State' 'UEFISecureBootEnabled'
  smb1 = Reg 'SYSTEM\CurrentControlSet\Services\mrxsmb10' 'Start'
  listening = @(Get-NetTCPConnection -State Listen | ForEach-Object {
    @{ address = $_.LocalAddress; port = $_.LocalPort; program = $names[[int]$_.OwningProcess] } })
} | ConvertTo-Json -Depth 4 -Compress
"""


def _verdict(name: str, value, good, yes: str, no: str, fix: str, bad: str = "fix") -> Check:
    """A setting that is right when it is one of ``good``. No answer is never a pass."""
    if value is None:
        return Check("unknown", name, "Windows didn't say")
    return Check("ok", name, yes) if value in good else Check(bad, name, no, fix)


def _weak_spots(weak: dict | None) -> list[Check]:
    """Settings that are safe unless someone changed them, and that an intruder looks for."""
    name = "Weak spots"
    if weak is None:
        return [Check("unknown", name, "Windows didn't say")]
    found = []
    if str(weak["autologon"]) == "1":
        found.append(Check("fix", name, "Windows signs in by itself, so whoever starts it is you",
                           "Search Start for netplwiz and tick that users must enter a password."))
    if weak["wdigest"] == 1:
        found.append(Check("fix", name, "Windows keeps your password in memory as plain text. "
                           "Password stealers turn this on",
                           "Find out what did, then set UseLogonCredential to 0 in the registry "
                           "under Control\\SecurityProviders\\WDigest."))
    if weak["installer"] == [1, 1]:                     # it takes both to count
        found.append(Check("fix", name, "any program can install itself as administrator",
                           "Take the AlwaysInstallElevated policy out."))
    if weak["guest"]:
        found.append(Check("fix", name, "the guest account is on",
                           "In an administrator's terminal: net user guest /active:no"))
    found += [Check("look", name, f"the account {user} doesn't have to have a password",
                    "Give it one, or turn it off.") for user in weak["blank"]]
    if weak["smartscreen"][0] == "Off" or weak["smartscreen"][1] == 0:
        found.append(Check("fix", name, "SmartScreen doesn't check the programs you download",
                           "Windows Security > App & browser control: turn it on."))
    return found or [Check("ok", name, "no automatic sign-in, guest, account without a password, "
                                       "or safeguard turned off")]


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
    checks.append(_verdict("Tamper protection", said.get("tamper"), (True,), "on",
                           "off, so a program can turn Defender off",
                           "Windows Security > Virus & threat protection settings."))
    age = said.get("patch_age")
    checks.append(_verdict("Windows updates", age if age is None else age <= 45, (True,),
                           f"the last one is {age} days old",
                           f"nothing for {age} days, and there is one every month",
                           "Settings > Windows Update. If it finds none, this Windows is too old."))
    # The shell's own numbers: 1 on, 2 off, 3 encrypting, 4 decrypting, 5 suspended, 6 locked.
    checks.append(_verdict("Disk encryption", said.get("disk"), (1, 3, 6), "on",
                           "off or paused, so whoever has the disk can read it",
                           "Settings > Privacy & security > Device encryption. Save the recovery "
                           "key first."))
    checks.append(_verdict("Secure Boot", said.get("secure_boot"), (1,), "on", "off",
                           "Turn it on in the BIOS. Have the disk's recovery key at hand."))
    guard = said.get("guard")
    checks.append(_verdict("Memory integrity", "2" in guard.split() if guard else None, (True,),
                           "on", "off, so a bad driver can take over Windows itself",
                           "Windows Security > Device security > Core isolation. Some old drivers "
                           "don't work with it.", bad="look"))
    checks.append(_verdict("Password memory (LSA)", said.get("lsa") or 0, (1, 2), "protected",
                           "not protected, so an administrator's program can copy your passwords "
                           "from it", "Windows Security > Device security > Core isolation > Local "
                           "Security Authority protection.", bad="look"))
    # "Never notify" leaves UAC itself on and only stops it asking.
    asks = 0 if said.get("uac") and said.get("uac_prompt") == 0 else said.get("uac")
    checks.append(_verdict("Admin prompts (UAC)", asks, (1,), "on", "off",
                           "Search Start for UAC and move the slider up."))
    checks.append(_verdict("Remote Desktop", said.get("rdp_off"), (1,), "off", "on",
                           "Settings > System > Remote Desktop: off, unless you use it."))
    if said.get("rdp_off") == 0 and said.get("rdp_nla") == 0:
        checks.append(Check("fix", "Remote Desktop", "it shows the desktop's sign-in screen before "
                            "anyone logs in", "Turn on Network Level Authentication there."))
    # No such service, or one set to 4 (disabled), both mean SMBv1 is off.
    checks.append(Check("ok", "SMBv1", "off") if said.get("smb1") in (None, 4) else
                  Check("fix", "SMBv1", "on, and WannaCry spread over it",
                        "Windows Features: untick SMB 1.0/CIFS File Sharing Support."))
    checks += _weak_spots(said.get("weak"))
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
          (".aws/credentials", r"aws_secret_access_key\s*=\s*\S", "AWS keys"),
          (".docker/config.json", r'"(?:auth|identitytoken)"\s*:\s*"[^"]', "container logins"),
          (".kube/config", r"(?m)^\s*(?:-\s+)?(?:token|password|client-key-data):\s*\S",
           "cluster logins"),
          (".config/gh/hosts.yml", r"oauth_token:\s*\S", "a GitHub login"),
          ("AppData/Roaming/GitHub CLI/hosts.yml", r"oauth_token:\s*\S", "a GitHub login"),
          (".cargo/credentials.toml", r"token\s*=\s*[\"']\S", "a crates.io login"),
          (".cache/huggingface/token", r"\S", "a Hugging Face login"),
          (".vault-token", r"\S", "a Vault login"))
_HISTORIES = ("AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine/*_history.txt",
              ".local/share/powershell/PSReadLine/*_history.txt", ".local/share/fish/fish_history",
              ".bash_history", ".zsh_history", ".python_history", ".psql_history",
              ".mysql_history")


def _settings(path: Path) -> list[tuple[str, str]]:
    """An OpenSSH settings file as (name in lower case, value), with what it includes in place."""
    found = []
    for line in path.read_text("utf-8", "replace").splitlines():
        pair = re.match(r"\s*(\w+)(?:\s*=\s*|\s+)(.*\S)", line)
        if not pair:
            continue
        name, value = pair[1].lower(), pair[2].strip('"')
        if name == "include":
            for part in value.split():
                part = os.path.join(path.parent, os.path.expanduser(part))
                for other in sorted(glob.glob(part)):
                    found += _settings(Path(other)) if Path(other) != path else []
        else:
            found.append((name, value))
    return found


def _ssh_client(home: Path) -> list[Check]:
    """What ~/.ssh/config trusts too much, and whose keys may log in here."""
    checks, hosts = [], "*"
    try:
        settings = _settings(home / ".ssh" / "config")
    except (OSError, RecursionError):
        settings = []
    for name, value in settings:
        everyone = "*" in hosts.split()
        if name in ("host", "match"):
            hosts = "*" if value.lower() == "all" else value
        elif name == "forwardagent" and value.lower() == "yes":
            whom = "every server you log in to" if everyone else f"whoever runs {hosts}"
            checks.append(Check("fix" if everyone else "look", "SSH config",
                                f"{whom} can use your SSH keys while you are there (ForwardAgent)",
                                "In ~/.ssh/config, use ProxyJump instead."))
        elif name == "stricthostkeychecking" and value.lower() in ("no", "off"):
            checks.append(Check("fix", "SSH config", "someone in the middle would go unnoticed: "
                                f"a server's key isn't checked for {'any' if everyone else hosts}",
                                "In ~/.ssh/config, set StrictHostKeyChecking to accept-new."))
    try:
        lines = (home / ".ssh" / "authorized_keys").read_text("utf-8", "replace").splitlines()
    except OSError:
        return checks
    keys = [re.search(r"(?:^|\s)(?:ssh-|ecdsa-|sk-)\S+\s+AAAA\S*\s*(.*)", line)
            for line in lines if not line.lstrip().startswith("#")]
    owners = [key[1].strip() or "no name" for key in keys if key]
    if owners:
        checks.append(Check("look", "SSH logins", f"{len(owners)} "
                            f"key{'s' if len(owners) != 1 else ''} can log in here as you: "
                            f"{', '.join(owners)}", "Take out of ~/.ssh/authorized_keys any you "
                            "don't know. Intruders add one to get back in."))
    return checks


def ssh_server(config: Path) -> list[Check]:
    """How this computer's own SSH server lets people in. The first value of a setting counts."""
    said: dict[str, str] = {}
    for name, value in _settings(config):
        if name == "match":                             # from here on, only for some
            break
        said.setdefault(name, value.lower())
    checks = []
    if said.get("permitemptypasswords") == "yes":
        checks.append(Check("fix", "SSH server", "it lets in accounts without a password",
                            f"Set PermitEmptyPasswords to no in {config}."))
    if said.get("permitrootlogin") == "yes":
        checks.append(Check("fix", "SSH server", "it lets root log in",
                            f"Set PermitRootLogin to no in {config}."))
    # With PAM, "keyboard-interactive" asks for the same password by another name.
    other = said.get("kbdinteractiveauthentication",
                     said.get("challengeresponseauthentication", "yes"))
    if said.get("passwordauthentication") != "no" \
            or said.get("usepam") == "yes" and other != "no":
        checks.append(Check("look", "SSH server", "it takes passwords, so anyone who can reach it "
                            "can guess at yours", "Once your key works, set PasswordAuthentication "
                            f"and KbdInteractiveAuthentication to no in {config}. If you don't use "
                            "it, turn the server off."))
    return checks or [Check("ok", "SSH server", "it only takes keys")]


def running_ssh_server() -> list[Check]:
    """The SSH server's checks, if one answers on this computer."""
    config = Path(os.environ.get("ProgramData", r"C:\ProgramData"), "ssh", "sshd_config") \
        if on_windows() else Path("/etc/ssh/sshd_config")
    try:
        port = int(dict(reversed(_settings(config))).get("port", 22))
        socket.create_connection(("127.0.0.1", port), 1).close()
        return ssh_server(config)
    except (OSError, ValueError, OverflowError, RecursionError):
        return []


def _histories(home: Path) -> list[Check]:
    """Passwords and tokens that were typed as part of a command."""
    checks = []
    for path in sorted(path for pattern in _HISTORIES for path in home.glob(pattern)):
        try:
            with path.open("rb") as file:
                file.seek(max(0, path.stat().st_size - MAX_TEXT))       # the newest are last
                text = file.read().decode("utf-8", "replace")
        except OSError:
            continue
        found = dict.fromkeys(leak.what for leak in scan_text(text, "") if leak.kind == "secret")
        if found:
            checks.append(Check("fix", "Shell history", f"~/{path.relative_to(home).as_posix()} "
                                f"holds {', '.join(found)}", "Replace them where they are used, "
                                "then delete those lines."))
    return checks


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
    checks += _ssh_client(home)
    for name, pattern, what in _PLAIN:
        try:
            if re.search(pattern, (home / name).read_text("utf-8", "replace")):
                checks.append(Check("fix", "Saved login", f"~/{name} holds {what} in plain text",
                                    "Move them to the system's credential manager, "
                                    "where the program can use it."))
        except OSError:
            continue
    checks += _histories(home)
    return checks or [Check("ok", "Keys and logins", "none unprotected in the usual places")]


def look() -> tuple[list[Check], dict]:
    """How this computer is set up, and what Windows said about it, empty if nothing."""
    checks, said = [], {}
    if on_windows():
        try:
            said = powershell(ASK)
            checks = windows_checks(said)
        except (OSError, ValueError):
            said, checks = {}, [Check("unknown", "Windows' settings", "could not be read")]
    return checks + running_ssh_server() + file_checks(Path.home()), said
