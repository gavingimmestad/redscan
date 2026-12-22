"""Whether your files would survive a theft, a dead disk or ransomware."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from .base import Check, powershell

ASK = r"""
$history = Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\FileHistory'
$tools = 'macrium|veeam|acronis|backblaze|bzserv|carbonite|crashplan|idrive|duplicati|easeus|' +
         'aomei|cobian|syncback|arq backup'
[ordered]@{
  folders = [ordered]@{ Desktop = [Environment]::GetFolderPath('Desktop')
                        Documents = [Environment]::GetFolderPath('MyDocuments')
                        Pictures = [Environment]::GetFolderPath('MyPictures') }
  onedrive = @($env:OneDrive, $env:OneDriveConsumer, $env:OneDriveCommercial | Where-Object { $_ })
  syncing = [bool](Get-Process OneDrive)
  history = "$($history.ProtectedUpToTime)"
  tools = @(Get-Service | Where-Object { $_.Status -eq 'Running' -and
    "$($_.Name) $($_.DisplayName)" -match $tools } | ForEach-Object { $_.DisplayName })
  shield = (Get-MpPreference).EnableControlledFolderAccess
} | ConvertTo-Json -Depth 3 -Compress
"""


def _file_history(ticks: str | None, now: datetime) -> list[Check]:
    try:
        # Windows counts in tenths of a microsecond since 1601.
        last = datetime(1601, 1, 1, tzinfo=timezone.utc) + timedelta(
            microseconds=int(ticks or "") // 10)
    except (ValueError, OverflowError):
        return []                                       # never set up
    days = (now - last).days
    if days <= 14:
        return [Check("ok", "File History", "copied your files in the last two weeks")]
    return [Check("fix", "File History", f"hasn't copied anything for {days} days",
                  "Plug in its drive, or pick another one in Control Panel > File History.")]


def judge(said: dict, now: datetime) -> list[Check]:
    clouds = [root.rstrip("\\").lower() + "\\" for root in said.get("onedrive") or []]
    folders = {name: path for name, path in (said.get("folders") or {}).items() if path}
    inside = [name for name, path in folders.items()
              if any((path.lower() + "\\").startswith(root) for root in clouds)]
    outside = [name for name in folders if name not in inside]
    checks = _file_history(said.get("history"), now)
    checks += [Check("ok", tool, "is running. Look in it for the date of the last copy")
               for tool in said.get("tools") or []]
    whole = any(check.state == "ok" for check in checks)
    if inside and said.get("syncing"):
        checks.append(Check("ok", "OneDrive", f"copies your {', '.join(inside)}, and can bring back "
                            "a file as it was in the last 30 days"))
        if outside and not whole:
            checks.append(Check("look", "Copies of your files", f"nothing copies your "
                                f"{', '.join(outside)}",
                                "OneDrive's settings > Sync and backup > Manage backup."))
    elif inside:
        checks.append(Check("fix", "OneDrive", f"your {', '.join(inside)} are in it, but it isn't "
                            "running, so nothing new is copied", "Search Start for OneDrive."))
    elif not whole:
        checks.append(Check("fix", "Copies of your files", "none that Windows knows of, so a theft, "
                            "a dead disk or ransomware takes them all",
                            "Settings > Accounts > Windows Backup, or File History to a drive."))
    shield = said.get("shield")
    if shield is None:
        checks.append(Check("unknown", "Ransomware protection", "Windows didn't say"))
    elif shield == 1:
        checks.append(Check("ok", "Ransomware protection", "only programs you allow can change your "
                                                           "documents"))
    else:
        checks.append(Check("look", "Ransomware protection", "off, so any program you run can change "
                            "all your documents", "Windows Security > Virus & threat protection > "
                            "Ransomware protection. You may have to allow a program by hand."))
    return checks


def look() -> list[Check]:
    return judge(powershell(ASK), datetime.now(timezone.utc))
