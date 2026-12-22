"""What starts with Windows, and who made it."""

from __future__ import annotations

import ntpath
import os
import re
import shutil

from .base import Check, powershell, signatures

_ASK = r"""
$approved = 'Microsoft\Windows\CurrentVersion\Explorer\StartupApproved'
function Disabled($hive, $list, $name) {
  $flag = (Get-Item "${hive}:\Software\$approved\$list").GetValue($name)
  [bool]($flag -and ($flag[0] -band 1))
}
$found = @()
foreach ($at in @(
    @('HKCU', 'Software\Microsoft\Windows\CurrentVersion\Run', 'Run'),
    @('HKLM', 'Software\Microsoft\Windows\CurrentVersion\Run', 'Run'),
    @('HKLM', 'Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run', 'Run32'),
    @('HKCU', 'Software\Microsoft\Windows\CurrentVersion\RunOnce', ''),
    @('HKLM', 'Software\Microsoft\Windows\CurrentVersion\RunOnce', ''))) {
  $key = Get-Item "$($at[0]):\$($at[1])"
  if ($key) { foreach ($name in $key.GetValueNames()) {
    $off = $false; if ($at[2]) { $off = Disabled $at[0] $at[2] $name }
    $found += @{ kind = 'app'; name = $name; command = "$($key.GetValue($name))"; off = $off } } }
}
$shell = New-Object -ComObject WScript.Shell
foreach ($at in @(@('HKCU', 'Startup'), @('HKLM', 'CommonStartup'))) {
  foreach ($file in Get-ChildItem ([Environment]::GetFolderPath($at[1])) -File) {
    if ($file.Name -eq 'desktop.ini') { continue }
    $command = '"' + $file.FullName + '"'
    if ($file.Extension -eq '.lnk') {
      $link = $shell.CreateShortcut($file.FullName)
      if ($link.TargetPath) { $command = '"' + $link.TargetPath + '" ' + $link.Arguments }
    }
    $off = Disabled $at[0] 'StartupFolder' $file.Name
    $found += @{ kind = 'app'; name = $file.BaseName; command = $command; off = $off }
  }
}
foreach ($task in Get-ScheduledTask) {
  if ($task.TaskPath -like '\Microsoft\*') { continue }
  foreach ($action in $task.Actions) { if ($action.Execute) {
    $command = '"' + $action.Execute.Trim('"') + '" ' + $action.Arguments
    $found += @{ kind = 'task'; name = $task.TaskName; command = $command
                 off = "$($task.State)" -eq 'Disabled' } } }
}
foreach ($service in Get-CimInstance Win32_Service) {
  if ($service.StartMode -eq 'Auto') {
    $found += @{ kind = 'service'; name = $service.DisplayName; command = "$($service.PathName)"
                 off = $false } }
}
ConvertTo-Json -Compress @($found)
"""

# Signed by Microsoft or another big name, whatever they are told to do: the rest of the line
# is what matters.
_RUNNERS = {"powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe",
            "rundll32.exe", "regsvr32.exe", "python.exe", "pythonw.exe", "py.exe", "node.exe",
            "java.exe", "javaw.exe", "conhost.exe", "wsl.exe", "bash.exe", "msiexec.exe"}
_WHERE = {"app": "Task Manager > Startup apps", "task": "Task Scheduler",
          "service": "the Services app"}


def program(command: str) -> str:
    """The program a command line starts."""
    command = os.path.expandvars(command.strip())
    found = re.match(r'"([^"]+)"', command) \
        or re.match(r"(?i)(.+?\.(?:exe|com|bat|cmd|vbs|js|ps1|scr))(?=\s|$)", command)
    path = (found[1] if found else command.partition(" ")[0]).removeprefix("\\??\\")
    windows = os.environ.get("SystemRoot", r"C:\Windows")     # services may leave it out
    path = re.sub(r"(?i)^\\systemroot(?=\\)", lambda _: windows, path)
    return ntpath.join(windows, path) if path.lower().startswith("system32\\") else path


def _open_to_a_plant(entry: dict) -> bool:
    """C:\\Program Files\\x.exe unquoted: Windows tries C:\\Program.exe first."""
    return entry["kind"] == "service" and " " in program(entry["command"]) \
        and not entry["command"].strip().startswith('"')


def judge(entries: list[dict], signed: dict[str, tuple[str, str]], there: set[str]) -> list[Check]:
    """One line for each thing that starts by itself. ``there``: the programs that exist."""
    checks = []
    for entry in entries:
        if entry["off"] or not entry["command"].strip():
            continue
        path = program(entry["command"])
        name = f"{entry['name']} ({entry['kind']})"
        status, by = signed.get(path, ("", ""))
        turn_off = f"If you don't know it, turn it off in {_WHERE[entry['kind']]}."
        if ntpath.isabs(path) and path not in there:
            checks.append(Check("look", name, f"its file is gone, or hidden from you: {path}",
                                turn_off))
        elif status == "HashMismatch":
            checks.append(Check("bad", name, f"changed since {by} signed it: {path}",
                                "Scan it with your antivirus before you do anything else."))
        elif ntpath.basename(path).lower().removesuffix(".exe") + ".exe" in _RUNNERS:
            checks.append(Check("look", name, f"runs {entry['command'].strip()[:200]}", turn_off))
        elif status != "Valid":
            checks.append(Check("look", name, f"not signed, so nothing proves who made it: {path}",
                                turn_off))
        elif _open_to_a_plant(entry):
            checks.append(Check("look", name, "its path has spaces and no quotes, so a planted "
                                              f"program could run instead: {path}",
                                f"Update or reinstall it ({by})."))
        else:
            checks.append(Check("ok", name, by))
    order = ("bad", "look", "ok")
    return sorted(checks, key=lambda check: (order.index(check.state), check.name.lower()))


def look() -> tuple[list[Check], int]:
    """Everything that starts by itself, and how many more are turned off."""
    # svchost.exe is Windows' own host for dozens of services: all the same signed file.
    entries = [entry for entry in powershell(_ASK) if entry["kind"] != "service"
               or not program(entry["command"]).lower().endswith(r"\system32\svchost.exe")]
    # A command may leave out the folder or the .exe, which Windows then fills in.
    real = {path: shutil.which(path) or path
            for path in (program(entry["command"]) for entry in entries if not entry["off"])}
    there = {path for path, full in real.items() if os.path.isabs(full) and os.path.isfile(full)}
    signed = signatures(sorted({real[path] for path in there}))
    signed = {path: signed[real[path]] for path in there if real[path] in signed}
    return judge(entries, signed, there), sum(entry["off"] for entry in entries)
