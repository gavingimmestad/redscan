"""A checkup every day by itself, which speaks up only when something is new."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

from . import checkup, store
from .base import NO_WINDOW, Check, powershell

TASK = "RedScan guard"
ADD = r"""
$said = [Console]::In.ReadToEnd() | ConvertFrom-Json
$action = New-ScheduledTaskAction -Execute $said.program -Argument $said.arguments `
  -WorkingDirectory $said.folder
$settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries `
  -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Minutes 10)
[void](Register-ScheduledTask -TaskName $said.name -Action $action -Settings $settings -Force `
  -Trigger (New-ScheduledTaskTrigger -Daily -At $said.at) `
  -Description 'Checks this computer once a day and tells you what is new.')
ConvertTo-Json @{ added = [bool](Get-ScheduledTask -TaskName $said.name) }
"""
# The words go in as text nodes: a program's name can't add markup of its own.
TELL = r"""
$said = [Console]::In.ReadToEnd() | ConvertFrom-Json
[void][Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime]
$manager = [Windows.UI.Notifications.ToastNotificationManager]
$page = $manager::GetTemplateContent([Windows.UI.Notifications.ToastTemplateType]::ToastText02)
$lines = $page.GetElementsByTagName('text')
[void]$lines.Item(0).AppendChild($page.CreateTextNode($said.title))
[void]$lines.Item(1).AppendChild($page.CreateTextNode($said.text))
$app = '{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\WindowsPowerShell\v1.0\powershell.exe'
$manager::CreateToastNotifier($app).Show([Windows.UI.Notifications.ToastNotification]::new($page))
$shown = $?
Start-Sleep -Milliseconds 800
ConvertTo-Json @{ shown = $shown }
"""


def _schtasks(*words: str) -> bool:
    return subprocess.run(["schtasks", *words, "/TN", TASK], capture_output=True, timeout=30,
                          stdin=subprocess.DEVNULL, creationflags=NO_WINDOW).returncode == 0


def is_on() -> bool:
    return _schtasks("/Query")


def turn_on(at: str) -> None:
    program, words = sys.executable, "guard run"
    if not getattr(sys, "frozen", False):               # pythonw.exe opens no window
        quiet = Path(program).with_name("pythonw.exe")
        program, words = str(quiet if quiet.exists() else program), "-m redscan guard run"
    said = powershell(ADD, {"name": TASK, "at": at, "program": program, "arguments": words,
                            "folder": str(Path(__file__).resolve().parents[2])
                            if not getattr(sys, "frozen", False) else str(Path.home())})
    if not said["added"]:
        raise OSError("Windows wouldn't add the task")


def turn_off() -> bool:
    return is_on() and _schtasks("/Delete", "/F")


def worth_telling(new: checkup.Found) -> list[Check]:
    """A new café's Wi-Fi that is fine is no news. A new program that starts by itself is."""
    return [check for part, checks in new.items() for check in checks
            if check.state != "ok" or part in ("startup", "extensions")]


def run() -> tuple[list[Check], dict[str, str], bool]:
    """What is new since the last run, what couldn't be read, and whether this was the first."""
    before, _ = checkup.recall("guard")
    found, failed = checkup.look()
    # A part that failed keeps what it said before, or all of it would look new next time.
    store.save("guard", checkup.saved({**{part: before[part] for part in failed if part in before},
                                       **found}, failed))
    return worth_telling(checkup.compare(before, found)[0]), failed, not before


def tell(new: list[Check]) -> bool:
    """Show it in the corner of the screen."""
    names = ", ".join(check.name for check in new[:3])
    more = f" and {len(new) - 3} more" if len(new) > 3 else ""
    try:
        return powershell(TELL, {
            "title": f"RedScan: {len(new)} new thing{'s' if len(new) != 1 else ''} "
                     "on this computer", "text": f"{names}{more}. See them: redscan hub"})["shown"]
    except (OSError, ValueError):
        return False
