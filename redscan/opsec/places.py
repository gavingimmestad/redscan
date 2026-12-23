"""The Windows pages that a fix names, so that the app can open them. Opening changes nothing."""

from __future__ import annotations

import os

# The first phrase found in a fix wins, so the narrow ones come first.
PLACES = (("Manage known networks", "ms-settings:network-wifisettings"),
          ("Settings > Windows Update", "ms-settings:windowsupdate"),
          ("Device encryption", "ms-settings:deviceencryption"),
          ("Settings > System > Remote Desktop", "ms-settings:remotedesktop"),
          ("Settings > Accounts > Windows Backup", "ms-settings:backup"),
          ("set it to Public in Settings", "ms-settings:network-status"),
          ("back to automatic in Settings > Network", "ms-settings:network-advancedsettings"),
          ("Settings > Network > Proxy", "ms-settings:network-proxy"),
          ("Firewall & network protection", "windowsdefender://network"),
          ("App & browser control", "windowsdefender://appbrowser"),
          ("Device security", "windowsdefender://devicesecurity"),
          ("Virus & threat protection", "windowsdefender://threat"),
          ("Windows Security", "windowsdefender://"),
          ("certmgr.msc", "certmgr.msc"), ("netplwiz", "netplwiz.exe"),
          ("Search Start for UAC", "UserAccountControlSettings.exe"),
          ("Windows Features", "OptionalFeatures.exe"))


def show(number: object) -> None:
    if type(number) is not int or not 0 <= number < len(PLACES):
        raise ValueError("that isn't one of the pages")
    page = PLACES[number][1]                # only ever one from the list above
    if ":" not in page:                     # a program of Windows' own, and not one beside redscan
        page = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", page)
    os.startfile(page)
