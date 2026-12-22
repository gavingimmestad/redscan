"""What the commands share: one finding, and a way to ask Windows."""

from __future__ import annotations

import base64
import json
import os
import subprocess
from typing import NamedTuple


class Check(NamedTuple):
    state: str      # "ok", "look" (your call), "fix", "bad" (a trap), "unknown" or "info"
    name: str
    said: str
    fix: str = ""


def on_windows() -> bool:
    return os.name == "nt"


def powershell(script: str, given: object = None, timeout: float = 120.0):
    """What a script printed as JSON. ``given`` reaches it as JSON on its input, never as code.

    Raises OSError or ValueError when it gives no answer.
    """
    script = ("$ErrorActionPreference = 'SilentlyContinue'\n"
              "$ProgressPreference = 'SilentlyContinue'\n"
              "[Console]::OutputEncoding = [Text.Encoding]::UTF8\n" + script)
    try:
        done = subprocess.run(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-EncodedCommand",
             base64.b64encode(script.encode("utf-16-le")).decode()],
            input=json.dumps(given).encode("ascii"), capture_output=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        raise OSError("Windows took too long to answer") from None
    return json.loads(done.stdout.decode("utf-8-sig", "replace"))


def signatures(paths: list[str]) -> dict[str, tuple[str, str]]:
    """Each program's signature status, as Windows names it, and who signed it."""
    if not paths:
        return {}
    rows = powershell("""
$paths = [Console]::In.ReadToEnd() | ConvertFrom-Json
ConvertTo-Json -Compress @($paths | ForEach-Object {
  $s = Get-AuthenticodeSignature -LiteralPath $_
  $by = if ($s.SignerCertificate) { $s.SignerCertificate.GetNameInfo('SimpleName', $false) }
  @{ path = $_; status = "$($s.Status)"; by = "$by" } })
""", paths)
    return {row["path"]: (row["status"], row["by"]) for row in rows}
