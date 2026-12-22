"""Whether a downloaded file is what its name says, and what opening it would do."""

from __future__ import annotations

import errno
import hashlib
import re
import zipfile
from pathlib import Path
from typing import BinaryIO
from urllib.parse import urlsplit

from .base import Check, on_windows, signatures
from .metadata import pdf_unpacked

# Endings Windows runs, or that carry something it runs.
RUNS = set("exe scr com pif cpl msi msix msp appx bat cmd ps1 psm1 vbs vbe js jse wsf wsh hta lnk "
           "url reg jar iso img vhd vhdx chm scf inf application appref-ms one xll dll".split())
_SIGNED = {"exe", "scr", "com", "cpl", "msi", "msix", "msp", "appx", "ps1", "psm1", "dll", "xll"}
_LOOKS_SAFE = r"pdf|docx?|xlsx?|pptx?|jpe?g|png|gif|txt|csv|mp[34]|mov|zip|html?"
_READ = 50 * 1024 * 1024

# How a file starts, what that makes it, and the endings that go with it.
_KINDS = (
    (b"MZ", "a Windows program", "exe dll scr com cpl sys ocx xll pyd efi mui node drv ax"),
    (b"\x7fELF", "a Linux program", "so bin elf o"),
    (b"L\0\0\0\x01\x14\x02\0", "a Windows shortcut", "lnk"),
    (b"%PDF-", "a PDF", "pdf ai"),
    (b"\x89PNG", "a PNG picture", "png"),
    (b"\xff\xd8\xff", "a JPEG picture", "jpg jpeg jfif"),
    (b"GIF8", "a GIF", "gif"),
    (b"PK\x03\x04", "a ZIP file",
     "zip docx xlsx pptx docm xlsm pptm dotx dotm xltx xltm potx ppsx jar apk epub odt ods odp whl "
     "xpi msix appx nupkg vsix kmz"),
    (b"7z\xbc\xaf\x27\x1c", "a 7-Zip archive", "7z"),
    (b"Rar!\x1a\x07", "a RAR archive", "rar"),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "an old Office file or installer",
     "doc xls ppt msi msp msg dot xlt pps db suo"),
)
_PROGRAMS = ("a Windows program", "a Linux program", "a Windows shortcut")
_KNOWN = {ending for _, _, endings in _KINDS for ending in endings.split()}
# A ZIP by another name, where programs and an odd file or two are normal.
_PACKAGES = {ending for _, kind, endings in _KINDS if kind == "a ZIP file"
             for ending in endings.split()} - {"zip"}
# Files that always start the same way, so one that starts otherwise is something else.
DOCUMENTS = set("pdf png jpg jpeg gif zip 7z rar docx xlsx pptx".split())


def ending_of(name: str) -> str:
    name = name.rstrip(". ")            # as Windows does
    return name.rpartition(".")[2].strip().lower() if "." in name else ""


def look_at_name(name: str) -> list[Check]:
    ending = ending_of(name)
    if re.search("[\u202a-\u202e\u2066-\u2069]", name):
        return [Check("bad", "Name", "a hidden character shows it back to front; it really ends "
                                     f"in .{ending}")]
    if ending in RUNS and re.search(rf"(?i)\.(?:{_LOOKS_SAFE})\s*\.\w+$", name):
        return [Check("bad", "Name", f"made to look like a document, but it is a .{ending}, "
                                     "which runs")]
    return []


def look(name: str, file: BinaryIO) -> list[Check]:
    """What the name and contents say, for a file on disk or one inside an email."""
    checks, ending = look_at_name(name), ending_of(name)
    data = file.read(_READ)
    kind, endings = next(((kind, endings.split()) for start, kind, endings in _KINDS
                          if data.startswith(start)), (None, []))
    if ending == "pdf" and b"%PDF-" in data[:1024]:         # readers allow some junk before it
        kind, endings = "a PDF", ["pdf"]
    odd = kind and ending not in endings and (kind in _PROGRAMS or ending in _KNOWN)
    if kind == "a Linux program" and not re.fullmatch(_LOOKS_SAFE, ending):
        odd = False                                         # most of those have no ending
    if not kind and ending in DOCUMENTS and not data.startswith(b"PK"):
        checks.append(Check("look", "Contents", f"named .{ending}, but it isn't one inside"))
    elif odd:
        checks.append(Check("bad" if kind in _PROGRAMS else "look", "Contents",
                            f"named .{ending or '(nothing)'}, but it is {kind}"))
    elif kind:
        checks.append(Check("ok", "Contents", f"{kind}, as its name says")
                      if ending in endings else Check("info", "Contents", kind))
    if kind == "a ZIP file":
        checks += _look_in_zip(file, ending)
    elif kind == "a PDF":
        # Not in the streams themselves, where random bytes spell /JS now and then.
        texts = [re.sub(rb"stream\r?\n.*?endstream", b"", data, flags=re.DOTALL),
                 *pdf_unpacked(data)]
        for sign, what in ((rb"/Launch\b", "it can start a program"),
                           (rb"/(?:JavaScript|JS)\b", "it runs scripts"),
                           (rb"/EmbeddedFile\b", "another file is packed inside")):
            if any(re.search(sign, text) for text in texts):
                checks.append(Check("look", "PDF", what))
    elif kind == "an old Office file or installer" \
            and "_VBA_PROJECT".encode("utf-16-le") in data:
        checks.append(_MACROS)
    return checks


_MACROS = Check("look", "Macros", "it holds code that Office can run",
                "Don't press Enable Content unless you know who wrote it.")


# Another computer: http://it, \\\\it, file://it or file:///\\\\it, but not file:///C:\\.
_ELSEWHERE = re.compile(rb"""(?i)\bTarget=["'](?:https?:|ftp:|file:)?(?://[^/]|/{4,}|/*\\\\)""")


def _look_in_zip(file: BinaryIO, ending: str) -> list[Check]:
    checks = []
    try:
        with zipfile.ZipFile(file) as archive:
            items = archive.infolist()
            names = [item.filename for item in items]
            if any(name.endswith("vbaProject.bin") for name in names):
                checks.append(_MACROS)
            for item in items:
                if item.filename.endswith("settings.xml.rels") and item.file_size < 1 << 20 \
                        and any(b"attachedTemplate" in link and _ELSEWHERE.search(link)
                                for link in re.findall(rb"<[^>]+>", archive.read(item))):
                    checks.append(Check("bad", "Template", "opening it fetches a template from "
                                                           "another computer"))
    except Exception:               # a damaged ZIP raises whatever its unpacker feels like
        return [Check("look", "Archive", "it is damaged, or packed in a way that can't be read")]
    if any(item.flag_bits & 1 for item in items):
        checks.append(Check("look", "Archive", "it has a password, so antivirus can't see inside"))
    if ending not in _PACKAGES:
        inside = [name for name in names if ending_of(name) in RUNS]
        for name in inside:
            checks += look_at_name(name)
        if inside:
            more = f" and {len(inside) - 3} more" if len(inside) > 3 else ""
            checks.append(Check("look", "Archive", f"it holds {', '.join(inside[:3])}{more}, "
                                                   "which can run code"))
    return checks


def _came_from(path: Path) -> str | None:
    """The site a browser noted it got the file from, or None. NTFS keeps it beside the file."""
    try:
        with open(f"{path}:Zone.Identifier", encoding="utf-8", errors="replace") as note:
            found = re.search(r"(?m)^HostUrl=(\S+)", note.read(65536))
    except OSError:
        return None
    return (urlsplit(found[1]).hostname if found else None) or "the internet"


def _signature(path: Path) -> Check:
    try:
        status, by = signatures([str(path)])[str(path)]
    except (OSError, ValueError, KeyError):
        return Check("unknown", "Signature", "Windows didn't say")
    if status == "Valid":
        return Check("ok", "Signature", f"signed by {by}")
    if status == "HashMismatch":
        return Check("bad", "Signature", f"changed since {by or 'its maker'} signed it")
    if status == "NotSigned":
        return Check("look", "Signature", "none, so nothing proves who made it")
    return Check("look", "Signature", f"not one Windows trusts ({status}"
                                      f"{f', {by}' if by else ''})")


def inspect_file(path: Path, expected: str | None = None) -> list[Check]:
    """A file on disk: where it came from, who signed it, what it is. It is never run."""
    try:
        with path.open("rb") as file:
            checks = look(path.name, file)
            file.seek(0)
            sha256 = _sha256(file)
    except OSError as error:
        # Windows' "this file contains a virus" reaches Python as a plain EINVAL.
        if on_windows() and error.errno == errno.EINVAL and path.is_file():
            return [Check("bad", "Antivirus", "Windows refuses to open it, as it does with a file "
                                              "its antivirus has flagged",
                          "See Windows Security > Protection history. Don't open or restore it.")]
        raise
    if on_windows():
        site = _came_from(path)
        checks.insert(0, Check("info", "Downloaded from", site or "no record of it"))
        if ending_of(path.name) in _SIGNED:
            checks.append(_signature(path))
    if ending_of(path.name) in RUNS:
        checks.append(Check("info", "Opening it", "runs code on this computer"))
    if expected:
        given = re.search(r"\b[0-9a-f]{64}\b", expected.lower())
        checks.append(Check("fix", "Checksum", "what you gave isn't a SHA-256, so nothing was "
                                               "compared") if not given
                      else Check("ok", "Checksum", "matches the one you gave")
                      if given[0] == sha256 else
                      Check("bad", "Checksum", "is not the one you gave: don't open it"))
    checks.append(Check("info", "SHA-256", sha256))
    return checks


def _sha256(file: BinaryIO) -> str:
    digest = hashlib.sha256()
    while block := file.read(1 << 20):
        digest.update(block)
    return digest.hexdigest()
