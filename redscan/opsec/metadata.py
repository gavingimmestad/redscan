"""What a photo, video, PDF or Office file says beyond what it shows, and copies without it."""

from __future__ import annotations

import io
import mmap
import re
import struct
import zipfile
import zlib
from collections.abc import Iterator
from pathlib import Path

PHOTOS = {".jpg", ".jpeg", ".jfif", ".jpe", ".png", ".webp"}
TIFFS = {".tif", ".tiff"}
HEIF = {".heic", ".heif", ".avif"}
VIDEOS = {".mov", ".mp4", ".m4v"}
OFFICE = {".docx", ".xlsx", ".pptx", ".docm", ".xlsm", ".pptm"}
KNOWN = PHOTOS | TIFFS | HEIF | VIDEOS | OFFICE | {".pdf"}
MAX_UNPACKED = 512 * 1024 * 1024       # an Office file bigger than this unpacked is refused


class CannotClean(ValueError):
    """Why there is no clean copy."""


# --- EXIF: a small TIFF file inside the photo ----------------------------------

_ORIENTATION, _EXIF_IFD, _GPS_IFD = 0x0112, 0x8769, 0x8825
_TELLING = {0x010F: "camera", 0x0110: "camera", 0x013B: "artist", 0x8298: "copyright",
            0x9003: "taken", 0xA430: "owner", 0xA431: "camera serial number",
            0x010E: "description", 0x9C9D: "author"}
_SIZES = {1: 1, 2: 1, 3: 2, 4: 4, 5: 8, 7: 1, 9: 4, 10: 8}


def _ifd(tiff: bytes, at: int, order: str) -> dict[int, bytes]:
    """One directory's tags and their raw values. Whatever doesn't fit in the file is left out."""
    if at + 2 > len(tiff):
        return {}
    tags = {}
    for i in range(struct.unpack_from(order + "H", tiff, at)[0]):
        entry = at + 2 + 12 * i
        if entry + 12 > len(tiff):
            break
        tag, kind, count = struct.unpack_from(order + "HHI", tiff, entry)
        size = _SIZES.get(kind, 1) * count
        start = entry + 8 if size <= 4 else struct.unpack_from(order + "I", tiff, entry + 8)[0]
        if start + size <= len(tiff):
            tags[tag] = tiff[start:start + size]
    return tags


def _exif(tiff: bytes) -> tuple[list[str], int]:
    """What the EXIF gives away, and which way up the photo goes (1 to 8)."""
    order = {b"II": "<", b"MM": ">"}.get(tiff[:2])
    if not order or len(tiff) < 8:
        return [], 1

    def number(raw: bytes) -> int:
        return struct.unpack(order + "I", raw)[0] if len(raw) == 4 else 0

    main = _ifd(tiff, struct.unpack_from(order + "I", tiff, 4)[0], order)
    tags = main | _ifd(tiff, number(main.get(_EXIF_IFD, b"")) or len(tiff), order)
    facts: dict[str, list[str]] = {}
    for tag, name in _TELLING.items():
        raw = tags.get(tag, b"")
        if tag == 0x9C9D:                                   # Windows' own, in UTF-16
            raw = raw.decode("utf-16-le", "replace").encode()
        text = raw.split(b"\0")[0].decode("utf-8", "replace").strip()
        if text:
            facts.setdefault(name, []).append(text)
    said = [f"{name}: {' '.join(values)}" for name, values in facts.items()]
    if 2 in _ifd(tiff, number(main.get(_GPS_IFD, b"")) or len(tiff), order):     # 2: latitude
        said.insert(0, "GPS position")
    way_up = main.get(_ORIENTATION, b"")
    return said, struct.unpack(order + "H", way_up)[0] if len(way_up) == 2 else 1


def _upright(tiff: bytes) -> bytes:
    """EXIF holding only the orientation, or nothing when the photo is already upright.

    Phones save sideways pixels and a note to turn them: drop the note and the photo falls over.
    """
    way_up = _exif(tiff)[1]
    if not 2 <= way_up <= 8:
        return b""
    return struct.pack(">2sHIHHHIHHI", b"MM", 42, 8, 1, _ORIENTATION, 3, 1, way_up, 0, 0)


# --- Photos, part by part ------------------------------------------------------

# Inside the picture, FF 00 is a plain FF and FF D0 to D7 are bookmarks.
_NEXT_MARKER = re.compile(rb"\xff[^\x00\xd0-\xd7]", re.DOTALL)


def _jpeg_parts(data: bytes) -> Iterator[tuple[int, bytes]]:
    """(marker, whole segment) up to the end of the picture; anything after that is left off."""
    at = 2
    while at + 2 <= len(data):
        if data[at] != 0xFF:
            raise CannotClean("the JPEG is damaged")
        marker = data[at + 1]
        if marker == 0xFF:                                  # padding between segments
            at += 1
            continue
        if marker == 0xD9:
            return
        end = at + 2 + int.from_bytes(data[at + 2:at + 4], "big")
        if marker == 0xDA:                                  # the picture itself follows
            next_marker = _NEXT_MARKER.search(data, end)
            end = next_marker.start() if next_marker else len(data)
        if end > len(data):
            break
        yield marker, data[at:end]
        at = end
    raise CannotClean("the JPEG is cut short")


def _png_parts(data: bytes) -> Iterator[tuple[bytes, bytes, bytes]]:
    """(type, contents, whole chunk) up to IEND."""
    at = 8
    while at + 12 <= len(data):
        size, kind = struct.unpack_from(">I4s", data, at)
        if at + 12 + size > len(data):
            break
        yield kind, data[at + 8:at + 8 + size], data[at:at + 12 + size]
        if kind == b"IEND":
            return
        at += 12 + size
    raise CannotClean("the PNG is cut short")


def _webp_parts(data: bytes) -> Iterator[tuple[bytes, bytes]]:
    at = 12
    while at + 8 <= len(data):
        kind, size = struct.unpack_from("<4sI", data, at)
        if at + 8 + size > len(data):
            raise CannotClean("the WebP is cut short")
        yield kind, data[at + 8:at + 8 + size]
        at += 8 + size + size % 2


def _photo_kind(data: bytes) -> str:
    if data.startswith(b"\xff\xd8"):
        return "jpeg"
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "png"
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "webp"
    raise CannotClean("not a JPEG, PNG or WebP inside")


def _photo_facts(data: bytes) -> list[str]:
    kind, said = _photo_kind(data), []
    if kind == "jpeg":
        for marker, part in _jpeg_parts(data):
            if marker == 0xE1 and part[4:10] == b"Exif\0\0":
                said += _exif(part[10:])[0]
            elif marker == 0xE1:
                said.append("XMP metadata")
            elif marker == 0xED:
                said.append("IPTC metadata")
            elif marker == 0xFE:
                said.append("a comment")
            elif part[4:9] == b"JFXX\0" or (part[4:9] == b"JFIF\0" and len(part) > 18):
                said.append("a thumbnail")
    elif kind == "png":
        for name, body, _ in _png_parts(data):
            if name == b"eXIf":
                said += _exif(body)[0]
            elif name in (b"tEXt", b"zTXt", b"iTXt"):
                label = body.split(b"\0")[0].decode("latin-1")
                if label != "Software":
                    said.append(f"text: {label}")
            elif name == b"caBX":
                said.append("content credentials")
    else:
        for name, body in _webp_parts(data):
            if name == b"EXIF":
                said += _exif(body.removeprefix(b"Exif\0\0"))[0]
            elif name == b"XMP ":
                said.append("XMP metadata")
            elif name == b"C2PA":
                said.append("content credentials")
    return list(dict.fromkeys(said))


# The parts that draw the picture. Any other is dropped, known or not.
_PNG_DRAWS = set(b"IHDR PLTE IDAT IEND tRNS gAMA cHRM sRGB iCCP cICP mDCV cLLI sBIT bKGD pHYs acTL"
                 b" fcTL fdAT".split())
_WEBP_DRAWS = {b"VP8 ", b"VP8L", b"VP8X", b"ALPH", b"ANIM", b"ANMF", b"ICCP", b"EXIF"}


def _clean_photo(data: bytes) -> bytes:
    """The same pixels, colour profile and way up, and nothing else. Nothing is recompressed."""
    kind = _photo_kind(data)
    if kind == "jpeg":
        kept, turn = [], b""
        for marker, part in _jpeg_parts(data):
            if marker == 0xE1 and part[4:10] == b"Exif\0\0":
                turn = turn or _upright(part[10:])
            elif marker == 0xE0:                            # JFIF, without room for a thumbnail
                if part[4:9] == b"JFIF\0" and len(part) >= 18:
                    kept.append(b"\xff\xe0\0\x10" + part[4:16] + b"\0\0")
            # C0 to DF draw the picture. Besides those, only its colour profile and Adobe's flag.
            elif 0xC0 <= marker <= 0xDF or (marker == 0xEE and part[4:9] == b"Adobe") \
                    or (marker == 0xE2 and part[4:15] == b"ICC_PROFILE"):
                kept.append(part)
        if turn:
            turn = b"Exif\0\0" + turn
            turn = b"\xff\xe1" + struct.pack(">H", len(turn) + 2) + turn
            kept.insert(1 if kept and kept[0][1] == 0xE0 else 0, turn)
        return b"\xff\xd8" + b"".join(kept) + b"\xff\xd9"
    if kind == "png":
        chunks = [data[:8]]
        for name, body, whole in _png_parts(data):
            if name == b"eXIf" and _upright(body):
                body = _upright(body)
                chunks.append(struct.pack(">I", len(body)) + name + body
                              + struct.pack(">I", zlib.crc32(name + body)))
            elif name in _PNG_DRAWS:
                chunks.append(whole)
        return b"".join(chunks)
    parts = [(name, body) for name, body in _webp_parts(data) if name in _WEBP_DRAWS]
    turn = next((_upright(body.removeprefix(b"Exif\0\0")) for name, body in parts
                 if name == b"EXIF"), b"")
    out = b""
    for name, body in parts:
        if name == b"VP8X":                                 # flags: 0x08 EXIF, 0x04 XMP
            body = bytes([body[0] & ~0x0C | (0x08 if turn else 0)]) + body[1:]
        if name == b"EXIF":
            body = turn
        if body or name != b"EXIF":
            out += name + struct.pack("<I", len(body)) + body + b"\0" * (len(body) % 2)
    return b"RIFF" + struct.pack("<I", len(out) + 4) + b"WEBP" + out


# --- Office files: a zip of XML ------------------------------------------------

# Which part, what in it names someone (before, the name, after), and what goes there instead.
_NAMES = tuple((re.compile(part), what, re.compile(pattern), put) for part, what, pattern, put in (
    (r"docProps/core\.xml|package/services/metadata/core-properties/.*\.psmdcp", "author",
     rb"(<(?:\w+:)?(?:creator|lastModifiedBy)\b[^>]*(?<!/)>)([^<]+)(<)", b""),
    (r"docProps/app\.xml", "company",
     rb"(<(?:\w+:)?(?:Company|Manager)\b[^>]*(?<!/)>)([^<]+)(<)", b""),
    (r"docProps/custom\.xml", "custom property", rb"(<vt:lpw?str>)([^<]+)(<)", b""),
    (r"word/.*\.xml", "comment or edit by",
     rb'(\bw(?:15)?:(?:author|initials|userId)=")([^"]+)(")', b"Author"),
    # tc={...} is no name: it ties the note to its thread.
    (r"xl/comments.*\.xml", "comment by", rb"(<author>)((?!tc=\{)[^<]+)(<)", b"Author"),
    (r"(?:xl/persons/|ppt/(?:(?:commentA|a)uthors|changesInfos/)).*\.xml", "comment or edit by",
     rb'(\b(?:displayName|name|initials|userId)=")([^"]+)(")', b"Author"),
    (r"xl/workbook\.xml", "saved in", rb'(absPath\b[^>]{0,300}?\burl=")([^"]+)(")', b""),
    (r"xl/workbook\.xml", "locked by", rb'(<fileSharing\b[^>]{0,300}?\buserName=")([^"]+)(")',
     b"Author"),
    (r"xl/revisions/.*\.xml", "edit by",
     rb'(\buserName="|<userInfo\b[^>]{0,300}?\bname=")([^"]+)(")', b"Author"),
    (r"customXml/.*\.xml", "SharePoint name",
     rb"(<(?:\w+:)?DisplayName\b[^>]*(?<!/)>)([^<]+)(<)", b""),
    (r"(?:.*/)?_rels/.*\.rels", "a linked file in",        # its name stays, its folder goes
     rb"""(\bTarget=["'])((?:file:|/(?:Users|home)/)[^"']*[\\/])([^"'\\/]*["'])""", b""),
    (r"(?:word|xl|ppt)/.*\.xml", "a picture that came from",
     rb'(\bdescr=")((?:[A-Za-z]:\\|\\\\|/Users/|/home/)[^"]*)(")', b""),
))


def _office(data: bytes, depth: int) -> zipfile.ZipFile:
    if not depth:
        raise CannotClean("it has files packed in files packed in files")
    try:
        archive = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile:
        raise CannotClean("not an Office file inside, or it has a password") from None
    if sum(item.file_size for item in archive.infolist()) > MAX_UNPACKED:
        raise CannotClean("it unpacks to over 512 MB")
    return archive


def _office_facts(data: bytes, depth: int) -> list[str]:
    said = []
    with _office(data, depth) as archive:
        for name in archive.namelist():
            body, ending = archive.read(name), Path(name).suffix.lower()
            for part, what, pattern, put in _NAMES:
                if part.fullmatch(name):
                    said += [f"{what}: {found[1].decode('utf-8', 'replace')}"
                             for found in pattern.findall(body)
                             if found[1].strip() not in (b"", put)]
            if ending in KNOWN and body:
                try:
                    said += [f"{fact} (in {name})" for fact in _facts(ending, body, depth - 1)]
                except CannotClean:
                    said.append(f"a {ending} file that can't be read (in {name})")
    return list(dict.fromkeys(said))


def _clean_office(data: bytes, depth: int = 3) -> bytes:
    out = io.BytesIO()
    with _office(data, depth) as old, zipfile.ZipFile(out, "w") as new:
        for item in old.infolist():
            body, ending = old.read(item), Path(item.filename).suffix.lower()
            if item.filename.startswith("xl/comments"):     # Excel starts a note with the name
                for author in set(re.findall(rb"<author>([^<]+)<", body)):
                    body = body.replace(b">" + author + b":", b">Author:")
            for part, _, pattern, put in _NAMES:
                if part.fullmatch(item.filename):
                    body = pattern.sub(rb"\g<1>" + put + rb"\g<3>", body)
            if ending in PHOTOS:
                body = _clean_photo(body)
            elif ending in OFFICE:
                body = _clean_office(body, depth - 1)
            plain = zipfile.ZipInfo(item.filename)          # dated 1980, not when it was saved
            plain.compress_type = item.compress_type
            new.writestr(plain, body)
    return out.getvalue()


# --- PDF: read only --------------------------------------------------------------

_PDF_STRING = rb"(?:\(((?:[^()\\]|\\.|\((?:[^()\\]|\\.){0,300}\)){1,300})\)" \
              rb"|<([0-9A-Fa-f\s]{2,1200})>)"
_PDF_AUTHOR = re.compile(rb"/Author\s*" + _PDF_STRING, re.DOTALL)
_PDF_AUTHOR_AT = re.compile(rb"/Author\s+(\d{1,9})\s+(\d{1,5})\s+R\b")      # kept in object N
_PDF_PACKED = re.compile(rb"/ObjStm\b[^\0]{0,300}?stream\r?\n")
_XMP_CREATOR = re.compile(rb"<dc:creator>.{0,200}?<rdf:li[^>]*>([^<]{1,300})<", re.DOTALL)


def pdf_unpacked(data: bytes) -> list[bytes]:
    """The objects a PDF keeps compressed."""
    texts = []
    for packed in _PDF_PACKED.finditer(data):
        end = data.find(b"endstream", packed.end())
        try:
            texts.append(zlib.decompressobj().decompress(
                data[packed.end():end if end >= 0 else len(data)], 4 << 20))
        except zlib.error:
            pass
    return texts


def _pdf_facts(data: bytes) -> list[str]:
    if b"/Encrypt" in data:
        return ["an encrypted PDF, which can't be read for an author"]
    said = []
    for text in [data, *pdf_unpacked(data)]:
        names = _PDF_AUTHOR.findall(text)
        for number in list(dict.fromkeys(_PDF_AUTHOR_AT.findall(text)))[:20]:
            names += re.findall(rb"(?<!\d)%s\s+%s\s+obj\s*%s" % (*number, _PDF_STRING), data,
                                re.DOTALL)
        for plain, hexed in names:
            digits = re.sub(rb"\s", b"", hexed).decode()
            raw = plain or bytes.fromhex(digits + "0" * (len(digits) % 2))
            raw = re.sub(rb"\\([()\\])", rb"\1", raw)
            said.append(raw[2:].decode("utf-16-be", "replace") if raw[:2] == b"\xfe\xff"
                        else raw.decode("latin-1"))
        said += [name.decode("utf-8", "replace") for name in _XMP_CREATOR.findall(text)]
    return [f"author: {name}" for name in dict.fromkeys(map(str.strip, said)) if name]


# --- Videos and iPhone photos ----------------------------------------------------

_VIDEO_GPS = re.compile(rb"com\.apple\.quicktime\.location\.ISO6709"
                        rb"|\xa9xyz.{4}(?:data.{8})?[+-]\d", re.DOTALL)
# The EXIF itself. The file's table of contents says "Exif" too, and comes first.
_HEIF_EXIF = re.compile(rb"(?:Exif\0\0|\0\0\0\0)(?=II\*\0|MM\0\*)")


def _video_facts(data: bytes | mmap.mmap) -> list[str]:
    said = ["GPS position"] if _VIDEO_GPS.search(data) else []
    return said + ["camera"] if data.find(b"com.apple.quicktime.model") >= 0 else said


# --- The two things anyone calls --------------------------------------------------

def inspect(path: Path) -> list[str]:
    """What the file gives away. Raises CannotClean when it can't be read for that."""
    kind = path.suffix.lower()
    if kind in OFFICE and path.name.startswith("~$"):       # Office leaves these behind
        return ["the name of whoever had it open (a lock file: delete it)"]
    if not kind:
        with path.open("rb") as file:
            kind = ".jpg" if file.read(3) == b"\xff\xd8\xff" else ""
    if kind not in KNOWN or not path.stat().st_size:
        return []
    if kind in VIDEOS:
        with path.open("rb") as file, mmap.mmap(file.fileno(), 0, access=mmap.ACCESS_READ) as seen:
            return _video_facts(seen)
    return _facts(kind, path.read_bytes())


def _facts(kind: str, data: bytes, depth: int = 3) -> list[str]:
    if kind in PHOTOS:
        return _photo_facts(data)
    if kind in OFFICE:
        return _office_facts(data, depth)
    if kind == ".pdf":
        return _pdf_facts(data)
    if kind in VIDEOS:
        return _video_facts(data)
    if kind in TIFFS:
        return _exif(data)[0]
    start = _HEIF_EXIF.search(data)
    return _exif(data[start.end():])[0] if start else []


def cleaned(path: Path) -> bytes:
    """The file without its metadata, checked. Raises CannotClean rather than do half a job."""
    kind = path.suffix.lower()
    if kind in PHOTOS:
        data = _clean_photo(path.read_bytes())
    elif kind in OFFICE:
        data = _clean_office(path.read_bytes())
    elif kind in HEIF:
        raise CannotClean("export it as a JPEG first, then clean that")
    elif kind == ".pdf":
        raise CannotClean("clean the document it was made from, then export it again")
    else:
        raise CannotClean(f"no way to clean {kind or 'a file with no extension'}")
    left = _facts(kind, data)
    if left:
        raise CannotClean("this would still be in it: " + ", ".join(left))
    return data
