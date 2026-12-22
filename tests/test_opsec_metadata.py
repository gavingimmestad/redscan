"""Hidden data in photos, PDFs and Office files: found, and gone from the clean copy."""

import io
import struct
import zipfile
import zlib

import pytest

from redscan.opsec import metadata
from redscan.opsec.metadata import CannotClean, cleaned, inspect


def tiff(orientation: int = 6) -> bytes:
    """EXIF with a camera, an orientation and a GPS latitude."""
    main = 2 + 3 * 12 + 4
    model_at, gps_at = 8 + main, 8 + main + 10
    entries = struct.pack(">HHII", 0x0110, 2, 10, model_at) \
        + struct.pack(">HHIHH", 0x0112, 3, 1, orientation, 0) \
        + struct.pack(">HHII", 0x8825, 4, 1, gps_at)
    gps = struct.pack(">HHHII", 1, 2, 5, 3, gps_at + 18) + bytes(4) + struct.pack(">6I", *[1] * 6)
    return b"MM\0*\0\0\0\x08\0\x03" + entries + bytes(4) + b"iPhone 14\0" + gps


def segment(marker: int, body: bytes) -> bytes:
    return bytes([0xFF, marker]) + struct.pack(">H", len(body) + 2) + body


PICTURE = segment(0xDA, b"\x01\x01\0\0?\0") + b"pixels\xff\0more\xff\xd0pixels"
JFIF, ICC = segment(0xE0, b"JFIF\0\x01\x01\0\0\x01\0\x01\0\0"), segment(0xE2, b"ICC_PROFILE\0rgb")


def jpeg(orientation: int = 6) -> bytes:
    return (b"\xff\xd8" + JFIF + segment(0xE1, b"Exif\0\0" + tiff(orientation))
            + segment(0xE1, b"http://ns.adobe.com/xap/1.0/\0<x/>") + segment(0xFE, b"hello") + ICC
            + segment(0xE2, b"MPF\0second photo") + PICTURE + b"\xff\xd9" + b"SECRET TRAILER")


def chunk(name: bytes, body: bytes) -> bytes:
    return struct.pack(">I", len(body)) + name + body + struct.pack(">I", zlib.crc32(name + body))


def saved(tmp_path, name: str, data: bytes):
    path = tmp_path / name
    path.write_bytes(data)
    return path


def test_a_photo_says_where_and_with_what_it_was_taken(tmp_path):
    assert inspect(saved(tmp_path, "a.jpg", jpeg())) == [
        "GPS position", "camera: iPhone 14", "XMP metadata", "a comment"]


def test_a_clean_jpeg_keeps_its_picture_colours_and_way_up_only(tmp_path):
    data = cleaned(saved(tmp_path, "a.jpg", jpeg()))
    assert data.startswith(b"\xff\xd8" + JFIF) and data.endswith(ICC + PICTURE + b"\xff\xd9")
    assert not any(word in data for word in (b"iPhone", b"adobe", b"hello", b"SECRET", b"MPF"))
    turn = data[data.index(b"Exif\0\0") + 6:]
    assert metadata._exif(turn) == ([], 6)
    assert b"Exif" not in cleaned(saved(tmp_path, "b.jpg", jpeg(orientation=1)))


def test_a_clean_png_loses_its_text_and_position(tmp_path):
    path = saved(tmp_path, "a.png", b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", bytes(13))
                 + chunk(b"tEXt", b"parameters\0a prompt") + chunk(b"eXIf", tiff())
                 + chunk(b"IDAT", b"pixels") + chunk(b"IEND", b"") + b"trailer")
    assert inspect(path) == ["text: parameters", "GPS position", "camera: iPhone 14"]
    data = cleaned(path)
    assert chunk(b"IDAT", b"pixels") in data and data.endswith(chunk(b"IEND", b""))
    assert b"prompt" not in data and b"iPhone" not in data and b"eXIf" in data


def test_a_clean_webp_loses_its_exif_and_the_flags_for_it(tmp_path):
    def part(name, body):
        return name + struct.pack("<I", len(body)) + body + b"\0" * (len(body) % 2)
    body = part(b"VP8X", b"\x1c" + bytes(9)) + part(b"VP8 ", b"pixel") \
        + part(b"EXIF", tiff(orientation=1)) + part(b"XMP ", b"<x/>")
    path = saved(tmp_path, "a.webp", b"RIFF" + struct.pack("<I", len(body) + 4) + b"WEBP" + body)
    assert inspect(path) == ["GPS position", "camera: iPhone 14", "XMP metadata"]
    data = cleaned(path)
    assert data[12:] == part(b"VP8X", b"\x10" + bytes(9)) + part(b"VP8 ", b"pixel")
    assert struct.unpack_from("<I", data, 4)[0] == len(data) - 8


def office(**parts: bytes) -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, body in parts.items():
            archive.writestr(name, body)
    return out.getvalue()


def test_an_office_file_loses_its_names_and_keeps_its_words(tmp_path):
    path = saved(tmp_path, "a.docx", office(**{
        "docProps/core.xml": b"<c><dc:creator>Jo Doe</dc:creator><cp:lastModifiedBy>Al"
                             b"</cp:lastModifiedBy></c>",
        "docProps/app.xml": b"<Manager/>\n <Company> </Company>",
        "word/document.xml": b'<w:ins w:id="1" w:author="Jo Doe">Jo Doe wrote this</w:ins>',
        "word/media/image1.jpeg": jpeg()}))
    assert inspect(path)[:4] == ["author: Jo Doe", "author: Al", "comment or edit by: Jo Doe",
                                 "GPS position (in word/media/image1.jpeg)"]
    with zipfile.ZipFile(io.BytesIO(cleaned(path))) as archive:
        assert archive.read("word/document.xml") == \
            b'<w:ins w:id="1" w:author="Author">Jo Doe wrote this</w:ins>'
        assert b"Jo" not in archive.read("docProps/core.xml")
        assert b"iPhone" not in archive.read("word/media/image1.jpeg")
        assert {item.date_time[0] for item in archive.infolist()} == {1980}


def test_a_workbook_does_not_say_where_it_was_saved(tmp_path):
    path = saved(tmp_path, "a.xlsx", office(**{
        "xl/workbook.xml": rb'<x15ac:absPath url="C:\Users\jo\Desk\" xmlns:x15ac="x"/>'}))
    assert inspect(path) == ["saved in: C:\\Users\\jo\\Desk\\"]
    assert b"jo" not in zipfile.ZipFile(io.BytesIO(cleaned(path))).read("xl/workbook.xml")


@pytest.mark.parametrize("body", [
    b"%PDF-1.4\n1 0 obj <</Author (Jo \\(JD\\) Doe)>>",
    b"%PDF-1.4\n1 0 obj <</Author <" + "\ufeffJo (JD) Doe".encode("utf-16-be").hex().encode()
    + b">>>",
    b"%PDF-1.5\n1 0 obj <</Type /ObjStm /Length 9>>\nstream\n"
    + zlib.compress(b"<</Author (Jo \\(JD\\) Doe)>>") + b"\nendstream",
    b"%PDF-1.4\n<dc:creator><rdf:Seq><rdf:li>Jo (JD) Doe</rdf:li></rdf:Seq></dc:creator>",
])
def test_a_pdf_author_is_found_however_it_is_stored(tmp_path, body):
    path = saved(tmp_path, "a.pdf", body)
    assert inspect(path) == ["author: Jo (JD) Doe"]
    with pytest.raises(CannotClean):
        cleaned(path)


def test_an_iphone_photo_and_video_give_their_position(tmp_path):
    heic = saved(tmp_path, "a.heic", b"\0\0\0\x18ftypheic" + bytes(20) + b"Exif\0\0" + tiff())
    assert inspect(heic) == ["GPS position", "camera: iPhone 14"]
    video = saved(tmp_path, "a.MOV", b"....com.apple.quicktime.location.ISO6709....")
    assert inspect(video) == ["GPS position"]


@pytest.mark.parametrize("name, data", [
    ("cut.jpg", jpeg()[:60]), ("half.jpg", jpeg()[:-25]),
    ("cut.png", b"\x89PNG\r\n\x1a\n\0\0\xff\xffIDATxx"),
    ("text.png", b"not a picture"), ("text.docx", b"not a zip"),
])
def test_what_cannot_be_read_is_refused_not_passed(tmp_path, name, data):
    with pytest.raises(CannotClean):
        cleaned(saved(tmp_path, name, data))
