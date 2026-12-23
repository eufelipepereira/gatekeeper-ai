"""ZIP-container inspection (Office documents) and text extraction."""
from __future__ import annotations

import io
import re
import zipfile
from html import unescape

from .findings import finding
from .injection import scan_text


def _open(data: bytes):
    try:
        return zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile:
        return None


def scan_zip(data: bytes, max_uncompressed: int = 500 * 1024 * 1024) -> list:
    findings = []
    archive = _open(data)
    if archive is None:
        return [finding("zip_unreadable", "medium", "ZIP container could not be opened",
                        "bad central directory",
                        "Corrupt containers crash naive ingestion parsers.")]
    infos = archive.infolist()
    total_uncompressed = sum(i.file_size for i in infos)
    total_compressed = sum(i.compress_size for i in infos) or 1
    ratio = total_uncompressed / total_compressed
    if len(infos) > 10000:
        findings.append(finding(
            "zip_too_many_entries", "high", "ZIP has an excessive entry count",
            f"{len(infos)} entries", "Entry floods exhaust extractors."))
    if total_uncompressed > max_uncompressed or (ratio > 100 and total_uncompressed > 1024 * 1024):
        findings.append(finding(
            "zip_bomb", "critical", "Possible zip bomb",
            f"{total_uncompressed} bytes uncompressed, ratio {ratio:.0f}:1",
            "Decompression bombs turn a small upload into disk/memory exhaustion."))
    names = [i.filename for i in infos]
    traversal = [n for n in names if n.startswith(("/", "\\")) or "../" in n.replace("\\", "/")]
    if traversal:
        findings.append(finding(
            "zip_path_traversal", "high", "ZIP entries escape the extraction folder",
            "; ".join(traversal[:3]),
            "Path traversal entries overwrite files outside the sandbox (Zip Slip)."))
    if any(n.lower().endswith("vbaproject.bin") for n in names):
        findings.append(finding(
            "office_macro", "critical", "Office document contains macros",
            "vbaProject.bin present",
            "Macros are executable code inside a document; AI ingestion never needs them."))
    if any("/embeddings/" in n.lower() for n in names):
        findings.append(finding(
            "office_ole_embedding", "high", "Office document embeds OLE objects",
            "; ".join(n for n in names if "/embeddings/" in n.lower())[:200],
            "Embedded objects can carry executables inside a harmless-looking file."))
    if any("externallinks/" in n.lower() for n in names):
        findings.append(finding(
            "office_external_link", "medium", "Office document links to external data",
            "externalLinks part present",
            "External links make the document phone home when opened."))
    for info in infos:
        if info.filename.lower().endswith(".rels") and info.file_size < 256 * 1024:
            try:
                rels = archive.read(info.filename).decode("utf-8", "ignore")
            except (KeyError, RuntimeError, zipfile.BadZipFile):
                continue
            if 'TargetMode="External"' in rels:
                targets = re.findall(r'Target="([^"]{1,160})"', rels)
                findings.append(finding(
                    "office_external_reference", "high",
                    "Office document references external resources",
                    "; ".join(targets[:3]),
                    "External relationships can fetch attacker content or leak "
                    "that the document was opened."))
                break
    return findings


def _xml_text(xml: str, paragraph_tag: str | None = None) -> str:
    if paragraph_tag:
        xml = re.sub(rf"</{paragraph_tag}>", "\n", xml)
    xml = re.sub(r"<[^>]+>", " ", xml)
    return unescape(xml)


def extract_office_text(data: bytes) -> str:
    archive = _open(data)
    if archive is None:
        return ""
    names = set(archive.namelist())
    parts = []
    if "word/document.xml" in names:  # DOCX
        xml = archive.read("word/document.xml").decode("utf-8", "ignore")
        parts.append(_xml_text(xml, "w:p"))
    if "xl/sharedStrings.xml" in names:  # XLSX
        xml = archive.read("xl/sharedStrings.xml").decode("utf-8", "ignore")
        parts.extend(re.findall(r"<t[^>]*>(.*?)</t>", xml, re.S))
        parts = [unescape(p) for p in parts]
    for name in sorted(names):
        if re.match(r"xl/worksheets/sheet\d+\.xml$", name):
            xml = archive.read(name).decode("utf-8", "ignore")
            inline = re.findall(r"<t[^>]*>(.*?)</t>", xml, re.S)
            parts.extend(unescape(p) for p in inline)
    if "ppt/slides/slide1.xml" in names or any(n.startswith("ppt/slides/") for n in names):
        for name in sorted(n for n in names if n.startswith("ppt/slides/slide")):
            xml = archive.read(name).decode("utf-8", "ignore")
            parts.append(_xml_text(xml, "a:p"))
    return "\n".join(p.strip() for p in parts if p and p.strip())


def scan_office_text(data: bytes) -> list:
    return scan_text(extract_office_text(data), source="Office document text")
