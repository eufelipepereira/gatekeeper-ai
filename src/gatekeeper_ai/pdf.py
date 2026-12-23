"""Minimal, defensive PDF inspection and text extraction (stdlib only).

This is not a full PDF renderer. It walks raw objects and FlateDecode
streams, which is enough to spot active content and pull the text layer out
of ordinary documents. Encrypted or exotic PDFs may yield little text; the
optimizer reports that honestly instead of inventing content.
"""
from __future__ import annotations

import re
import zlib

from .findings import finding
from .injection import scan_text

_STREAM_RE = re.compile(rb"stream\r?\n(.*?)\r?\nendstream", re.S)
_LITERAL_RE = re.compile(rb"\((?:\\.|[^\\()])*\)", re.S)


def _streams(data: bytes):
    """Yield (decoded_bytes, ok) for every stream in the file."""
    for match in _STREAM_RE.finditer(data):
        raw = match.group(1)
        try:
            yield zlib.decompress(raw), True
        except zlib.error:
            # Uncompressed stream or a filter we do not implement.
            yield raw, False


def _decode_literal(raw: bytes) -> str:
    body = raw[1:-1]
    body = body.replace(b"\\(", b"(").replace(b"\\)", b")").replace(b"\\\\", b"\\")
    body = re.sub(rb"\\[nrtbf]", b" ", body)
    if body.startswith(b"\xfe\xff"):
        return body[2:].decode("utf-16-be", "ignore")
    return body.decode("cp1252", "ignore")


def _decode_hex(raw: bytes) -> str:
    hex_digits = re.sub(rb"[^0-9a-fA-F]", b"", raw)
    if len(hex_digits) % 2:
        hex_digits += b"0"
    try:
        body = bytes.fromhex(hex_digits.decode("ascii"))
    except ValueError:
        return ""
    if body.startswith(b"\xfe\xff"):
        return body[2:].decode("utf-16-be", "ignore")
    return body.decode("cp1252", "ignore")


def extract_pdf_text(data: bytes) -> str:
    pages = []
    for stream, _ok in _streams(data):
        if b"Tj" not in stream and b"TJ" not in stream:
            continue
        pieces = []
        # Tokenize text-showing operations in order.
        token_re = re.compile(
            rb"\((?:\\.|[^\\()])*\)\s*Tj|\[(?:\\.|[^\]])*\]\s*TJ|"
            rb"<([0-9a-fA-F\s]+)>\s*Tj|T\*|[-0-9.]+\s+[-0-9.]+\s+Td")
        for match in token_re.finditer(stream):
            token = match.group(0)
            if token.endswith(b"Tj") and token.startswith(b"("):
                pieces.append(_decode_literal(token[: token.rfind(b")") + 1]))
            elif token.endswith(b"TJ"):
                for literal in _LITERAL_RE.findall(token):
                    pieces.append(_decode_literal(literal))
                pieces.append(" ")
            elif match.group(1) is not None:
                pieces.append(_decode_hex(match.group(1)))
            else:
                pieces.append("\n")
        text = "".join(pieces).strip()
        if text:
            pages.append(text)
    return "\n\n".join(pages)


def _metadata_strings(data: bytes) -> dict:
    found = {}
    for key in (b"Title", b"Author", b"Keywords", b"Subject", b"Creator", b"Producer"):
        match = re.search(rb"/" + key + rb"\s*(\((?:\\.|[^\\()])*\))", data)
        if match:
            found[key.decode()] = _decode_literal(match.group(1))
    return found


def scan_pdf(data: bytes) -> list:
    findings = []
    decoded_streams = list(_streams(data))
    searchable = data + b"\n" + b"\n".join(s for s, _ in decoded_streams)
    failed = sum(1 for _s, ok in decoded_streams if not ok and len(_s) > 64)

    def has(pattern: bytes) -> bool:
        return re.search(pattern, searchable) is not None

    if has(rb"/JavaScript\b") or has(rb"/JS\s*[<(]"):
        findings.append(finding(
            "pdf_javascript", "critical", "PDF contains JavaScript",
            "/JavaScript or /JS action present",
            "Script inside a document is active content; AI ingestion never needs it."))
    if has(rb"/OpenAction\b"):
        findings.append(finding(
            "pdf_open_action", "high", "PDF runs an action when opened",
            "/OpenAction present",
            "Automatic actions are how armed PDFs trigger without a click."))
    if has(rb"/AA\s*<<"):
        findings.append(finding(
            "pdf_additional_actions", "high", "PDF has additional automatic actions",
            "/AA dictionary present",
            "Page/field triggers can chain into script or launch actions."))
    if has(rb"/Launch\b"):
        findings.append(finding(
            "pdf_launch_action", "critical", "PDF tries to launch an external program",
            "/Launch action present",
            "Launch actions start local applications from a document."))
    if has(rb"/EmbeddedFiles?\b"):
        findings.append(finding(
            "pdf_embedded_file", "high", "PDF carries an embedded file",
            "/EmbeddedFile present",
            "Attachments inside PDFs smuggle payloads past extension checks."))
    uris = sorted(set(re.findall(rb"/URI\s*\(([^)]{1,200})\)", searchable)))
    if uris:
        findings.append(finding(
            "pdf_uri_actions", "low", "PDF contains clickable URI actions",
            "; ".join(u.decode("cp1252", "ignore") for u in uris[:3]),
            "Links are normal in documents, but worth listing for review."))
    if has(rb"/Encrypt\b"):
        findings.append(finding(
            "pdf_encrypted", "medium", "PDF is encrypted",
            "/Encrypt dictionary present",
            "Encrypted content cannot be fully inspected before ingestion."))
    object_count = len(re.findall(rb"\d+\s+\d+\s+obj\b", data))
    if object_count > 10000:
        findings.append(finding(
            "pdf_excessive_objects", "medium", "PDF has an excessive object count",
            f"{object_count} objects",
            "Object floods exhaust naive parsers."))
    if failed > 3:
        findings.append(finding(
            "pdf_unreadable_streams", "low", "Some PDF streams could not be decoded",
            f"{failed} streams",
            "Undecodable streams may hide content from inspection."))
    metadata = _metadata_strings(data)
    for key, value in metadata.items():
        findings.extend(scan_text(value, source=f"PDF metadata /{key}"))
    annotations = re.findall(rb"/Contents\s*(\((?:\\.|[^\\()])*\))", searchable)
    for raw in annotations[:20]:
        findings.extend(scan_text(_decode_literal(raw), source="PDF annotation"))
    findings.extend(scan_text(extract_pdf_text(data), source="PDF text layer"))
    return findings
