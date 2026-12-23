"""Magic-byte identity checks: what a file is vs what it claims to be."""
from __future__ import annotations

import os

from .findings import finding

EXTENSION_FORMATS = {
    ".pdf": "pdf",
    ".docx": "zip", ".xlsx": "zip", ".pptx": "zip", ".zip": "zip",
    ".odt": "zip", ".ods": "zip", ".epub": "zip",
    ".png": "png", ".jpg": "jpeg", ".jpeg": "jpeg", ".gif": "gif",
    ".xml": "xml", ".svg": "svg", ".html": "html", ".htm": "html",
    ".csv": "text", ".txt": "text", ".md": "text", ".json": "text",
    ".exe": "executable", ".dll": "executable",
}

# Families that may legitimately stand in for each other.
COMPATIBLE = {
    "zip": {"zip"},
    "xml": {"xml", "svg", "html"},
    "svg": {"svg", "xml"},
    "html": {"html", "xml"},
    "text": {"text", "xml", "html", "svg"},
}


def detect_format(data: bytes) -> str:
    if data.startswith(b"%PDF-"):
        return "pdf"
    if data[:4] in (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08"):
        return "zip"
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "png"
    if data.startswith(b"\xff\xd8\xff"):
        return "jpeg"
    if data[:6] in (b"GIF87a", b"GIF89a"):
        return "gif"
    if data.startswith(b"MZ"):
        return "executable"
    if data.startswith(b"\x7fELF"):
        return "executable"
    head = data[:4096].decode("utf-8", "ignore").lstrip("\ufeff \t\r\n").lower()
    if head.startswith("<?xml"):
        return "svg" if "<svg" in head else "xml"
    if head.startswith(("<!doctype html", "<html")):
        return "html"
    if head.startswith("<svg"):
        return "svg"
    if head.startswith("<"):
        return "xml"
    sample = data[:8192]
    if sample:
        printable = sum(1 for b in sample if b in (9, 10, 13) or 32 <= b < 127 or b >= 128)
        if printable / len(sample) > 0.92 and b"\x00" not in sample:
            return "text"
    return "unknown"


def scan_identity(filename: str, data: bytes, detected: str, max_bytes: int) -> list:
    findings = []
    if len(data) > max_bytes:
        findings.append(finding(
            "file_too_large", "high", "File exceeds the configured size limit",
            f"{len(data)} bytes > limit {max_bytes}",
            "Oversized uploads are a cheap denial-of-service against parsers and AI pipelines."))
    ext = os.path.splitext(filename)[1].lower()
    expected = EXTENSION_FORMATS.get(ext)
    if expected and detected != "unknown":
        allowed = COMPATIBLE.get(expected, {expected})
        if detected not in allowed:
            severity = "critical" if detected == "executable" else "high"
            findings.append(finding(
                "extension_mismatch", severity,
                "File content does not match its extension",
                f"{filename} claims {expected}, magic bytes say {detected}",
                "Disguised files bypass extension allowlists and reach parsers that trust the name."))
    elif ext and not expected:
        findings.append(finding(
            "unknown_extension", "low", "Unrecognized file extension", ext,
            "The Gatekeeper has no dedicated scanner for this extension."))
    if detected == "unknown":
        findings.append(finding(
            "unknown_format", "medium", "File format could not be identified",
            f"{len(data)} bytes, no known signature",
            "Unidentified binary content should not be fed to an AI pipeline blind."))
    # Polyglots: a second format hiding inside the first.
    polyglot = None
    if detected == "pdf" and b"PK\x03\x04" in data[8:]:
        polyglot = "PDF containing a ZIP signature"
    elif detected == "zip" and b"%PDF-" in data[4:]:
        polyglot = "ZIP containing a PDF signature"
    elif detected in ("gif", "png", "jpeg") and (
            b"<script" in data.lower() or b"<?php" in data.lower() or b"<html" in data.lower()):
        polyglot = f"{detected.upper()} containing HTML/script content"
    elif detected == "text" and data.lstrip().startswith(b"MZ"):
        polyglot = "text file starting with an executable header"
    if polyglot:
        findings.append(finding(
            "polyglot_file", "high", "Possible polyglot file", polyglot,
            "One file that is valid in two formats can pass one checker and execute in another."))
    return findings
