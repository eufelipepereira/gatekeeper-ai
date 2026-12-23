"""Orchestrates identity + per-format scanners into one verdict."""
from __future__ import annotations

import hashlib
import os

from .findings import ScanResult
from .identity import detect_format, scan_identity
from .injection import scan_text
from .markup import decode_text, scan_csv, scan_markup
from .office import scan_office_text, scan_zip
from .optimizer import optimize_bytes
from .pdf import scan_pdf

DEFAULT_MAX_BYTES = 25 * 1024 * 1024


def scan_bytes(filename: str, data: bytes, max_bytes: int = DEFAULT_MAX_BYTES,
               quarantine_at: int = 30, block_at: int = 70) -> ScanResult:
    detected = detect_format(data)
    result = ScanResult(
        filename=filename, detected_format=detected, size_bytes=len(data),
        sha256=hashlib.sha256(data).hexdigest(),
        quarantine_at=quarantine_at, block_at=block_at)
    result.findings.extend(scan_identity(filename, data, detected, max_bytes))
    ext = os.path.splitext(filename)[1].lower()
    if detected == "pdf":
        result.findings.extend(scan_pdf(data))
    elif detected == "zip":
        result.findings.extend(scan_zip(data))
        result.findings.extend(scan_office_text(data))
    elif detected in ("xml", "svg", "html"):
        result.findings.extend(scan_markup(decode_text(data), detected))
    elif detected == "text":
        text = decode_text(data)
        if ext == ".csv" or text.count(",") + text.count(";") > 3:
            result.findings.extend(scan_csv(text))
        result.findings.extend(scan_text(text))
    # Dedupe identical findings (same code + evidence) from overlapping scans.
    seen, unique = set(), []
    for item in result.findings:
        key = (item.code, item.evidence)
        if key not in seen:
            seen.add(key)
            unique.append(item)
    result.findings = sorted(unique, key=lambda f: -f.points)
    return result


def scan_file(path: str, **kwargs) -> ScanResult:
    with open(path, "rb") as handle:
        return scan_bytes(os.path.basename(path), handle.read(), **kwargs)


def check_bytes(filename: str, data: bytes, chunk_tokens: int = 800,
                overlap_tokens: int = 80, cache_dir: str | None = None,
                **scan_kwargs) -> dict:
    """Scan, then optimize only what is allowed through the gate."""
    scan = scan_bytes(filename, data, **scan_kwargs)
    payload = {"verdict": scan.verdict, "riskScore": scan.risk_score,
               "scan": scan.to_dict(), "optimized": None}
    if scan.verdict != "block":
        optimized = optimize_bytes(filename, data, chunk_tokens=chunk_tokens,
                                   overlap_tokens=overlap_tokens, cache_dir=cache_dir)
        payload["optimized"] = optimized.to_dict()
    return payload


def check_file(path: str, **kwargs) -> dict:
    with open(path, "rb") as handle:
        return check_bytes(os.path.basename(path), handle.read(), **kwargs)
