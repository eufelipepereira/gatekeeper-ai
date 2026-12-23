"""Extract once, clean repetition, chunk with token estimates, cache by hash.

The token waste this kills: pipelines that re-send the raw document to the
model on every question, headers/footers repeated on every page, and the
same file being re-indexed because nobody hashed it.
"""
from __future__ import annotations

import hashlib
import json
import math
import os
import re
from collections import Counter
from dataclasses import dataclass, field

from .identity import detect_format
from .markup import decode_text, extract_markup_text, extract_xml_text
from .office import extract_office_text
from .pdf import extract_pdf_text

CACHE_VERSION = "1"


def estimate_tokens(text: str) -> int:
    """Rough estimate (~4 chars/token, PT text tokenizes a bit denser).

    Documented as an estimate: good for budgeting and savings reports,
    not a substitute for the provider's tokenizer.
    """
    if not text:
        return 0
    words = len(text.split())
    return max(1, math.ceil(max(len(text) / 4.0, words * 1.33)))


def extract_text(data: bytes, detected: str | None = None) -> str:
    detected = detected or detect_format(data)
    if detected == "pdf":
        return extract_pdf_text(data)
    if detected == "zip":
        return extract_office_text(data)
    text = decode_text(data)
    if detected in ("html", "svg"):
        return extract_markup_text(text)
    if detected == "xml":
        return extract_xml_text(text)
    return text


def clean_text(raw: str) -> str:
    text = raw.replace("\r\n", "\n").replace("\r", "\n")
    for char in ("\u200b", "\u200c", "\u200d", "\ufeff", "\u2060"):
        text = text.replace(char, "")
    lines = [re.sub(r"[ \t]+", " ", line).strip() for line in text.split("\n")]
    # Drop standalone page numbers.
    lines = [l for l in lines if not re.fullmatch(r"(p[áa]gina|page)?\s*\d{1,4}", l, re.I)]
    # Repeated short lines are headers/footers: keep the first occurrence only.
    counts = Counter(l for l in lines if l and len(l) <= 120)
    seen_repeated = set()
    kept = []
    for line in lines:
        if line and counts[line] >= 3:
            if line in seen_repeated:
                continue
            seen_repeated.add(line)
        kept.append(line)
    # Paragraph-level dedupe, collapse blank runs.
    paragraphs = []
    seen = set()
    for block in re.split(r"\n\s*\n", "\n".join(kept)):
        block = "\n".join(l for l in block.split("\n") if l.strip()).strip()
        if not block:
            continue
        key = re.sub(r"\s+", " ", block.lower())
        if key in seen:
            continue
        seen.add(key)
        paragraphs.append(block)
    return "\n\n".join(paragraphs).strip()


def chunk_text(markdown: str, chunk_tokens: int = 800, overlap_tokens: int = 80) -> list:
    paragraphs = [p for p in markdown.split("\n\n") if p.strip()]
    # Hard-split paragraphs that alone exceed the target.
    units = []
    for paragraph in paragraphs:
        if estimate_tokens(paragraph) <= chunk_tokens:
            units.append(paragraph)
            continue
        words = paragraph.split()
        current = []
        for word in words:
            current.append(word)
            if estimate_tokens(" ".join(current)) >= chunk_tokens:
                units.append(" ".join(current))
                current = []
        if current:
            units.append(" ".join(current))
    chunks = []
    current: list = []
    for unit in units:
        candidate = "\n\n".join(current + [unit])
        if current and estimate_tokens(candidate) > chunk_tokens:
            chunks.append("\n\n".join(current))
            # Overlap: carry trailing units within the overlap budget.
            carry, budget = [], overlap_tokens
            for previous in reversed(current):
                cost = estimate_tokens(previous)
                if cost > budget:
                    break
                carry.insert(0, previous)
                budget -= cost
            current = carry + [unit]
            if estimate_tokens("\n\n".join(current)) > chunk_tokens and len(current) > 1:
                current = [unit]
        else:
            current.append(unit)
    if current:
        chunks.append("\n\n".join(current))
    return [
        {"index": i, "text": text, "tokenEstimate": estimate_tokens(text)}
        for i, text in enumerate(chunks)
    ]


@dataclass
class OptimizeResult:
    filename: str
    sha256: str
    markdown: str
    chunks: list = field(default_factory=list)
    raw_token_estimate: int = 0
    token_estimate: int = 0
    cached: bool = False

    @property
    def savings_percent(self) -> float:
        if not self.raw_token_estimate:
            return 0.0
        return round(100 * (1 - self.token_estimate / self.raw_token_estimate), 1)

    def to_dict(self) -> dict:
        return {
            "filename": self.filename,
            "sha256": self.sha256,
            "markdown": self.markdown,
            "chunks": self.chunks,
            "chunkCount": len(self.chunks),
            "rawTokenEstimate": self.raw_token_estimate,
            "tokenEstimate": self.token_estimate,
            "savingsPercent": self.savings_percent,
            "cached": self.cached,
        }


def optimize_bytes(filename: str, data: bytes, chunk_tokens: int = 800,
                   overlap_tokens: int = 80, cache_dir: str | None = None) -> OptimizeResult:
    digest = hashlib.sha256(data).hexdigest()
    cache_path = None
    if cache_dir:
        os.makedirs(cache_dir, exist_ok=True)
        key = hashlib.sha256(
            f"{CACHE_VERSION}:{digest}:{chunk_tokens}:{overlap_tokens}".encode()).hexdigest()
        cache_path = os.path.join(cache_dir, f"{key}.json")
        if os.path.exists(cache_path):
            with open(cache_path, encoding="utf-8") as handle:
                stored = json.load(handle)
            return OptimizeResult(
                filename=filename, sha256=digest, markdown=stored["markdown"],
                chunks=stored["chunks"], raw_token_estimate=stored["rawTokenEstimate"],
                token_estimate=stored["tokenEstimate"], cached=True)
    raw = extract_text(data)
    markdown = clean_text(raw)
    result = OptimizeResult(
        filename=filename, sha256=digest, markdown=markdown,
        chunks=chunk_text(markdown, chunk_tokens, overlap_tokens),
        raw_token_estimate=estimate_tokens(raw),
        token_estimate=estimate_tokens(markdown))
    if cache_path:
        payload = result.to_dict()
        payload.pop("cached", None)
        with open(cache_path, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, ensure_ascii=False)
    return result


def optimize_file(path: str, **kwargs) -> OptimizeResult:
    with open(path, "rb") as handle:
        return optimize_bytes(os.path.basename(path), handle.read(), **kwargs)
