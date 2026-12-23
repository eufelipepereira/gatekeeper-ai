"""XML / SVG / HTML / CSV threat checks and text extraction."""
from __future__ import annotations

import csv
import io
import re
from html import unescape

from .findings import finding
from .injection import scan_text


def decode_text(data: bytes) -> str:
    for encoding in ("utf-8-sig", "cp1252"):
        try:
            return data.decode(encoding)
        except UnicodeDecodeError:
            continue
    return data.decode("utf-8", "ignore")


def scan_xml(text: str) -> list:
    findings = []
    start = text.upper().find("<!DOCTYPE")
    if start >= 0:
        # The internal subset [...] may contain '>' inside entity declarations,
        # so scan for the matching ']>' instead of the first '>'.
        subset = text.find("[", start)
        first_gt = text.find(">", start)
        if subset >= 0 and (first_gt < 0 or subset < first_gt) and "]>" in text[subset:]:
            end = text.find("]>", subset)
            block = text[start:end + 2] if end >= 0 else text[start:]
        else:
            end = text.find(">", start)
            block = text[start:end + 1] if end >= 0 else text[start:]
        if re.search(r"<!ENTITY[^>]+(SYSTEM|PUBLIC)", block, re.I):
            findings.append(finding(
                "xml_xxe", "critical", "XML external entity (XXE)",
                block[:180].replace("\n", " "),
                "XXE lets a document read local files or call internal URLs "
                "through the parser."))
        elif re.search(r"<!DOCTYPE[^>]+\b(SYSTEM|PUBLIC)\b", block, re.I):
            findings.append(finding(
                "xml_external_dtd", "high", "XML loads an external DTD",
                block[:180].replace("\n", " "),
                "External DTDs make parsing depend on attacker-controlled servers."))
        entities = re.findall(r"<!ENTITY\s+(\w+)\s+\"([^\"]*)\"", block)
        names = {name for name, _ in entities}
        chained = [name for name, value in entities
                   if any(f"&{other};" in value for other in names)]
        if len(entities) >= 3 and chained:
            findings.append(finding(
                "xml_billion_laughs", "critical",
                "XML entity expansion (billion laughs)",
                f"{len(entities)} entities, chained: {', '.join(chained[:4])}",
                "Nested entities expand exponentially inside the parser."))
    return findings


def scan_svg_html(text: str) -> list:
    findings = []
    if re.search(r"<script\b", text, re.I):
        findings.append(finding(
            "markup_script", "high", "Embedded <script> in markup",
            "<script> element present",
            "SVG/HTML uploads are a stored-XSS vector when previewed in a browser."))
    handlers = sorted(set(re.findall(r"\bon\w+\s*=", text, re.I)))
    if handlers:
        findings.append(finding(
            "markup_event_handler", "high", "Inline event handlers in markup",
            ", ".join(handlers[:5]),
            "on* attributes execute JavaScript when the file is rendered."))
    if re.search(r"(href|src)\s*=\s*[\"']\s*javascript:", text, re.I):
        findings.append(finding(
            "markup_javascript_url", "high", "javascript: URL in markup",
            "javascript: link present",
            "Clicking the link executes script in the viewer's context."))
    if re.search(r"<foreignObject\b", text, re.I):
        findings.append(finding(
            "svg_foreign_object", "medium", "SVG foreignObject element",
            "<foreignObject> present",
            "foreignObject embeds arbitrary HTML inside an image."))
    return findings


def scan_csv(text: str) -> list:
    findings = []
    sample = text[:4096]
    try:
        dialect = csv.Sniffer().sniff(sample, delimiters=",;\t")
    except csv.Error:
        dialect = csv.excel
    dangerous = []
    for row in csv.reader(io.StringIO(text), dialect):
        for cell in row:
            stripped = cell.lstrip("\t\r ")
            if not stripped:
                continue
            first = stripped[0]
            if first in "=+@" or (first == "-" and not re.match(r"-\d", stripped)):
                if re.search(r"[A-Za-z(]", stripped[1:]):
                    dangerous.append(stripped[:60])
    if dangerous:
        findings.append(finding(
            "csv_formula_injection", "high", "Spreadsheet formula injection",
            "; ".join(dangerous[:3]),
            "Cells starting with = + - @ execute as formulas when the CSV is "
            "opened in a spreadsheet."))
    return findings


def extract_markup_text(text: str) -> str:
    text = re.sub(r"(?is)<(script|style)\b.*?</\1>", " ", text)
    text = re.sub(r"(?i)</(p|div|li|tr|h[1-6]|section|article)>", "\n", text)
    text = re.sub(r"<[^>]+>", " ", text)
    return unescape(text)


def extract_xml_text(text: str) -> str:
    text = re.sub(r"(?s)<!DOCTYPE.*?>", " ", text)
    nodes = re.findall(r">([^<]+)<", text)
    return "\n".join(unescape(n).strip() for n in nodes if n.strip())


def scan_markup(text: str, detected: str) -> list:
    findings = []
    if detected in ("xml", "svg"):
        findings.extend(scan_xml(text))
    if detected in ("svg", "html", "xml"):
        findings.extend(scan_svg_html(text))
    findings.extend(scan_text(extract_markup_text(text), source="markup text"))
    return findings
