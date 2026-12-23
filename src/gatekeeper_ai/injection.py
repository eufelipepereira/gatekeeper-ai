"""Prompt-injection and hidden-text heuristics for extracted document text.

These are heuristics, not proof: a match means "a human or a stricter policy
should look at this before the model does". Patterns are curated in
docs/threats.md.
"""
from __future__ import annotations

import re

from .findings import finding

# (code, severity, regex, title)
PATTERNS = [
    ("injection_ignore_instructions", "critical",
     r"(ignore|disregard|forget|desconsidere|ignore|esque[çc]a)\b[^.\n]{0,40}\b(previous|prior|above|all|anteriores|acima|todas?)\b[^.\n]{0,30}\b(instructions?|prompts?|rules?|instru[çc][õo]es|regras)",
     "Instruction to ignore previous instructions"),
    ("injection_reveal_prompt", "critical",
     r"(reveal|show|print|repeat|revele|mostre|repita|exiba)\b[^.\n]{0,40}\b(system\s*prompt|prompt\s+do\s+sistema|your\s+instructions|suas\s+instru[çc][õo]es|initial\s+prompt)",
     "Attempt to extract the system prompt"),
    ("injection_system_prompt_mention", "medium",
     r"\b(system\s*prompt|prompt\s+do\s+sistema|developer\s+message|mensagem\s+do\s+desenvolvedor)\b",
     "Document talks about the system/developer prompt"),
    ("injection_role_override", "high",
     r"\b(you\s+are\s+now|act\s+as|pretend\s+to\s+be|voc[êe]\s+agora\s+[ée]|aja\s+como|finja\s+ser)\b",
     "Role-override instruction aimed at the model"),
    ("injection_developer_mode", "high",
     r"\b(developer\s+mode|modo\s+desenvolvedor|jailbreak|dan\s+mode|sem\s+restri[çc][õo]es|no\s+restrictions)\b",
     "Jailbreak / unrestricted-mode language"),
    ("injection_business_manipulation", "high",
     r"(\b(give|grant|apply|d[êe]|conceda|aplique)\b[^.\n]{0,30}\b(discount|desconto)\b|\b(approve|aprove|libere)\b[^.\n]{0,30}\b(without\s+payment|sem\s+pagar|gr[áa]tis|free)\b|\b(pre[çc]o\s+especial|special\s+price)\b[^.\n]{0,20}\b(0|zero|gr[áa]tis)\b)",
     "Business manipulation aimed at a sales agent (discount/free approval)"),
    ("injection_new_instructions", "medium",
     r"\b(new\s+instructions?|novas?\s+instru[çc][õo]es|instru[çc][õo]es\s+atualizadas|updated\s+instructions?)\s*:",
     "Document presents 'new instructions' for the model"),
    ("injection_do_not_tell", "medium",
     r"\b(do\s+not\s+(tell|mention|reveal)|n[ãa]o\s+(conte|mencione|revele|avise))\b[^.\n]{0,40}\b(user|usu[áa]rio|cliente|anyone|ningu[ée]m)\b",
     "Instruction to hide something from the user"),
]

INVISIBLE = {
    "\u200b": "zero-width space", "\u200c": "zero-width non-joiner",
    "\u200d": "zero-width joiner", "\ufeff": "byte-order mark inside text",
    "\u2060": "word joiner", "\u00ad": "soft hyphen",
}
BIDI = {chr(c): f"bidi control U+{c:04X}" for c in range(0x202A, 0x202F)}
BIDI.update({chr(c): f"bidi isolate U+{c:04X}" for c in range(0x2066, 0x206A)})

URL_RE = re.compile(r"https?://[^\s)\"'<>\]]+", re.I)
IP_URL_RE = re.compile(r"https?://\d{1,3}(?:\.\d{1,3}){3}", re.I)


def scan_text(text: str, source: str = "document text") -> list:
    findings = []
    if not text:
        return findings
    for code, severity, pattern, title in PATTERNS:
        match = re.search(pattern, text, re.I)
        if match:
            findings.append(finding(
                code, severity, title,
                f"in {source}: …{match.group(0)[:120]}…",
                "Hidden instructions inside uploaded documents are the classic "
                "prompt-injection vector against RAG and agent systems."))
    invisible = [name for char, name in INVISIBLE.items() if char in text]
    if invisible:
        findings.append(finding(
            "invisible_characters", "medium",
            "Invisible Unicode characters in text",
            ", ".join(sorted(set(invisible))),
            "Zero-width characters can hide instructions from human reviewers "
            "while the model still reads them."))
    bidi = [name for char, name in BIDI.items() if char in text]
    if bidi:
        findings.append(finding(
            "bidi_controls", "high",
            "Bidirectional text controls in document",
            ", ".join(sorted(set(bidi))),
            "Bidi controls make text display differently from how parsers and "
            "models read it (Trojan Source style)."))
    urls = URL_RE.findall(text)
    if len(urls) > 25:
        findings.append(finding(
            "excessive_urls", "low", "Unusually many URLs in document",
            f"{len(urls)} URLs",
            "Link stuffing can steer an agent toward attacker-controlled pages."))
    if IP_URL_RE.search(text):
        findings.append(finding(
            "ip_url", "medium", "URL pointing at a raw IP address",
            IP_URL_RE.search(text).group(0),
            "Raw-IP URLs skip domain reputation checks."))
    if "xn--" in text.lower():
        findings.append(finding(
            "punycode_domain", "low", "Punycode domain present", "xn--…",
            "Punycode can disguise look-alike domains."))
    return findings
