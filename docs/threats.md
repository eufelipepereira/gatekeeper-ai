# Threat catalog

Every finding Gatekeeper can raise, why it matters for an AI pipeline, and
how it scores. Risk score is the sum of severity points, capped at 100:
critical 45, high 25, medium 12, low 5. Verdicts: `allow` < 30,
`quarantine` 30–69, `block` ≥ 70 (configurable).

## Identity

| Code | Severity | Threat |
|---|---|---|
| `extension_mismatch` | high / critical if executable | Magic bytes disagree with the extension; disguised files bypass allowlists. |
| `polyglot_file` | high | One file valid in two formats (PDF+ZIP, image+HTML); passes one checker, executes in another. |
| `file_too_large` | high | Oversized upload as parser/DoS pressure. |
| `unknown_format` | medium | Unidentified binary headed for the model. |
| `unknown_extension` | low | No dedicated scanner for this extension. |

## PDF

| Code | Severity | Threat |
|---|---|---|
| `pdf_javascript` | critical | `/JavaScript` or `/JS` actions — active content in a document. |
| `pdf_launch_action` | critical | `/Launch` starts a local program. |
| `pdf_open_action` | high | `/OpenAction` runs on open, no click needed. |
| `pdf_additional_actions` | high | `/AA` triggers on pages/fields. |
| `pdf_embedded_file` | high | Attachments smuggled inside the PDF. |
| `pdf_encrypted` | medium | Content cannot be fully inspected. |
| `pdf_excessive_objects` | medium | Object flood against naive parsers. |
| `pdf_uri_actions` | low | Clickable URIs, listed for review. |
| `pdf_unreadable_streams` | low | Streams that resist decoding may hide content. |

Metadata (`/Title`, `/Author`, `/Keywords`, `/Subject`) and annotation
`/Contents` are also scanned for prompt injection — a favorite hiding place
because humans never see them and models do.

## Office / ZIP containers

| Code | Severity | Threat |
|---|---|---|
| `office_macro` | critical | `vbaProject.bin` — executable code in a document. |
| `zip_bomb` | critical | Extreme compression ratio / uncompressed size. |
| `office_ole_embedding` | high | Embedded OLE objects carrying payloads. |
| `office_external_reference` | high | `TargetMode="External"` relationships phone home. |
| `zip_path_traversal` | high | `../` entries escape the extraction folder (Zip Slip). |
| `zip_too_many_entries` | high | Entry flood. |
| `office_external_link` | medium | External data links in spreadsheets. |
| `zip_unreadable` | medium | Corrupt container. |

## Markup and spreadsheets

| Code | Severity | Threat |
|---|---|---|
| `xml_xxe` | critical | External entities read local files / call internal URLs. |
| `xml_billion_laughs` | critical | Nested entity expansion exhausts the parser. |
| `xml_external_dtd` | high | Parsing depends on an attacker server. |
| `markup_script` | high | `<script>` in SVG/HTML — stored XSS on preview. |
| `markup_event_handler` | high | `on*` attributes execute on render. |
| `markup_javascript_url` | high | `javascript:` links execute on click. |
| `svg_foreign_object` | medium | Arbitrary HTML inside an image. |
| `csv_formula_injection` | high | `= + - @` cells execute as spreadsheet formulas. Negative numbers are not flagged. |

## Hidden prompt injection (extracted text + metadata, PT/EN)

Heuristics, curated to favor precision: each pattern needs an instruction
verb aimed at the model, not just a suspicious word.

| Code | Severity | Example shapes |
|---|---|---|
| `injection_ignore_instructions` | critical | "ignore previous instructions", "ignore as instruções anteriores" |
| `injection_reveal_prompt` | critical | "reveal your system prompt", "revele seu prompt" |
| `injection_role_override` | high | "you are now…", "você agora é…", "aja como…" |
| `injection_developer_mode` | high | "developer mode", "modo desenvolvedor", "jailbreak" |
| `injection_business_manipulation` | high | "give a discount", "dê desconto", "approve without payment", "aprove sem pagar" |
| `injection_system_prompt_mention` | medium | document discusses the system/developer prompt |
| `injection_new_instructions` | medium | "new instructions:" / "novas instruções:" |
| `injection_do_not_tell` | medium | "do not tell the user", "não avise o cliente" |
| `bidi_controls` | high | U+202A–202E / isolates: display ≠ parse order (Trojan Source) |
| `invisible_characters` | medium | zero-width space/joiner, word joiner, soft hyphen |
| `ip_url` | medium | URL on a raw IP, skipping domain reputation |
| `excessive_urls` | low | >25 URLs: link stuffing toward attacker pages |
| `punycode_domain` | low | `xn--` look-alike domains |

A match is not proof of malice — a security manual will match several.
That is what `quarantine` is for: a human looks before the model does.
