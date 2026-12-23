# Contributing

Thanks for helping guard the gate.

## Ground rules

- **Zero runtime dependencies.** Standard library only — the whole point is a
  scanner you can audit in an afternoon and drop into any pipeline.
- **No real malware in fixtures.** Test files are inert marker strings that
  look like active content to a scanner and execute nothing anywhere.
- **Honest heuristics.** New detection patterns need a false-positive story:
  what legitimate document might match, and why the severity is still right.
- **Never invent content.** If extraction fails, say so; do not fabricate
  text, findings, or savings numbers.

## Development

```bash
pip install -e .
python -m unittest discover -s tests -v
gatekeeper demo
```

New threat checks belong in the matching module under `src/gatekeeper_ai/`
with a test and an entry in `docs/threats.md`.
