"""gatekeeper CLI: scan, optimize, check, demo.

Exit codes are the pipeline contract: 0 allow, 2 quarantine, 3 block.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile

from .fixtures import write_fixtures
from .optimizer import optimize_file
from .scanner import check_file, scan_file

DEFAULT_CACHE = os.path.join(os.path.expanduser("~"), ".cache", "gatekeeper-ai")
VERDICT_LABEL = {"allow": "ALLOW", "quarantine": "QUARANTINE", "block": "BLOCK"}


def _print_scan(result) -> None:
    print(f"{result.filename}: {VERDICT_LABEL[result.verdict]} "
          f"(risk {result.risk_score}/100, format {result.detected_format}, "
          f"{result.size_bytes} bytes)")
    for item in result.findings:
        print(f"  [{item.severity:8}] {item.code}: {item.title}")
        if item.evidence:
            print(f"             evidence: {item.evidence}")


def _add_scan_options(parser):
    parser.add_argument("--quarantine-at", type=int, default=30)
    parser.add_argument("--block-at", type=int, default=70)
    parser.add_argument("--max-bytes", type=int, default=25 * 1024 * 1024)


def _add_optimize_options(parser):
    parser.add_argument("--out", help="write optimized Markdown to this file")
    parser.add_argument("--chunk-tokens", type=int, default=800)
    parser.add_argument("--overlap-tokens", type=int, default=80)
    parser.add_argument("--cache-dir", default=DEFAULT_CACHE)
    parser.add_argument("--no-cache", action="store_true")


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="gatekeeper",
        description="The bouncer between user files and your AI: scan uploads "
                    "for armed documents and prompt injection, then optimize "
                    "what passes so the model reads it once, clean.")
    sub = parser.add_subparsers(dest="command", required=True)

    p_scan = sub.add_parser("scan", help="scan a file, print verdict")
    p_scan.add_argument("file")
    p_scan.add_argument("--json", action="store_true")
    _add_scan_options(p_scan)

    p_opt = sub.add_parser("optimize", help="extract once, clean, chunk")
    p_opt.add_argument("file")
    p_opt.add_argument("--json", action="store_true")
    _add_optimize_options(p_opt)

    p_check = sub.add_parser("check", help="scan + optimize (blocked files stop at the gate)")
    p_check.add_argument("file")
    p_check.add_argument("--json", action="store_true")
    _add_scan_options(p_check)
    _add_optimize_options(p_check)

    p_demo = sub.add_parser("demo", help="offline demo with harmless fixtures")
    p_demo.add_argument("--json", action="store_true")

    args = parser.parse_args(argv)
    try:
        if args.command == "demo":
            return _demo(args.json)
        if not os.path.isfile(args.file):
            print(f"gatekeeper: file not found: {args.file}", file=sys.stderr)
            return 1
        scan_kwargs = {}
        if args.command in ("scan", "check"):
            scan_kwargs = {"quarantine_at": args.quarantine_at,
                           "block_at": args.block_at, "max_bytes": args.max_bytes}
        cache_dir = None if getattr(args, "no_cache", False) else getattr(args, "cache_dir", None)
        if args.command == "scan":
            result = scan_file(args.file, **scan_kwargs)
            if args.json:
                print(json.dumps(result.to_dict(), ensure_ascii=False, indent=2))
            else:
                _print_scan(result)
            return result.exit_code
        if args.command == "optimize":
            result = optimize_file(args.file, chunk_tokens=args.chunk_tokens,
                                   overlap_tokens=args.overlap_tokens, cache_dir=cache_dir)
            if args.out:
                with open(args.out, "w", encoding="utf-8") as handle:
                    handle.write(result.markdown + "\n")
            if args.json:
                print(json.dumps(result.to_dict(), ensure_ascii=False, indent=2))
            else:
                print(f"{result.filename}: ~{result.raw_token_estimate} -> "
                      f"~{result.token_estimate} tokens "
                      f"({result.savings_percent}% saved), {len(result.chunks)} chunk(s)"
                      + (" [cache hit]" if result.cached else ""))
                if not args.out:
                    print("\n" + result.markdown)
            return 0
        # check
        payload = check_file(args.file, chunk_tokens=args.chunk_tokens,
                             overlap_tokens=args.overlap_tokens, cache_dir=cache_dir,
                             **scan_kwargs)
        if args.out and payload["optimized"]:
            with open(args.out, "w", encoding="utf-8") as handle:
                handle.write(payload["optimized"]["markdown"] + "\n")
        if args.json:
            print(json.dumps(payload, ensure_ascii=False, indent=2))
        else:
            scan = payload["scan"]
            print(f"{scan['filename']}: {VERDICT_LABEL[payload['verdict']]} "
                  f"(risk {payload['riskScore']}/100)")
            for item in scan["findings"]:
                print(f"  [{item['severity']:8}] {item['code']}: {item['title']}")
            if payload["optimized"]:
                opt = payload["optimized"]
                print(f"optimized: ~{opt['rawTokenEstimate']} -> ~{opt['tokenEstimate']} "
                      f"tokens ({opt['savingsPercent']}% saved), {opt['chunkCount']} chunk(s)")
            else:
                print("blocked at the gate: document was not optimized or sent anywhere.")
        return {"allow": 0, "quarantine": 2, "block": 3}[payload["verdict"]]
    except OSError as exc:
        print(f"gatekeeper: {exc}", file=sys.stderr)
        return 1


def _demo(as_json: bool) -> int:
    with tempfile.TemporaryDirectory(prefix="gatekeeper-demo-") as tmp:
        paths = write_fixtures(tmp)
        rows = []
        for path in paths:
            payload = check_file(path, cache_dir=None)
            rows.append({
                "file": os.path.basename(path),
                "verdict": payload["verdict"],
                "riskScore": payload["riskScore"],
                "findings": [f["code"] for f in payload["scan"]["findings"]],
                "savingsPercent": (payload["optimized"] or {}).get("savingsPercent"),
            })
        if as_json:
            print(json.dumps({"demo": rows}, ensure_ascii=False, indent=2))
        else:
            print("Gatekeeper demo — harmless fixtures, nothing executes:\n")
            for row in rows:
                line = (f"  {row['file']:26} {VERDICT_LABEL[row['verdict']]:10} "
                        f"risk {row['riskScore']:3}/100")
                if row["findings"]:
                    line += "  " + ", ".join(row["findings"])
                if row["savingsPercent"] is not None:
                    line += f"  | optimized: {row['savingsPercent']}% fewer tokens"
                print(line)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
