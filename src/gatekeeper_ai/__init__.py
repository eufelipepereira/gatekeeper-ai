"""Gatekeeper — the bouncer between user files and your AI.

Scan uploads for armed documents and hidden prompt injection, get an
allow/quarantine/block verdict, and optimize what passes so the model
reads it once, clean, in token-budgeted chunks.
"""
from .findings import Finding, ScanResult
from .optimizer import OptimizeResult, estimate_tokens, optimize_bytes, optimize_file
from .scanner import check_bytes, check_file, scan_bytes, scan_file

__version__ = "0.1.0"
__all__ = [
    "Finding", "ScanResult", "OptimizeResult", "estimate_tokens",
    "scan_bytes", "scan_file", "optimize_bytes", "optimize_file",
    "check_bytes", "check_file", "__version__",
]
