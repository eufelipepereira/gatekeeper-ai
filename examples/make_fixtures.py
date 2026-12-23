#!/usr/bin/env python3
"""Generate the harmless demo fixtures into a directory.

Every "armed" fixture is inert marker text: it looks like active content to
a scanner and executes nothing anywhere.

Usage: python examples/make_fixtures.py [output-dir]
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from gatekeeper_ai.fixtures import write_fixtures  # noqa: E402


def main() -> int:
    directory = sys.argv[1] if len(sys.argv) > 1 else "fixtures"
    for path in write_fixtures(directory):
        print(path)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
