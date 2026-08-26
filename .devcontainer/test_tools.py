#!/usr/bin/env python3
"""Check the security tools used by the teaching environment."""

import argparse
import subprocess
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = PROJECT_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from terminal_ui import TerminalUI


def test_tool(name, command, expected_output=None, allow_nonzero=False):
    """Return whether a command can be run successfully."""
    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=10,
        )
        output = result.stdout + result.stderr
        output_matches = (
            expected_output is None
            or expected_output.lower() in output.lower()
        )
        return output_matches and (allow_nonzero or result.returncode == 0)
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
        return False


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Check security tools and PDF reporting support."
    )
    parser.add_argument(
        "--plain",
        action="store_true",
        help="Use plain text output without colours or table borders.",
    )
    args = parser.parse_args(argv)
    ui = TerminalUI(plain=args.plain)
    ui.header("Security Tool Check", subtitle="Sandbox setup verification")

    tools = [
        ("Nmap", ["nmap", "--version"], "nmap", False),
        ("Nikto", ["nikto", "-Version"], "nikto", False),
        ("Gobuster", ["gobuster", "--version"], "gobuster", False),
        ("WhatWeb", ["whatweb", "--version"], "whatweb", False),
        ("Dirb", ["dirb"], "DIRB", True),
        ("Bandit", ["bandit", "--version"], "bandit", False),
        ("Safety", ["safety", "--version"], "safety", False),
        ("Semgrep", ["semgrep", "--version"], None, False),
    ]
    results = [
        (name, test_tool(name, command, expected, allow_nonzero))
        for name, command, expected, allow_nonzero in tools
    ]

    try:
        from reportlab.pdfgen import canvas  # noqa: F401

        pdf_available = True
    except ImportError:
        pdf_available = False
    results.append(("ReportLab PDF", pdf_available))

    ui.table(
        title="Tool availability",
        columns=[("Tool", "cyan"), ("Status", "bold")],
        rows=[
            (name, "Available" if available else "Unavailable")
            for name, available in results
        ],
    )

    passed = sum(available for _, available in results)
    total = len(results)
    if passed >= len(tools):
        ui.message(
            f"Environment is ready: {passed}/{total} capabilities available.",
            kind="success",
        )
        return 0

    ui.message(
        f"Some tools need attention: {passed}/{total} capabilities available.",
        kind="warning",
    )
    return 1


if __name__ == "__main__":
    sys.exit(main())
