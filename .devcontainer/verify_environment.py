#!/usr/bin/env python3
"""Verify that the Cybersecurity Sandbox dependencies are available."""

import argparse
import importlib
import subprocess
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = PROJECT_ROOT / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from terminal_ui import TerminalUI


def test_python_package(package_name, import_name=None):
    """Test if a Python package can be imported."""
    import_name = import_name or package_name
    try:
        importlib.import_module(import_name)
        return True
    except ImportError:
        return False


def test_command_tool(tool_name, command):
    """Test if a command-line tool is available."""
    try:
        result = subprocess.run(
            command, capture_output=True, text=True, timeout=10
        )
        return result.returncode == 0
    except (subprocess.TimeoutExpired, FileNotFoundError, OSError):
        return False


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Verify the cybersecurity sandbox environment."
    )
    parser.add_argument(
        "--plain",
        action="store_true",
        help="Use plain text output without colours or table borders.",
    )
    args = parser.parse_args(argv)
    ui = TerminalUI(plain=args.plain)
    ui.header("Cybersecurity Sandbox", subtitle="Environment verification")

    python_packages = [
        ("Flask", "flask"),
        ("Requests", "requests"),
        ("BeautifulSoup4", "bs4"),
        ("PyYAML", "yaml"),
        ("Bandit", "bandit"),
        ("Safety", "safety"),
        ("Pytest", "pytest"),
        ("Black", "black"),
        ("Flake8", "flake8"),
        ("Jinja2", "jinja2"),
        ("ReportLab", "reportlab"),
        ("Python-nmap", "nmap"),
    ]
    python_results = [
        (name, test_python_package(name, import_name))
        for name, import_name in python_packages
    ]
    ui.table(
        title="Python packages",
        columns=[("Package", "cyan"), ("Status", "bold")],
        rows=[
            (name, "Available" if available else "Unavailable")
            for name, available in python_results
        ],
    )

    cli_tools = [
        ("Python3", ["python3", "--version"]),
        ("Pip3", ["python3", "-m", "pip", "--version"]),
        ("Nmap", ["nmap", "--version"]),
        ("Nikto", ["nikto", "-Version"]),
        ("Gobuster", ["gobuster", "--version"]),
        ("WhatWeb", ["whatweb", "--version"]),
        ("Curl", ["curl", "--version"]),
        ("Wget", ["wget", "--version"]),
        ("Git", ["git", "--version"]),
        ("Docker", ["docker", "--version"]),
    ]
    cli_results = [
        (name, test_command_tool(name, command))
        for name, command in cli_tools
    ]
    ui.table(
        title="Command-line tools",
        columns=[("Tool", "cyan"), ("Status", "bold")],
        rows=[
            (name, "Available" if available else "Unavailable")
            for name, available in cli_results
        ],
    )

    try:
        import flask

        app = flask.Flask(__name__)

        @app.route("/test")
        def test():
            return "Flask is working!"

        flask_working = True
        ui.message("Flask application creation succeeded", kind="success")
    except ImportError as error:
        flask_working = False
        ui.message(f"Flask application test failed: {error}", kind="error")

    python_available = sum(result for _, result in python_results)
    cli_available = sum(result for _, result in cli_results)
    total_available = python_available + cli_available + int(flask_working)
    total_expected = len(python_packages) + len(cli_tools) + 1
    ui.table(
        title="Environment verification summary",
        columns=[("Component", "cyan"), ("Available", "bold")],
        rows=[
            ("Python packages", f"{python_available}/{len(python_packages)}"),
            ("CLI tools", f"{cli_available}/{len(cli_tools)}"),
            ("Flask capability", "Available" if flask_working else "Unavailable"),
            ("Overall", f"{total_available}/{total_expected}"),
        ],
    )

    if total_available >= total_expected * 0.9:
        ui.message(
            "Environment is ready for cybersecurity education.",
            kind="success",
        )
        return 0

    ui.message(
        "Environment setup may be incomplete. Review unavailable components.",
        kind="warning",
    )
    return 1


if __name__ == "__main__":
    sys.exit(main())
