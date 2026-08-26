"""Tests for network analysis presentation through the shared terminal UI."""

from io import StringIO
from pathlib import Path
import sys
from types import SimpleNamespace

from rich.console import Console

sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

from analyser.network_cli import NetworkCLI  # noqa: E402
from terminal_ui import TerminalUI  # noqa: E402


def create_cli(*, plain: bool = False) -> tuple[NetworkCLI, StringIO]:
    """Create a network CLI with deterministic redirected output."""
    output = StringIO()
    console = Console(
        file=output,
        force_terminal=False,
        width=120,
        highlight=False,
        markup=not plain,
        no_color=plain,
    )
    return NetworkCLI(ui=TerminalUI(plain=plain, console=console)), output


def create_args(
    *,
    quiet: bool = False,
    educational: bool = True,
    verbose: bool = False,
) -> SimpleNamespace:
    """Create the display flags used by network result renderers."""
    return SimpleNamespace(
        quiet=quiet,
        educational=educational,
        verbose=verbose,
    )


def test_connection_results_show_summary_findings_and_learning():
    cli, output = create_cli()
    results = {
        "active_connections": [{"protocol": "TCP"}],
        "suspicious_connections": [
            {
                "protocol": "TCP",
                "local_address": "127.0.0.1:5000",
                "remote_address": "127.0.0.1:51000",
                "reason": "Repeated connection attempts",
                "risk_level": "medium",
            }
        ],
        "findings": [
            {
                "severity": "medium",
                "title": "Repeated connections",
                "description": "Several connections occurred quickly.",
                "educational_note": "Compare the timing and destination.",
            }
        ],
        "educational_insights": {
            "network_security_concepts": ["Connections identify endpoints."],
            "monitoring_best_practices": ["Establish a normal baseline."],
            "threat_indicators": ["Unexpected repeated connections."],
        },
    }

    cli._display_connection_results(results, create_args())

    rendered = output.getvalue()
    assert "Connection Analysis Summary" in rendered
    assert "Suspicious Connections" in rendered
    assert "Repeated connections" in rendered
    assert "🎓 EDUCATIONAL INSIGHTS" in rendered
    assert "\x1b[" not in rendered


def test_plain_service_results_remain_readable():
    cli, output = create_cli(plain=True)
    results = {
        "target": "localhost",
        "discovered_services": [
            {
                "port": 5000,
                "service": "HTTP",
                "description": "Teaching web application",
                "security_concern": "Review exposed development services",
            }
        ],
        "security_analysis": {"security_score": 75},
        "findings": [],
    }

    cli._display_service_results(
        results,
        create_args(educational=False),
    )

    rendered = output.getvalue()
    assert "Measure: Target | Result: localhost" in rendered
    assert "Port: 5000 | Service: HTTP" in rendered
    assert "╭" not in rendered


def test_quiet_mode_suppresses_network_results():
    cli, output = create_cli()

    cli._display_dns_results(
        {
            "dns_analysis": {
                "total_queries": 3,
                "suspicious_queries": [],
            },
            "findings": [],
        },
        create_args(quiet=True),
    )

    assert output.getvalue() == ""
