"""Tests for DAST presentation through the shared terminal UI."""

from io import StringIO
from pathlib import Path
import sys

from rich.console import Console

sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

from analyser.dast_cli import DASTCLI  # noqa: E402
from analyser.dynamic_analyser import (  # noqa: E402
    DynamicAnalysisReport,
    DynamicFinding,
)
from terminal_ui import TerminalUI  # noqa: E402


def create_cli(*, plain: bool = False) -> tuple[DASTCLI, StringIO]:
    """Create a DAST CLI with deterministic redirected output."""
    output = StringIO()
    console = Console(
        file=output,
        force_terminal=False,
        width=120,
        highlight=False,
        markup=not plain,
        no_color=plain,
    )
    return DASTCLI(ui=TerminalUI(plain=plain, console=console)), output


def create_report(*, reachable: bool = True) -> DynamicAnalysisReport:
    """Create a compact report suitable for presentation tests."""
    finding = DynamicFinding(
        tool="basic_tests",
        severity="high",
        title="Missing security header",
        description="The response does not include a CSP header.",
        url="http://localhost:5000",
        status_code=200,
        cwe_id="CWE-79",
        owasp_category="A03:2021 Injection",
        confidence="high",
    )
    findings = [finding] if reachable else []
    return DynamicAnalysisReport(
        target_url="http://localhost:5000",
        scan_duration=1.25,
        timestamp="2026-08-25T23:00:00",
        findings=findings,
        tools_used=["basic_tests"],
        total_requests=1,
        successful_responses=1 if reachable else 0,
        error_responses=0 if reachable else 1,
        summary={
            "total_findings": len(findings),
            "severity_distribution": {
                "critical": 0,
                "high": len(findings),
                "medium": 0,
                "low": 0,
                "info": 0,
            },
            "risk_score": 8.0 if reachable else 0.0,
            "owasp_categories": ({"A03:2021 Injection": 1} if reachable else {}),
        },
    )


def test_dast_report_uses_tables_and_educational_notes():
    cli, output = create_cli()

    cli._display_report(create_report(), educational=True, verbose=True)

    rendered = output.getvalue()
    assert "DYNAMIC SECURITY ANALYSIS REPORT" in rendered
    assert "Scan Summary" in rendered
    assert "Missing security header" in rendered
    assert "Description:" in rendered
    assert "A03:2021 Injection" in rendered
    assert "\x1b[" not in rendered


def test_plain_dast_report_remains_readable():
    cli, output = create_cli(plain=True)

    cli._display_report(create_report(), educational=False, verbose=False)

    rendered = output.getvalue()
    assert "--- DYNAMIC SECURITY ANALYSIS REPORT ---" in rendered
    assert "Measure: Total Findings: | Result: 1" in rendered
    assert "Finding: Missing security header" in rendered
    assert "╭" not in rendered


def test_unreachable_target_is_not_reported_as_clean():
    cli, output = create_cli()

    cli._display_report(
        create_report(reachable=False),
        educational=False,
        verbose=False,
    )

    rendered = output.getvalue()
    assert "Target unreachable" in rendered
    assert "nothing was scanned" in rendered
    assert "No security issues found" not in rendered


def test_http_error_status_counts_as_reachable():
    """An API answering 404/401 on "/" is up, not unreachable."""
    report = create_report(reachable=False)  # 0 successful, 1 error response
    report.connection_failures = 0  # ...but the server did respond

    assert DASTCLI._target_unreachable(report) is False


def test_connection_failure_counts_as_unreachable():
    report = create_report(reachable=False)
    report.connection_failures = 1  # refused / timed out

    assert DASTCLI._target_unreachable(report) is True
