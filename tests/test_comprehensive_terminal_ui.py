"""Tests for comprehensive assessment presentation and orchestration."""

from io import StringIO
from pathlib import Path
import sys

from rich.console import Console

sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

from analyser.comprehensive_security_report import (  # noqa: E402
    ComprehensiveSecurityReporter,
)
from terminal_ui import TerminalUI  # noqa: E402


def create_ui(*, plain: bool = False) -> tuple[TerminalUI, StringIO]:
    """Create deterministic redirected terminal output."""
    output = StringIO()
    console = Console(
        file=output,
        force_terminal=False,
        width=120,
        highlight=False,
        markup=not plain,
        no_color=plain,
    )
    return TerminalUI(plain=plain, console=console), output


class RecordingReporter(ComprehensiveSecurityReporter):
    """Record phases without launching subprocess analysis tools."""

    def __init__(self, ui: TerminalUI) -> None:
        super().__init__(educational_mode=True, ui=ui)
        self.phases = []

    def _run_sast_analysis(self, target_path, demo_mode, quick_scan):
        self.phases.append(("sast", target_path, demo_mode, quick_scan))

    def _run_dast_analysis(self, target_url, demo_mode, quick_scan):
        self.phases.append(("dast", target_url, demo_mode, quick_scan))

    def _run_network_analysis(self, target_url, demo_mode, quick_scan):
        self.phases.append(("network", target_url, demo_mode, quick_scan))

    def _run_penetration_testing(self, target_url, demo_mode, quick_scan):
        self.phases.append(("pentest", target_url, demo_mode, quick_scan))

    def _generate_comprehensive_report(self, output_prefix, output_format):
        self.phases.append(("report", output_prefix, output_format))
        return "reports/combined.json"


def test_orchestrator_runs_selected_phases_and_shows_context():
    ui, output = create_ui()
    reporter = RecordingReporter(ui)

    path = reporter.run_comprehensive_assessment(
        target_url="http://localhost:5000",
        target_path="samples/unsecure-pwa",
        include_pentest=False,
        include_network=True,
        quick_scan=True,
    )

    assert path == "reports/combined.json"
    assert [phase[0] for phase in reporter.phases] == [
        "sast",
        "dast",
        "network",
        "report",
    ]
    rendered = output.getvalue()
    assert "Comprehensive Security Assessment" in rendered
    assert "Penetration testing: Disabled" in rendered
    assert "Quick scan: Yes" in rendered
    assert "Report saved to: reports/combined.json" in rendered


def test_plain_combined_summary_is_readable():
    ui, output = create_ui(plain=True)
    reporter = ComprehensiveSecurityReporter(ui=ui)
    data = {
        "executive_summary": {
            "analysers_completed": 3,
            "total_findings": 12,
            "overall_risk_level": "high",
            "overall_risk_score": 71.5,
            "severity_distribution": {
                "critical": 1,
                "high": 4,
                "medium": 5,
                "low": 2,
                "info": 0,
            },
            "key_recommendations": ["Address critical findings first."],
        }
    }

    reporter._display_comprehensive_summary(data)

    rendered = output.getvalue()
    assert "Measure: Analysers completed | Result: 3" in rendered
    assert "Measure: Overall risk score | Result: 71.5/100" in rendered
    assert "Address critical findings first." in rendered
    assert "╭" not in rendered
