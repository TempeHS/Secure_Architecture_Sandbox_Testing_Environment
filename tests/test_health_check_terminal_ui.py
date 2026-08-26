"""Tests for application health-check terminal presentation."""

from io import StringIO
from pathlib import Path
import sys

from rich.console import Console

sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

from analyser import health_check_integration as health  # noqa: E402
from terminal_ui import TerminalUI  # noqa: E402


def create_plain_ui() -> tuple[TerminalUI, StringIO]:
    output = StringIO()
    console = Console(
        file=output,
        force_terminal=False,
        width=100,
        highlight=False,
        markup=False,
        no_color=True,
    )
    return TerminalUI(plain=True, console=console), output


def test_health_check_renders_ready_ports(monkeypatch):
    ui, output = create_plain_ui()
    monkeypatch.setattr(health, "HEALTH_CHECK_AVAILABLE", True)
    monkeypatch.setattr(
        health,
        "run_health_check",
        lambda ports: {port: True for port in ports},
    )

    result = health.check_target_health(
        target="http://localhost:5000",
        ui=ui,
    )

    assert result is True
    rendered = output.getvalue()
    assert "Port: 5000 | Status: Ready" in rendered
    assert "[OK] All target applications are ready" in rendered
    assert "╭" not in rendered


def test_health_check_reports_unavailable_ports(monkeypatch):
    ui, output = create_plain_ui()
    monkeypatch.setattr(health, "HEALTH_CHECK_AVAILABLE", True)
    monkeypatch.setattr(
        health,
        "run_health_check",
        lambda ports: {port: False for port in ports},
    )

    result = health.check_target_health(demo_apps=True, ui=ui)

    assert result is False
    rendered = output.getvalue()
    assert "Status: Unavailable" in rendered
    assert "cd docker && docker-compose up -d" in rendered


def test_health_check_hides_legacy_output_unless_verbose(monkeypatch):
    ui, output = create_plain_ui()
    monkeypatch.setattr(health, "HEALTH_CHECK_AVAILABLE", True)

    def noisy_health_check(ports):
        print("legacy health output")
        return {port: True for port in ports}

    monkeypatch.setattr(health, "run_health_check", noisy_health_check)

    health.check_target_health(demo_apps=True, ui=ui)
    assert "legacy health output" not in output.getvalue()

    health.check_target_health(demo_apps=True, verbose=True, ui=ui)
    assert "legacy health output" in output.getvalue()


def test_health_check_failure_is_not_treated_as_success(monkeypatch):
    ui, output = create_plain_ui()
    monkeypatch.setattr(health, "HEALTH_CHECK_AVAILABLE", True)

    def fail_health_check(_ports):
        raise RuntimeError("health service failed")

    monkeypatch.setattr(health, "run_health_check", fail_health_check)

    result = health.check_target_health(demo_apps=True, ui=ui)

    assert result is False
    assert "[ERROR] Health check error: health service failed" in output.getvalue()


def test_disabled_health_check_does_not_render_a_section():
    ui, output = create_plain_ui()

    result = health.ensure_apps_running(force_check=False, ui=ui)

    assert result is True
    assert output.getvalue() == ""
