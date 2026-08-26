"""Tests for the shared Rich terminal presentation helpers."""

from io import StringIO
from pathlib import Path
import sys

from rich.console import Console

sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

from terminal_ui import TerminalUI  # noqa: E402


def create_ui(*, plain: bool = False) -> tuple[TerminalUI, StringIO]:
    """Create a deterministic non-interactive terminal UI for testing."""
    output = StringIO()
    console = Console(
        file=output,
        force_terminal=False,
        width=100,
        highlight=False,
        markup=not plain,
        no_color=plain,
    )
    return TerminalUI(plain=plain, console=console), output


def test_rich_ui_renders_structured_content_without_terminal_codes():
    ui, output = create_ui()

    ui.header(
        "Static Security Analysis",
        subtitle="Source code is inspected without executing it.",
        details={"Target": "samples/example"},
    )
    ui.message("Target validated", kind="success")
    ui.table(
        title="Findings Summary",
        columns=(("Severity", "bold"), ("Count", "white")),
        rows=(("High", 2), ("Low", 1)),
    )

    rendered = output.getvalue()
    assert "Static Security Analysis" in rendered
    assert "Target: samples/example" in rendered
    assert "[OK] Target validated" in rendered
    assert "Findings Summary" in rendered
    assert "High" in rendered
    assert "\x1b[" not in rendered


def test_plain_ui_uses_simple_labelled_text():
    ui, output = create_ui(plain=True)

    ui.header("Static Security Analysis", details={"Target": "example.py"})
    ui.message("Unable to read target", kind="error")
    ui.table(
        title="Findings Summary",
        columns=(("Severity", ""), ("Count", "")),
        rows=(("Total:", 3),),
    )

    rendered = output.getvalue()
    assert "=== Static Security Analysis ===" in rendered
    assert "Target: example.py" in rendered
    assert "[ERROR] Unable to read target" in rendered
    assert "Severity: Total: | Count: 3" in rendered
    assert "╭" not in rendered


def test_activity_does_not_animate_redirected_output():
    ui, output = create_ui()

    with ui.activity("Running security analysis..."):
        pass

    assert output.getvalue() == "[INFO] Running security analysis...\n"
