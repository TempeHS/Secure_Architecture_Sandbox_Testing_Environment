"""Tests for report conversion presentation through the shared terminal UI."""

from io import StringIO
import json
from pathlib import Path
import sys
from types import SimpleNamespace

from rich.console import Console

sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

from reporter.report_cli import (  # noqa: E402
    convert_all_files,
    convert_single_file,
)
from terminal_ui import TerminalUI  # noqa: E402


class FakePdfGenerator:
    """Record conversions without invoking a PDF rendering engine."""

    def __init__(self, output_dir: Path) -> None:
        self.output_dir = output_dir
        self.converted = []

    def convert_json_to_pdf(self, json_path, analyser_type):
        self.converted.append((json_path, analyser_type))
        return str(self.output_dir / f"{Path(json_path).stem}.pdf")

    def generate_report(self, data, analyser_type, output):
        self.converted.append((data, analyser_type, output))
        return str(self.output_dir / output)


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


def test_single_conversion_shows_context_and_result(tmp_path):
    input_path = tmp_path / "sast_report.json"
    input_path.write_text(json.dumps({"findings": []}), encoding="utf-8")
    generator = FakePdfGenerator(tmp_path)
    ui, output = create_ui()
    args = SimpleNamespace(
        input=str(input_path),
        output=None,
        type="sast",
    )

    result = convert_single_file(generator, args, ui)

    assert result == 0
    assert generator.converted == [(str(input_path), "sast")]
    rendered = output.getvalue()
    assert "Security Report Conversion" in rendered
    assert "Analyser type: sast" in rendered
    assert "PDF report generated" in rendered
    assert "\x1b[" not in rendered


def test_plain_batch_conversion_shows_summary(tmp_path):
    (tmp_path / "first.json").write_text("{}", encoding="utf-8")
    (tmp_path / "second.json").write_text("{}", encoding="utf-8")
    output_dir = tmp_path / "output"
    generator = FakePdfGenerator(output_dir)
    ui, output = create_ui(plain=True)
    args = SimpleNamespace(
        input=str(tmp_path),
        reports_dir=str(output_dir),
        type=None,
    )

    result = convert_all_files(generator, args, ui)

    assert result == 0
    assert len(generator.converted) == 2
    rendered = output.getvalue()
    assert "=== Batch Report Conversion ===" in rendered
    assert "Measure: Successfully converted | Result: 2" in rendered
    assert "Measure: Errors | Result: 0" in rendered
    assert "╭" not in rendered


def test_invalid_single_input_has_actionable_error(tmp_path):
    generator = FakePdfGenerator(tmp_path)
    ui, output = create_ui()
    args = SimpleNamespace(
        input=str(tmp_path / "missing.json"),
        output=None,
        type=None,
    )

    result = convert_single_file(generator, args, ui)

    assert result == 1
    assert "File does not exist" in output.getvalue()
