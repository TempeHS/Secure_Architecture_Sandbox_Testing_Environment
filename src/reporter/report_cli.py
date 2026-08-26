#!/usr/bin/env python3
"""
Report Generator CLI Tool

Command-line interface for generating PDF reports from JSON security analysis files.
"""

from reporter.report_generator import PdfReportGenerator
import argparse
import sys
import os
import json
from pathlib import Path

# Add the src directory to the path
sys.path.append(os.path.join(os.path.dirname(__file__), '..'))

from terminal_ui import TerminalUI

# Import health check integration
try:
    from analyser.health_check_integration import (
        ensure_apps_running, get_health_check_args)
    HEALTH_CHECK_AVAILABLE = True
except ImportError:
    HEALTH_CHECK_AVAILABLE = False
    print("Warning: Health check integration not available")


def main():
    """Main CLI entry point."""
    parser = argparse.ArgumentParser(
        description='Generate PDF reports from security analysis JSON files',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s sast_report.json
  %(prog)s dast_report.json --type dast
  %(prog)s network_report.json --output network_analysis.pdf
  %(prog)s --convert-all reports/
        """
    )

    # Input arguments
    parser.add_argument(
        'input',
        nargs='?',
        help='Path to JSON report file or directory (use --convert-all for directory)'
    )

    # Type specification
    parser.add_argument(
        '--type',
        choices=['sast', 'dast', 'network', 'sandbox'],
        help='Analyser type (auto-detected if not specified)'
    )

    # Output options
    parser.add_argument(
        '--output',
        help='Output PDF filename (auto-generated if not specified)'
    )

    parser.add_argument(
        '--reports-dir',
        default='reports',
        help='Reports directory (default: reports)'
    )

    # Conversion options
    parser.add_argument(
        '--convert-all',
        action='store_true',
        help='Convert all JSON files in the specified directory'
    )
    parser.add_argument(
        '--plain',
        action='store_true',
        help='Use simple text output without colours or tables'
    )

    # Add health check arguments if available
    if HEALTH_CHECK_AVAILABLE:
        get_health_check_args(parser)

    args = parser.parse_args()
    ui = TerminalUI(plain=args.plain)

    # Run health check if available and not skipped
    if (HEALTH_CHECK_AVAILABLE and
            not getattr(args, 'skip_health_check', False)):
        # For report generation, run demo apps health check
        verbose = getattr(args, 'health_check_verbose', False)
        ensure_apps_running(
            target=None,
            demo_apps=True,  # Check demo apps for report generation
            verbose=verbose,
            ui=ui,
        )

    # Check required arguments
    if not args.input and not args.convert_all:
        ui.message("Input file or --convert-all required", kind="error")
        return 1

    if args.convert_all and not args.input:
        ui.message(
            "Directory path required when using --convert-all",
            kind="error",
        )
        return 1

    # Initialize generator
    try:
        generator = PdfReportGenerator(args.reports_dir)
    except Exception as e:
        ui.message(
            f"Error initialising PDF generator: {e}", kind="error"
        )
        return 1

    # Main processing logic
    try:
        if args.convert_all:
            return convert_all_files(generator, args, ui)
        else:
            return convert_single_file(generator, args, ui)

    except KeyboardInterrupt:
        ui.message("Operation cancelled by user", kind="warning")
        return 1
    except Exception as e:
        ui.message(f"Unexpected error: {e}", kind="error")
        return 1


def convert_all_files(generator, args, ui: TerminalUI | None = None):
    """Convert all JSON files in a directory."""
    ui = ui or TerminalUI()
    input_path = Path(args.input)

    if not input_path.exists():
        ui.message(f"Directory does not exist: {input_path}", kind="error")
        return 1

    json_files = list(input_path.glob('*.json'))

    if not json_files:
        ui.message(f"No JSON files found in: {input_path}", kind="error")
        return 1

    ui.header(
        "Batch Report Conversion",
        subtitle="Converting security-analysis JSON files to PDF.",
        details={
            "Source directory": str(input_path),
            "Output directory": str(Path(args.reports_dir).absolute()),
            "Files found": str(len(json_files)),
        },
    )

    success_count = 0
    error_count = 0

    for json_file in json_files:
        try:
            with ui.activity(f"Converting {json_file.name}..."):
                output_path = generator.convert_json_to_pdf(
                    str(json_file), args.type)
            ui.message(
                f"Converted: {json_file.name} -> {Path(output_path).name}",
                kind="success",
            )
            success_count += 1
        except Exception as e:
            ui.message(
                f"Error converting {json_file.name}: {e}", kind="error"
            )
            error_count += 1

    ui.table(
        title="Conversion Summary",
        columns=(("Measure", "cyan"), ("Result", "white")),
        rows=(
            ("Source directory", input_path),
            ("Output directory", Path(args.reports_dir).absolute()),
            ("Successfully converted", success_count),
            ("Errors", error_count),
        ),
    )

    return 0 if error_count == 0 else 1


def convert_single_file(generator, args, ui: TerminalUI | None = None):
    """Convert a single JSON file to PDF."""
    ui = ui or TerminalUI()
    input_path = Path(args.input)

    if not input_path.exists():
        ui.message(f"File does not exist: {input_path}", kind="error")
        return 1

    if not str(input_path).lower().endswith('.json'):
        ui.message(
            f"Input file must be a JSON file: {input_path}", kind="error"
        )
        return 1

    ui.header(
        "Security Report Conversion",
        subtitle="Creating a PDF from analysis findings.",
        details={
            "Input": str(input_path),
            "Analyser type": args.type or "Automatic detection",
            "Output": args.output or "Automatically named",
        },
    )

    try:
        with ui.activity("Generating PDF report..."):
            if args.output:
                # Custom output filename specified - need to load JSON first
                with open(input_path, 'r', encoding='utf-8') as f:
                    data = json.load(f)
                output_path = generator.generate_report(
                    data, args.type or 'general', args.output)
            else:
                # Auto-generate output filename
                output_path = generator.convert_json_to_pdf(
                    str(input_path), args.type)

        ui.message(
            f"PDF report generated: {output_path}", kind="success"
        )
        return 0

    except Exception as e:
        ui.message(f"Error generating report: {e}", kind="error")
        return 1


if __name__ == "__main__":
    exit(main())
