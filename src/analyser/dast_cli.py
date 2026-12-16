#!/usr/bin/env python3
"""
Dynamic Application Security Testing (DAST) Command-Line Interface

This script provides an easy-to-use CLI for running dynamic security analysis
on web applications. Unlike static analysis which examines code, DAST tests
running applications to find vulnerabilities that only appear during execution.

Usage Examples:
    # Basic scan of a web application
    python dast_cli.py http://localhost:5000

    # Deep scan with all available tools
    python dast_cli.py http://localhost:5000 --deep-scan

    # Scan with specific tools only
    python dast_cli.py http://localhost:5000 --tools nikto gobuster

    # Generate detailed educational report
    python dast_cli.py http://localhost:5000 --educational --output report.json

    # Scan all demo applications (must be running)
    python dast_cli.py --demo-apps

    # Quick vulnerability check
    python dast_cli.py http://localhost:5000 --quick
"""

from analyser.vulnerability_database import vulnerability_db
import os
import sys
from analyser.dynamic_analyser import (
    DynamicAnalyser, DynamicAnalysisReport, analyse_demo_applications_dynamic, logger
)
import sys
import argparse
import json
import logging
import os
from pathlib import Path
from typing import List, Dict, Any

# Add the src directory to the Python path
sys.path.insert(0, str(Path(__file__).parent.parent))

from terminal_ui import TerminalUI

# Import the report generator for markdown output
try:
    from reporter.report_generator import MarkdownReportGenerator
    MARKDOWN_AVAILABLE = True
except ImportError:
    MARKDOWN_AVAILABLE = False
    logger.warning("Markdown report generation not available")

# Import the MD to PDF converter
try:
    from tools.md_to_pdf_converter import MarkdownToPdfConverter
    PDF_AVAILABLE = True
except ImportError:
    PDF_AVAILABLE = False
    logger.warning("PDF conversion not available")

# Import health check integration
try:
    from analyser.health_check_integration import (
        ensure_apps_running, get_health_check_args)
    HEALTH_CHECK_AVAILABLE = True
except ImportError:
    HEALTH_CHECK_AVAILABLE = False
    logger.warning("Health check integration not available")


class DASTCLI:
    """Command-line interface for dynamic application security testing"""

    def __init__(self, ui: TerminalUI | None = None):
        self.analyser = DynamicAnalyser()
        self.ui = ui or TerminalUI()

    def run_analysis(self, args) -> None:
        """Execute dynamic analysis based on command-line arguments"""

        # Health check integration - ensure apps are running before testing
        if HEALTH_CHECK_AVAILABLE and not args.skip_health_check:
            health_verbose = getattr(args, 'health_check_verbose', False)
            ensure_apps_running(
                target=args.target_url if not args.demo_apps else None,
                demo_apps=args.demo_apps,
                force_check=True,
                verbose=health_verbose,
                ui=self.ui,
            )

        if args.demo_apps:
            self._analyse_demo_applications(args)
            return

        if not args.target_url:
            self.ui.message(
                "Target URL is required unless using --demo-apps",
                kind="error",
            )
            self.ui.message(
                "Example: python dast_cli.py http://localhost:5000"
            )
            sys.exit(1)

        # Validate URL format
        if not args.target_url.startswith(('http://', 'https://')):
            error_msg = ("Error: Target must be a valid URL starting with "
                         "http:// or https://")
            self.ui.message(error_msg, kind="error")
            sys.exit(1)

        try:
            # Configure scan options
            deep_scan = args.deep_scan and not args.quick
            tools = args.tools if args.tools else None

            scan_mode = "Deep" if deep_scan else (
                "Quick" if args.quick else "Standard"
            )
            self.ui.header(
                "Dynamic Security Analysis",
                subtitle="Testing the behaviour of a running application.",
                details={
                    "Target": args.target_url,
                    "Scan mode": scan_mode,
                    "Tools": ", ".join(tools) if tools else "Automatic",
                },
            )
            if deep_scan:
                self.ui.message(
                    "Deep scan mode may take several minutes",
                    kind="warning",
                )
            elif args.quick:
                self.ui.message(
                    "Quick scan mode runs basic vulnerability checks only"
                )

            # Run dynamic analysis
            with self.ui.activity("Running dynamic security tests..."):
                report = self.analyser.analyse_application(
                    args.target_url,
                    tools=tools,
                    deep_scan=deep_scan
                )

            # Save report if requested
            if args.output:
                output_path = self._resolve_output_path(args.output, 'dast')
                self._save_report(report, output_path, args.format)
                self.ui.message(
                    f"Report saved to: {output_path}", kind="success"
                )
            else:
                # Auto-save with timestamp if no output specified
                auto_output_path = self._generate_auto_output_path(
                    'dast', args.format)
                self._save_report(report, auto_output_path, args.format)
                self.ui.message(
                    f"Report auto-saved to: {auto_output_path}",
                    kind="success",
                )

            # Display results
            self._display_report(report, args.educational, args.verbose)

            if self._target_unreachable(report):
                sys.exit(2)

        except Exception as e:
            self.ui.message(f"Dynamic analysis failed: {e}", kind="error")
            if args.verbose:
                import traceback
                traceback.print_exc()
            sys.exit(1)

    def _analyse_demo_applications(self, args) -> None:
        """Analyse all demo applications (must be running)"""
        self.ui.header(
            "Demo Application Analysis",
            subtitle="Scanning all running teaching applications.",
        )
        self.ui.note(
            "Before You Start",
            [
                "Applications must be running for dynamic analysis",
                "Start them with: cd docker && docker-compose up -d",
            ],
            style="yellow",
        )

        try:
            with self.ui.activity("Scanning demo applications..."):
                results = analyse_demo_applications_dynamic(args.educational)

            if not results:
                self.ui.message(
                    "No demo applications were accessible for scanning",
                    kind="error",
                )
                self.ui.note(
                    "Suggested Next Steps",
                    [
                        "Check the PWA at http://localhost:5000",
                        "Check the Flask app at http://localhost:9090",
                    ],
                    style="yellow",
                )
                return

            # Display summary for each app
            total_findings = 0
            for app_name, report in results.items():
                self.ui.table(
                    title=f"Application: {app_name}",
                    columns=(("Item", "cyan"), ("Value", "white")),
                    rows=(
                        ("Target", report.target_url),
                        ("Duration", f"{report.scan_duration:.1f}s"),
                        ("Findings", len(report.findings)),
                        ("Requests", report.total_requests),
                    ),
                )

                severity_summary = report.summary.get(
                    'severity_distribution', {})
                if any(severity_summary.values()):
                    self.ui.table(
                        title="Severity Breakdown",
                        columns=(("Severity", "bold"), ("Count", "white")),
                        rows=(
                            (severity.capitalize(), count)
                            for severity, count in severity_summary.items()
                            if count > 0
                        ),
                    )

                total_findings += len(report.findings)

            self.ui.message(
                f"Total findings across all applications: {total_findings}"
            )

            # Save combined report if requested
            if args.output:
                output_path = self._resolve_output_path(
                    args.output, 'dast_demo')
                self._save_demo_report(results, output_path, args.format)
                self.ui.message(
                    f"Combined report saved to: {output_path}",
                    kind="success",
                )
            else:
                # Auto-save with timestamp if no output specified
                auto_output_path = self._generate_auto_output_path(
                    'dast_demo', args.format)
                self._save_demo_report(results, auto_output_path, args.format)
                self.ui.message(
                    f"Combined report auto-saved to: {auto_output_path}",
                    kind="success",
                )

        except Exception as e:
            self.ui.message(f"Demo analysis failed: {e}", kind="error")
            if args.verbose:
                import traceback
                traceback.print_exc()

    @staticmethod
    def _target_unreachable(report: DynamicAnalysisReport) -> bool:
        """True when no request got an HTTP response, so nothing was scanned.

        An HTTP error status (e.g. 404 or 401 from an API with no "/" route)
        still means the server is up and was tested.
        """
        if report.total_requests == 0:
            return False
        failures = getattr(report, "connection_failures", None)
        if failures is None:  # older reports: fall back to 2xx count
            return report.successful_responses == 0
        return failures >= report.total_requests

    def _display_report(self, report: DynamicAnalysisReport, educational: bool, verbose: bool) -> None:
        """Display analysis results in a user-friendly format"""

        self.ui.section("DYNAMIC SECURITY ANALYSIS REPORT")
        self.ui.table(
            title="Scan Details",
            columns=(("Item", "cyan"), ("Value", "white")),
            rows=(
                ("Target URL", report.target_url),
                ("Scan duration", f"{report.scan_duration:.1f} seconds"),
                ("Timestamp", report.timestamp),
                ("Tools used", ", ".join(report.tools_used) or "None"),
                ("Total requests", report.total_requests),
                ("Successful responses", report.successful_responses),
                ("Error responses", report.error_responses),
            ),
        )

        # Summary statistics
        summary = report.summary
        severity_dist = summary['severity_distribution']
        summary_rows = [
            ("Total Findings:", summary['total_findings']),
            *[
                (severity.capitalize(), count)
                for severity, count in severity_dist.items()
                if count > 0
            ],
        ]
        if summary.get('risk_score') is not None:
            summary_rows.append(
                ("Overall risk score", f"{summary['risk_score']:.1f}/100")
            )
        self.ui.table(
            title="Scan Summary",
            columns=(("Measure", "bold"), ("Result", "white")),
            rows=summary_rows,
        )

        # OWASP categories
        owasp_cats = summary.get('owasp_categories', {})
        if owasp_cats:
            self.ui.table(
                title="OWASP Top 10 Categories Found",
                columns=(("Category", "cyan"), ("Findings", "white")),
                rows=owasp_cats.items(),
            )

        # Detailed findings
        if report.findings:
            self.ui.section("Detailed Findings")

            # Group findings by severity
            findings_by_severity = {}
            for finding in report.findings:
                severity = finding.severity
                if severity not in findings_by_severity:
                    findings_by_severity[severity] = []
                findings_by_severity[severity].append(finding)

            # Display findings in severity order
            severity_order = ['critical', 'high', 'medium', 'low', 'info']
            for severity in severity_order:
                if severity in findings_by_severity:
                    findings = findings_by_severity[severity]
                    self.ui.table(
                        title=(
                            f"{severity.title()} severity "
                            f"({len(findings)} findings)"
                        ),
                        columns=(
                            ("Finding", "bold"),
                            ("Tool", "cyan"),
                            ("URL", "magenta"),
                        ),
                        rows=(
                            (finding.title, finding.tool, finding.url)
                            for finding in findings
                        ),
                    )

                    for finding in findings:
                        technical_details = []
                        if finding.method != "GET":
                            technical_details.append(
                                f"Method: {finding.method}"
                            )
                        if finding.status_code:
                            technical_details.append(
                                f"Status: {finding.status_code}"
                            )

                        # Educational explanations
                        if educational:
                            learning_details = [
                                f"Description: {finding.description}"
                            ]
                            if finding.cwe_id:
                                learning_details.append(
                                    f"CWE ID: {finding.cwe_id}"
                                )
                            if finding.owasp_category:
                                learning_details.append(
                                    "OWASP Category: "
                                    f"{finding.owasp_category}"
                                )
                            if finding.payload:
                                learning_details.append(
                                    f"Test payload: {finding.payload}"
                                )
                            if finding.evidence:
                                learning_details.append(
                                    f"Evidence: {finding.evidence}"
                                )

                            # Add educational context from vulnerability database
                            if finding.cwe_id:
                                vuln_info = self._get_vulnerability_info(
                                    finding.cwe_id)
                                if vuln_info:
                                    learning_details.append(
                                        f"Education: {vuln_info}"
                                    )
                            self.ui.note(
                                f"Learning Note: {finding.title}",
                                learning_details,
                                style="blue",
                            )

                        # Verbose technical details
                        if verbose:
                            technical_details.append(
                                f"Confidence: {finding.confidence}"
                            )
                            if finding.response_time:
                                technical_details.append(
                                    "Response time: "
                                    f"{finding.response_time:.3f}s"
                                )
                        if technical_details:
                            self.ui.note(
                                f"Technical Details: {finding.title}",
                                technical_details,
                                style="cyan",
                            )
        else:
            if self._target_unreachable(report):
                self.ui.message(
                    "Target unreachable - no security testing was performed "
                    f"on {report.target_url}",
                    kind="error",
                )
                self.ui.note(
                    "This Is Not a Clean Result",
                    [
                        "Every request failed, so nothing was scanned",
                        "Start the application with: "
                        "cd docker && docker-compose up -d",
                        "Check that the URL and port are correct",
                        f"Test it manually with: curl -I {report.target_url}",
                    ],
                    style="yellow",
                )
            else:
                self.ui.message(
                    "No security issues found during dynamic analysis",
                    kind="success",
                )
                self.ui.note(
                    "What This Result Means",
                    [
                        "Dynamic analysis only finds issues in tested paths",
                        "Combine it with static analysis for broader coverage",
                        "Consider manual testing for complex business logic",
                    ],
                    style="blue",
                )

    def _get_severity_emoji(self, severity: str) -> str:
        """Get emoji for severity level"""
        emojis = {
            'critical': '🚨',
            'high': '🔴',
            'medium': '🟡',
            'low': '🔵',
            'info': 'ℹ️'
        }
        return emojis.get(severity, '❓')

    def _get_vulnerability_info(self, cwe_id: str) -> str:
        """Get educational information about a vulnerability"""
        # Map CWE IDs to vulnerability types in our database
        cwe_mapping = {
            'CWE-79': 'xss',
            'CWE-89': 'sql_injection',
            'CWE-352': 'csrf',
            'CWE-601': 'unvalidated_redirects',
            'CWE-287': 'broken_authentication',
            'CWE-384': 'broken_session_management'
        }

        vuln_type = cwe_mapping.get(cwe_id)
        if vuln_type:
            vuln_info = vulnerability_db.get_vulnerability_info(vuln_type)
            if vuln_info:
                return vuln_info.student_friendly_description

        return ""

    def _resolve_output_path(self, output_path: str, scan_type: str) -> str:
        """Resolve output path, ensuring it goes to reports directory if relative"""
        import os

        # If absolute path, use as-is
        if os.path.isabs(output_path):
            return output_path

        # If relative path, check if it's just a filename
        if os.path.dirname(output_path) == '':
            # Just a filename, put it in reports directory
            reports_dir = os.path.join(os.getcwd(), 'reports')
            os.makedirs(reports_dir, exist_ok=True)
            return os.path.join(reports_dir, output_path)

        # Relative path with directory, use as-is (user specified structure)
        return output_path

    def _generate_auto_output_path(self, scan_type: str, format_type: str) -> str:
        """Generate automatic output path with timestamp"""
        import os
        from datetime import datetime

        # Create reports directory if it doesn't exist
        reports_dir = os.path.join(os.getcwd(), 'reports')
        os.makedirs(reports_dir, exist_ok=True)

        # Generate timestamped filename
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        extension = 'json' if format_type == 'json' else 'txt'
        filename = f"{scan_type}_report_{timestamp}.{extension}"

        return os.path.join(reports_dir, filename)

    def _save_report(self, report: DynamicAnalysisReport, output_path: str, format_type: str) -> None:
        """Save analysis report to file with support for multiple formats"""
        try:
            # Get report data as dict (needed for all formats)
            report_dict = report.to_dict()

            if format_type == 'json':
                # JSON only
                with open(output_path, 'w') as f:
                    json.dump(report_dict, f, indent=2)

            elif format_type == 'md':
                # JSON + Markdown
                # Save JSON file
                json_path = output_path.replace('.md', '.json')
                with open(json_path, 'w') as f:
                    json.dump(report_dict, f, indent=2)
                self.ui.message(
                    f"JSON report saved to: {json_path}", kind="success"
                )

                # Generate markdown report
                if MARKDOWN_AVAILABLE:
                    try:
                        generator = MarkdownReportGenerator()
                        generator.generate_markdown_report(
                            json_data=report_dict,
                            analyser_type='dast',
                            output_file=os.path.basename(output_path)
                        )
                        self.ui.message(
                            f"Markdown report saved to: {output_path}",
                            kind="success",
                        )
                    except Exception as e:
                        logger.error(
                            f"Failed to generate markdown report: {e}")
                        self.ui.message(
                            f"Markdown generation failed: {e}", kind="error"
                        )
                else:
                    self.ui.message(
                        "Markdown generation not available", kind="error"
                    )

            elif format_type == 'pdf':
                # JSON + Markdown + PDF
                # Save JSON file
                json_path = output_path.replace('.pdf', '.json')
                with open(json_path, 'w') as f:
                    json.dump(report_dict, f, indent=2)
                self.ui.message(
                    f"JSON report saved to: {json_path}", kind="success"
                )

                # Generate markdown report
                if MARKDOWN_AVAILABLE:
                    try:
                        markdown_path = output_path.replace('.pdf', '.md')
                        generator = MarkdownReportGenerator()
                        generator.generate_markdown_report(
                            json_data=report_dict,
                            analyser_type='dast',
                            output_file=os.path.basename(markdown_path)
                        )
                        self.ui.message(
                            f"Markdown report saved to: {markdown_path}",
                            kind="success",
                        )

                        # Convert to PDF
                        if PDF_AVAILABLE:
                            try:
                                converter = MarkdownToPdfConverter(
                                    page_break_mode="continuous"
                                )
                                converter.convert_file_to_pdf(
                                    input_file=Path(markdown_path),
                                    output_file=Path(output_path)
                                )
                                self.ui.message(
                                    f"PDF report saved to: {output_path}",
                                    kind="success",
                                )
                            except Exception as e:
                                logger.error(f"Failed to convert to PDF: {e}")
                                self.ui.message(
                                    f"PDF conversion failed: {e}",
                                    kind="error",
                                )
                        else:
                            self.ui.message(
                                "PDF conversion not available", kind="error"
                            )

                    except Exception as e:
                        logger.error(
                            f"Failed to generate markdown report: {e}")
                        self.ui.message(
                            f"Markdown generation failed: {e}", kind="error"
                        )
                else:
                    self.ui.message(
                        "Markdown generation not available", kind="error"
                    )

            else:  # txt format (legacy)
                with open(output_path, 'w') as f:
                    # Capture display output
                    import io
                    from contextlib import redirect_stdout

                    output_buffer = io.StringIO()
                    with redirect_stdout(output_buffer):
                        self._display_report(
                            report, educational=True, verbose=True)

                    f.write(output_buffer.getvalue())

        except Exception as e:
            self.ui.message(f"Error saving report: {e}", kind="error")

    def _save_demo_report(self, results: Dict[str, DynamicAnalysisReport],
                          output_path: str, format_type: str) -> None:
        """Save combined demo analysis report"""
        try:
            if format_type == 'json':
                combined_data = {}
                for app_name, report in results.items():
                    combined_data[app_name] = report.to_dict()

                with open(output_path, 'w') as f:
                    json.dump(combined_data, f, indent=2)
            else:  # txt format
                with open(output_path, 'w') as f:
                    f.write("COMBINED DYNAMIC ANALYSIS REPORT\n")
                    f.write("=" * 50 + "\n\n")

                    for app_name, report in results.items():
                        f.write(f"APPLICATION: {app_name}\n")
                        f.write("-" * 30 + "\n")

                        # Use string capture for individual reports
                        import io
                        from contextlib import redirect_stdout

                        output_buffer = io.StringIO()
                        with redirect_stdout(output_buffer):
                            self._display_report(
                                report, educational=True, verbose=False)

                        f.write(output_buffer.getvalue())
                        f.write("\n" + "=" * 50 + "\n\n")

        except Exception as e:
            self.ui.message(
                f"Error saving combined report: {e}", kind="error"
            )


def main():
    """Main entry point for DAST CLI"""
    parser = argparse.ArgumentParser(
        description='Educational Dynamic Application Security Testing Tool',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Basic scan of a web application
  python dast_cli.py http://localhost:5000
  
  # Deep scan with educational explanations
  python dast_cli.py http://localhost:5000 --deep-scan --educational
  
  # Quick vulnerability check
  python dast_cli.py http://localhost:5000 --quick
  
  # Scan with specific tools
  python dast_cli.py http://localhost:5000 --tools nikto gobuster
  
  # Scan all demo applications
  python dast_cli.py --demo-apps --educational
  
  # Generate detailed JSON report
  python dast_cli.py http://localhost:5000 --output report.json --format json --verbose
        """
    )

    parser.add_argument('target_url', nargs='?',
                        help='Target URL to analyse (e.g., http://localhost:5000)')

    parser.add_argument('--demo-apps', action='store_true',
                        help='Analyse all demo applications (must be running)')

    parser.add_argument('--tools', nargs='+',
                        choices=['nikto', 'gobuster', 'basic_tests', 'all'],
                        help='Specific tools to run (default: auto-detect)')

    parser.add_argument('--deep-scan', action='store_true',
                        help='Enable deep scanning with crawling and comprehensive testing')

    parser.add_argument('--quick', action='store_true',
                        help='Quick scan mode - basic vulnerability checks only')

    parser.add_argument('--output', '-o', help='Output file path for report')

    parser.add_argument('--format',
                        choices=['json', 'txt', 'md', 'pdf'],
                        default='json',
                        help='Output format: json (JSON only), '
                             'md (JSON + Markdown), '
                             'pdf (JSON + Markdown + PDF), txt (text format)')

    parser.add_argument('--educational', action='store_true',
                        help='Enable educational mode with detailed explanations')

    parser.add_argument('--verbose', '-v', action='store_true',
                        help='Verbose output with technical details')

    parser.add_argument('--quiet', '-q', action='store_true',
                        help='Quiet mode - minimal output')

    parser.add_argument('--plain', action='store_true',
                        help='Use simple text output without colours or tables')

    # Add health check arguments
    if HEALTH_CHECK_AVAILABLE:
        get_health_check_args(parser)

    args = parser.parse_args()
    cli = DASTCLI(ui=TerminalUI(plain=args.plain))

    # Validate conflicting options
    if args.deep_scan and args.quick:
        cli.ui.message(
            "Cannot use --deep-scan and --quick together", kind="error"
        )
        sys.exit(1)

    # Configure logging based on verbosity
    if args.quiet:
        logger.setLevel(logging.ERROR)
    elif args.verbose:
        logger.setLevel(logging.DEBUG)

    # Initialize and run CLI
    cli.run_analysis(args)


if __name__ == "__main__":
    main()
