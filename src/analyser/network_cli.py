#!/usr/bin/env python3
"""
Network Traffic Analysis CLI Tool
Command-line interface for network security analysis and monitoring.

This tool provides comprehensive network traffic analysis capabilities
including connection monitoring, service scanning, and threat detection.
Operates independently from SAST and DAST tools for educational clarity.

Usage:
    python src/analyser/network_cli.py --monitor-connections
    python src/analyser/network_cli.py --scan-services localhost
    python src/analyser/network_cli.py --capture-traffic --duration 60
    python src/analyser/network_cli.py --dns-analysis --duration 30

Author: Cybersecurity Education Platform
Licence: Educational Use Only
"""

from analyser.vulnerability_database import VulnerabilityDatabase
from analyser.network_analyser import NetworkAnalyser
import argparse
import sys
import os
import json
from contextlib import nullcontext
from datetime import datetime
from pathlib import Path
from typing import Dict, Any, Optional

# Add the src directory to the Python path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))

from terminal_ui import TerminalUI

# Import the report generator for markdown output
try:
    from reporter.report_generator import MarkdownReportGenerator
    MARKDOWN_AVAILABLE = True
except ImportError:
    MARKDOWN_AVAILABLE = False
    print("Warning: Markdown report generation not available")

# Import the MD to PDF converter
try:
    from tools.md_to_pdf_converter import MarkdownToPdfConverter
    PDF_AVAILABLE = True
except ImportError:
    PDF_AVAILABLE = False
    print("Warning: PDF conversion not available")

# Import health check integration
try:
    from analyser.health_check_integration import (
        ensure_apps_running, get_health_check_args)
    HEALTH_CHECK_AVAILABLE = True
except ImportError:
    HEALTH_CHECK_AVAILABLE = False
    print("Warning: Health check integration not available")


class NetworkCLI:
    """
    Command-line interface for network traffic analysis

    Provides educational network security analysis tools with
    comprehensive reporting and threat detection capabilities.
    """

    def __init__(self, ui: TerminalUI | None = None):
        """Initialize the network analysis CLI"""
        self.vuln_db = VulnerabilityDatabase()
        self.ui = ui or TerminalUI()

    def run(self) -> int:
        """Main CLI execution method"""
        parser = self._create_argument_parser()
        args = parser.parse_args()
        if args.plain:
            self.ui = TerminalUI(plain=True)

        # Run health check if available and not skipped
        if (HEALTH_CHECK_AVAILABLE and
                not getattr(args, 'skip_health_check', False)):
            # For network analysis, check demo apps if in demo mode
            demo_apps = getattr(args, 'demo_network', False)
            verbose = getattr(args, 'health_check_verbose', False)
            ensure_apps_running(
                target=None,
                demo_apps=demo_apps,
                verbose=verbose,
                ui=self.ui,
            )

        try:
            # Handle different analysis modes
            if args.monitor_connections:
                return self._handle_connection_monitoring(args)
            elif args.scan_services:
                return self._handle_service_scanning(args)
            elif args.capture_traffic:
                return self._handle_traffic_capture(args)
            elif args.dns_analysis:
                return self._handle_dns_analysis(args)
            elif args.demo_network:
                return self._handle_demo_mode(args)
            else:
                parser.print_help()
                return 1

        except KeyboardInterrupt:
            self.ui.message("Analysis interrupted by user", kind="warning")
            return 1
        except Exception as e:
            self.ui.message(f"Error during analysis: {e}", kind="error")
            if args.verbose:
                import traceback
                traceback.print_exc()
            return 1

    def _create_argument_parser(self) -> argparse.ArgumentParser:
        """Create and configure argument parser"""
        parser = argparse.ArgumentParser(
            description="Network Traffic Analysis Tool - Educational Cybersecurity Platform",
            formatter_class=argparse.RawDescriptionHelpFormatter,
            epilog="""
Examples:
  # Monitor active network connections
  python src/analyser/network_cli.py --monitor-connections

  # Scan services on localhost
  python src/analyser/network_cli.py --scan-services localhost

  # Capture and analyse network traffic
  python src/analyser/network_cli.py --capture-traffic --duration 60

  # Analyse DNS traffic patterns
  python src/analyser/network_cli.py --dns-analysis --duration 30

  # Run demo with educational explanations
  python src/analyser/network_cli.py --demo-network --educational

Analysis Types:
  --monitor-connections    Monitor active network connections
  --scan-services TARGET   Scan network services on target
  --capture-traffic        Capture and analyse network traffic
  --dns-analysis          Analyse DNS traffic patterns
  --demo-network          Run network analysis demonstration

Output Options:
  --output PATH           Save report to specified file
  --format FORMAT         Report format: json, text (default: text)
  --educational           Enable detailed educational explanations
  --quiet                 Suppress progress output
  --verbose               Enable verbose output
            """
        )

        # Analysis type arguments (mutually exclusive)
        analysis_group = parser.add_mutually_exclusive_group(required=True)
        analysis_group.add_argument(
            '--monitor-connections',
            action='store_true',
            help='Monitor active network connections for suspicious activity'
        )
        analysis_group.add_argument(
            '--scan-services',
            metavar='TARGET',
            help='Scan network services on target (IP address or hostname)'
        )
        analysis_group.add_argument(
            '--capture-traffic',
            action='store_true',
            help='Capture and analyse network traffic patterns'
        )
        analysis_group.add_argument(
            '--dns-analysis',
            action='store_true',
            help='Analyse DNS traffic for suspicious patterns'
        )
        analysis_group.add_argument(
            '--demo-network',
            action='store_true',
            help='Run network analysis demonstration with sample data'
        )

        # Analysis configuration
        parser.add_argument(
            '--interface',
            default='any',
            help='Network interface to monitor (default: any)'
        )
        parser.add_argument(
            '--duration',
            type=int,
            default=60,
            help='Analysis duration in seconds (default: 60)'
        )
        parser.add_argument(
            '--filter',
            help='Packet capture filter expression'
        )

        # Output configuration
        parser.add_argument(
            '--output',
            help='Output file path (auto-generates if not specified)'
        )
        parser.add_argument(
            '--format',
            choices=['json', 'text', 'md', 'pdf'],
            default='text',
            help='Output format: json (JSON only), text (text format), '
                 'md (JSON + Markdown), pdf (JSON + Markdown + PDF)'
        )

        # Mode configuration
        parser.add_argument(
            '--educational',
            action='store_true',
            help='Enable detailed educational explanations and insights'
        )
        parser.add_argument(
            '--quiet',
            action='store_true',
            help='Suppress progress output (useful for automation)'
        )
        parser.add_argument(
            '--verbose',
            action='store_true',
            help='Enable verbose output for debugging'
        )
        parser.add_argument(
            '--plain',
            action='store_true',
            help='Use simple text output without colours or tables'
        )

        # Add health check arguments if available
        if HEALTH_CHECK_AVAILABLE:
            get_health_check_args(parser)

        return parser

    def _handle_connection_monitoring(self, args) -> int:
        """Handle active connection monitoring"""
        if not args.quiet:
            self.ui.header(
                "Network Connection Monitoring",
                subtitle="Reviewing active connections for suspicious activity.",
                details={"Interface": args.interface},
            )

        analyser = NetworkAnalyser(
            interface=args.interface,
            educational_mode=args.educational
        )

        # Monitor active connections
        with self._activity(args, "Inspecting active connections..."):
            results = analyser.monitor_active_connections()

        # Generate and save report
        report_path = self._generate_report(
            results, args, "connection_monitoring")

        # Display results
        self._display_connection_results(results, args)

        if not args.quiet and report_path:
            self.ui.message(
                f"Report saved to: {report_path}", kind="success"
            )

        return 0

    def _handle_service_scanning(self, args) -> int:
        """Handle network service scanning"""
        target = args.scan_services

        if not args.quiet:
            self.ui.header(
                "Network Service Scanning",
                subtitle="Checking which common services accept connections.",
                details={"Target": target},
            )

        analyser = NetworkAnalyser(
            interface=args.interface,
            educational_mode=args.educational
        )

        # Scan network services
        with self._activity(args, "Scanning network services..."):
            results = analyser.scan_network_services(target)

        # Generate and save report
        report_path = self._generate_report(results, args, "service_scan")

        # Display results
        self._display_service_results(results, args)

        if not args.quiet and report_path:
            self.ui.message(
                f"Report saved to: {report_path}", kind="success"
            )

        return 0

    def _handle_traffic_capture(self, args) -> int:
        """Handle network traffic capture and analysis"""
        if not args.quiet:
            details = {
                "Duration": f"{args.duration} seconds",
                "Interface": args.interface,
            }
            if args.filter:
                details["Filter"] = args.filter
            self.ui.header(
                "Network Traffic Capture and Analysis",
                subtitle="Observing traffic patterns and potential threats.",
                details=details,
            )

        analyser = NetworkAnalyser(
            interface=args.interface,
            educational_mode=args.educational
        )

        # Capture and analyse traffic
        with self._activity(
            args, f"Capturing traffic for {args.duration} seconds..."
        ):
            results = analyser.start_packet_capture(
                args.duration, args.filter
            )

        # Generate and save report
        report_path = self._generate_report(results, args, "traffic_capture")

        # Display results
        self._display_traffic_results(results, args)

        if not args.quiet and report_path:
            self.ui.message(
                f"Report saved to: {report_path}", kind="success"
            )

        return 0

    def _handle_dns_analysis(self, args) -> int:
        """Handle DNS traffic analysis"""
        if not args.quiet:
            self.ui.header(
                "DNS Traffic Analysis",
                subtitle="Reviewing domain-name queries for suspicious patterns.",
                details={
                    "Duration": f"{args.duration} seconds",
                    "Interface": args.interface,
                },
            )

        analyser = NetworkAnalyser(
            interface=args.interface,
            educational_mode=args.educational
        )

        # Analyse DNS traffic
        with self._activity(
            args, f"Analysing DNS traffic for {args.duration} seconds..."
        ):
            results = analyser.analyse_dns_traffic(args.duration)

        # Generate and save report
        report_path = self._generate_report(results, args, "dns_analysis")

        # Display results
        self._display_dns_results(results, args)

        if not args.quiet and report_path:
            self.ui.message(
                f"Report saved to: {report_path}", kind="success"
            )

        return 0

    def _handle_demo_mode(self, args) -> int:
        """Handle demonstration mode with sample data"""
        if not args.quiet:
            self.ui.header(
                "Network Analysis Demonstration",
                subtitle="Exploring network-security concepts with local data.",
            )

        # Run all analysis types with demo data
        with self._activity(args, "Running network demonstration..."):
            results = self._run_demo_analysis(args)

        # Generate and save report
        report_path = self._generate_report(results, args, "network_demo")

        # Display results
        self._display_demo_results(results, args)

        if not args.quiet and report_path:
            self.ui.message(
                f"Report saved to: {report_path}", kind="success"
            )

        return 0

    def _activity(self, args, description: str):
        """Return progress feedback unless quiet mode suppresses output."""
        if args.quiet:
            return nullcontext()
        return self.ui.activity(description)

    def _run_demo_analysis(self, args) -> Dict[str, Any]:
        """Run demonstration analysis with sample data"""
        analyser = NetworkAnalyser(educational_mode=True)

        # Simulate network analysis results
        demo_results = {
            'timestamp': datetime.now().isoformat(),
            'analysis_type': 'network_demonstration',
            'connection_monitoring': analyser.monitor_active_connections(),
            'service_scanning': analyser.scan_network_services('localhost'),
            'educational_insights': analyser.generate_educational_insights(),
            'demo_mode': True
        }

        return demo_results

    def _display_connection_results(self, results: Dict[str, Any], args) -> None:
        """Display connection monitoring results"""
        if args.quiet:
            return

        connections = results.get('active_connections', [])
        suspicious = results.get('suspicious_connections', [])
        findings = results.get('findings', [])

        self.ui.table(
            title="Connection Analysis Summary",
            columns=(("Measure", "cyan"), ("Count", "white")),
            rows=(
                ("Total active connections", len(connections)),
                ("Suspicious connections", len(suspicious)),
                ("Security findings", len(findings)),
            ),
        )

        if suspicious:
            self.ui.table(
                title=f"Suspicious Connections ({len(suspicious)})",
                columns=(
                    ("Protocol", "cyan"),
                    ("Connection", "white"),
                    ("Reason", "yellow"),
                    ("Risk", "bold red"),
                ),
                rows=(
                    (
                        conn.get('protocol', 'Unknown'),
                        f"{conn.get('local_address', 'Unknown')} -> "
                        f"{conn.get('remote_address', 'Unknown')}",
                        conn.get('reason', 'Unknown'),
                        conn.get('risk_level', 'Unknown'),
                    )
                    for conn in suspicious[:5]
                ),
            )

        if findings:
            self._display_findings(findings, args)

        # Display educational insights if in educational mode
        insights = results.get('educational_insights', {})
        if insights and args.educational:
            self._display_educational_insights(insights)

    def _display_service_results(self, results: Dict[str, Any], args) -> None:
        """Display service scanning results"""
        if args.quiet:
            return

        services = results.get('discovered_services', [])
        analysis = results.get('security_analysis', {})
        findings = results.get('findings', [])

        self.ui.table(
            title="Service Scan Summary",
            columns=(("Measure", "cyan"), ("Result", "white")),
            rows=(
                ("Target", results.get('target', 'Unknown')),
                ("Services discovered", len(services)),
                (
                    "Security score",
                    f"{analysis.get('security_score', 0)}/100",
                ),
            ),
        )

        if not services:
            self.ui.message(
                "No services were reachable on this target", kind="warning"
            )
            self.ui.note(
                "How to Interpret This Result",
                [
                    "A high score does not prove that the target is secure",
                    "Nothing answered on the tested ports",
                    "Check that the target and hostname or IP address are correct",
                ],
                style="yellow",
            )

        if services:
            self.ui.table(
                title=f"Discovered Services ({len(services)})",
                columns=(
                    ("Port", "cyan"),
                    ("Service", "bold"),
                    ("Description", "white"),
                    ("Security note", "yellow"),
                ),
                rows=(
                    (
                        service['port'],
                        service['service'],
                        service['description'],
                        service['security_concern'],
                    )
                    for service in services
                ),
            )

        if findings:
            self._display_findings(findings, args)

    def _display_traffic_results(self, results: Dict[str, Any], args) -> None:
        """Display traffic capture results"""
        if args.quiet:
            return

        if not results.get('success', True):
            self.ui.message(
                "Traffic capture failed: "
                f"{results.get('error', 'Unknown error')}",
                kind="error",
            )
            return

        summary = results.get('summary', {})
        findings = results.get('findings', [])

        self.ui.table(
            title="Traffic Analysis Summary",
            columns=(("Measure", "cyan"), ("Result", "white")),
            rows=(
                (
                    "Analysis duration",
                    f"{results.get('analysis_duration', 0):.1f} seconds",
                ),
                ("Packets analysed", results.get('packet_count', 0)),
                ("Unique IP addresses", results.get('unique_ips', 0)),
                ("Security findings", summary.get('total_findings', 0)),
            ),
        )

        # Protocol breakdown
        protocols = results.get('protocol_breakdown', {})
        if protocols:
            self.ui.table(
                title="Protocol Breakdown",
                columns=(("Protocol", "cyan"), ("Packets", "white")),
                rows=protocols.items(),
            )

        if findings:
            self._display_findings(findings, args)

    def _display_dns_results(self, results: Dict[str, Any], args) -> None:
        """Display DNS analysis results"""
        if args.quiet:
            return

        dns_analysis = results.get('dns_analysis', {})
        suspicious_queries = dns_analysis.get('suspicious_queries', [])
        findings = results.get('findings', [])

        self.ui.table(
            title="DNS Analysis Summary",
            columns=(("Measure", "cyan"), ("Count", "white")),
            rows=(
                ("Total DNS queries", dns_analysis.get('total_queries', 0)),
                ("Suspicious queries", len(suspicious_queries)),
            ),
        )

        if suspicious_queries:
            self.ui.table(
                title=f"Suspicious DNS Queries ({len(suspicious_queries)})",
                columns=(
                    ("Domain", "cyan"),
                    ("Reason", "yellow"),
                    ("Risk", "bold red"),
                ),
                rows=(
                    (
                        query['domain'],
                        query['reason'],
                        query['risk_level'],
                    )
                    for query in suspicious_queries[:5]
                ),
            )

        if findings:
            self._display_findings(findings, args)

    def _display_demo_results(self, results: Dict[str, Any], args) -> None:
        """Display demonstration results"""
        if args.quiet:
            return

        self.ui.section("Educational Network Analysis Demonstration")

        # Display connection monitoring demo
        conn_results = results.get('connection_monitoring', {})
        if conn_results:
            self.ui.section("1. Connection Monitoring Analysis")
            self._display_connection_results(conn_results, args)

        # Display service scanning demo
        service_results = results.get('service_scanning', {})
        if service_results:
            self.ui.section("2. Network Service Scanning")
            self._display_service_results(service_results, args)

        # Display educational insights
        insights = results.get('educational_insights', {})
        if insights and args.educational:
            self._display_educational_insights(insights)

    def _display_findings(self, findings: list, args) -> None:
        """Display security findings"""
        if not findings or args.quiet:
            return

        # Group findings by severity
        high = [f for f in findings if f.get('severity') == 'high']
        medium = [f for f in findings if f.get('severity') == 'medium']
        low = [f for f in findings if f.get('severity') == 'low']

        displayed_groups = [
            ("High", high),
            ("Medium", medium),
        ]
        if args.verbose:
            displayed_groups.append(("Low", low))

        self.ui.section(f"Security Findings ({len(findings)} total)")
        for severity, severity_findings in displayed_groups:
            if not severity_findings:
                continue
            self.ui.table(
                title=f"{severity} Severity ({len(severity_findings)} findings)",
                columns=(("Finding", "bold"), ("Description", "white")),
                rows=(
                    (
                        finding.get('title', 'Unknown Issue'),
                        finding.get('description', 'No description'),
                    )
                    for finding in severity_findings
                ),
            )
            if args.educational:
                for finding in severity_findings:
                    note = finding.get('educational_note')
                    if note:
                        self.ui.note(
                            "Educational Note: "
                            f"{finding.get('title', 'Unknown Issue')}",
                            [note],
                            style="blue",
                        )

    def _display_educational_insights(self, insights: Dict[str, Any]) -> None:
        """Display educational insights about network security"""
        self.ui.section("🎓 EDUCATIONAL INSIGHTS")

        concepts = insights.get('network_security_concepts', [])
        if concepts:
            self.ui.note("Network Security Concepts", concepts)

        practices = insights.get('monitoring_best_practices', [])
        if practices:
            self.ui.note("Monitoring Best Practices", practices)

        indicators = insights.get('threat_indicators', [])
        if indicators:
            self.ui.note(
                "Threat Indicators to Watch For",
                indicators,
                style="yellow",
            )

    def _generate_report(self, results: Dict[str, Any], args, analysis_type: str) -> Optional[str]:
        """Generate and save analysis report with support for multiple formats"""
        if args.format == 'json':
            return self._save_json_report(results, args, analysis_type)
        elif args.format == 'md':
            return self._save_md_report(results, args, analysis_type)
        elif args.format == 'pdf':
            return self._save_pdf_report(results, args, analysis_type)
        else:  # text format
            return self._save_text_report(results, args, analysis_type)

    def _save_md_report(self, results: Dict[str, Any], args, analysis_type: str) -> Optional[str]:
        """Save results as JSON + Markdown report"""
        # First save JSON
        json_path = self._resolve_output_path(args.output.replace(
            '.md', '.json') if args.output else None, analysis_type, 'json')
        md_path = self._resolve_output_path(args.output, analysis_type, 'md')

        try:
            # Save JSON
            with open(json_path, 'w') as f:
                json.dump(results, f, indent=2, default=str)
            if not args.quiet:
                self.ui.message(
                    f"JSON report saved to: {json_path}", kind="success"
                )

            # Generate markdown
            if MARKDOWN_AVAILABLE:
                try:
                    generator = MarkdownReportGenerator()
                    generator.generate_markdown_report(
                        json_data=results,
                        analyser_type='network',
                        output_file=os.path.basename(md_path)
                    )
                    if not args.quiet:
                        self.ui.message(
                            f"Markdown report saved to: {md_path}",
                            kind="success",
                        )
                    return md_path
                except Exception as e:
                    if not args.quiet:
                        self.ui.message(
                            f"Markdown generation failed: {e}", kind="error"
                        )
                    return json_path
            else:
                if not args.quiet:
                    self.ui.message(
                        "Markdown generation not available", kind="error"
                    )
                return json_path

        except Exception as e:
            if not args.quiet:
                self.ui.message(
                    f"Could not save reports: {e}", kind="warning"
                )
            return None

    def _save_pdf_report(self, results: Dict[str, Any], args, analysis_type: str) -> Optional[str]:
        """Save results as JSON + Markdown + PDF report"""
        # First save JSON
        json_path = self._resolve_output_path(args.output.replace(
            '.pdf', '.json') if args.output else None, analysis_type, 'json')
        md_path = self._resolve_output_path(args.output.replace(
            '.pdf', '.md') if args.output else None, analysis_type, 'md')
        pdf_path = self._resolve_output_path(args.output, analysis_type, 'pdf')

        try:
            # Save JSON
            with open(json_path, 'w') as f:
                json.dump(results, f, indent=2, default=str)
            if not args.quiet:
                self.ui.message(
                    f"JSON report saved to: {json_path}", kind="success"
                )

            # Generate markdown
            if MARKDOWN_AVAILABLE:
                try:
                    generator = MarkdownReportGenerator()
                    # Get the full path for the markdown file
                    md_full_path = generator.generate_report(
                        json_data=results,
                        analyser_type='network',
                        output_file=os.path.basename(md_path)
                    )

                    # If the generator saved to the reports directory, move it to our target location
                    if md_full_path != md_path:
                        import shutil
                        shutil.move(md_full_path, md_path)

                    if not args.quiet:
                        self.ui.message(
                            f"Markdown report saved to: {md_path}",
                            kind="success",
                        )

                    # Convert to PDF
                    if PDF_AVAILABLE:
                        try:
                            converter = MarkdownToPdfConverter(
                                page_break_mode="continuous"
                            )
                            converter.convert_file_to_pdf(
                                input_file=Path(md_path),
                                output_file=Path(pdf_path)
                            )
                            if not args.quiet:
                                self.ui.message(
                                    f"PDF report saved to: {pdf_path}",
                                    kind="success",
                                )
                            return pdf_path
                        except Exception as e:
                            if not args.quiet:
                                self.ui.message(
                                    f"PDF conversion failed: {e}",
                                    kind="error",
                                )
                            return md_path
                    else:
                        if not args.quiet:
                            self.ui.message(
                                "PDF conversion not available", kind="error"
                            )
                        return md_path

                except Exception as e:
                    if not args.quiet:
                        self.ui.message(
                            f"Markdown generation failed: {e}", kind="error"
                        )
                    return json_path
            else:
                if not args.quiet:
                    self.ui.message(
                        "Markdown generation not available", kind="error"
                    )
                return json_path

        except Exception as e:
            if not args.quiet:
                self.ui.message(
                    f"Could not save reports: {e}", kind="warning"
                )
            return None

    def _save_json_report(self, results: Dict[str, Any], args, analysis_type: str) -> Optional[str]:
        """Save results as JSON report only"""
        output_path = self._resolve_output_path(
            args.output, analysis_type, 'json')

        try:
            with open(output_path, 'w') as f:
                json.dump(results, f, indent=2, default=str)
            return output_path
        except Exception as e:
            if not args.quiet:
                self.ui.message(
                    f"Could not save JSON report: {e}", kind="warning"
                )
            return None

    def _save_text_report(self, results: Dict[str, Any], args, analysis_type: str) -> Optional[str]:
        """Save results as text report"""
        output_path = self._resolve_output_path(
            args.output, analysis_type, 'txt')

        try:
            with open(output_path, 'w') as f:
                f.write(self._format_text_report(results, args, analysis_type))
            return output_path
        except Exception as e:
            if not args.quiet:
                self.ui.message(
                    f"Could not save text report: {e}", kind="warning"
                )
            return None

    def _format_text_report(self, results: Dict[str, Any], args, analysis_type: str) -> str:
        """Format results as text report"""
        report_lines = [
            "🌐 NETWORK TRAFFIC ANALYSIS REPORT",
            "=" * 60,
            f"Analysis Type: {analysis_type.replace('_', ' ').title()}",
            f"Timestamp: {results.get('timestamp', 'Unknown')}",
            f"Educational Mode: {'Enabled' if args.educational else 'Disabled'}",
            ""
        ]

        # Add analysis-specific content
        if analysis_type == 'connection_monitoring':
            self._add_connection_report_content(report_lines, results)
        elif analysis_type == 'service_scan':
            self._add_service_report_content(report_lines, results)
        elif analysis_type == 'traffic_capture':
            self._add_traffic_report_content(report_lines, results)
        elif analysis_type == 'dns_analysis':
            self._add_dns_report_content(report_lines, results)
        elif analysis_type == 'network_demo':
            self._add_demo_report_content(report_lines, results)

        # Add findings
        findings = results.get('findings', [])
        if findings:
            report_lines.extend([
                "",
                f"🔍 SECURITY FINDINGS ({len(findings)} total)",
                "-" * 40
            ])

            for i, finding in enumerate(findings, 1):
                report_lines.extend([
                    f"\n{i}. {finding.get('title', 'Unknown Issue')}",
                    f"   Severity: {finding.get('severity', 'Unknown').upper()}",
                    f"   Description: {finding.get('description', 'No description')}"
                ])

                if args.educational and finding.get('educational_note'):
                    report_lines.append(
                        f"   Educational Note: {finding['educational_note']}")

        return '\n'.join(report_lines)

    def _add_connection_report_content(self, lines: list, results: Dict[str, Any]) -> None:
        """Add connection monitoring content to report"""
        connections = results.get('active_connections', [])
        suspicious = results.get('suspicious_connections', [])

        lines.extend([
            "📊 CONNECTION ANALYSIS SUMMARY",
            f"Total Active Connections: {len(connections)}",
            f"Suspicious Connections: {len(suspicious)}",
            ""
        ])

    def _add_service_report_content(self, lines: list, results: Dict[str, Any]) -> None:
        """Add service scanning content to report"""
        services = results.get('discovered_services', [])
        analysis = results.get('security_analysis', {})

        lines.extend([
            "📊 SERVICE SCAN SUMMARY",
            f"Target: {results.get('target', 'Unknown')}",
            f"Services Discovered: {len(services)}",
            f"Security Score: {analysis.get('security_score', 0)}/100",
            ""
        ])

    def _add_traffic_report_content(self, lines: list, results: Dict[str, Any]) -> None:
        """Add traffic capture content to report"""
        summary = results.get('summary', {})

        lines.extend([
            "📊 TRAFFIC ANALYSIS SUMMARY",
            f"Analysis Duration: {results.get('analysis_duration', 0):.1f} seconds",
            f"Packets Analysed: {results.get('packet_count', 0)}",
            f"Unique IP Addresses: {results.get('unique_ips', 0)}",
            f"Security Findings: {summary.get('total_findings', 0)}",
            ""
        ])

    def _add_dns_report_content(self, lines: list, results: Dict[str, Any]) -> None:
        """Add DNS analysis content to report"""
        dns_analysis = results.get('dns_analysis', {})

        lines.extend([
            "📊 DNS ANALYSIS SUMMARY",
            f"Total DNS Queries: {dns_analysis.get('total_queries', 0)}",
            f"Suspicious Queries: {len(dns_analysis.get('suspicious_queries', []))}",
            ""
        ])

    def _add_demo_report_content(self, lines: list, results: Dict[str, Any]) -> None:
        """Add demonstration content to report"""
        lines.extend([
            "🎓 NETWORK ANALYSIS DEMONSTRATION",
            "This report contains demonstration data for educational purposes.",
            ""
        ])

    def _resolve_output_path(self, output_arg: Optional[str], analysis_type: str, extension: str) -> str:
        """Resolve output file path - always save to reports directory"""
        # Ensure reports directory exists
        reports_dir = Path("reports")
        reports_dir.mkdir(exist_ok=True)

        if output_arg:
            # Extract just the filename from the output argument
            output_filename = Path(output_arg).name
            return str(reports_dir / output_filename)

        # Auto-generate path in reports directory
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        filename = f"network_{analysis_type}_{timestamp}.{extension}"

        return str(reports_dir / filename)


def main():
    """Main entry point"""
    cli = NetworkCLI()
    return cli.run()


if __name__ == "__main__":
    sys.exit(main())
