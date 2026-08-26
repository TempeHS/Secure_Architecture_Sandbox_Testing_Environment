#!/usr/bin/env python3
"""
Comprehensive Security Report Tool

Orchestrates SAST, DAST, Network Analysis, and Penetration Testing
to provide complete security assessment with combined reporting.

Usage:
    python comprehensive_security_report.py http://localhost:5000
    python comprehensive_security_report.py --demo-apps --educational
    python comprehensive_security_report.py http://localhost:5000 --include-pentest
"""

import argparse
import json
import sys
import subprocess
import uuid
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Any, Optional

# Add the src directory to the Python path
sys.path.insert(0, str(Path(__file__).parent.parent))

from terminal_ui import TerminalUI

try:
    from reporter.report_generator import MarkdownReportGenerator
    MARKDOWN_AVAILABLE = True
except ImportError:
    MARKDOWN_AVAILABLE = False

try:
    from tools.md_to_pdf_converter import MarkdownToPdfConverter
    PDF_AVAILABLE = True
except ImportError:
    PDF_AVAILABLE = False


class ComprehensiveSecurityReporter:
    """Orchestrates security testing tools and generates comprehensive reports"""

    def __init__(
        self,
        educational_mode: bool = False,
        *,
        ui: TerminalUI | None = None,
        verbose: bool = False,
    ):
        self.educational_mode = educational_mode
        self.ui = ui or TerminalUI()
        self.verbose = verbose
        self.reports_dir = Path("reports")
        self.reports_dir.mkdir(exist_ok=True)
        self.session_id = str(uuid.uuid4())[:8]
        self.timestamp = datetime.now()

        # Paths to analyser CLIs
        self.analyser_dir = Path(__file__).parent
        self.sast_cli = self.analyser_dir / "analyse_cli.py"
        self.dast_cli = self.analyser_dir / "dast_cli.py"
        self.network_cli = self.analyser_dir / "network_cli.py"
        self.pentest_cli = self.analyser_dir / "pentest_cli.py"

        # Results storage
        self.individual_reports: Dict[str, Dict[str, Any]] = {}
        self.execution_log: List[str] = []

    def run_comprehensive_assessment(
        self,
        target_url: Optional[str] = None,
        target_path: Optional[str] = None,
        demo_mode: bool = False,
        include_pentest: bool = False,
        include_network: bool = True,
        quick_scan: bool = False,
        output_prefix: str = "comprehensive_security_report",
        output_format: str = "json"
    ) -> str:
        """Run comprehensive security assessment using all available tools"""

        pentest_status = "Enabled" if include_pentest else "Disabled"
        network_status = "Enabled" if include_network else "Disabled"
        details = {
            "Session ID": self.session_id,
            "Timestamp": self.timestamp.strftime('%Y-%m-%d %H:%M:%S'),
            "Mode": (
                "Demo applications"
                if demo_mode else "Specific target"
            ),
            "Penetration testing": pentest_status,
            "Network analysis": network_status,
            "Quick scan": "Yes" if quick_scan else "No",
        }
        if not demo_mode:
            details["Target URL"] = target_url or "Not provided"
            details["Target path"] = target_path or "Current directory"
        self.ui.header(
            "Comprehensive Security Assessment",
            subtitle="Combining multiple security-testing perspectives.",
            details=details,
        )
        if include_pentest:
            self.ui.note(
                "Ethical Testing Boundary",
                [
                    "Penetration testing performs active security checks",
                    "Only test local applications you own or are authorised to test",
                    "Instructor supervision is required for exploitation activities",
                ],
                style="yellow",
            )

        # Run security analyses
        self._run_sast_analysis(target_path, demo_mode, quick_scan)

        if target_url or demo_mode:
            self._run_dast_analysis(target_url, demo_mode, quick_scan)

        if include_network:
            self._run_network_analysis(target_url, demo_mode, quick_scan)

        if include_pentest:
            self._run_penetration_testing(target_url, demo_mode, quick_scan)

        # Generate comprehensive report
        report_path = self._generate_comprehensive_report(
            output_prefix, output_format)

        self.ui.message(
            "Comprehensive security assessment completed",
            kind="success",
        )
        self.ui.message(f"Report saved to: {report_path}", kind="success")

        return report_path

    def _run_sast_analysis(
        self,
        target_path: Optional[str],
        demo_mode: bool,
        quick_scan: bool
    ) -> None:
        """Run Static Application Security Testing"""
        self.ui.section("1. Static Application Security Testing (SAST)")

        try:
            cmd = [sys.executable, str(self.sast_cli)]

            if demo_mode:
                cmd.append("--demo-apps")
            elif target_path:
                cmd.append(target_path)
            else:
                cmd.append(".")

            cmd.extend(["--format", "json"])

            if self.educational_mode:
                cmd.append("--educational")

            sast_output = self.reports_dir / f"sast_{self.session_id}.json"
            cmd.extend(["--output", str(sast_output)])

            self.execution_log.append(f"Running SAST: {' '.join(cmd)}")
            if self.verbose:
                self.ui.message(f"Command: {' '.join(cmd)}")

            with self.ui.activity("Running static code analysis..."):
                result = subprocess.run(
                    cmd, capture_output=True, text=True, timeout=300
                )

            if result.returncode == 0:
                self.ui.message(
                    "SAST analysis completed successfully", kind="success"
                )
                self._load_report("sast", sast_output)
            else:
                self.ui.message(
                    f"SAST analysis failed: {result.stderr.strip()}",
                    kind="error",
                )
                self.execution_log.append(f"SAST failed: {result.stderr}")

        except subprocess.TimeoutExpired:
            self.ui.message("SAST analysis timed out", kind="error")
            self.execution_log.append("SAST timed out")
        except Exception as e:
            self.ui.message(f"SAST analysis error: {e}", kind="error")
            self.execution_log.append(f"SAST error: {str(e)}")

    def _run_dast_analysis(
        self,
        target_url: Optional[str],
        demo_mode: bool,
        quick_scan: bool
    ) -> None:
        """Run Dynamic Application Security Testing"""
        self.ui.section("2. Dynamic Application Security Testing (DAST)")

        try:
            cmd = [sys.executable, str(self.dast_cli)]

            if demo_mode:
                cmd.append("--demo-apps")
            elif target_url:
                cmd.append(target_url)
            else:
                self.ui.message(
                    "No target URL provided; skipping DAST",
                    kind="warning",
                )
                return

            cmd.extend(["--format", "json"])

            if quick_scan:
                cmd.append("--quick")
            else:
                cmd.append("--deep-scan")

            if self.educational_mode:
                cmd.append("--educational")

            dast_output = self.reports_dir / f"dast_{self.session_id}.json"
            cmd.extend(["--output", str(dast_output)])

            self.execution_log.append(f"Running DAST: {' '.join(cmd)}")
            if self.verbose:
                self.ui.message(f"Command: {' '.join(cmd)}")

            with self.ui.activity("Testing the running web application..."):
                result = subprocess.run(
                    cmd, capture_output=True, text=True, timeout=600
                )

            if result.returncode == 0:
                self.ui.message(
                    "DAST analysis completed successfully", kind="success"
                )
                self._load_report("dast", dast_output)
            else:
                self.ui.message(
                    f"DAST analysis failed: {result.stderr.strip()}",
                    kind="error",
                )
                self.execution_log.append(f"DAST failed: {result.stderr}")

        except subprocess.TimeoutExpired:
            self.ui.message("DAST analysis timed out", kind="error")
            self.execution_log.append("DAST timed out")
        except Exception as e:
            self.ui.message(f"DAST analysis error: {e}", kind="error")
            self.execution_log.append(f"DAST error: {str(e)}")

    def _run_network_analysis(
        self,
        target_url: Optional[str],
        demo_mode: bool,
        quick_scan: bool
    ) -> None:
        """Run Network Traffic Analysis"""
        self.ui.section("3. Network Traffic Analysis")

        try:
            cmd = [sys.executable, str(self.network_cli)]

            if demo_mode:
                cmd.append("--demo-network")
            else:
                cmd.append("--monitor-connections")

            cmd.extend(["--format", "json"])

            if self.educational_mode:
                cmd.append("--educational")

            network_output = self.reports_dir / \
                f"network_{self.session_id}.json"
            cmd.extend(["--output", str(network_output)])

            duration = 30 if quick_scan else 60
            cmd.extend(["--duration", str(duration)])

            self.execution_log.append(
                f"Running Network Analysis: {' '.join(cmd)}")
            if self.verbose:
                self.ui.message(f"Command: {' '.join(cmd)}")
            self.ui.message(f"Monitoring duration: {duration} seconds")

            with self.ui.activity("Analysing network activity..."):
                result = subprocess.run(
                    cmd, capture_output=True, text=True, timeout=duration + 30
                )

            if result.returncode == 0:
                self.ui.message(
                    "Network analysis completed successfully", kind="success"
                )
                self._load_report("network", network_output)
            else:
                self.ui.message(
                    f"Network analysis failed: {result.stderr.strip()}",
                    kind="error",
                )
                self.execution_log.append(
                    f"Network analysis failed: {result.stderr}"
                )

        except subprocess.TimeoutExpired:
            self.ui.message("Network analysis timed out", kind="error")
            self.execution_log.append("Network analysis timed out")
        except Exception as e:
            self.ui.message(
                f"Network analysis error: {e}", kind="error"
            )
            self.execution_log.append(f"Network analysis error: {str(e)}")

    def _run_penetration_testing(
        self,
        target_url: Optional[str],
        demo_mode: bool,
        quick_scan: bool
    ) -> None:
        """Run Penetration Testing"""
        self.ui.section("4. Penetration Testing")
        self.ui.message(
            "Active testing is restricted to authorised sandbox targets",
            kind="warning",
        )

        try:
            cmd = [sys.executable, str(self.pentest_cli)]

            if demo_mode:
                cmd.append("--demo-apps")
            elif target_url:
                cmd.append(target_url)
            else:
                self.ui.message(
                    "No target URL provided; skipping penetration testing",
                    kind="warning",
                )
                return

            cmd.extend(["--format", "json"])

            if not quick_scan:
                cmd.append("--deep")

            if self.educational_mode:
                cmd.append("--educational")

            cmd.append("--force")  # Skip interactive prompts

            pentest_output = self.reports_dir / \
                f"pentest_{self.session_id}.json"
            cmd.extend(["--output", str(pentest_output)])

            self.execution_log.append(
                f"Running Penetration Testing: {' '.join(cmd)}")
            if self.verbose:
                self.ui.message(f"Command: {' '.join(cmd)}")

            with self.ui.activity(
                "Running supervised penetration-testing checks..."
            ):
                result = subprocess.run(
                    cmd, capture_output=True, text=True, timeout=900
                )

            if result.returncode == 0:
                self.ui.message(
                    "Penetration testing completed successfully",
                    kind="success",
                )
                self._load_report("pentest", pentest_output)
            else:
                self.ui.message(
                    "Penetration testing failed: "
                    f"{result.stderr.strip()}",
                    kind="error",
                )
                self.execution_log.append(
                    f"Penetration testing failed: {result.stderr}"
                )

        except subprocess.TimeoutExpired:
            self.ui.message(
                "Penetration testing timed out", kind="error"
            )
            self.execution_log.append("Penetration testing timed out")
        except Exception as e:
            self.ui.message(
                f"Penetration testing error: {e}", kind="error"
            )
            self.execution_log.append(f"Penetration testing error: {str(e)}")

    def _load_report(self, analyser_type: str, report_path: Path) -> None:
        """Load individual analyser report"""
        try:
            if report_path.exists():
                with open(report_path, 'r') as f:
                    report_data = json.load(f)
                self.individual_reports[analyser_type] = report_data
                findings_count = self._count_findings(report_data)
                self.ui.message(
                    f"Loaded {analyser_type.upper()} report with "
                    f"{findings_count} findings"
                )
            else:
                self.ui.message(
                    f"Report file not found: {report_path}",
                    kind="warning",
                )

        except Exception as e:
            self.ui.message(
                f"Failed to load {analyser_type} report: {e}",
                kind="error",
            )
            self.execution_log.append(
                f"Failed to load {analyser_type} report: {str(e)}"
            )

    def _count_findings(self, report_data: Dict[str, Any]) -> int:
        """Count findings in a report"""
        if isinstance(report_data, dict):
            if 'findings' in report_data:
                return len(report_data['findings'])
            elif ('summary' in report_data and
                  'total_findings' in report_data['summary']):
                return report_data['summary']['total_findings']
            elif 'summary' in report_data and 'total' in report_data['summary']:
                return report_data['summary']['total']
        return 0

    def _generate_comprehensive_report(self, output_prefix: str, output_format: str = "json") -> str:
        """Generate comprehensive report in specified format"""
        self.ui.section("Final Combined Report")

        # Generate comprehensive data
        comprehensive_data = self._create_comprehensive_json()
        self._display_comprehensive_summary(comprehensive_data)

        if output_format == 'json':
            # JSON only
            json_report_path = (
                self.reports_dir / f"{output_prefix}_{self.session_id}.json"
            )
            with open(json_report_path, 'w') as f:
                json.dump(comprehensive_data, f, indent=2)
            self.ui.message(
                f"JSON report saved: {json_report_path}", kind="success"
            )
            return str(json_report_path)

        elif output_format == 'md':
            # JSON + Markdown
            json_report_path = (
                self.reports_dir / f"{output_prefix}_{self.session_id}.json"
            )
            md_report_path = (
                self.reports_dir / f"{output_prefix}_{self.session_id}.md"
            )

            # Save JSON
            with open(json_report_path, 'w') as f:
                json.dump(comprehensive_data, f, indent=2)
            self.ui.message(
                f"JSON report saved: {json_report_path}", kind="success"
            )

            # Generate markdown
            if MARKDOWN_AVAILABLE:
                try:
                    generator = MarkdownReportGenerator()
                    generator.generate_markdown_report(
                        json_data=comprehensive_data,
                        analyser_type='comprehensive',
                        output_file=str(md_report_path.name)
                    )
                    self.ui.message(
                        f"Markdown report saved: {md_report_path}",
                        kind="success",
                    )
                    return str(md_report_path)
                except Exception as e:
                    self.ui.message(
                        f"Failed to generate markdown report: {e}",
                        kind="error",
                    )
                    return str(json_report_path)
            else:
                self.ui.message(
                    "Markdown generation not available", kind="error"
                )
                return str(json_report_path)

        elif output_format == 'pdf':
            # JSON + Markdown + PDF
            json_report_path = (
                self.reports_dir / f"{output_prefix}_{self.session_id}.json"
            )
            md_report_path = (
                self.reports_dir / f"{output_prefix}_{self.session_id}.md"
            )
            pdf_report_path = (
                self.reports_dir / f"{output_prefix}_{self.session_id}.pdf"
            )

            # Save JSON
            with open(json_report_path, 'w') as f:
                json.dump(comprehensive_data, f, indent=2)
            self.ui.message(
                f"JSON report saved: {json_report_path}", kind="success"
            )

            # Generate markdown
            if MARKDOWN_AVAILABLE:
                try:
                    generator = MarkdownReportGenerator()
                    generator.generate_markdown_report(
                        json_data=comprehensive_data,
                        analyser_type='comprehensive',
                        output_file=str(md_report_path.name)
                    )
                    self.ui.message(
                        f"Markdown report saved: {md_report_path}",
                        kind="success",
                    )

                    # Convert to PDF
                    if PDF_AVAILABLE:
                        try:
                            converter = MarkdownToPdfConverter(
                                page_break_mode="continuous"
                            )
                            converter.convert_file_to_pdf(
                                input_file=Path(md_report_path),
                                output_file=Path(pdf_report_path)
                            )
                            self.ui.message(
                                f"PDF report saved: {pdf_report_path}",
                                kind="success",
                            )
                            return str(pdf_report_path)
                        except Exception as e:
                            self.ui.message(
                                f"Failed to convert to PDF: {e}",
                                kind="error",
                            )
                            return str(md_report_path)
                    else:
                        self.ui.message(
                            "PDF conversion not available", kind="error"
                        )
                        return str(md_report_path)

                except Exception as e:
                    self.ui.message(
                        f"Failed to generate markdown report: {e}",
                        kind="error",
                    )
                    return str(json_report_path)
            else:
                self.ui.message(
                    "Markdown generation not available", kind="error"
                )
                return str(json_report_path)

        else:
            # Fallback to JSON
            json_report_path = (
                self.reports_dir / f"{output_prefix}_{self.session_id}.json"
            )
            with open(json_report_path, 'w') as f:
                json.dump(comprehensive_data, f, indent=2)
            self.ui.message(
                f"JSON report saved: {json_report_path}", kind="success"
            )
            return str(json_report_path)

    def _display_comprehensive_summary(
        self,
        comprehensive_data: Dict[str, Any],
    ) -> None:
        """Display the combined assessment before saving report artefacts."""
        summary = comprehensive_data['executive_summary']
        severity = summary['severity_distribution']
        self.ui.table(
            title="Combined Risk Summary",
            columns=(("Measure", "cyan"), ("Result", "white")),
            rows=(
                ("Analysers completed", summary['analysers_completed']),
                ("Total findings", summary['total_findings']),
                ("Overall risk level", summary['overall_risk_level']),
                (
                    "Overall risk score",
                    f"{summary['overall_risk_score']:.1f}/100",
                ),
                ("Critical", severity['critical']),
                ("High", severity['high']),
                ("Medium", severity['medium']),
                ("Low", severity['low']),
            ),
        )
        recommendations = summary.get('key_recommendations', [])
        if recommendations:
            self.ui.note(
                "Key Recommendations",
                recommendations,
                style="blue",
            )

    def _create_comprehensive_json(self) -> Dict[str, Any]:
        """Create comprehensive JSON report combining all analyser results"""
        total_findings = 0
        all_findings = []
        all_tools = set()
        severity_distribution = {
            'critical': 0, 'high': 0, 'medium': 0, 'low': 0, 'info': 0
        }

        # Aggregate data from all reports
        for analyser_type, report_data in self.individual_reports.items():
            findings = self._extract_findings(report_data, analyser_type)
            all_findings.extend(findings)
            total_findings += len(findings)

            tools = self._extract_tools(report_data)
            all_tools.update(tools)

            severity_dist = self._extract_severity_distribution(report_data)
            for severity, count in severity_dist.items():
                if severity in severity_distribution:
                    severity_distribution[severity] += count

        # Calculate risk assessment
        risk_score = self._calculate_overall_risk_score(severity_distribution)
        risk_level = self._get_risk_level(risk_score)

        comprehensive_data = {
            'metadata': {
                'session_id': self.session_id,
                'timestamp': self.timestamp.isoformat(),
                'assessment_type': 'comprehensive_security_assessment',
                'educational_mode': self.educational_mode,
                'analysers_used': list(self.individual_reports.keys()),
                'total_analysers': len(self.individual_reports),
                'execution_log': self.execution_log
            },
            'executive_summary': {
                'total_findings': total_findings,
                'overall_risk_score': risk_score,
                'overall_risk_level': risk_level,
                'severity_distribution': severity_distribution,
                'analysers_completed': len(self.individual_reports),
                'key_recommendations': self._generate_key_recommendations()
            },
            'detailed_results': {
                'all_findings': all_findings,
                'findings_by_analyser': {
                    analyser: self._extract_findings(report, analyser)
                    for analyser, report in self.individual_reports.items()
                },
                'tools_used': list(all_tools)
            },
            'individual_reports': self.individual_reports,
            'risk_assessment': {
                'methodology': self._get_risk_methodology(),
                'scoring_criteria': self._get_scoring_criteria(),
                'recommendations': self._generate_detailed_recommendations()
            },
            'educational_insights': (
                self._generate_educational_insights()
                if self.educational_mode else {}
            )
        }

        return comprehensive_data

    def _extract_findings(
        self,
        report_data: Dict[str, Any],
        analyser_type: str
    ) -> List[Dict[str, Any]]:
        """Extract findings from a report and normalize format"""
        findings = []

        if isinstance(report_data, dict):
            raw_findings = []

            # Handle different report structures
            if 'findings' in report_data:
                raw_findings = report_data['findings']
            elif isinstance(report_data, dict) and any(
                key.endswith('_report') for key in report_data.keys()
            ):
                # Handle combined demo reports
                for key, sub_report in report_data.items():
                    if isinstance(sub_report, dict) and 'findings' in sub_report:
                        raw_findings.extend(sub_report['findings'])

            # Normalize findings format
            for finding in raw_findings:
                if isinstance(finding, dict):
                    normalized_finding = {
                        'analyser': analyser_type,
                        'severity': finding.get('severity', 'unknown'),
                        'title': finding.get('title', 'Unknown Issue'),
                        'description': finding.get('description', ''),
                        'tool': finding.get('tool', analyser_type),
                        'target': finding.get(
                            'target',
                            finding.get('file_path', 'Unknown')
                        ),
                        'cwe_id': finding.get('cwe_id'),
                        'confidence': finding.get('confidence'),
                        'remediation': finding.get('remediation'),
                        'educational_note': finding.get('educational_note'),
                        'category': finding.get(
                            'category', finding.get('owasp_category')
                        ),
                        'raw_finding': finding  # Keep original for reference
                    }
                    findings.append(normalized_finding)

        return findings

    def _extract_tools(self, report_data: Dict[str, Any]) -> List[str]:
        """Extract tools used from a report"""
        tools = []

        if isinstance(report_data, dict):
            if 'tools_used' in report_data:
                tools.extend(report_data['tools_used'])
            elif isinstance(report_data, dict) and any(
                key.endswith('_report') for key in report_data.keys()
            ):
                # Handle combined demo reports
                for sub_report in report_data.values():
                    if (isinstance(sub_report, dict) and
                            'tools_used' in sub_report):
                        tools.extend(sub_report['tools_used'])

        return tools

    def _extract_severity_distribution(
        self,
        report_data: Dict[str, Any]
    ) -> Dict[str, int]:
        """Extract severity distribution from a report"""
        severity_dist = {
            'critical': 0, 'high': 0, 'medium': 0, 'low': 0, 'info': 0
        }

        if isinstance(report_data, dict):
            # Try to get from summary first
            if 'summary' in report_data:
                summary = report_data['summary']
                if 'severity_distribution' in summary:
                    for severity, count in summary['severity_distribution'].items():
                        if severity in severity_dist:
                            severity_dist[severity] += count
                elif isinstance(summary, dict):
                    # Try individual severity fields
                    for severity in severity_dist.keys():
                        if severity in summary:
                            severity_dist[severity] += summary[severity]

            # If no summary, count from findings
            if sum(severity_dist.values()) == 0 and 'findings' in report_data:
                for finding in report_data['findings']:
                    if isinstance(finding, dict):
                        severity = finding.get('severity', '').lower()
                        if severity in severity_dist:
                            severity_dist[severity] += 1

        return severity_dist

    def _calculate_overall_risk_score(
        self,
        severity_distribution: Dict[str, int]
    ) -> float:
        """Calculate overall risk score based on severity distribution"""
        weights = {'critical': 10, 'high': 7, 'medium': 4, 'low': 2, 'info': 1}

        total_score = sum(severity_distribution[severity] * weight
                          for severity, weight in weights.items())
        total_findings = sum(severity_distribution.values())

        if total_findings == 0:
            return 0.0

        # Normalize to 0-100 scale
        max_possible_per_finding = weights['critical']
        average_score_per_finding = total_score / total_findings
        normalized_score = (
            (average_score_per_finding / max_possible_per_finding) * 100
        )

        return round(normalized_score, 1)

    def _get_risk_level(self, risk_score: float) -> str:
        """Determine risk level based on score"""
        if risk_score >= 80:
            return "CRITICAL"
        elif risk_score >= 60:
            return "HIGH"
        elif risk_score >= 40:
            return "MEDIUM"
        elif risk_score >= 20:
            return "LOW"
        else:
            return "MINIMAL"

    def _generate_key_recommendations(self) -> List[str]:
        """Generate key recommendations based on findings"""
        recommendations = []

        total_findings = sum(
            sum(self._extract_severity_distribution(report).values())
            for report in self.individual_reports.values()
        )

        if total_findings == 0:
            recommendations.append(
                "Continue maintaining good security practices")
            recommendations.append("Implement regular security assessments")
        else:
            recommendations.append(
                "Address high and critical severity findings immediately"
            )
            recommendations.append(
                "Implement security monitoring and alerting")
            recommendations.append(
                "Conduct regular security training for development team"
            )
            recommendations.append(
                "Establish secure coding standards and code review processes"
            )

        if 'pentest' in self.individual_reports:
            recommendations.append(
                "Implement penetration testing as part of regular assessments"
            )

        return recommendations[:5]  # Limit to top 5

    def _get_risk_methodology(self) -> str:
        """Get risk assessment methodology description"""
        return (
            "Risk assessment based on OWASP risk rating methodology. "
            "Severity levels weighted: Critical (10), High (7), Medium (4), "
            "Low (2), Info (1). Overall score calculated as weighted average "
            "normalized to 0-100 scale."
        )

    def _get_scoring_criteria(self) -> Dict[str, str]:
        """Get scoring criteria explanation"""
        return {
            "CRITICAL (80-100)": (
                "Immediate action required - vulnerabilities can lead to "
                "full system compromise"
            ),
            "HIGH (60-79)": (
                "High priority - significant security weaknesses that "
                "should be addressed quickly"
            ),
            "MEDIUM (40-59)": (
                "Medium priority - security issues that should be "
                "addressed in next release cycle"
            ),
            "LOW (20-39)": (
                "Low priority - minor security improvements recommended"
            ),
            "MINIMAL (0-19)": (
                "Good security posture - continue monitoring and maintenance"
            )
        }

    def _generate_detailed_recommendations(self) -> List[str]:
        """Generate detailed recommendations based on all findings"""
        recommendations = [
            ("Implement a comprehensive security testing strategy including "
             "SAST, DAST, and penetration testing"),
            ("Establish security requirements and acceptance criteria for "
             "all development projects"),
            "Create incident response procedures for security vulnerabilities",
            "Implement security monitoring and logging for all applications",
            ("Conduct regular security awareness training for all "
             "team members"),
            "Establish secure development lifecycle (SDLC) practices",
            "Implement automated security testing in CI/CD pipelines",
            "Conduct regular threat modelling exercises",
            ("Maintain an inventory of all applications and their "
             "security status"),
            ("Establish relationships with security researchers for "
             "responsible disclosure")
        ]

        return recommendations

    def _get_risk_color(self, risk_level):
        """Get emoji/colour representation for risk level"""
        colours = {
            'Critical': '🔴',
            'High': '🟠',
            'Medium': '🟡',
            'Low': '🟢',
            'Info': '🔵'
        }
        return colours.get(risk_level, '⚪')

    def _generate_business_impact_summary(self, executive, comprehensive_data):
        """Generate business impact summary based on findings"""
        total_findings = executive['total_findings']
        risk_level = executive['overall_risk_level']

        if risk_level in ['Critical', 'High']:
            return ("The identified vulnerabilities present **significant "
                    "business risk** including potential data breaches, "
                    "service disruption, and regulatory compliance issues. "
                    "Immediate remediation is strongly recommended.")
        elif risk_level == 'Medium':
            return ("The application shows **moderate security concerns** "
                    "that could impact business operations if exploited. "
                    "A structured remediation plan should be implemented "
                    "within 2-4 weeks.")
        else:
            return ("The application demonstrates **acceptable security "
                    "posture** with minor issues that should be addressed "
                    "to maintain best practices and prevent future "
                    "vulnerabilities.")

    def _create_analyser_summary(self, analyser_type, report_data):
        """Create summary for specific analyser"""
        # Map analyser types to readable names and tools
        analyser_info = {
            'sast': {
                'name': 'Static Application Security Testing (SAST)',
                'tools': 'Bandit, Safety, Semgrep',
                'scope': 'Source code analysis for security vulnerabilities'
            },
            'dast': {
                'name': 'Dynamic Application Security Testing (DAST)',
                'tools': 'Custom scanners, XSS/SQLi detection',
                'scope': 'Runtime application security testing'
            },
            'network': {
                'name': 'Network Security Analysis',
                'tools': 'nmap, netstat, traffic monitoring',
                'scope': 'Network configuration and traffic analysis'
            },
            'pentest': {
                'name': 'Penetration Testing Analysis',
                'tools': 'nikto, gobuster, dirb, manual testing',
                'scope': 'Comprehensive security assessment and exploitation'
            }
        }

        info = analyser_info.get(analyser_type, {
            'name': analyser_type.upper(),
            'tools': 'Various security tools',
            'scope': 'Security analysis'
        })

        # Extract findings count and key issues
        findings = report_data.get('findings', [])
        findings_count = len(findings)

        # Get top 3 most severe issues as key issues
        key_issues = []
        sorted_findings = sorted(findings,
                                 key=lambda x: self._get_severity_weight(
                                     x.get('severity', 'info')), reverse=True)

        for finding in sorted_findings[:3]:
            title = finding.get('title', finding.get('rule_id',
                                                     'Security Issue'))
            severity = finding.get('severity', 'unknown')
            key_issues.append(f"{title} ({severity.upper()})")

        if not key_issues:
            key_issues = ["No significant issues identified"]

        return {
            'name': info['name'],
            'tools': info['tools'],
            'scope': info['scope'],
            'findings_count': findings_count,
            'key_issues': key_issues
        }

    def _extract_top_critical_issues(self, comprehensive_data):
        """Extract top critical issues across all analysers"""
        all_issues = []

        # Combine findings from all analysers
        for analyser_type, report in self.individual_reports.items():
            findings = report.get('findings', [])
            for finding in findings:
                # Add analyser context to each finding
                issue = {
                    'title': finding.get('title', finding.get('rule_id',
                                                              'Security Issue')),
                    'severity': finding.get('severity', 'info'),
                    'analyser': analyser_type,
                    'description': finding.get('description',
                                               'Security vulnerability detected'),
                    'cwe_id': finding.get('cwe_id', 'N/A'),
                    'evidence': finding.get('evidence', ''),
                    'impact': finding.get('impact',
                                          'Potential security vulnerability'),
                    'risk_score': self._get_severity_weight(
                        finding.get('severity', 'info'))
                }
                all_issues.append(issue)

        # Sort by severity weight (highest first)
        sorted_issues = sorted(all_issues,
                               key=lambda x: x['risk_score'], reverse=True)

        return sorted_issues

    def _get_severity_weight(self, severity):
        """Get numeric weight for severity level for sorting"""
        weights = {
            'critical': 10,
            'high': 7,
            'medium': 4,
            'low': 2,
            'info': 1
        }
        return weights.get(severity.lower(), 0)

    def _extract_target_info(self, comprehensive_data):
        """Extract target information for report header"""
        metadata = comprehensive_data.get('metadata', {})

        # Try to extract application name from target path or URL
        app_name = "Unknown Application"
        target = "Unknown Target"

        if metadata.get('target_url'):
            target = metadata['target_url']
            # Try to extract app name from URL
            if 'vulnerable-flask-app' in target:
                app_name = "Vulnerable Flask Demo Application"
            elif 'unsecure-pwa' in target:
                app_name = "Unsecure PWA Demo Application"
            else:
                app_name = "Web Application"
        elif metadata.get('target_path'):
            target = metadata['target_path']
            # Try to extract app name from path
            if 'vulnerable-flask-app' in target:
                app_name = "Vulnerable Flask Demo Application"
            elif 'unsecure-pwa' in target:
                app_name = "Unsecure PWA Demo Application"
            elif 'samples' in target:
                app_name = "Demo Application"
            else:
                app_name = "Application Source Code"
        elif metadata.get('demo_mode'):
            app_name = "Security Testing Demo Applications"
            target = "Multiple demo applications and scenarios"

        return {
            'application_name': app_name,
            'target': target,
            'assessment_date': datetime.now().strftime('%Y-%m-%d'),
            'scope': self._determine_assessment_scope(metadata)
        }

    def _determine_assessment_scope(self, metadata):
        """Determine the scope of the assessment"""
        scope_items = []

        if metadata.get('analysers_used'):
            analysers = metadata['analysers_used']
            if 'sast' in analysers:
                scope_items.append("Static Code Analysis")
            if 'dast' in analysers:
                scope_items.append("Dynamic Application Testing")
            if 'network' in analysers:
                scope_items.append("Network Security Analysis")
            if 'pentest' in analysers:
                scope_items.append("Penetration Testing")

        if metadata.get('demo_mode'):
            scope_items.append("Educational Demo Environment")

        if metadata.get('quick_scan'):
            scope_items.append("Quick Assessment Mode")

        return ", ".join(scope_items) if scope_items else "General Security Assessment"

    def _generate_educational_insights(self) -> Dict[str, Any]:
        """Generate educational insights for learning purposes"""
        insights = {
            'security_testing_types': {
                'SAST': {
                    'description': (
                        'Static Application Security Testing - '
                        'analyses source code without executing it'
                    ),
                    'benefits': [
                        'Early detection of vulnerabilities',
                        'Full code coverage',
                        'Cost-effective'
                    ],
                    'limitations': [
                        'Cannot detect runtime issues',
                        'May have false positives',
                        'Limited context'
                    ]
                },
                'DAST': {
                    'description': (
                        'Dynamic Application Security Testing - '
                        'tests running applications'
                    ),
                    'benefits': [
                        'Tests real runtime behaviour',
                        'Low false positives',
                        'Tests actual attack scenarios'
                    ],
                    'limitations': [
                        'Limited code coverage',
                        'Requires running application',
                        'Later in development'
                    ]
                },
                'Network Analysis': {
                    'description': (
                        'Monitors network traffic and connections for '
                        'suspicious activity'
                    ),
                    'benefits': [
                        'Detects network-based attacks',
                        'Monitors live traffic',
                        'Infrastructure visibility'
                    ],
                    'limitations': [
                        'Requires network access',
                        'May miss encrypted traffic',
                        'Complex setup'
                    ]
                },
                'Penetration Testing': {
                    'description': (
                        'Active exploitation testing to prove '
                        'vulnerability impact'
                    ),
                    'benefits': [
                        'Proves real exploitability',
                        'Tests defence mechanisms',
                        'Comprehensive assessment'
                    ],
                    'limitations': [
                        'Requires expertise',
                        'Potential system impact',
                        'Time intensive'
                    ]
                }
            },
            'security_concepts': self._extract_educational_concepts(),
            'learning_recommendations': [
                'Study OWASP Top 10 and understand each vulnerability type',
                ('Practice secure coding techniques for your '
                 'programming language'),
                ('Learn about common attack vectors and '
                 'mitigation strategies'),
                ('Understand the security testing pyramid: Unit tests, '
                 'Integration tests, System tests'),
                ('Study threat modelling methodologies like '
                 'STRIDE or PASTA'),
                ('Practice using security tools and understanding '
                 'their outputs'),
                ('Learn about security compliance requirements '
                 'relevant to your industry')
            ]
        }

        return insights

    def _extract_educational_concepts(self) -> List[str]:
        """Extract educational concepts from vulnerability database"""
        concepts = [
            "XSS (Cross-Site Scripting): Injection of malicious scripts into web pages",
            "SQL Injection: Injection of malicious SQL commands into database queries",
            "CSRF (Cross-Site Request Forgery): Unauthorised commands from trusted users",
            "Authentication Flaws: Weaknesses in user verification mechanisms",
            "Session Management: Secure handling of user sessions and tokens",
            "Input Validation: Checking and sanitizing user input data",
            "Output Encoding: Safely displaying user data in web pages",
            "Access Control: Properly restricting user permissions and access",
            "Cryptography: Secure storage and transmission of sensitive data",
            "Error Handling: Secure error messages that don't leak information"
        ]

        return concepts[:10]  # Limit to top 10

    def _create_comprehensive_markdown(
        self,
        comprehensive_data: Dict[str, Any]
    ) -> str:
        """Create comprehensive markdown report with professional structure"""
        lines = []

        executive = comprehensive_data['executive_summary']
        metadata = comprehensive_data['metadata']

        # Determine application name from target data
        target_info = self._extract_target_info(comprehensive_data)

        # Professional Header
        lines.extend([
            "# Comprehensive Security Assessment Report",
            f"## {target_info['application_name']} - Complete Security Analysis",
            "",
            f"**Application:** {target_info['application_name']}",
            f"**Target:** {target_info['target']}",
            f"**Assessment Date:** {self.timestamp.strftime('%B %d, %Y')}",
            f"**Assessment Scope:** {target_info['scope']}",
            "",
            "---",
            ""
        ])

        # Executive Summary with Professional Business Language
        risk_level = executive['overall_risk_level']
        risk_color = self._get_risk_color(risk_level)

        lines.extend([
            "## Executive Summary",
            "",
            f"### Overall Risk Assessment: **{risk_color} {risk_level}**",
            "",
            f"This comprehensive security assessment identified **{executive['total_findings']} total security issues** across the target application, ranging from critical vulnerabilities requiring immediate attention to informational findings that should be addressed to improve overall security posture.",
            "",
            "### Key Risk Indicators"
        ])

        # Professional severity breakdown
        severity_dist = executive['severity_distribution']
        if severity_dist.get('critical', 0) > 0:
            lines.append(
                f"- **Critical Vulnerabilities:** {severity_dist['critical']} (Immediate action required)")
        if severity_dist.get('high', 0) > 0:
            lines.append(
                f"- **High Severity Issues:** {severity_dist['high']} (Address within 24-48 hours)")
        if severity_dist.get('medium', 0) > 0:
            lines.append(
                f"- **Medium Severity Issues:** {severity_dist['medium']} (Address within 1-2 weeks)")
        if severity_dist.get('low', 0) > 0 or severity_dist.get('info', 0) > 0:
            low_info_total = severity_dist.get(
                'low', 0) + severity_dist.get('info', 0)
            lines.append(
                f"- **Low/Info Severity Issues:** {low_info_total} (Monitor and improve)")

        lines.extend([
            "",
            "### Business Impact",
            self._generate_business_impact_summary(
                executive, comprehensive_data),
            "",
            "---",
            ""
        ])

        # Analysis Summary by Type
        lines.extend([
            "## Analysis Summary by Type",
            ""
        ])

        for i, analyser_type in enumerate(metadata['analysers_used'], 1):
            if analyser_type in self.individual_reports:
                summary = self._create_analyser_summary(
                    analyser_type, self.individual_reports[analyser_type])
                lines.extend([
                    f"### {i}. {summary['name']}",
                    f"**Tool:** {summary['tools']}",
                    f"**Scope:** {summary['scope']}",
                    f"**Total Findings:** {summary['findings_count']}",
                    "",
                    f"**Key Issues:**",
                ])
                for issue in summary['key_issues']:
                    lines.append(f"- {issue}")
                lines.extend(["", ""])

        lines.extend(["---", ""])

        # Top Critical Issues Section (like the example)
        top_issues = self._extract_top_critical_issues(comprehensive_data)
        if top_issues:
            lines.extend([
                f"## Top {min(10, len(top_issues))} Critical Security Issues",
                ""
            ])

            for i, issue in enumerate(top_issues[:10], 1):
                lines.extend([
                    f"### {i}. {issue['title']} ({issue['severity'].upper()})",
                    f"**Source:** {issue['analyser'].upper()} Analysis",
                    f"**CWE:** {issue.get('cwe_id', 'N/A')}",
                    f"**Risk Score:** {issue.get('risk_score', 'N/A')}/10",
                    "",
                    f"**Description:** {issue['description']}",
                    f"**Impact:** {issue.get('impact', 'Security vulnerability identified')}",
                ])
                if issue.get('evidence'):
                    lines.append(f"**Evidence:** {issue['evidence']}")
                lines.extend(["", ""])

        # Detailed Analysis Results
        lines.extend([
            "## Detailed Analysis Results",
            ""
        ])

        for analyser_type, report_data in self.individual_reports.items():
            lines.extend(self._create_analyser_section(
                analyser_type, report_data))

        # Risk Assessment
        lines.extend([
            "## 🎯 Risk Assessment",
            "",
            f"**Methodology:** {comprehensive_data['risk_assessment']['methodology']}",
            "",
            "### Scoring Criteria",
            ""
        ])

        for level, description in (
            comprehensive_data['risk_assessment']['scoring_criteria'].items()
        ):
            lines.append(f"- **{level}:** {description}")

        lines.extend(["", "### Detailed Recommendations", ""])
        for i, rec in enumerate(
            comprehensive_data['risk_assessment']['recommendations'][:10], 1
        ):
            lines.append(f"{i}. {rec}")

        # Educational Insights (if enabled)
        if comprehensive_data['educational_insights']:
            lines.extend(["", "---", "", "## 🎓 Educational Insights", ""])
            lines.extend(
                self._create_educational_section(
                    comprehensive_data['educational_insights']
                )
            )

        # Execution Log
        lines.extend([
            "", "---", "",
            "## 📋 Execution Log",
            "",
            "The following commands were executed during this assessment:",
            ""
        ])

        for i, log_entry in enumerate(
            comprehensive_data['metadata']['execution_log'], 1
        ):
            lines.append(f"{i}. `{log_entry}`")

        # Footer
        lines.extend([
            "", "---", "",
            "## ⚠️ Important Notes",
            "",
            ("- This report is generated for educational purposes and "
             "authorised security testing only"),
            ("- Results should be verified manually and assessed within "
             "proper business context"),
            ("- Remediation should be prioritised based on business impact "
             "and exploitability"),
            ("- Regular security assessments should be conducted to "
             "maintain security posture"),
            "",
            f"**Report Generated:** {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
            ""
        ])

        return "\n".join(lines)

    def _create_analyser_section(
        self,
        analyser_type: str,
        report_data: Dict[str, Any]
    ) -> List[str]:
        """Create markdown section for individual analyser results"""
        lines = []

        # Section header
        analyser_names = {
            'sast': 'Static Application Security Testing (SAST)',
            'dast': 'Dynamic Application Security Testing (DAST)',
            'network': 'Network Traffic Analysis',
            'pentest': 'Penetration Testing'
        }

        analyser_name = analyser_names.get(
            analyser_type, analyser_type.upper())
        lines.extend([
            f"### {analyser_name}",
            ""
        ])

        # Extract findings and summary
        findings = self._extract_findings(report_data, analyser_type)
        severity_dist = self._extract_severity_distribution(report_data)
        tools = self._extract_tools(report_data)

        lines.extend([
            f"**Findings:** {len(findings)}",
            f"**Tools Used:** {', '.join(tools) if tools else 'None'}",
            ""
        ])

        # Severity breakdown
        if any(severity_dist.values()):
            lines.append("**Severity Breakdown:**")
            for severity, count in severity_dist.items():
                if count > 0:
                    emoji = self._get_severity_emoji(severity)
                    lines.append(f"- {emoji} {severity.capitalize()}: {count}")
            lines.append("")

        # Top findings
        if findings:
            high_severity_findings = [
                f for f in findings if f['severity'] in ['critical', 'high']
            ]
            if high_severity_findings:
                lines.extend(["**Key Findings:**", ""])
                for i, finding in enumerate(high_severity_findings[:5], 1):
                    lines.append(
                        f"{i}. **{finding['title']}** "
                        f"({finding['severity'].upper()})"
                    )
                    lines.append(f"   - Target: `{finding['target']}`")
                    lines.append(f"   - Tool: {finding['tool']}")
                    if finding['description']:
                        desc = finding['description'][:100]
                        lines.append(f"   - Description: {desc}...")
                    lines.append("")
        else:
            lines.extend(["✅ No security issues found by this analyser.", ""])

        return lines

    def _create_educational_section(
        self,
        educational_insights: Dict[str, Any]
    ) -> List[str]:
        """Create educational insights section"""
        lines = []

        # Security testing types
        if 'security_testing_types' in educational_insights:
            lines.extend(["### Security Testing Types", ""])

            for test_type, info in (
                educational_insights['security_testing_types'].items()
            ):
                lines.extend([
                    f"#### {test_type}",
                    f"{info['description']}",
                    "",
                    "**Benefits:**"
                ])
                for benefit in info['benefits']:
                    lines.append(f"- {benefit}")

                lines.append("")
                lines.append("**Limitations:**")
                for limitation in info['limitations']:
                    lines.append(f"- {limitation}")
                lines.append("")

        # Learning recommendations
        if 'learning_recommendations' in educational_insights:
            lines.extend(["### Learning Recommendations", ""])
            for i, rec in enumerate(
                educational_insights['learning_recommendations'], 1
            ):
                lines.append(f"{i}. {rec}")
            lines.append("")

        # Security concepts
        if 'security_concepts' in educational_insights:
            lines.extend(["### Security Concepts Covered", ""])
            for concept in educational_insights['security_concepts']:
                lines.append(f"- {concept}")
            lines.append("")

        return lines

    def _get_severity_emoji(self, severity: str) -> str:
        """Get emoji for severity level"""
        emojis = {
            'critical': '🚨',
            'high': '🔴',
            'medium': '🟡',
            'low': '🔵',
            'info': 'ℹ️'
        }
        return emojis.get(severity.lower(), '❓')


def main():
    """Main CLI entry point"""
    parser = argparse.ArgumentParser(
        description="Comprehensive Security Assessment Tool",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Comprehensive assessment of a web application
  python comprehensive_security_report.py http://localhost:5000

  # Test local code and web application
  python comprehensive_security_report.py http://localhost:5000 \\
    --target-path /path/to/code

  # Test demo applications with all security modules
  python comprehensive_security_report.py --demo-apps --educational

  # Full assessment including penetration testing
  python comprehensive_security_report.py http://localhost:5000 \\
    --include-pentest

  # Quick assessment (faster scans)
  python comprehensive_security_report.py http://localhost:5000 \\
    --quick-scan

Security Testing Modules:
  - SAST: Static code analysis for source code vulnerabilities
  - DAST: Dynamic testing of running web applications
  - Network: Network traffic analysis and monitoring
  - Penetration Testing: Active exploitation testing (optional)

Note: Only test applications you own or have explicit permission to test.
        """
    )

    parser.add_argument(
        'target_url', nargs='?',
        help='Target URL for web application testing (e.g., http://localhost:5000)'
    )

    parser.add_argument(
        '--target-path',
        help='Local path for static code analysis'
    )

    parser.add_argument(
        '--demo-apps', action='store_true',
        help='Test demo applications instead of specific target'
    )

    parser.add_argument(
        '--include-pentest', action='store_true',
        help='Include penetration testing (requires caution and permission)'
    )

    parser.add_argument(
        '--skip-network', action='store_true',
        help='Skip network traffic analysis'
    )

    parser.add_argument(
        '--quick-scan', action='store_true',
        help='Run quick scans instead of deep analysis (faster)'
    )

    parser.add_argument(
        '--output', default='comprehensive_security_report',
        help='Output filename prefix (default: comprehensive_security_report)'
    )

    parser.add_argument(
        '--format',
        choices=['json', 'md', 'pdf'],
        default='json',
        help='Output format: json (JSON only), '
             'md (JSON + Markdown), pdf (JSON + Markdown + PDF)'
    )

    parser.add_argument(
        '--educational', action='store_true',
        help='Enable educational mode with detailed explanations'
    )

    parser.add_argument(
        '--verbose', '-v', action='store_true',
        help='Verbose output during execution'
    )

    parser.add_argument(
        '--quiet', '-q', action='store_true',
        help='Quiet mode - minimal output'
    )
    parser.add_argument(
        '--plain', action='store_true',
        help='Use simple text output without colours or tables'
    )

    args = parser.parse_args()
    ui = TerminalUI(plain=args.plain)

    # Validation
    if not args.demo_apps and not args.target_url:
        ui.message(
            "Either target URL or --demo-apps must be specified",
            kind="error",
        )
        ui.message(
            "Example: python comprehensive_security_report.py "
            "http://localhost:5000"
        )
        sys.exit(1)

    # Initialize reporter
    reporter = ComprehensiveSecurityReporter(
        educational_mode=args.educational,
        ui=ui,
        verbose=args.verbose,
    )

    # Run comprehensive assessment
    try:
        report_path = reporter.run_comprehensive_assessment(
            target_url=args.target_url,
            target_path=args.target_path,
            demo_mode=args.demo_apps,
            include_pentest=args.include_pentest,
            include_network=not args.skip_network,
            quick_scan=args.quick_scan,
            output_prefix=args.output,
            output_format=args.format
        )

    except KeyboardInterrupt:
        ui.message("Assessment interrupted by user", kind="warning")
        sys.exit(1)
    except Exception as e:
        ui.message(f"Assessment failed: {e}", kind="error")
        if args.verbose:
            import traceback
            traceback.print_exc()
        sys.exit(1)


if __name__ == "__main__":
    main()
