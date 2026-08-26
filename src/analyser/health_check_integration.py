#!/usr/bin/env python3
"""
Health Check Integration Module

This module provides health check functionality for all security analysis tools.
It ensures target applications are running before attempting security testing.
"""

from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
import re
import sys
from typing import List, Optional

from terminal_ui import TerminalUI

# Add the tests directory to the path to import the health checker
tests_dir = Path(__file__).parent.parent.parent / 'tests'
sys.path.append(str(tests_dir))

try:
    from ondemand_app_unittest import run_health_check
    HEALTH_CHECK_AVAILABLE = True
except ImportError:
    HEALTH_CHECK_AVAILABLE = False


def extract_ports_from_url(url: str) -> List[int]:
    """
    Extract port numbers from URLs.

    Args:
        url: URL string to parse

    Returns:
        List of port numbers found in the URL
    """
    ports = []

    # Extract explicit port from URL
    port_match = re.search(r':(\d+)', url)
    if port_match:
        ports.append(int(port_match.group(1)))
    else:
        # Default ports for protocols
        if url.startswith('https://'):
            ports.append(443)
        elif url.startswith('http://'):
            ports.append(80)

    return ports


def extract_ports_from_target(target: str) -> List[int]:
    """
    Extract port numbers from various target formats.

    Args:
        target: Target string (URL, hostname:port, IP:port, etc.)

    Returns:
        List of port numbers to check
    """
    ports = []

    # If it's a URL, extract ports from URL
    if target.startswith(('http://', 'https://')):
        return extract_ports_from_url(target)

    # If it contains a port (hostname:port or IP:port)
    if ':' in target:
        parts = target.split(':')
        try:
            port = int(parts[-1])
            ports.append(port)
        except ValueError:
            pass

    # For localhost or 127.0.0.1, check common development ports
    if target.lower() in ['localhost', '127.0.0.1', '0.0.0.0']:
        ports.extend([3000, 5000, 8000, 9090])

    return ports


def check_target_health(target: Optional[str] = None,
                        demo_apps: bool = False,
                        verbose: bool = False,
                        ui: Optional[TerminalUI] = None) -> bool:
    """
    Check if target applications are healthy and deploy if needed.

    Args:
        target: Target URL/hostname to check
        demo_apps: If True, check all demo application ports
        verbose: Enable verbose output
        ui: Terminal presentation instance to reuse

    Returns:
        True if all targets are healthy, False otherwise
    """
    ui = ui or TerminalUI()

    if not HEALTH_CHECK_AVAILABLE:
        if verbose:
            ui.message(
                "Health check is unavailable; skipping app validation",
                kind="warning",
            )
        return True

    # Determine which ports to check
    ports_to_check = []

    if demo_apps:
        # Check all configured demo app ports
        ports_to_check = [3000, 5000, 8000, 9090]
        ui.message("Checking all demo application ports")
    elif target:
        # Extract ports from target
        ports_to_check = extract_ports_from_target(target)
        if ports_to_check:
            ui.message(
                f"Checking target {target} on ports "
                f"{', '.join(str(port) for port in ports_to_check)}"
            )
        else:
            ui.message(
                f"No specific ports identified for target: {target}",
                kind="warning",
            )
            return True
    else:
        ui.message("No specific target provided; skipping health check")
        return True

    if not ports_to_check:
        if verbose:
            ui.message("No ports to check; continuing")
        return True

    # Run health check
    try:
        health_output = StringIO()
        with ui.activity("Checking application availability..."):
            with redirect_stdout(health_output):
                results = run_health_check(ports_to_check)

        if verbose:
            diagnostic_lines = [
                line.strip()
                for line in health_output.getvalue().splitlines()
                if line.strip()
            ]
            if diagnostic_lines:
                ui.note("Health Check Details", diagnostic_lines)

        # Check results
        failed_ports = [port for port,
                        healthy in results.items() if not healthy]

        ui.table(
            title="Application Health",
            columns=(("Port", "cyan"), ("Status", "white")),
            rows=(
                (port, "Ready" if healthy else "Unavailable")
                for port, healthy in results.items()
            ),
        )

        if failed_ports:
            ui.message(
                "Health check failed for ports: "
                f"{', '.join(str(port) for port in failed_ports)}",
                kind="error",
            )
            ui.note(
                "Suggested Next Step",
                [
                    "Start the teaching applications with: "
                    "cd docker && docker-compose up -d",
                    "Wait for startup, then rerun the command",
                ],
                style="yellow",
            )
            return False
        else:
            ui.message(
                "All target applications are ready", kind="success"
            )
            return True

    except (OSError, RuntimeError) as error:
        ui.message(f"Health check error: {error}", kind="error")
        ui.message(
            "Could not verify application health",
            kind="error",
        )
        return False


def ensure_apps_running(target: Optional[str] = None,
                        demo_apps: bool = False,
                        force_check: bool = True,
                        verbose: bool = False,
                        ui: Optional[TerminalUI] = None) -> bool:
    """
    Ensure target applications are running before security testing.

    Args:
        target: Target URL/hostname
        demo_apps: If True, ensure all demo apps are running
        force_check: If True, always run health check
        verbose: Enable verbose output
        ui: Terminal presentation instance to reuse

    Returns:
        True if apps are running or check was skipped, False if failed
    """
    if not force_check:
        return True

    ui = ui or TerminalUI()
    ui.section("Application Readiness Check")

    success = check_target_health(target, demo_apps, verbose, ui)

    if success:
        ui.message(
            "Target applications are ready for testing", kind="success"
        )
    else:
        ui.message(
            "Some applications are unavailable; security tests may fail",
            kind="warning",
        )

    return success


def get_health_check_args(parser: 'argparse.ArgumentParser') -> None:
    """
    Add health check arguments to an argument parser.

    Args:
        parser: ArgumentParser to add arguments to
    """
    health_group = parser.add_argument_group('Health Check Options')
    health_group.add_argument(
        '--skip-health-check',
        action='store_true',
        help='Skip application health check before testing'
    )
    health_group.add_argument(
        '--health-check-verbose',
        action='store_true',
        help='Enable verbose health check output'
    )
