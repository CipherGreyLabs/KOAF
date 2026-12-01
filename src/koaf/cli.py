from __future__ import annotations

import argparse
import json
import sys
import unicodedata

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from koaf import __version__
from koaf.assessment import effective_outcome, primary_controls
from koaf.engine import AuditEngine
from koaf.logger import setup_logger
from koaf.models import CheckOutcome, ExecutionState, Finding, Severity
from koaf.report import build_report


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="scope",
        description="SCOPE: Security Configuration & Operational Privacy Evaluation.",
    )
    parser.add_argument("--version", action="version", version=__version__)
    parser.add_argument("--audit", action="store_true", help="Run read-only audit mode.")
    parser.add_argument(
        "--gui", action="store_true", help="Open the local, private interactive audit dashboard."
    )

    parser.add_argument(
        "--no-browser", action="store_true", help="With --gui, print the local URL only."
    )

    external_group = parser.add_mutually_exclusive_group()
    external_group.add_argument(
        "--external",
        action="store_true",
        help="Enable external IP, IPv6, and provider lookup checks.",
    )
    external_group.add_argument(
        "--no-external",
        action="store_true",
        help=(
            "Explicitly keep external lookup checks disabled. This is already the default; "
            "the flag is retained for backwards compatibility."
        ),
    )

    parser.add_argument(
        "--explain",
        action="store_true",
        help="Show the evidence and interpretation for each finding.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Print machine-readable JSON instead of Rich tables.",
    )
    privacy = parser.add_mutually_exclusive_group()
    privacy.add_argument(
        "--redact",
        action="store_true",
        help="Keep identifiers hidden; lock redaction in GUI mode.",
    )
    privacy.add_argument(
        "--show-sensitive", action="store_true",
        help="Include sensitive values in terminal and JSON output.",
    )
    parser.add_argument(
        "--strict", action="store_true",
        help="CLI only: exit 3 for selected unknown controls, or 4 for review/fail outcomes.",
    )
    parser.add_argument("--verbose", action="store_true", help="Enable verbose logging.")
    parser.add_argument(
        "--log-file", action="store_true",
        help="Opt in to writing a private log in the logs directory."
    )
    return parser.parse_args()


def _safe_text(value: str) -> str:
    # Preserve ordinary line breaks and tabs, but not terminal escape/control sequences.
    return "".join(
        char if char in "\n\t" or unicodedata.category(char) not in {"Cc", "Cf"}
        else f"\\u{ord(char):04x}"
        for char in value
    )


def _display_finding(finding: Finding, redact: bool) -> Finding:
    return finding.redacted() if redact else finding


def render_table(console: Console, title: str, findings: list[Finding], redact: bool) -> None:
    table = Table(title=title)
    table.add_column("Category", style="cyan")
    table.add_column("Finding")
    table.add_column("Status")
    table.add_column("Outcome")
    table.add_column("Execution")
    table.add_column("Severity", style="bold")

    for original in findings:
        finding = _display_finding(original, redact)
        color = {
            Severity.INFO: "white",
            Severity.LOW: "green",
            Severity.MEDIUM: "yellow",
            Severity.HIGH: "red",
        }[finding.severity]

        table.add_row(
            Text(_safe_text(finding.category)),
            Text(_safe_text(finding.title)),
            Text(_safe_text(finding.status)),
            finding.outcome.value,
            finding.execution.value,
            f"[{color}]{finding.severity.value}[/{color}]",
        )

    console.print(table)


def render_explanations(
    console: Console,
    title: str,
    findings: list[Finding],
    redact: bool,
) -> None:
    console.print(f"\n[bold]{title}[/bold]")

    for original in findings:
        finding = _display_finding(original, redact)
        body = Text()
        for label, value in (
            ("Category", finding.category), ("Status", finding.status),
            ("Severity", finding.severity.value), ("Outcome", finding.outcome.value),
            ("Execution", finding.execution.value), ("Control", finding.control_id),
        ):
            body.append(label + ": ", style="bold")
            body.append(_safe_text(value) + "\n")
        body.append("\n" + _safe_text(finding.details))
        if finding.evidence:
            body.append("\n\nEvidence:\n", style="bold")
            body.append(_safe_text(finding.evidence))
        console.print(Panel(body, title=Text(_safe_text(finding.title)), expand=False))


def render_json(findings: list[Finding], alerts: list[Finding], redact: bool) -> None:
    print(json.dumps(build_report(findings, alerts, redact=redact), indent=2))


def _audit_exit_code(findings: list[Finding], strict: bool) -> int:
    if not strict:
        return 0
    selected = [f for f in primary_controls(findings) if f.selected]
    if any(effective_outcome(f) in {CheckOutcome.REVIEW, CheckOutcome.FAIL} for f in selected):
        return 4
    if not any(effective_outcome(f) == CheckOutcome.PASS for f in selected) or any(
        effective_outcome(f) == CheckOutcome.UNKNOWN or f.execution != ExecutionState.COMPLETED
        for f in selected
    ):
        return 3
    return 0


def main() -> int:
    args = parse_args()
    console = Console(stderr=args.json)
    if args.strict and args.gui:
        console.print("[red]--strict is available only in CLI audit mode.[/red]")
        return 2
    if args.no_browser and not args.gui:
        console.print("[red]--no-browser requires --gui.[/red]")
        return 2
    if args.gui and args.show_sensitive:
        console.print("[red]Use the reveal button to show identifiers in GUI mode.[/red]")
        return 2
    if args.gui and args.json:
        console.print("[red]--gui and --json cannot be combined.[/red]")
        return 2

    if not args.audit and not args.gui:
        console.print("[red]No mode selected.[/red] Use: scope --audit or scope --gui")
        return 2

    try:
        logger = setup_logger(
            verbose=args.verbose,
            enable_console=not (args.json or args.gui),
            enable_file=args.log_file,
        )
    except (OSError, RuntimeError):
        Console(stderr=True).print("[red]Could not open a private log. Audit not started.[/red]")
        return 2

    if not args.json and not args.gui:
        console.print(f"[bold cyan]SCOPE[/bold cyan] v{__version__}")
        console.print(
            "[italic]Security Configuration & Operational Privacy Evaluation - "
            "read-only audit[/italic]\n"
        )

    external_enabled = args.external

    logger.info("Mode selected: AUDIT")
    engine = AuditEngine(logger, external_enabled=external_enabled)
    findings, alerts = engine.run()

    if args.gui:
        from koaf.gui import launch_dashboard

        if args.redact:
            findings = [finding.redacted() for finding in findings]
            alerts = [alert.redacted() for alert in alerts]
        launch_dashboard(
            findings, alerts,
            external_enabled=external_enabled,
            redaction_locked=args.redact,
            runner=engine.run,
            open_browser=not args.no_browser,
        )
        return 0

    redact = not args.show_sensitive
    if args.json:
        render_json(findings, alerts, redact=redact)
        return _audit_exit_code(findings, args.strict)

    render_table(console, "SCOPE Audit Findings", findings, redact=redact)

    if alerts:
        render_table(console, "Correlation Alerts", alerts, redact=redact)

    if args.explain:
        render_explanations(console, "Finding explanations", findings, redact=redact)
        if alerts:
            render_explanations(console, "Correlation explanations", alerts, redact=redact)

    return _audit_exit_code(findings, args.strict)


if __name__ == "__main__":
    sys.exit(main())
