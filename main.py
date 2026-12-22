from __future__ import annotations

import argparse
import os
import sys
from typing import Sequence

VERSION = "1.0.0"


def _color(text: str, code: str) -> str:
    if sys.stdout.isatty() and "NO_COLOR" not in os.environ and os.environ.get("TERM") != "dumb":
        return f"\033[{code}m{text}\033[0m"
    return text


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Read-only Linux privilege escalation security auditor."
    )
    parser.add_argument("--version", action="version", version=f"LPE Guardian {VERSION}")
    actions = parser.add_mutually_exclusive_group()
    actions.add_argument("--standard", action="store_true", help="run a standard scan")
    actions.add_argument("--full", action="store_true", help="run the full available audit")
    actions.add_argument("--system-info", action="store_true", help="display system information")
    parser.add_argument(
        "--report",
        choices=("txt", "pdf"),
        help="run a scan and save a report (standard by default; combine with --full for full mode)",
    )
    return parser


def _run_scan(mode: str, report_format: str | None = None) -> int:
    from core.scanner import run_scan

    result = run_scan(mode)
    print(f"Scan completed in {result['duration_seconds']:.2f} seconds.")
    print("Severity summary: " + ", ".join(f"{name} {count}" for name, count in result["severity_breakdown"].items()))
    for finding in result["findings"][:20]:
        severity = finding.get("severity", "INFO")
        color = {"CRITICAL": "31;1", "HIGH": "31", "MEDIUM": "33", "LOW": "36", "INFO": "37"}.get(severity, "37")
        print(f"{_color('[' + severity + ']', color)} {finding.get('title', 'Finding')} — {finding.get('affected_resource', '')}")
    if len(result["findings"]) > 20:
        print(f"Showing 20 of {len(result['findings'])} findings; generate a report for full details.")
    else:
        print(f"Findings: {len(result['findings'])}")

    if report_format:
        if report_format == "txt":
            from reportmod.txt_report import generate_txt_report

            path = generate_txt_report(result)
        else:
            from reportmod.pdf_report import generate_pdf_report

            path = generate_pdf_report(result)
        print(f"Report saved: {path}")
    return 0


def _interactive_menu() -> int:
    from modules.system_info import collect_system_info

    while True:
        print("\n==================================================")
        print(_color("                 LPE GUARDIAN", "36;1"))
        print("       Linux Privilege Escalation Auditor")
        print("==================================================")
        print(f"Version: {VERSION}\n")
        print("[1] Standard Security Scan")
        print("[2] Full Security Audit")
        print("[3] Display System Information")
        print("[4] Generate Security Report")
        print("[5] Exit")
        print("==================================================")
        try:
            choice = input("Select an option: ").strip()
        except EOFError:
            print()
            return 0

        try:
            if choice == "1":
                _run_scan("standard")
            elif choice == "2":
                _run_scan("full")
            elif choice == "3":
                import json

                print(json.dumps(collect_system_info(), indent=2))
            elif choice == "4":
                format_choice = input("Report format (txt/pdf): ").strip().lower()
                if format_choice not in {"txt", "pdf"}:
                    print("Choose txt or pdf.")
                else:
                    _run_scan("standard", format_choice)
            elif choice == "5":
                return 0
            else:
                print("Choose a number from 1 to 5.")
        except KeyboardInterrupt:
            print("\nOperation cancelled. Returning to the menu.")
        except Exception as exc:  # Keep the menu usable if one operation fails.
            print(f"Operation failed: {exc}", file=sys.stderr)


def main(argv: Sequence[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        if args.system_info:
            import json

            from modules.system_info import collect_system_info

            print(json.dumps(collect_system_info(), indent=2))
            return 0
        if args.full:
            return _run_scan("full", args.report)
        if args.standard:
            return _run_scan("standard", args.report)
        if args.report:
            return _run_scan("standard", args.report)
        return _interactive_menu()
    except KeyboardInterrupt:
        print("\nScan interrupted by user.", file=sys.stderr)
        return 130
    except Exception as exc:
        print(f"LPE Guardian: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
