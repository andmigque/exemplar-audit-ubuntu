"""Audit Ubuntu 24.04 LTS against the MITRE STIG controls.

The controls ship with the skill under data. Every run validates them
against their schema, then runs each selected control's checks against this
machine. The checks only read the host. A successful `show` writes the
validated control document byte for byte. Usage errors leave standard
output empty. Other results are JSON reports.

    sudo .venv/bin/python scripts/audit_cli.py run
    sudo .venv/bin/python scripts/audit_cli.py run SV-270714 UBTU-24-100030 --severity high
    .venv/bin/python scripts/audit_cli.py show controls

This file is the CLI. The records, errors, and classes it runs live beside it
in records.py, exceptions.py, and the classes folder.
"""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import asdict
from pathlib import Path

from exceptions import DataError, RejectedError, SchemaError
from records import CommandRecord, ResultRecord

EXIT_OK = 0
EXIT_FINDING = 1
EXIT_USAGE = 2
EXIT_REJECTED = 4
EXIT_FAILED = 5
EXIT_MISSING_DEPENDENCY = 6
EXIT_INVALID = 7

SKILL_ROOT = Path(__file__).resolve().parent.parent
CONTROLS_FILE = SKILL_ROOT / "data" / "controls.json"
SCHEMA_FILE = SKILL_ROOT / "schema" / "controls.schema.json"

SEVERITIES = ("high", "medium", "low")


class CommandLine:
    """Convert command-line arguments into a CommandRecord."""

    @staticmethod
    def parse(argv: list[str]) -> CommandRecord:
        """Return the command line as typed values.

        Control IDs may be separated by spaces, commas, or both. A supplied
        list must contain at least one nonblank ID.

        Args:
            argv: The arguments after the program name.

        Returns:
            The action, control IDs, severity, and document name.

        Raises:
            SystemExit: With status 2 when the arguments are invalid; argparse
                writes the usage to standard error.
        """
        parser = argparse.ArgumentParser(
            description="Audit Ubuntu 24.04 LTS against the MITRE STIG controls.",
            formatter_class=argparse.RawDescriptionHelpFormatter,
            epilog=(
                "exit codes:\n"
                f"  {EXIT_OK}  ok: every control passed or is not applicable, or the document"
                " was shown\n"
                f"  {EXIT_FINDING}  finding: at least one control found something\n"
                f"  {EXIT_USAGE}  invalid arguments\n"
                f"  {EXIT_REJECTED}  rejected: an ID matches no control, or nothing is selected\n"
                f"  {EXIT_FAILED}  failed: the controls are unreadable, or a control could not"
                " read the machine\n"
                f"  {EXIT_MISSING_DEPENDENCY}  jsonschema is not installed\n"
                f"  {EXIT_INVALID}  invalid: the controls fail their schema\n"
                "\nexamples:\n"
                "  audit_cli.py run\n"
                "  audit_cli.py run SV-270714 UBTU-24-100030 --severity high\n"
                "  audit_cli.py show controls"
            ),
        )
        actions = parser.add_subparsers(dest="action", required=True)
        run = actions.add_parser("run", help="audit this machine")
        run.add_argument("ids", nargs="*", help="omit IDs to include every control in scope")
        run.add_argument("--severity", choices=SEVERITIES, default="", help="audit one severity")
        show = actions.add_parser("show", help="print the control data as JSON")
        show.add_argument("document", choices=("controls",))
        arguments = parser.parse_args(argv)
        supplied = getattr(arguments, "ids", [])
        ids = tuple(dict.fromkeys(
            part.strip()
            for control_id in supplied
            for part in control_id.split(",")
            if part.strip()
        ))
        if supplied and not ids:
            run.error("Enter at least one control ID or omit the ID list.")
        return CommandRecord(
            action=arguments.action,
            ids=ids,
            severity=getattr(arguments, "severity", ""),
            document=getattr(arguments, "document", ""),
        )


def main() -> int:
    """Run the command, print its result, and return the exit status.

    Every run validates the controls against their schema first. run audits
    every selected control and adds each result to the report as it finishes;
    a control that cannot read the machine is reported as an error and the
    run goes on. show writes the validated bytes. Usage errors write only to
    standard error. Other failures also produce a JSON report.

    Args:
        No arguments. Reads the command from sys.argv.

    Returns:
        0 when every control passes or is not applicable, 1 on a finding, 4
        when the selection is rejected, 5 when the controls cannot be read or
        a control ends in error, 6 when jsonschema is missing, 7 when the controls fail their schema.

    Raises:
        SystemExit: With status 2 when the arguments are invalid.
    """
    try:
        import jsonschema  # noqa: F401
    except ImportError as error:
        install = ".venv/bin/python -m pip install jsonschema"
        print(f"jsonschema is missing ({error}). Install it: {install}", file=sys.stderr)
        print(json.dumps({
            "status": "failed",
            "error": f"jsonschema is missing ({error}). From the skill folder, run: {install}",
        }, indent=2))
        return EXIT_MISSING_DEPENDENCY

    from classes import Auditor, ControlData, ControlSelector, SchemaValidator

    command = CommandLine.parse(sys.argv[1:])
    report: dict = {"status": "ok", "command": command.action}
    results: list[ResultRecord] = []
    exit_status = EXIT_OK
    try:
        catalog = ControlData.read_document(CONTROLS_FILE)
        schema = ControlData.read_json(SCHEMA_FILE)
        SchemaValidator.validate(catalog.data, schema, CONTROLS_FILE.name)
        report.update(info=asdict(ControlData.info(catalog.data)))
        if command.action == "show":
            sys.stdout.buffer.write(catalog.raw)
            return EXIT_OK
        controls = ControlSelector.select(catalog.data, command.ids, command.severity)
        report.update(selected=[control["id"] for control in controls])
        report.update(results=[])
        for control in controls:
            results.append(Auditor.audit(control))
            report["results"].append(asdict(results[-1]))
        summary = Auditor.summarize(results)
        report.update(summary=asdict(summary))
        if summary.errors:
            noun = "control" if summary.errors == 1 else "controls"
            report.update(status="failed", error=f"{summary.errors} {noun} could not be audited")
            exit_status = EXIT_FAILED
        elif summary.findings:
            report.update(status="finding")
            exit_status = EXIT_FINDING
    except SchemaError as error:
        report.update(status="invalid", error=str(error))
        exit_status = EXIT_INVALID
    except RejectedError as error:
        report.update(status="rejected", error=str(error))
        exit_status = EXIT_REJECTED
    except (DataError, OSError) as error:
        report.update(status="failed", error=str(error))
        exit_status = EXIT_FAILED
    if "error" in report:
        print(report["error"], file=sys.stderr)
    print(json.dumps(report, indent=2, ensure_ascii=False))
    return exit_status


if __name__ == "__main__":
    sys.exit(main())
