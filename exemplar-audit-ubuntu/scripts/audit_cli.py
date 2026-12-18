"""Audit Ubuntu 24.04 LTS against the MITRE STIG controls.

The controls ship with the skill under config. Every run validates them
against their schema, then runs each selected control's checks against this
machine. The checks only read; they change nothing. Every run prints one
JSON object to standard output, except `show`, which prints the control
document itself.

    python3 scripts/audit_cli.py run
    python3 scripts/audit_cli.py run SV-270714 UBTU-24-100030 --severity high
    python3 scripts/audit_cli.py show controls

This file is the CLI. The records, errors, and classes it runs live beside it
in records.py, errors.py, and the classes folder.
"""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import asdict
from pathlib import Path

EXIT_OK = 0
EXIT_FINDING = 1
EXIT_USAGE = 2
EXIT_REJECTED = 4
EXIT_FAILED = 5
EXIT_MISSING_DEPENDENCY = 6
EXIT_INVALID = 7

# Checked here, before classes/controls.py imports it, so a missing package exits 6 with a report.
try:
    import jsonschema  # noqa: F401
except ImportError as error:
    # Printed here, outside main: the import fails before main is defined, so
    # main cannot report it. The report keeps the JSON-on-stdout contract.
    _INSTALL = "python3 -m venv .venv && source .venv/bin/activate && pip install jsonschema"
    print(f"jsonschema is missing ({error}). Install it: {_INSTALL}", file=sys.stderr)
    print(json.dumps({
        "status": "failed",
        "error": f"jsonschema is missing ({error}). From the skill folder, run: {_INSTALL}",
    }, indent=2))
    sys.exit(EXIT_MISSING_DEPENDENCY)

SKILL_ROOT = Path(__file__).resolve().parent.parent
CONTROLS_FILE = SKILL_ROOT / "config" / "controls.json"
SCHEMA_FILE = SKILL_ROOT / "config" / "controls.schema.json"
DOCUMENTS = {"controls": CONTROLS_FILE}

SEVERITIES = ("high", "medium", "low")

# Imported after the jsonschema check: classes/controls.py imports jsonschema.
from classes.auditor import Auditor
from classes.controls import ControlData, ControlSelector, SchemaValidator
from errors import DataError, RejectedError, SchemaError
from records import CommandRecord, ResultRecord


class CommandLine:
    """Convert command-line arguments into a CommandRecord."""

    @staticmethod
    def parse(argv: list[str]) -> CommandRecord:
        """Return the command line as typed values.

        Control IDs may be separated by spaces, commas, or both.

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
        run.add_argument("ids", nargs="*", help="control IDs; none audits every control")
        run.add_argument("--severity", choices=SEVERITIES, default="", help="audit one severity")
        show = actions.add_parser("show", help="print the control data as JSON")
        show.add_argument("document", choices=sorted(DOCUMENTS))
        arguments = parser.parse_args(argv)
        ids = tuple(dict.fromkeys(
            part.strip()
            for control_id in getattr(arguments, "ids", [])
            for part in control_id.split(",")
            if part.strip()
        ))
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
    run goes on. show prints the document. A failure prints a JSON report and
    also writes its reason to standard error.

    Returns:
        0 when every control passes or is not applicable, 1 on a finding, 4
        when the selection is rejected, 5 when the controls cannot be read or
        a control ends in error, 7 when the controls fail their schema.

    Raises:
        SystemExit: With status 2 when the arguments are invalid.
    """
    command = CommandLine.parse(sys.argv[1:])
    report: dict = {"status": "ok", "command": command.action}
    results: list[ResultRecord] = []
    exit_status = EXIT_OK
    try:
        data = ControlData.read_json(CONTROLS_FILE)
        schema = ControlData.read_json(SCHEMA_FILE)
        SchemaValidator.validate(data, schema, CONTROLS_FILE.name)
        report.update(info=asdict(ControlData.info(data)))
        if command.action == "show":
            # Printed here and returned early: show's output is the document itself, not a report.
            print(DOCUMENTS[command.document].read_text(encoding="utf-8"), end="")
            return EXIT_OK
        controls = ControlSelector.select(data, command.ids, command.severity)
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
