"""Audit Ubuntu 24.04 LTS against its DISA STIG controls.

The controls ship with the skill under config. Every run validates them
against their schema, then runs each selected control's checks against this
machine. The checks only read; they change nothing. Every run prints one
JSON object to standard output, except `show`, which prints the control
document itself.

    python scripts/audit_cli.py run
    python scripts/audit_cli.py run SV-270714 UBTU-24-100030 --severity high
    python scripts/audit_cli.py show controls
"""

from __future__ import annotations

import argparse
import functools
import hashlib
import json
import re
import shutil
import subprocess
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import ClassVar, Protocol

EXIT_OK = 0
EXIT_FINDING = 1
EXIT_USAGE = 2
EXIT_REJECTED = 4
EXIT_FAILED = 5
EXIT_MISSING_DEPENDENCY = 6
EXIT_INVALID = 7

try:
    from jsonschema import Draft202012Validator, ValidationError
except ImportError as error:
    # Printed here, outside main: the import fails before main is defined, so
    # main cannot report it. The report keeps the JSON-on-stdout contract.
    _INSTALL = "python -m venv .venv && source .venv/bin/activate && pip install jsonschema"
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
SCHEMA_ERRORS_SHOWN = 3
MESSAGE_MAX_LENGTH = 200
# dpkg states that leave no package files on the machine.
ABSENT_STATES = ("not-installed", "config-files")
DPKG_QUERY = ("dpkg-query", "--show", "--showformat=${Package}\t${db:Status-Status}\n")
# aide --check exits 0 to 7 when it ran: 0 for no differences, 1 to 7 for
# added, removed, or changed files. Higher codes are errors.
AIDE_DIFFERENCES_MAX = 7
UFW_ACTIVE = "Status: active"


@dataclass(frozen=True)
class InfoRecord:
    """The STIG the controls come from.

    >>> InfoRecord(title="Canonical Ubuntu 24.04 LTS STIG", release="Version 1, Release 4",
    ...     benchmark_date="22 Jan 2026").release
    'Version 1, Release 4'
    """

    title: str
    release: str
    benchmark_date: str


@dataclass(frozen=True)
class EvidenceRecord:
    """One thing on the machine that makes a control a finding, or not applicable.

    >>> EvidenceRecord(source="/etc/pam.d/common-auth:17", text="pam_unix.so nullok").source
    '/etc/pam.d/common-auth:17'
    """

    source: str
    text: str


@dataclass(frozen=True)
class ResultRecord:
    """The outcome of one control, with its evidence and the checks that could not run.

    status is pass, finding, not_applicable, or error. A control with
    evidence from any check is a finding, even when another check failed.

    >>> ResultRecord(id="SV-270647", stig_id="UBTU-24-100030", severity="high",
    ...     title="Ubuntu 24.04 LTS must not have the telnet package installed.",
    ...     cci=("CCI-000381",), nist=("CM-7 a",), status="pass", evidence=(), errors=()).status
    'pass'
    """

    id: str
    stig_id: str
    severity: str
    title: str
    cci: tuple[str, ...]
    nist: tuple[str, ...]
    status: str
    evidence: tuple[EvidenceRecord, ...]
    errors: tuple[str, ...]


@dataclass(frozen=True)
class SummaryRecord:
    """How many controls ran, and how many ended in each status.

    >>> SummaryRecord(count=3, passed=1, findings=1, not_applicable=1, errors=0).count
    3
    """

    count: int
    passed: int
    findings: int
    not_applicable: int
    errors: int


@dataclass(frozen=True)
class CommandRecord:
    """The command line, converted to typed values.

    ids and severity are empty unless the action is run and the user gave
    them; document is empty unless the action is show.

    >>> CommandRecord(action="run", ids=("SV-270714",), severity="", document="").ids
    ('SV-270714',)
    """

    action: str
    ids: tuple[str, ...]
    severity: str
    document: str


class DataError(Exception):
    """Raised when the controls or their schema are missing or unreadable."""


class SchemaError(Exception):
    """Raised when the controls fail validation against their schema."""


class RejectedError(Exception):
    """Raised when the command names a control the data does not hold, or selects none."""


class CheckError(Exception):
    """Raised when a check cannot read the machine."""


class Check(Protocol):
    """A kind of check: reads the machine and returns what makes the control a finding."""

    @staticmethod
    def run(check: dict) -> tuple[EvidenceRecord, ...]:
        """Return the evidence of a finding; empty means the check passes.

        Args:
            check: One check object from the data file.

        Returns:
            One record per thing that makes the control a finding.

        Raises:
            CheckError: If the check cannot read the machine.
        """


class ControlData:
    """Read the STIG controls that ship with the skill."""

    @staticmethod
    def read_json(path: Path) -> dict:
        """Parse a JSON file that holds an object.

        Args:
            path: The file to read.

        Returns:
            The parsed object.

        Raises:
            DataError: If the file is missing, unreadable, or not a JSON
                object. The original error is chained as the cause.
        """
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
            raise DataError(f"Cannot read {path}: {error}") from error
        if not isinstance(data, dict):
            raise DataError(f"{path} does not hold a JSON object")
        return data

    @staticmethod
    def info(data: dict) -> InfoRecord:
        """Return the STIG the validated controls come from.

        Args:
            data: Control data that passed SchemaValidator.validate().

        Returns:
            The STIG title, release, and benchmark date.

        Raises:
            Nothing: validated data holds every field.
        """
        info = data["info"]
        return InfoRecord(
            title=info["title"], release=info["release"], benchmark_date=info["benchmark_date"]
        )


class SchemaValidator:
    """Validate the controls against their JSON Schema (Draft 2020-12)."""

    @staticmethod
    def validate(data: dict, schema: dict) -> None:
        """Accept the data, or raise the first violations.

        Also rejects what the schema cannot express: two controls with the
        same ID, and a file_contains pattern that is not a regular expression.

        Args:
            data: The parsed control data.
            schema: The parsed schema that ships beside it.

        Raises:
            SchemaError: If the data violates the schema, repeats an ID, or
                holds a pattern that does not compile.
        """
        errors = sorted(
            Draft202012Validator(schema).iter_errors(data),
            key=lambda error: [str(part) for part in error.path],
        )
        if errors:
            shown = "; ".join(
                f"{'.'.join(str(part) for part in error.path) or '(root)'}: "
                f"{SchemaValidator._message(error)}"
                for error in errors[:SCHEMA_ERRORS_SHOWN]
            )
            noun = "violation" if len(errors) == 1 else "violations"
            raise SchemaError(f"{CONTROLS_FILE.name} has {len(errors)} schema {noun}: {shown}")
        ids = [control["id"] for control in data["controls"]]
        repeated = sorted({control_id for control_id in ids if ids.count(control_id) > 1})
        if repeated:
            raise SchemaError(f"{CONTROLS_FILE.name} repeats control IDs: {', '.join(repeated)}")
        for control in data["controls"]:
            for check in control["checks"]:
                if check["kind"] == "file_contains":
                    try:
                        re.compile(check["pattern"])
                    except re.error as error:
                        raise SchemaError(
                            f"{CONTROLS_FILE.name}: {control['id']} pattern "
                            f"{check['pattern']!r} does not compile: {error}"
                        ) from error

    # Private because only validate() turns violations into a report message.
    @staticmethod
    def _message(error: ValidationError) -> str:
        """Return the violation message, without the offending value when that value is long.

        jsonschema puts the whole offending value in its message, so a broken
        control would print all of its text.

        Args:
            error: One schema violation.

        Returns:
            jsonschema's message when it is MESSAGE_MAX_LENGTH characters or
            fewer, else the failed keyword and its expected value.

        Raises:
            Nothing.
        """
        if len(error.message) <= MESSAGE_MAX_LENGTH:
            return error.message
        return f"fails {error.validator} {error.validator_value!r}"


class ControlSelector:
    """Choose the controls a run audits."""

    @staticmethod
    def select(data: dict, ids: tuple[str, ...], severity: str) -> tuple[dict, ...]:
        """Return the controls named by ID and at the severity, in data file order.

        An ID may be the rule ID (SV-270714), the group ID (V-270714), or the
        STIG ID (UBTU-24-300028), in any letter case. No IDs selects every
        control; no severity selects every severity.

        Args:
            data: Control data that passed SchemaValidator.validate().
            ids: The IDs the user gave; empty for every control.
            severity: high, medium, or low; empty for every severity.

        Returns:
            The selected controls.

        Raises:
            RejectedError: If an ID matches no control, or nothing is selected.
        """
        controls = data["controls"]
        known = {
            key: control["id"]
            for control in controls
            for key in (control["id"], control["gid"], control["stig_id"])
        }
        unknown = [control_id for control_id in ids if control_id.upper() not in known]
        if unknown:
            raise RejectedError(f"No control has the ID {', '.join(unknown)}")
        named = {known[control_id.upper()] for control_id in ids}
        selected = tuple(
            control for control in controls
            if (not ids or control["id"] in named)
            and (not severity or control["severity"] == severity)
        )
        if not selected:
            raise RejectedError(f"No selected control has severity {severity}")
        return selected


class Machine:
    """Read this machine: files, the package database, and command output."""

    @staticmethod
    def read_lines(name: str) -> tuple[str, ...]:
        """Return the lines of a text file.

        Args:
            name: The file's absolute path.

        Returns:
            Its lines, without line endings.

        Raises:
            CheckError: If the file is missing or unreadable. The original
                error is chained as the cause.
        """
        try:
            return tuple(Path(name).read_text(encoding="utf-8").splitlines())
        except (OSError, UnicodeDecodeError) as error:
            raise CheckError(f"Cannot read {name}: {error}") from error

    @staticmethod
    def command(argv: tuple[str, ...]) -> subprocess.CompletedProcess:
        """Run a command without a shell and return its exit status and output.

        Args:
            argv: The program and its arguments.

        Returns:
            The finished process, with its standard output and error as text.

        Raises:
            CheckError: If the program is missing or cannot start. The
                original error is chained as the cause.
        """
        try:
            return subprocess.run(argv, capture_output=True, text=True, check=False)
        except OSError as error:
            raise CheckError(f"Cannot run {argv[0]}: {error}") from error

    @staticmethod
    def installed(package: str) -> tuple[bool, str]:
        """Return whether a package is installed, and its dpkg state.

        Args:
            package: The exact package name.

        Returns:
            True with the state when installed; False with the state, or
            not-installed when dpkg does not know the package.

        Raises:
            CheckError: If dpkg-query is missing or fails.
        """
        state = Machine._packages().get(package, "not-installed")
        return state not in ABSENT_STATES, state

    # Private because installed() is the only caller; the table is read once per run.
    @staticmethod
    @functools.cache
    def _packages() -> dict[str, str]:
        """Return every package dpkg knows, with its state.

        Returns:
            Package name mapped to dpkg state, such as {"bash": "installed"}.

        Raises:
            CheckError: If dpkg-query is missing or exits with an error.
        """
        finished = Machine.command(DPKG_QUERY)
        if finished.returncode != 0:
            raise CheckError(f"dpkg-query exited {finished.returncode}: {finished.stderr.strip()}")
        return dict(line.partition("\t")[::2] for line in finished.stdout.splitlines())


class FileLacksCheck:
    """Find a text in files, in any letter case, as `grep -i` finds it."""

    @staticmethod
    def run(check: dict) -> tuple[EvidenceRecord, ...]:
        """Return every line of every file that contains the text.

        Comment lines count, as they do for grep.

        Args:
            check: A file_lacks check: files and text.

        Returns:
            One record per matching line, as file:line and the line itself;
            empty when no line matches.

        Raises:
            CheckError: If a file is missing or unreadable.
        """
        text = check["text"].casefold()
        return tuple(
            EvidenceRecord(source=f"{name}:{number}", text=line.strip())
            for name in check["files"]
            for number, line in enumerate(Machine.read_lines(name), start=1)
            if text in line.casefold()
        )


class FileContainsCheck:
    """Require a line that matches a regular expression in at least one of the files."""

    @staticmethod
    def run(check: dict) -> tuple[EvidenceRecord, ...]:
        """Return a record per file when no line of any file matches the pattern.

        A missing file holds no lines.

        Args:
            check: A file_contains check: files and pattern.

        Returns:
            Empty when a line matches; else one record per file, saying it is
            missing or that no line matches.

        Raises:
            CheckError: If a file exists but is unreadable.
        """
        pattern = re.compile(check["pattern"])
        evidence = []
        for name in check["files"]:
            if not Path(name).exists():
                evidence.append(EvidenceRecord(source=name, text="missing"))
                continue
            if any(pattern.search(line) for line in Machine.read_lines(name)):
                return ()
            evidence.append(EvidenceRecord(source=name, text=f"no line matches {pattern.pattern}"))
        return tuple(evidence)


class FileSha256Check:
    """Compare a file's SHA-256 with the expected one."""

    @staticmethod
    def run(check: dict) -> tuple[EvidenceRecord, ...]:
        """Return a record when the file is missing or its SHA-256 differs.

        Args:
            check: A file_sha256 check: file and sha256.

        Returns:
            Empty when the hashes match; else one record with the actual hash,
            or saying the file is missing.

        Raises:
            CheckError: If the file exists but is unreadable. The original
                error is chained as the cause.
        """
        name = check["file"]
        try:
            actual = hashlib.sha256(Path(name).read_bytes()).hexdigest()
        except FileNotFoundError:
            return (EvidenceRecord(source=name, text="missing"),)
        except OSError as error:
            raise CheckError(f"Cannot read {name}: {error}") from error
        if actual == check["sha256"]:
            return ()
        return (EvidenceRecord(source=name, text=f"sha256 {actual}, expected {check['sha256']}"),)


class PackageAbsentCheck:
    """Require a package to be absent."""

    @staticmethod
    def run(check: dict) -> tuple[EvidenceRecord, ...]:
        """Return a record when the package is installed.

        A package removed with its configuration files left behind is not
        installed.

        Args:
            check: A package_absent check: package.

        Returns:
            Empty when absent; else one record with the package and its state.

        Raises:
            CheckError: If dpkg-query is missing or fails.
        """
        installed, state = Machine.installed(check["package"])
        if not installed:
            return ()
        return (EvidenceRecord(source="dpkg-query", text=f"{check['package']} {state}"),)


class PackagePresentCheck:
    """Require a package to be installed."""

    @staticmethod
    def run(check: dict) -> tuple[EvidenceRecord, ...]:
        """Return a record when the package is not installed.

        Args:
            check: A package_present check: package.

        Returns:
            Empty when installed; else one record with the package and its state.

        Raises:
            CheckError: If dpkg-query is missing or fails.
        """
        installed, state = Machine.installed(check["package"])
        if installed:
            return ()
        return (EvidenceRecord(source="dpkg-query", text=f"{check['package']} {state}"),)


class ServiceEnabledCheck:
    """Require systemctl is-enabled to report enabled."""

    @staticmethod
    def run(check: dict) -> tuple[EvidenceRecord, ...]:
        """Return a record when the service is not enabled.

        Args:
            check: A service_enabled check: service.

        Returns:
            Empty when enabled; else one record with what systemctl reported.

        Raises:
            CheckError: If systemctl is missing or reports nothing.
        """
        return ServiceState.require("is-enabled", check["service"], "enabled")


class ServiceActiveCheck:
    """Require systemctl is-active to report active."""

    @staticmethod
    def run(check: dict) -> tuple[EvidenceRecord, ...]:
        """Return a record when the service is not active.

        Args:
            check: A service_active check: service.

        Returns:
            Empty when active; else one record with what systemctl reported.

        Raises:
            CheckError: If systemctl is missing or reports nothing, as it does
                when systemd is not running.
        """
        return ServiceState.require("is-active", check["service"], "active")


class ServiceState:
    """Ask systemctl for a service's state."""

    @staticmethod
    def require(verb: str, service: str, expected: str) -> tuple[EvidenceRecord, ...]:
        """Return a record when systemctl reports a state other than the expected one.

        Args:
            verb: is-enabled or is-active.
            service: The unit name.
            expected: The state that passes.

        Returns:
            Empty when the state is expected; else one record with the state.

        Raises:
            CheckError: If systemctl is missing, or prints no state.
        """
        argv = ("systemctl", verb, service)
        finished = Machine.command(argv)
        state = finished.stdout.strip()
        if not state:
            raise CheckError(f"{' '.join(argv)} reported no state: {finished.stderr.strip()}")
        if state == expected:
            return ()
        return (EvidenceRecord(source=" ".join(argv), text=state),)


class AideCheck:
    """Run AIDE's check against its configuration."""

    @staticmethod
    def run(check: dict) -> tuple[EvidenceRecord, ...]:
        """Return a record when aide --check fails.

        Differences between the database and the file system are not a
        failure: aide exits 1 to 7 for them. The check reads the whole file
        system and can take minutes.

        Args:
            check: An aide_check check: config.

        Returns:
            Empty when aide ran; else one record with its exit status and the
            last line it wrote to standard error.

        Raises:
            CheckError: If aide is missing or cannot start.
        """
        finished = Machine.command(("aide", "-c", check["config"], "--check"))
        if finished.returncode <= AIDE_DIFFERENCES_MAX:
            return ()
        message = (finished.stderr.strip().splitlines() or [""])[-1]
        return (EvidenceRecord(
            source=f"aide -c {check['config']} --check",
            text=f"exited {finished.returncode}: {message}",
        ),)


class UfwActiveCheck:
    """Require ufw status to report Status: active."""

    @staticmethod
    def run(check: dict) -> tuple[EvidenceRecord, ...]:
        """Return a record when ufw is missing, fails, or is not active.

        Any error is a finding, as DISA's check text says.

        Args:
            check: A ufw_active check; it has no fields beyond kind.

        Returns:
            Empty when ufw reports Status: active; else one record saying why not.

        Raises:
            Nothing: a missing ufw is a finding.
        """
        if not shutil.which("ufw"):
            return (EvidenceRecord(source="ufw status", text="ufw is not installed"),)
        finished = Machine.command(("ufw", "status"))
        lines = [line.strip() for line in finished.stdout.splitlines()]
        if finished.returncode == 0 and UFW_ACTIVE in lines:
            return ()
        reported = (lines or finished.stderr.strip().splitlines() or [""])[0]
        return (EvidenceRecord(
            source="ufw status", text=f"exited {finished.returncode}: {reported}"
        ),)


class Auditor:
    """Run one control's checks and turn their evidence into a result."""

    CHECKS: ClassVar[dict[str, type[Check]]] = {
        "file_lacks": FileLacksCheck,
        "file_contains": FileContainsCheck,
        "file_sha256": FileSha256Check,
        "package_absent": PackageAbsentCheck,
        "package_present": PackagePresentCheck,
        "service_enabled": ServiceEnabledCheck,
        "service_active": ServiceActiveCheck,
        "aide_check": AideCheck,
        "ufw_active": UfwActiveCheck,
    }

    @staticmethod
    def audit(control: dict) -> ResultRecord:
        """Return the control's result.

        A control with requires_package is not applicable when that package
        is not installed. Otherwise every check runs: evidence from any check
        makes a finding; a check that cannot read the machine is recorded in
        errors and, with no evidence, makes an error.

        Args:
            control: One control that passed SchemaValidator.validate().

        Returns:
            The control's identifiers, status, evidence, and errors.

        Raises:
            Nothing: check failures are recorded in the result.
        """
        evidence: list[EvidenceRecord] = []
        errors: list[str] = []
        try:
            status = Auditor._status(control, evidence, errors)
        except CheckError as error:
            errors.append(str(error))
            status = "error"
        return ResultRecord(
            id=control["id"],
            stig_id=control["stig_id"],
            severity=control["severity"],
            title=control["title"],
            cci=tuple(control["cci"]),
            nist=tuple(control["nist"]),
            status=status,
            evidence=tuple(evidence),
            errors=tuple(errors),
        )

    @staticmethod
    def summarize(results: list[ResultRecord]) -> SummaryRecord:
        """Count the results by status.

        Args:
            results: The results of a run.

        Returns:
            How many ran, and how many ended in each status.

        Raises:
            Nothing.
        """
        statuses = [result.status for result in results]
        return SummaryRecord(
            count=len(statuses),
            passed=statuses.count("pass"),
            findings=statuses.count("finding"),
            not_applicable=statuses.count("not_applicable"),
            errors=statuses.count("error"),
        )

    # Private because audit() owns the result; this fills its evidence and errors.
    @staticmethod
    def _status(control: dict, evidence: list[EvidenceRecord], errors: list[str]) -> str:
        """Run the control's checks into evidence and errors, and return its status.

        Args:
            control: One validated control.
            evidence: Filled with every check's evidence.
            errors: Filled with every check that could not read the machine.

        Returns:
            not_applicable, finding, error, or pass.

        Raises:
            CheckError: If the package database cannot be read to decide
                applicability.
        """
        required = control.get("requires_package", "")
        if required:
            installed, state = Machine.installed(required)
            if not installed:
                evidence.append(EvidenceRecord(source="dpkg-query", text=f"{required} {state}"))
                return "not_applicable"
        for check in control["checks"]:
            try:
                evidence.extend(Auditor.CHECKS[check["kind"]].run(check))
            except CheckError as error:
                errors.append(str(error))
        if evidence:
            return "finding"
        return "error" if errors else "pass"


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
            description="Audit Ubuntu 24.04 LTS against its DISA STIG controls.",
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
        SchemaValidator.validate(data, schema)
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
