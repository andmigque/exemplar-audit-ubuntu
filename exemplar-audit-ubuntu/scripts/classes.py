"""Classes: the work that reads the controls and audits the machine.

Each kind of check is one class with a run() method, listed in Auditor.CHECKS.
A new kind of check is a new class here and a `$defs` entry in the schema.
"""

from __future__ import annotations

import functools
import hashlib
import json
import re
import shutil
import subprocess
from pathlib import Path
from typing import ClassVar, Protocol

from errors import CheckError, DataError, RejectedError, SchemaError
from jsonschema import Draft202012Validator, ValidationError
from records import EvidenceRecord, InfoRecord, ResultRecord, SummaryRecord

SCHEMA_ERRORS_SHOWN = 3
MESSAGE_MAX_LENGTH = 200
# dpkg states that leave no package files on the machine.
ABSENT_STATES = ("not-installed", "config-files")
DPKG_QUERY = ("dpkg-query", "--show", "--showformat=${Package}\t${db:Status-Status}\n")
# aide --check exits 0 to 7 when it ran: 0 for no differences, 1 to 7 for
# added, removed, or changed files. Higher codes are errors.
AIDE_DIFFERENCES_MAX = 7
UFW_ACTIVE = "Status: active"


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
    def validate(data: dict, schema: dict, name: str) -> None:
        """Accept the data, or raise the first violations.

        Also rejects what the schema cannot express: two controls with the
        same ID, and a file_contains pattern that is not a regular expression.

        Args:
            data: The parsed control data.
            schema: The parsed schema that ships beside it.
            name: The data file's name, for the error message.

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
            raise SchemaError(f"{name} has {len(errors)} schema {noun}: {shown}")
        ids = [control["id"] for control in data["controls"]]
        repeated = sorted({control_id for control_id in ids if ids.count(control_id) > 1})
        if repeated:
            raise SchemaError(f"{name} repeats control IDs: {', '.join(repeated)}")
        for control in data["controls"]:
            for check in control["checks"]:
                if check["kind"] == "file_contains":
                    try:
                        re.compile(check["pattern"])
                    except re.error as error:
                        raise SchemaError(
                            f"{name}: {control['id']} pattern "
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

