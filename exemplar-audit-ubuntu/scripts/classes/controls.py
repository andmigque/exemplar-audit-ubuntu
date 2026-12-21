"""Read, validate, and select the STIG controls that ship with the skill."""

from __future__ import annotations

import json
import re
from pathlib import Path

from exceptions import DataError, RejectedError, SchemaError
from jsonschema import Draft202012Validator, ValidationError
from records import DocumentRecord, InfoRecord

from classes.audit import AuditRuleCheck

SCHEMA_ERRORS_SHOWN = 3
MESSAGE_MAX_LENGTH = 200
SELECTION_FIELDS = ("id", "gid", "stig_id")
# The fields of each kind of check that hold a regular expression.
PATTERN_FIELDS = {
    "file_contains": ("pattern", "block"),
    "file_lines": ("select", "pattern"),
    "certificate_subject": ("subject",),
}


class ControlData:
    """Read the STIG controls that ship with the skill."""

    @staticmethod
    def read_document(path: Path) -> DocumentRecord:
        """Parse a JSON object and retain the exact bytes for validated display.

        Args:
            path: The file to read.

        Returns:
            The original bytes and their parsed object.

        Raises:
            DataError: If the file is missing, unreadable, or not a JSON
                object. The original error is chained as the cause.
        """
        try:
            raw = path.read_bytes()
            data = json.loads(raw.decode("utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
            raise DataError(f"Cannot read {path}: {error}") from error
        if not isinstance(data, dict):
            raise DataError(f"{path} does not hold a JSON object")
        return DocumentRecord(raw=raw, data=data)

    @staticmethod
    def read_json(path: Path) -> dict:
        """Read a JSON object when the caller only needs the parsed data.

        Args:
            path: The file to read.

        Returns:
            The parsed object.

        Raises:
            DataError: If the file is unreadable or lacks a UTF-8 JSON object.
        """
        return ControlData.read_document(path).data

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
        same ID, a file_contains pattern or block, file_lines, or certificate_subject
        expression that does not compile, and an audit_rule rule that does not parse.

        Args:
            data: The parsed control data.
            schema: The parsed schema shipped with the skill.
            name: The data file's name, for the error message.

        Returns:
            None when validation succeeds.

        Raises:
            SchemaError: If the data violates the schema, repeats an ID, or
                holds a pattern that does not compile or a rule that does not
                parse.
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
        seen: dict[str, int] = {}
        for index, control in enumerate(data["controls"]):
            for field in SELECTION_FIELDS:
                alias = control[field]
                if alias in seen:
                    first = seen[alias]
                    raise SchemaError(
                        f"{name} repeats {field} {alias} in "
                        f"controls[{first}] ({data['controls'][first]['id']}) and "
                        f"controls[{index}] ({control['id']})"
                    )
                seen[alias] = index
            for check in control["checks"]:
                for field in PATTERN_FIELDS.get(check["kind"], ()):
                    if field not in check:
                        continue
                    try:
                        re.compile(check[field])
                    except re.error as error:
                        raise SchemaError(
                            f"{name}: {control['id']} {field} "
                            f"{check[field]!r} does not compile: {error}"
                        ) from error
                if check["kind"] == "audit_rule":
                    for rule in check["rules"]:
                        try:
                            AuditRuleCheck.parse(rule)
                        except ValueError as error:
                            raise SchemaError(f"{name}: {control['id']} {error}") from error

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
            control[field]: control["id"]
            for control in controls
            for field in SELECTION_FIELDS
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

