"""Exercise selection and display without dispatching a host check."""

import json
import subprocess
import sys
import unittest
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import dataclass
from io import BytesIO, StringIO, TextIOWrapper
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import Mock, patch

SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"
with patch.object(sys, "path", [str(SCRIPTS), *sys.path]):
    import audit_cli
    from classes import Auditor, ControlData, ControlSelector, SchemaValidator


@dataclass(frozen=True)
class ResponseRecord:
    """The exit status and both output streams from a CLI invocation."""

    status: int
    stdout: bytes
    stderr: str


class ControlInputTest(unittest.TestCase):
    """Check the inputs to selection and display before any host access."""

    # Private because only these tests must fail if a command reaches the host.
    def _invoke(self, *args: str) -> ResponseRecord:
        """Capture a command that must stop before dispatch.

        Args:
            args: Arguments after the program name.

        Returns:
            The command's exit status, stdout bytes and diagnostic text.

        Raises:
            AssertionError: If the command attempts an audit.
        """
        output = BytesIO()
        stdout = TextIOWrapper(output, encoding="utf-8", write_through=True)
        stderr = StringIO()
        with (
            patch.object(sys, "argv", ["audit_cli.py", *args]),
            patch.object(Auditor, "audit", side_effect=AssertionError("Unexpected host check")),
            redirect_stdout(stdout),
            redirect_stderr(stderr),
        ):
            try:
                status = audit_cli.main()
            except SystemExit as error:
                if not isinstance(error.code, int):
                    raise
                status = error.code
        return ResponseRecord(status, output.getvalue(), stderr.getvalue())

    def test_invalid_usage(self) -> None:
        """Require usage on stderr and empty stdout for invalid arguments.

        Args:
            No arguments.

        Returns:
            Nothing.

        Raises:
            AssertionError: If invalid input reaches dispatch or produces a report.
        """
        for args in (
            ("run", ""), ("run", "   "), ("run", ", ,"), ("run", ",", " ", ""),
            ("run", " ", "--severity", "high"), ("show",), ("show", "invalid"),
        ):
            with self.subTest(args=args):
                result = self._invoke(*args)
                self.assertEqual(result.status, 2)
                self.assertEqual(result.stdout, b"")
                self.assertIn("usage:", result.stderr)
                if args[0] == "run":
                    self.assertIn("control ID", result.stderr)

    def test_selection_scope(self) -> None:
        """Distinguish omitted IDs from lists containing repeated and blank tokens.

        Args:
            No arguments.

        Returns:
            Nothing.

        Raises:
            AssertionError: If a filter selects the wrong controls or changes their order.
        """
        data = ControlData.read_json(audit_cli.CONTROLS_FILE)
        controls = data["controls"]
        first, second = controls[:2]
        for args, expected in (
            ([], tuple(controls)),
            (["--severity", "high"], tuple(c for c in controls if c["severity"] == "high")),
            ([",", first["id"].lower(), "", first["gid"], first["id"]], (first,)),
            ([f" ,{second['stig_id']}, ,{first['gid'].lower()}, ", " "], (first, second)),
        ):
            with self.subTest(args=args):
                command = audit_cli.CommandLine.parse(["run", *args])
                actual = ControlSelector.select(data, command.ids, command.severity)
                self.assertEqual(actual, expected)

    def test_bundled_aliases(self) -> None:
        """Resolve every selectable alias in the shipped catalog regardless of case.

        Args:
            No arguments.

        Returns:
            Nothing.

        Raises:
            AssertionError: If an alias resolves to anything except its own rule.
        """
        data = ControlData.read_json(audit_cli.CONTROLS_FILE)
        schema = ControlData.read_json(audit_cli.SCHEMA_FILE)
        SchemaValidator.validate(data, schema, audit_cli.CONTROLS_FILE.name)
        for control in data["controls"]:
            for field in ("id", "gid", "stig_id"):
                alias = control[field].lower()
                with self.subTest(alias=alias):
                    self.assertEqual(ControlSelector.select(data, (alias,), ""), (control,))

    def test_duplicate_aliases(self) -> None:
        """Stop both commands on ambiguous controls and identify each conflicting record.

        Args:
            No arguments.

        Returns:
            Nothing.

        Raises:
            AssertionError: If the CLI accepts a duplicate or omits the conflict details.
        """
        data = ControlData.read_json(audit_cli.CONTROLS_FILE)
        first, second = data["controls"][:2]
        with TemporaryDirectory() as directory:
            catalog = Path(directory) / "controls.json"
            for field in ("id", "gid", "stig_id"):
                duplicate = {**second, field: first[field]}
                fixture = {**data, "controls": [first, duplicate]}
                catalog.write_text(json.dumps(fixture), encoding="utf-8")
                for args in (("run", first[field]), ("show", "controls")):
                    with self.subTest(field=field, args=args), patch.object(
                        audit_cli, "CONTROLS_FILE", catalog
                    ):
                        result = self._invoke(*args)
                        self.assertEqual(result.status, 7)
                        report = json.loads(result.stdout)
                        self.assertEqual(report["status"], "invalid")
                        self.assertNotIn("controls", report)
                        self.assertEqual(result.stderr.strip(), report["error"])
                        for detail in (
                            field, first[field], "controls[0]", "controls[1]",
                            first["id"], duplicate["id"],
                        ):
                            self.assertIn(detail, report["error"])

    def test_show_document(self) -> None:
        """Keep original UTF-8 bytes and line endings through a single catalog read.

        Args:
            No arguments.

        Returns:
            Nothing.

        Raises:
            AssertionError: If show rereads, reencodes or appends to its input.
        """
        bundled = audit_cli.CONTROLS_FILE.read_bytes()
        data = json.loads(bundled)
        data["controls"] = data["controls"][:2]
        data["info"]["title"] = "Résumé – control selection"
        data["controls"][1]["rid"] = data["controls"][0]["rid"]
        lf = json.dumps(data, ensure_ascii=False, indent=2).encode("utf-8")
        for raw in (bundled, lf, lf.replace(b"\n", b"\r\n")):
            with self.subTest(length=len(raw)):
                catalog = Mock(spec=Path)
                catalog.name = "controls.json"
                catalog.read_bytes.return_value = raw
                with patch.object(audit_cli, "CONTROLS_FILE", catalog):
                    result = self._invoke("show", "controls")
                catalog.read_bytes.assert_called_once_with()
                catalog.read_text.assert_not_called()
                self.assertEqual(result, ResponseRecord(0, raw, ""))

    def test_show_unavailable_input(self) -> None:
        """Keep JSON errors separate from usage errors for unreadable inputs.

        Args:
            No arguments.

        Returns:
            Nothing.

        Raises:
            AssertionError: If the status, output format or diagnostic is wrong.
        """
        with TemporaryDirectory() as directory:
            missing = Path(directory) / "missing.json"
            with patch.object(audit_cli, "CONTROLS_FILE", missing):
                result = self._invoke("show", "controls")
        self.assertEqual(result.status, 5)
        self.assertEqual(json.loads(result.stdout)["status"], "failed")
        self.assertIn(missing.name, result.stderr)

        # Isolate Python from site packages to exercise the missing dependency path.
        process = subprocess.run(
            [sys.executable, "-E", "-S", str(SCRIPTS / "audit_cli.py"), "show", "controls"],
            capture_output=True, check=False,
        )
        self.assertEqual(process.returncode, 6)
        self.assertEqual(json.loads(process.stdout)["status"], "failed")
        self.assertIn(b"jsonschema", process.stderr)
