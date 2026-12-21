"""Exercise the reporting path and embedded examples without reading a host."""

import doctest
import json
import os
import sys
import unittest
from contextlib import redirect_stderr, redirect_stdout
from importlib import import_module
from io import StringIO
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import call, patch

SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"
with patch.object(sys, "path", [str(SCRIPTS), *sys.path]):
    import audit_cli
    from classes import Auditor, files, machine, metadata
    from classes.machine import Machine
    from classes.packages import PackagePresentCheck
    from classes.services import ServiceState
    from exceptions import CheckError


class ReportingTest(unittest.TestCase):
    """Run the CLI with a temporary catalog and explicit check responses."""

    def setUp(self) -> None:
        """Keep all host operations outside these report fixtures.

        Args:
            No arguments.

        Returns:
            Initializes the temporary catalog path and simulated checks.

        Raises:
            OSError: The temporary directory cannot be created.
        """
        directory = self.enterContext(TemporaryDirectory())
        self.catalog = Path(directory) / "controls.json"
        self.enterContext(patch.object(audit_cli, "CONTROLS_FILE", self.catalog))
        self.enterContext(
            patch.object(Auditor, "CHECKS", {"package_present": PackagePresentCheck})
        )
        self.enterContext(patch.object(Machine, "command", side_effect=AssertionError))
        self.installed = self.enterContext(
            patch.object(Machine, "installed", side_effect=[])
        )
        self.service = self.enterContext(
            patch.object(ServiceState, "require", side_effect=[])
        )

    # Private because the fictional IDs and check kind belong only to these reports.
    @staticmethod
    def _control(number: int, *packages: str) -> dict:
        """Build a schema-valid control with one check per package.

        Args:
            number: Six-digit fictional identifier.
            packages: Package names in check order.

        Returns:
            A control suitable for the temporary catalog.

        Raises:
            No expected exceptions.
        """
        noun = "package" if len(packages) == 1 else "packages"
        return {
            "id": f"SV-{number}",
            "gid": f"V-{number}",
            "rid": f"SV-{number}r1_rule",
            "stig_id": f"UBTU-24-{number}",
            "gtitle": "SRG-EXAMPLE",
            "severity": "medium",
            "title": f"Install the {' and '.join(packages)} {noun}.",
            "description": "Fictional report fixture.",
            "check_text": "Check package status.",
            "fix_text": "Review with the site owner.",
            "cci": ["CCI-000001"],
            "nist": ["CM-1"],
            "checks": [
                {"kind": "package_present", "package": name} for name in packages
            ],
        }

    # Private because only the report tests share this CLI and output contract.
    def _run(self, code: int, status: str, controls: list[dict], *args: str) -> dict:
        """Capture both streams and check the common fields of a run.

        Args:
            code: Expected process exit code.
            status: Expected command status.
            controls: Catalog entries, or an empty list to simulate a missing catalog.
            args: Selection arguments following run.

        Returns:
            The decoded JSON report.

        Raises:
            AssertionError: An exit code, status, diagnostic or count is wrong.
            OSError: The fixture cannot be written.
            ValueError: The command did not emit JSON.
        """
        if controls:
            info = {"title": "Fixture", "release": "1", "benchmark_date": "2026-01-01"}
            document = {"info": info, "controls": controls}
            self.catalog.write_text(json.dumps(document), encoding="utf-8")
        else:
            self.catalog.unlink(missing_ok=True)
        stdout, stderr = StringIO(), StringIO()
        with (
            patch.object(sys, "argv", ["audit_cli.py", "run", *args]),
            redirect_stdout(stdout),
            redirect_stderr(stderr),
        ):
            actual = audit_cli.main()
        self.assertEqual(actual, code, stderr.getvalue())
        report = json.loads(stdout.getvalue())
        self.assertEqual(report["command"], "run")
        self.assertEqual(report["status"], status)
        if code in (0, 1):
            self.assertNotIn("error", report)
            self.assertEqual(stderr.getvalue(), "")
        else:
            self.assertEqual(stderr.getvalue(), report["error"] + "\n")
        if "results" in report:
            results = report["results"]
            self.assertEqual(report["selected"], [row["id"] for row in results])
            summary = report["summary"]
            counts = ("passed", "findings", "not_applicable", "errors")
            self.assertEqual(sum(summary[k] for k in counts), summary["count"])
            self.assertEqual(summary["count"], len(results))
        return report

    def test_finding_with_check_errors(self) -> None:
        """Preserve a finding and each check error on the same control.

        Args:
            No arguments.

        Returns:
            Completes after testing one and two failed checks.

        Raises:
            AssertionError: A message is lost or counted as a control error.
        """
        for names in (("archive",), ("archive", "index")):
            with self.subTest(names=names):
                messages = [f"Cannot read {name} package status" for name in names]
                self.installed.side_effect = [
                    (False, "not-installed"),
                    *(CheckError(message) for message in messages),
                ]
                control = self._control(900003, "records", *names)
                report = self._run(1, "finding", [control])
                (result,) = report["results"]
                self.assertEqual(result["id"], control["id"])
                self.assertEqual(result["status"], "finding")
                self.assertEqual(result["errors"], messages)
                self.assertEqual(
                    result["evidence"],
                    [{"source": "dpkg-query", "text": "records not-installed"}],
                )
                self.assertEqual(report["summary"]["errors"], 0)
                self.assertEqual(report["summary"]["findings"], 1)

    def test_separate_error_verdict(self) -> None:
        """Retain the finding when another selected control cannot be audited.

        Args:
            No arguments.

        Returns:
            Completes after checking catalog order, evidence, errors and exit 5.

        Raises:
            AssertionError: Results move out of order or the separate error is lost.
        """
        finding = self._control(900001, "records")
        error = self._control(900002, "archive")
        message = "Cannot read archive package status"
        self.installed.side_effect = [(False, "not-installed"), CheckError(message)]
        controls = [finding, self._control(900004, "excluded"), error]
        report = self._run(5, "failed", controls, error["stig_id"], finding["gid"])
        self.assertEqual(report["selected"], [finding["id"], error["id"]])
        first, second = report["results"]
        self.assertEqual(first["status"], "finding")
        self.assertEqual(first["errors"], [])
        self.assertEqual(
            first["evidence"],
            [{"source": "dpkg-query", "text": "records not-installed"}],
        )
        self.assertEqual(second["status"], "error")
        self.assertEqual(second["errors"], [message])
        self.assertEqual(second["evidence"], [])
        self.assertEqual(report["summary"]["findings"], 1)
        self.assertEqual(report["summary"]["errors"], 1)
        self.assertEqual(report["error"], "1 control could not be audited")

    def test_applicability(self) -> None:
        """Exempt controls on package or service state and continue to the next control.

        Args:
            No arguments.

        Returns:
            Completes after checking both exemptions and a pass.

        Raises:
            AssertionError: A skipped check ran or an exemption lost its evidence.
        """
        controls = [
            self._control(900005, "excluded") | {"requires_package": "optional"},
            self._control(900006, "excluded") | {"not_applicable_service": "demo"},
            self._control(900007, "records"),
        ]
        self.installed.side_effect = [(False, "not-installed"), (True, "installed")]
        self.service.side_effect = [(), ()]
        report = self._run(0, "ok", controls)
        self.assertEqual(
            self.installed.call_args_list, [call("optional"), call("records")]
        )
        self.assertEqual(
            self.service.call_args_list,
            [
                call("is-enabled", "demo", "enabled"),
                call("is-active", "demo", "active"),
            ],
        )
        package, service, passed = report["results"]
        self.assertEqual(package["status"], "not_applicable")
        self.assertEqual(
            package["evidence"],
            [{"source": "dpkg-query", "text": "optional not-installed"}],
        )
        self.assertEqual(service["status"], "not_applicable")
        self.assertEqual(
            service["evidence"],
            [
                {"source": "systemctl is-enabled demo", "text": "enabled"},
                {"source": "systemctl is-active demo", "text": "active"},
            ],
        )
        self.assertEqual(passed["status"], "pass")
        self.assertEqual(report["summary"]["passed"], 1)
        self.assertEqual(report["summary"]["not_applicable"], 2)

    def test_before_selection(self) -> None:
        """Distinguish preselection failures from reports containing error verdicts.

        Args:
            No arguments.

        Returns:
            Completes when all failures omit results and skip dispatch.

        Raises:
            AssertionError: A failure fabricates results or triggers a host operation.
        """
        control = self._control(900001, "records")
        for code, status, catalog, args in (
            (5, "failed", [], ()),
            (7, "invalid", [control | {"checks": []}], ()),
            (4, "rejected", [control], ("SV-999999",)),
        ):
            with self.subTest(status=status):
                report = self._run(code, status, catalog, *args)
                self.assertTrue(report["error"])
                self.assertFalse({"selected", "results", "summary"} & report.keys())
        self.installed.assert_not_called()
        self.service.assert_not_called()

    def test_unverified_applicability(self) -> None:
        """Keep an unreadable prerequisite distinct from a confirmed exemption.

        Args:
            No arguments.

        Returns:
            Completes after checking both failure paths and a later finding.

        Raises:
            AssertionError: A prerequisite failure exempts a control or stops the run.
        """
        controls = [
            self._control(900005, "excluded") | {"requires_package": "optional"},
            self._control(900006, "excluded") | {"not_applicable_service": "demo"},
            self._control(900001, "records"),
        ]
        self.installed.side_effect = [
            CheckError("Package state unavailable"),
            (False, "not-installed"),
        ]
        self.service.side_effect = [(), CheckError("Service state unavailable")]
        report = self._run(5, "failed", controls)
        package, service, finding = report["results"]
        self.assertEqual(package["errors"], ["Package state unavailable"])
        self.assertEqual(service["errors"], ["Service state unavailable"])
        self.assertEqual(finding["status"], "finding")
        self.assertEqual(report["summary"]["errors"], 2)
        self.assertEqual(report["summary"]["not_applicable"], 0)


class ScriptExampleTest(unittest.TestCase):
    def test_examples(self) -> None:
        """Run each script's docstrings with fictional paths and directory metadata.

        Args:
            No arguments.

        Returns:
            Completes after checking the discovered examples.

        Raises:
            AssertionError: An example fails, calls a host command or none are found.
        """
        directory = os.stat_result((0o040755,) + (0,) * 9)
        fake_os = SimpleNamespace(
            path=SimpleNamespace(
                basename=os.path.basename,
                exists={"/": True}.__getitem__,
                isdir={"/no/such/file": False}.__getitem__,
            ),
            stat_result=os.stat_result,
            lstat={"/": directory}.__getitem__,
        )
        matches = {"/no/such/*/path": [], "/no/such/dir/*": []}
        fake_glob = SimpleNamespace(glob=matches.__getitem__)
        for module in (machine, files, metadata):
            self.enterContext(patch.object(module, "os", fake_os))
            self.enterContext(patch.object(module, "glob", fake_glob))
        self.enterContext(patch.object(Machine, "command", side_effect=AssertionError))
        self.enterContext(
            patch.object(Machine, "read_lines", side_effect=AssertionError)
        )
        self.enterContext(patch.object(sys, "path", [str(SCRIPTS), *sys.path]))
        attempted = 0
        for path in sorted(SCRIPTS.rglob("*.py")):
            name = ".".join(path.relative_to(SCRIPTS).with_suffix("").parts)
            with self.subTest(module=name):
                module = import_module(name.removesuffix(".__init__"))
                result = doctest.testmod(module, verbose=False)
                self.assertEqual(result.failed, 0)
                attempted += result.attempted
        self.assertGreater(attempted, 0)
