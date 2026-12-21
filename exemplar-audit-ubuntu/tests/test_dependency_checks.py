"""Regression tests for the import check in SPEC 5.6 and 5.9."""

import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

if __package__:
    from . import test_scripts
else:
    import test_scripts


class DependencyChecksTest(unittest.TestCase):
    """Run the actual check on isolated example skills."""

    def check_skill(self, source: str, documentation: str) -> unittest.TestResult:
        """Run the dependency check against a temporary skill.

        Args:
            source: Module text to parse.
            documentation: Skill guide to check for declared dependencies.

        Returns:
            The completed result, including any failures and errors.

        Raises:
            AssertionError: The selected check did not run exactly once.
            OSError: The temporary files could not be created.
            test_scripts.ScriptReadError: The example could not be parsed.
        """
        with TemporaryDirectory() as directory:
            root = Path(directory)
            scripts = root / "scripts"
            scripts.mkdir()
            (scripts / "helper.py").touch()
            (scripts / "example.py").write_text(source, encoding="utf-8")
            (root / "SKILL.md").write_text(documentation, encoding="utf-8")
            with patch.object(test_scripts, "SKILL_ROOT", root):
                case = test_scripts.ScriptRulesTest("test_imports_standard_library")
                case.scripts = test_scripts.ScriptReader(root).read_all()
                result = unittest.TestResult()
                case.run(result)
                self.assertEqual(result.testsRun, 1)
                self.assertFalse(result.skipped)
                return result

    def test_standard_and_local_imports(self) -> None:
        result = self.check_skill("import json, helper; from pathlib import Path", "")
        self.assertTrue(result.wasSuccessful(), result.errors + result.failures)

    def test_documented_external_import(self) -> None:
        result = self.check_skill(
            "from jsonschema.validators import Draft202012Validator as Validator",
            "Use `jsonschema` to validate rules against their schema. Exit 6 if missing.",
        )
        self.assertTrue(result.wasSuccessful(), result.errors + result.failures)

    def test_undeclared_import_in_mixed_list(self) -> None:
        result = self.check_skill("import os, example_pkg as pkg", "example_pkg_extra")
        self.assertFalse(result.errors)
        self.assertEqual(len(result.failures), 1)
        self.assertIn("SPEC 5.9: document example_pkg", result.failures[0][1])
