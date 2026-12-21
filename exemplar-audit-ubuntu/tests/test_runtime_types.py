"""Check metadata selection and setting parsing with synthetic inputs."""

import os
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"
with patch.object(sys, "path", [str(SCRIPTS), *sys.path]):
    from classes.metadata import FileModeCheck
    from classes.settings import SettingCheck
    from records import EvidenceRecord


class RuntimeTypeTest(unittest.TestCase):
    """Exercise the paths that distinguish a record from an absent value."""

    def test_metadata_selection(self) -> None:
        """Keep missing paths distinct from present entries and skipped directories.

        Args:
            No arguments.

        Returns:
            Completes after comparing the records from synthetic file metadata.

        Raises:
            AssertionError: The selected evidence or its order changes.
        """
        check = {"paths": ["present", "missing", "allowed"], "max": "0644"}
        present = os.stat_result((0o100664,) + (0,) * 9)
        allowed = os.stat_result((0o100644,) + (0,) * 9)
        with patch("os.lstat", side_effect=[present, FileNotFoundError(), allowed]):
            records = FileModeCheck.run(check)
        self.assertEqual(
            records,
            (
                EvidenceRecord(source="missing", text="missing"),
                EvidenceRecord(
                    source="present", text="mode 0664, more permissive than 0644"
                ),
            ),
        )
        with patch("os.lstat", side_effect=FileNotFoundError):
            self.assertEqual(FileModeCheck.run(check | {"recurse": True}), ())

    def test_disappearing_entry(self) -> None:
        """Skip a vanished entry while preserving the next file in a recursive walk.

        Args:
            No arguments.

        Returns:
            Completes after checking the retained file and directory selection.

        Raises:
            AssertionError: The walk stops early or treats the missing entry as a file.
        """
        directory = os.stat_result((0o040755,) + (0,) * 9)
        present = os.stat_result((0o100664,) + (0,) * 9)
        check = {"paths": ["fixture"], "recurse": True, "type": "file", "max": "0644"}
        with (
            patch("os.scandir") as scan,
            patch("os.lstat", side_effect=[directory, FileNotFoundError(), present]),
        ):
            scan.return_value.__enter__.return_value = [
                SimpleNamespace(name=name, path=f"fixture/{name}")
                for name in ("missing", "present")
            ]
            records = FileModeCheck.run(check)
        scan.assert_called_once_with("fixture")
        self.assertEqual([record.source for record in records], ["fixture/present"])

    def test_setting_separators(self) -> None:
        """Preserve setting names and values for each supported separator.

        Args:
            No arguments.

        Returns:
            Completes after parsing the supplied text.

        Raises:
            AssertionError: A separator changes the keyword or the normalized value.
        """
        for line, expected in (
            ("key=alpha=beta", ("key", "alpha=beta")),
            (" key\t= alpha  beta ", ("key", "alpha beta")),
            ("key value", ("key", "value")),
            ("key", ("key", "")),
            ("=value", ("", "value")),
            ("# key=value", ("", "")),
            ("  ", ("", "")),
        ):
            with self.subTest(line=line):
                self.assertEqual(SettingCheck._parse(line), expected)
