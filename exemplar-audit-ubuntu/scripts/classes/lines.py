"""Kinds of check that judge each selected line of files: file_lines."""

from __future__ import annotations

import re
from pathlib import Path

from records import EvidenceRecord

from classes.machine import Machine


class FileLinesCheck:
    """Require every line that matches one expression to match another.

    The lines are the ones `grep` then `grep -v` would find.
    """

    @staticmethod
    def run(check: dict) -> tuple[EvidenceRecord, ...]:
        """Return every selected line that does not match the pattern.

        Each entry in files is a path, glob, or directory, read as
        Machine.files() names them; a missing file has no lines. A line is
        selected when the select expression matches it, and passes when the
        pattern expression matches it too. Both are Python regular
        expressions, searched anywhere in the line.

        Args:
            check: A file_lines check: files, select, pattern, and optionally
                required.

        Returns:
            One record per selected line that does not match the pattern, as
            file:line and the line itself; and, when required is not false
            and no line is selected, one record saying so.

        Raises:
            CheckError: If a file exists but is unreadable.
        """
        select = re.compile(check["select"])
        pattern = re.compile(check["pattern"])
        selected = [
            (f"{name}:{number}", line.strip())
            for path in check["files"]
            for name in Machine.files(path)
            if Path(name).is_file()
            for number, line in enumerate(Machine.read_lines(name), start=1)
            if select.search(line)
        ]
        if not selected and check.get("required", True):
            return (
                EvidenceRecord(
                    source=", ".join(check["files"]),
                    text=f"no line matches {select.pattern}",
                ),
            )
        return tuple(
            EvidenceRecord(source=source, text=line)
            for source, line in selected
            if not FileLinesCheck._passes(pattern, line)
        )

    # Private because run() owns the evidence; this only judges one line.
    @staticmethod
    def _passes(pattern: re.Pattern, line: str) -> bool:
        """Return whether a selected line matches the pattern.

        Args:
            pattern: The compiled pattern every selected line must match.
            line: One selected line.

        Returns:
            True when the pattern matches anywhere in the line.

        Raises:
            Nothing.

        >>> FileLinesCheck._passes(re.compile(r"\\baudit=1\\b"), "linux /vmlinuz ro audit=1 quiet")
        True
        >>> FileLinesCheck._passes(re.compile(r"\\baudit=1\\b"), "linux /vmlinuz ro audit=10")
        False
        """
        return bool(pattern.search(line))
