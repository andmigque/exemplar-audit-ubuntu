"""Kinds of check that read files and paths.

file_lacks, file_contains, file_sha256, file_text, and path_absent.
"""

from __future__ import annotations

import glob
import hashlib
import os
import re
from pathlib import Path

from exceptions import CheckError
from records import EvidenceRecord

from classes.machine import GLOB_CHARACTERS, Machine


class FileLacksCheck:
    """Find a text in files, in any letter case, as `grep -i` finds it."""

    @staticmethod
    def run(check: dict) -> tuple[EvidenceRecord, ...]:
        """Return every line of every file that contains the text.

        Comment lines count, as they do for grep. Each entry in files is a
        path, glob, or directory, read as Machine.files() names them.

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
            for path in check["files"]
            for name in Machine.files(path)
            for number, line in enumerate(Machine.read_lines(name), start=1)
            if text in line.casefold()
        )


class FileContainsCheck:
    """Require a line that matches a regular expression in at least one of the files."""

    @staticmethod
    def run(check: dict) -> tuple[EvidenceRecord, ...]:
        """Return a record per file when no line of any file matches the pattern.

        A missing file holds no lines. Each entry in files is a path, glob, or
        directory, read as Machine.files() names them. With block, only the
        lines FileContainsCheck.block() keeps are searched.

        Args:
            check: A file_contains check: files, pattern, and optionally block.

        Returns:
            Empty when a line matches; else one record per file, saying it is
            missing or that no line matches, and one per glob or directory
            that names no file.

        Raises:
            CheckError: If a file exists but is unreadable.
        """
        pattern = re.compile(check["pattern"])
        evidence = []
        for path in check["files"]:
            names = Machine.files(path)
            if not names:
                evidence.append(EvidenceRecord(source=path, text="no file matches"))
            for name in names:
                if not Path(name).exists():
                    evidence.append(EvidenceRecord(source=name, text="missing"))
                    continue
                lines = Machine.read_lines(name)
                if "block" in check:
                    lines = FileContainsCheck.block(lines, check["block"])
                if any(pattern.search(line) for line in lines):
                    return ()
                evidence.append(
                    EvidenceRecord(source=name, text=f"no line matches {pattern.pattern}")
                )
        return tuple(evidence)

    @staticmethod
    def block(lines: tuple[str, ...], start: str) -> tuple[str, ...]:
        """Return the lines of each block that opens on a line matching start.

        A block runs from a line that matches start to the next line with a
        closing brace, both included, as `awk '/start/,/}/'` prints them.

        Args:
            lines: A file's lines.
            start: A regular expression for the line that opens a block.

        Returns:
            The lines inside every block, in file order.

        Raises:
            Nothing.

        >>> FileContainsCheck.block(("a {", "x = 1", "}", "b {", "x = 2", "}"), "^b {")
        ('b {', 'x = 2', '}')
        >>> FileContainsCheck.block(("x = 1",), "^b")
        ()
        """
        opening = re.compile(start)
        kept: list[str] = []
        inside = False
        for line in lines:
            if not inside and opening.search(line):
                inside = True
            if inside:
                kept.append(line)
                inside = "}" not in line
        return tuple(kept)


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



class FileTextCheck:
    """Compare a file's text with the expected text, runs of whitespace counted as one space."""

    @staticmethod
    def run(check: dict) -> tuple[EvidenceRecord, ...]:
        """Return a record when the file is missing or its words differ from the text.

        Both texts are split into words at runs of whitespace, so line breaks,
        indentation, and blank lines do not count; every other character does.

        Args:
            check: A file_text check: file and text.

        Returns:
            Empty when the words match; else one record naming the first word
            that differs, or saying the file is missing.

        Raises:
            CheckError: If the file exists but is unreadable.
        """
        name = check["file"]
        if not Path(name).exists():
            return (EvidenceRecord(source=name, text="missing"),)
        actual = " ".join(Machine.read_lines(name)).split()
        difference = FileTextCheck.difference(actual, check["text"].split())
        if not difference:
            return ()
        return (EvidenceRecord(source=name, text=difference),)

    @staticmethod
    def difference(actual: list[str], expected: list[str]) -> str:
        """Describe where two lists of words first differ.

        Args:
            actual: The file's words.
            expected: The expected words.

        Returns:
            Empty when the lists are equal; else the first word that differs,
            counted from 1, or which list runs out first.

        Raises:
            Nothing.

        >>> FileTextCheck.difference(["a", "b"], ["a", "b"])
        ''
        >>> FileTextCheck.difference(["a", "c"], ["a", "b"])
        "word 2 is 'c', expected 'b'"
        >>> FileTextCheck.difference(["a"], ["a", "b"])
        "ends after word 1, expected 'b' next"
        >>> FileTextCheck.difference(["a", "b"], ["a"])
        "goes on after word 1 with 'b'"
        """
        for number, (found, wanted) in enumerate(zip(actual, expected), start=1):
            if found != wanted:
                return f"word {number} is {found!r}, expected {wanted!r}"
        if len(actual) < len(expected):
            return f"ends after word {len(actual)}, expected {expected[len(actual)]!r} next"
        if len(actual) > len(expected):
            return f"goes on after word {len(expected)} with {actual[len(expected)]!r}"
        return ""


class PathAbsentCheck:
    """Require that no path matches, as `ls -L -d` lists none."""

    @staticmethod
    def run(check: dict) -> tuple[EvidenceRecord, ...]:
        """Return a record for each path that exists.

        A path with *, ?, or [ is a glob; links are followed, as `ls -L`
        follows them, so a link that points nowhere does not exist.

        Args:
            check: A path_absent check: paths.

        Returns:
            One record per existing path, sorted; empty when none exists.

        Raises:
            Nothing.

        >>> PathAbsentCheck.run({"paths": ["/no/such/*/path"]})
        ()
        >>> PathAbsentCheck.run({"paths": ["/"]})[0].text
        'exists'
        """
        found = sorted(
            name
            for path in check["paths"]
            for name in (glob.glob(path) if GLOB_CHARACTERS & set(path) else [path])
            if os.path.exists(name)
        )
        return tuple(EvidenceRecord(source=name, text="exists") for name in found)
