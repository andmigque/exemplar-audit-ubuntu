"""Read this machine: files, the package database, and command output.

Every kind of check reads the machine through Machine.
"""

from __future__ import annotations

import functools
import glob
import os
import subprocess
from pathlib import Path

from exceptions import CheckError

# dpkg states that leave no package files on the machine.
ABSENT_STATES = ("not-installed", "config-files")
DPKG_QUERY = ("dpkg-query", "--show", "--showformat=${Package}\t${db:Status-Status}\n")
# A path with any of these characters is a glob.
GLOB_CHARACTERS = frozenset("*?[")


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
    def files(path: str) -> tuple[str, ...]:
        """Return the files a path names, as `grep -r` reads them.

        A path with *, ?, or [ is a glob and names every path it matches. A
        directory names every file below it; links to directories are not
        followed. Any other path names itself, whether or not it exists.

        Args:
            path: An absolute path, glob, or directory.

        Returns:
            The files, sorted; empty when a glob matches nothing.

        Raises:
            CheckError: If a directory cannot be listed. The original error is
                chained as the cause.

        >>> Machine.files("/no/such/file")
        ('/no/such/file',)
        >>> Machine.files("/no/such/dir/*")
        ()
        """
        names = sorted(glob.glob(path)) if GLOB_CHARACTERS & set(path) else [path]
        found: list[str] = []
        for name in names:
            if not os.path.isdir(name):
                found.append(name)
                continue
            try:
                for top, _, files in os.walk(name, onerror=Machine._raise):
                    found.extend(os.path.join(top, file) for file in files)
            except OSError as error:
                raise CheckError(f"Cannot list {name}: {error}") from error
        return tuple(sorted(found))

    # Private because os.walk() swallows listing errors unless a handler raises them.
    @staticmethod
    def _raise(error: OSError) -> None:
        """Raise a listing error that os.walk() would otherwise skip.

        Args:
            error: The error os.walk() met.

        Returns:
            None if the directory vanished.

        Raises:
            OSError: Always, unless the directory vanished during the walk.
        """
        if not isinstance(error, FileNotFoundError):
            raise error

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

