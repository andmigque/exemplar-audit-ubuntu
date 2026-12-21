"""Kinds of check that read file metadata: file_mode, file_owner, file_group, and sticky_bit."""

from __future__ import annotations

import fnmatch
import glob
import grp
import os
import pwd
import stat
from collections.abc import Callable, Iterator

from exceptions import CheckError
from records import EvidenceRecord

from classes.machine import GLOB_CHARACTERS

type _FileMetadata = os.stat_result | tuple[()]

# Pseudo file systems a walk from / skips; their entries are not files on disk.
PSEUDO_ROOTS = ("/proc", "/sys")
TYPES = {"file": stat.S_ISREG, "directory": stat.S_ISDIR}


class FileSelector:
    """Select the files a metadata check reads, as `find` and `stat` select them.

    Entries are read with lstat: a link is the link itself, as `find` and
    `stat` without -L see it.
    """

    @staticmethod
    def evidence(
        check: dict, problem: Callable[[os.stat_result, dict], str]
    ) -> tuple[EvidenceRecord, ...]:
        """Return one record per selected entry with a problem, and per missing path.

        Args:
            check: A metadata check: paths, and optionally recurse, type,
                names, exclude_names, and user_executable.
            problem: Returns what is wrong with an entry's metadata, or empty.

        Returns:
            Records sorted by path: the path and its problem, or `missing`.

        Raises:
            CheckError: If a directory cannot be listed or an entry cannot be
                read.
        """
        evidence = []
        for name, info in FileSelector._entries(check):
            if not info:
                evidence.append(EvidenceRecord(source=name, text="missing"))
            elif FileSelector._wanted(name, info, check) and (
                text := problem(info, check)
            ):
                evidence.append(EvidenceRecord(source=name, text=text))
        return tuple(sorted(evidence, key=lambda record: record.source))

    # Private because evidence() is the only reader of the selection.
    @staticmethod
    def _entries(check: dict) -> Iterator[tuple[str, _FileMetadata]]:
        """Yield each path with its lstat or an empty tuple for a missing path.

        A glob names the paths it matches; a glob that matches nothing names
        nothing. With recurse, each directory is walked like `find`: a missing
        directory is skipped, links are not followed, and /proc and /sys are
        not entered. Without recurse, a missing path is reported missing.

        Args:
            check: A metadata check.

        Returns:
            An iterator over paths and their metadata.

        Yields:
            The path and its lstat, or the path and an empty tuple.

        Raises:
            CheckError: If an entry or directory cannot be read.
        """
        recurse = check.get("recurse", False)
        for path in check["paths"]:
            pattern = bool(GLOB_CHARACTERS & set(path))
            for name in sorted(glob.glob(path)) if pattern else [path]:
                info = FileSelector._lstat(name)
                if not info:
                    if not pattern and not recurse:
                        yield name, ()
                    continue
                yield name, info
                if recurse and stat.S_ISDIR(info.st_mode):
                    yield from FileSelector._walk(name)

    # Private because _entries() decides where a walk starts.
    @staticmethod
    def _walk(top: str) -> Iterator[tuple[str, os.stat_result]]:
        """Yield every entry below a directory, without following links.

        Args:
            top: The directory to walk.

        Returns:
            An iterator over entries and their metadata.

        Yields:
            Each entry's path and lstat.

        Raises:
            CheckError: If a directory cannot be listed. A directory or entry
                that vanishes during the walk is skipped.
        """
        stack = [top]
        while stack:
            directory = stack.pop()
            try:
                with os.scandir(directory) as entries:
                    found = sorted(entries, key=lambda entry: entry.name)
            except FileNotFoundError:
                continue
            except OSError as error:
                raise CheckError(f"Cannot list {directory}: {error}") from error
            for entry in found:
                if entry.path in PSEUDO_ROOTS:
                    continue
                info = FileSelector._lstat(entry.path)
                if not info:
                    continue
                yield entry.path, info
                if stat.S_ISDIR(info.st_mode):
                    stack.append(entry.path)

    # Private because the selection is the only reader of raw metadata.
    @staticmethod
    def _lstat(name: str) -> _FileMetadata:
        """Return a path's lstat, or an empty tuple when it does not exist.

        Args:
            name: The path.

        Returns:
            Its lstat, or () when it is missing.

        Raises:
            CheckError: If it exists but cannot be read. The original error is
                chained as the cause.
        """
        try:
            return os.lstat(name)
        except FileNotFoundError:
            return ()
        except OSError as error:
            raise CheckError(f"Cannot read {name}: {error}") from error

    # Private because evidence() applies the filters before judging an entry.
    @staticmethod
    def _wanted(name: str, info: os.stat_result, check: dict) -> bool:
        """Return whether an entry passes the check's filters.

        Args:
            name: The entry's path.
            info: Its lstat.
            check: The check, with optional type, names, exclude_names, and
                user_executable.

        Returns:
            True when the entry is of the type, its base name matches one of
            names and none of exclude_names, and, with user_executable, its
            owner may execute it.

        Raises:
            Nothing.

        >>> info = os.stat_result((0o040755,) + (0,) * 9)
        >>> FileSelector._wanted("/", info, {"type": "directory"})
        True
        >>> FileSelector._wanted("/", info, {"type": "file"})
        False
        """
        base = os.path.basename(name) or name
        kind = check.get("type", "")
        names = check.get("names", ())
        return (
            (not kind or TYPES[kind](info.st_mode))
            and (not names or any(fnmatch.fnmatchcase(base, n) for n in names))
            and not any(
                fnmatch.fnmatchcase(base, n) for n in check.get("exclude_names", ())
            )
            and (not check.get("user_executable") or bool(info.st_mode & stat.S_IXUSR))
        )


class FileModeCheck:
    """Require every selected entry's mode to be no more permissive than max."""

    @staticmethod
    def run(check: dict) -> tuple[EvidenceRecord, ...]:
        """Return a record per entry with a permission bit outside max.

        Args:
            check: A file_mode check: the selection and max, an octal mode.

        Returns:
            One record per entry, with its mode; empty when none has extra bits.

        Raises:
            CheckError: If an entry or directory cannot be read.
        """
        return FileSelector.evidence(check, FileModeCheck.problem)

    @staticmethod
    def problem(info: os.stat_result, check: dict) -> str:
        """Return the entry's mode when it has a bit that max lacks.

        Args:
            info: The entry's lstat.
            check: The file_mode check.

        Returns:
            Such as `mode 0775, more permissive than 0755`; empty otherwise.

        Raises:
            Nothing.

        >>> FileModeCheck.problem(os.stat_result((0o100775,) + (0,) * 9), {"max": "0755"})
        'mode 0775, more permissive than 0755'
        >>> FileModeCheck.problem(os.stat_result((0o100644,) + (0,) * 9), {"max": "0755"})
        ''
        """
        mode = stat.S_IMODE(info.st_mode)
        if mode & ~int(check["max"], 8):
            return f"mode {mode:04o}, more permissive than {check['max']}"
        return ""


class FileOwnerCheck:
    """Require every selected entry to be owned by one of the allowed users."""

    @staticmethod
    def run(check: dict) -> tuple[EvidenceRecord, ...]:
        """Return a record per entry owned by another user.

        Args:
            check: A file_owner check: the selection and owners.

        Returns:
            One record per entry, with its owner; empty when every owner is allowed.

        Raises:
            CheckError: If an entry or directory cannot be read.
        """
        return FileSelector.evidence(check, FileOwnerCheck.problem)

    @staticmethod
    def problem(info: os.stat_result, check: dict) -> str:
        """Return the entry's owner when it is not allowed.

        A user ID with no account is shown as the number.

        Args:
            info: The entry's lstat.
            check: The file_owner check.

        Returns:
            Such as `owner bob, expected root`; empty otherwise.

        Raises:
            Nothing.
        """
        try:
            owner = pwd.getpwuid(info.st_uid).pw_name
        except KeyError:
            owner = str(info.st_uid)
        if owner in check["owners"]:
            return ""
        return f"owner {owner}, expected {' or '.join(check['owners'])}"


class FileGroupCheck:
    """Require every selected entry to be group-owned by one of the allowed groups."""

    @staticmethod
    def run(check: dict) -> tuple[EvidenceRecord, ...]:
        """Return a record per entry group-owned by another group.

        Args:
            check: A file_group check: the selection and groups.

        Returns:
            One record per entry, with its group; empty when every group is allowed.

        Raises:
            CheckError: If an entry or directory cannot be read.
        """
        return FileSelector.evidence(check, FileGroupCheck.problem)

    @staticmethod
    def problem(info: os.stat_result, check: dict) -> str:
        """Return the entry's group when it is not allowed.

        A group ID with no group is shown as the number.

        Args:
            info: The entry's lstat.
            check: The file_group check.

        Returns:
            Such as `group staff, expected root`; empty otherwise.

        Raises:
            Nothing.
        """
        try:
            group = grp.getgrgid(info.st_gid).gr_name
        except KeyError:
            group = str(info.st_gid)
        if group in check["groups"]:
            return ""
        return f"group {group}, expected {' or '.join(check['groups'])}"


class StickyBitCheck:
    """Require every selected world-writable directory to have the sticky bit."""

    @staticmethod
    def run(check: dict) -> tuple[EvidenceRecord, ...]:
        """Return a record per world-writable directory without the sticky bit.

        Args:
            check: A sticky_bit check: the selection.

        Returns:
            One record per such directory; empty when there is none.

        Raises:
            CheckError: If an entry or directory cannot be read.
        """
        return FileSelector.evidence(check, StickyBitCheck.problem)

    @staticmethod
    def problem(info: os.stat_result, check: dict) -> str:
        """Return a problem when a world-writable directory lacks the sticky bit.

        Args:
            info: The entry's lstat.
            check: The sticky_bit check.

        Returns:
            Such as `mode 0777, world-writable without the sticky bit`; empty otherwise.

        Raises:
            Nothing.

        >>> StickyBitCheck.problem(os.stat_result((0o040777,) + (0,) * 9), {})
        'mode 0777, world-writable without the sticky bit'
        >>> StickyBitCheck.problem(os.stat_result((0o041777,) + (0,) * 9), {})
        ''
        """
        mode = info.st_mode
        if stat.S_ISDIR(mode) and mode & stat.S_IWOTH and not mode & stat.S_ISVTX:
            return (
                f"mode {stat.S_IMODE(mode):04o}, world-writable without the sticky bit"
            )
        return ""
