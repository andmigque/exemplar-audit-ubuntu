"""Kinds of check that read local accounts: blank_password, unique_uid, and account_locked."""

from __future__ import annotations

from collections import defaultdict

from exceptions import CheckError
from records import EvidenceRecord

from classes.machine import Machine

# A passwd entry with no shell field logs in with /bin/sh.
DEFAULT_SHELL = "/bin/sh"
PASSWD_SHELL_FIELD = 6
PASSWD_UID_FIELD = 2
# The second word of `passwd -S` output when the password is locked.
LOCKED = "L"


class BlankPasswordCheck:
    """Find accounts whose password field is blank, as `awk -F: '!$2 {print $1}'` lists them."""

    @staticmethod
    def run(check: dict) -> tuple[EvidenceRecord, ...]:
        """Return a record for each account with an empty password field.

        Args:
            check: A blank_password check: file, such as /etc/shadow.

        Returns:
            One record per account, as file:line and the account name; empty
            when every account has a password field.

        Raises:
            CheckError: If the file is missing or unreadable, as /etc/shadow
                is without root.
        """
        name = check["file"]
        return tuple(
            EvidenceRecord(source=f"{name}:{number}", text=f"{fields[0]} has a blank password")
            for number, line in enumerate(Machine.read_lines(name), start=1)
            if line.strip()
            for fields in (line.split(":"),)
            if len(fields) < 2 or not fields[1]
        )


class UniqueUidCheck:
    """Require interactive accounts to have unique user IDs."""

    @staticmethod
    def run(check: dict) -> tuple[EvidenceRecord, ...]:
        """Return a record for each user ID that two or more interactive accounts share.

        An account is interactive when its login shell is listed in the
        shells file; an empty shell field is /bin/sh.

        Args:
            check: A unique_uid check: file, such as /etc/passwd, and shells,
                such as /etc/shells.

        Returns:
            One record per shared user ID, naming its accounts; empty when
            every interactive account has its own.

        Raises:
            CheckError: If either file is missing or unreadable.
        """
        shells = UniqueUidCheck.shells(Machine.read_lines(check["shells"]))
        accounts: dict[str, list[str]] = defaultdict(list)
        for line in Machine.read_lines(check["file"]):
            fields = line.split(":")
            if len(fields) <= PASSWD_SHELL_FIELD:
                continue
            if (fields[PASSWD_SHELL_FIELD] or DEFAULT_SHELL) in shells:
                accounts[fields[PASSWD_UID_FIELD]].append(fields[0])
        return tuple(
            EvidenceRecord(source=check["file"], text=f"uid {uid}: {', '.join(names)}")
            for uid, names in accounts.items()
            if len(names) > 1
        )

    @staticmethod
    def shells(lines: tuple[str, ...]) -> frozenset[str]:
        """Return the login shells a shells file lists.

        Args:
            lines: The lines of a file such as /etc/shells.

        Returns:
            Each shell path; comment and blank lines are skipped.

        Raises:
            Nothing.

        >>> sorted(UniqueUidCheck.shells(("# /etc/shells", "/bin/sh", "", "/bin/bash")))
        ['/bin/bash', '/bin/sh']
        """
        return frozenset(
            line.strip() for line in lines if line.strip() and not line.lstrip().startswith("#")
        )


class AccountLockedCheck:
    """Require `passwd -S` to report the account's password locked."""

    @staticmethod
    def run(check: dict) -> tuple[EvidenceRecord, ...]:
        """Return a record when the account's password is not locked.

        Args:
            check: An account_locked check: user.

        Returns:
            Empty when the second word of `passwd -S` is L; else one record
            with the line passwd printed.

        Raises:
            CheckError: If passwd is missing or fails, as it does without root
                or for an account that does not exist.
        """
        argv = ("passwd", "-S", check["user"])
        finished = Machine.command(argv)
        if finished.returncode != 0:
            raise CheckError(
                f"{' '.join(argv)} exited {finished.returncode}: {finished.stderr.strip()}"
            )
        status = finished.stdout.strip()
        if AccountLockedCheck.locked(status):
            return ()
        return (EvidenceRecord(source=" ".join(argv), text=status),)

    @staticmethod
    def locked(status: str) -> bool:
        """Return whether a `passwd -S` line reports a locked password.

        Args:
            status: One line of `passwd -S` output.

        Returns:
            True when its second word is L.

        Raises:
            Nothing.

        >>> AccountLockedCheck.locked("root L 04/08/2024 0 99999 7 -1")
        True
        >>> AccountLockedCheck.locked("root P 04/08/2024 0 99999 7 -1")
        False
        """
        words = status.split()
        return len(words) > 1 and words[1] == LOCKED
