"""Kinds of check that read the loaded audit rules: audit_rule."""

from __future__ import annotations

import functools
import os
import re

from exceptions import CheckError
from records import AuditRuleRecord, EvidenceRecord

from classes.machine import Machine

AUDITCTL_LIST = ("auditctl", "-l")
# A -F condition: field, operator, value.
CONDITION = re.compile(r"^([A-Za-z0-9_]+)(!=|>=|<=|&=|=|>|<|&)(.+)$")
# Ways auditctl writes the unset login ID, as in auid!=-1.
UNSET_IDS = ("-1", "4294967295", "unset")
# Machine types that run 32-bit only; on them only arch=b32 rules are required.
THIRTY_TWO_BIT = ("i386", "i486", "i586", "i686", "armv6l", "armv7l", "armv8l")


class AuditRuleCheck:
    """Require audit rules to be loaded, as `auditctl -l` lists them."""

    @staticmethod
    def run(check: dict) -> tuple[EvidenceRecord, ...]:
        """Return a record per required rule that no loaded rule covers.

        A loaded rule covers a required one when both have the same -a
        action, -w path, and -F and -C conditions, the loaded -p letters
        include the required ones, and the loaded -S syscalls include the
        required ones. Keys (-k and -F key=) are ignored, as the check texts
        allow. Loaded rules that differ only in syscalls count as one, so a
        rule split over several lines still covers. On a 32-bit machine,
        required arch=b64 rules are skipped.

        Args:
            check: An audit_rule check: rules, each in auditctl syntax.

        Returns:
            One record per rule not loaded; empty when all are.

        Raises:
            CheckError: If auditctl is missing or `auditctl -l` fails, as it
                does without root or a kernel audit system.
        """
        loaded = AuditRuleCheck._loaded()
        skip_b64 = os.uname().machine in THIRTY_TWO_BIT
        return tuple(
            EvidenceRecord(source=" ".join(AUDITCTL_LIST), text=f"no loaded rule matches {rule}")
            for rule in check["rules"]
            for wanted in (AuditRuleCheck.parse(rule),)
            if not (skip_b64 and "arch=b64" in wanted.fields)
            and not any(AuditRuleCheck._covers(have, wanted) for have in loaded)
        )

    @staticmethod
    def parse(rule: str) -> AuditRuleRecord:
        """Return a rule's parts, without its key.

        Args:
            rule: One rule in auditctl syntax, such as
                `-w /etc/passwd -p wa -k identity`.

        Returns:
            The rule's action, watch path, permissions, syscalls, and
            conditions. Unset login IDs are written -1, and a watch
            path loses any trailing slash, so /etc/cron.d/ is /etc/cron.d.

        Raises:
            ValueError: If an option has no value, a -F condition has no
                operator, or the rule has neither -a nor -w.

        >>> rule = AuditRuleCheck.parse(
        ...     "-a always,exit -F arch=b64 -S chmod,fchmod -F auid!=4294967295 -k x")
        >>> sorted(rule.action), sorted(rule.syscalls), sorted(rule.fields)
        (['always', 'exit'], ['chmod', 'fchmod'], ['arch=b64', 'auid!=-1'])
        >>> AuditRuleCheck.parse("-w /etc/passwd -p wa -k identity").watch
        '/etc/passwd'
        >>> AuditRuleCheck.parse("-w /etc/cron.d/ -p wa").watch
        '/etc/cron.d'
        """
        words = rule.split()
        if len(words) % 2:
            raise ValueError(f"option without a value in {rule!r}")
        parts: dict[str, list[str]] = {"-a": [], "-w": [], "-p": [], "-S": []}
        conditions: list[str] = []
        for option, value in zip(words[::2], words[1::2], strict=True):
            if option in parts:
                parts[option].append(value)
            elif option == "-F":
                condition = CONDITION.match(value)
                if not condition:
                    raise ValueError(f"-F {value} has no operator in {rule!r}")
                field, operator, text = condition.groups()
                if field != "key":
                    conditions.append(f"{field}{operator}{'-1' if text in UNSET_IDS else text}")
            elif option != "-k":
                conditions.append(f"{option} {value}")
        if not parts["-a"] and not parts["-w"]:
            raise ValueError(f"{rule!r} has neither -a nor -w")
        syscalls = {name for names in parts["-S"] for name in names.split(",")}
        return AuditRuleRecord(
            action=frozenset(word for words in parts["-a"] for word in words.split(",")),
            watch=AuditRuleCheck._unslashed(" ".join(parts["-w"])),
            permissions=frozenset("".join(parts["-p"])),
            syscalls=frozenset(syscalls or {"all"}),
            fields=frozenset(conditions),
        )

    # Private because parse() is the only caller; it normalizes one watch path.
    @staticmethod
    def _unslashed(path: str) -> str:
        """Return a watch path without trailing slashes, as the directory it names.

        Args:
            path: A -w path, or empty for a rule with none.

        Returns:
            The path without trailing slashes; / and empty stay as they are.

        Raises:
            Nothing.

        >>> AuditRuleCheck._unslashed("/var/spool/cron//"), AuditRuleCheck._unslashed("/")
        ('/var/spool/cron', '/')
        """
        return path[:1] + path[1:].rstrip("/")

    # Private because run() is the only reader; the rules are listed once per run.
    @staticmethod
    @functools.cache
    def _loaded() -> tuple[AuditRuleRecord, ...]:
        """Return the loaded rules, with rules that differ only in syscalls merged.

        Returns:
            One record per distinct rule; empty when none is loaded.

        Raises:
            CheckError: If auditctl is missing or exits with an error.
        """
        finished = Machine.command(AUDITCTL_LIST)
        if finished.returncode != 0:
            raise CheckError(f"auditctl -l exited {finished.returncode}: {finished.stderr.strip()}")
        merged: dict[tuple, set[str]] = {}
        for line in finished.stdout.splitlines():
            if not line.startswith("-"):
                continue
            rule = AuditRuleCheck.parse(line)
            key = (rule.action, rule.watch, rule.permissions, rule.fields)
            merged.setdefault(key, set()).update(rule.syscalls)
        return tuple(
            AuditRuleRecord(
                action=action,
                watch=watch,
                permissions=permissions,
                syscalls=frozenset(syscalls),
                fields=fields,
            )
            for (action, watch, permissions, fields), syscalls in merged.items()
        )

    # Private because run() decides what a missing rule means.
    @staticmethod
    def _covers(have: AuditRuleRecord, wanted: AuditRuleRecord) -> bool:
        """Return whether a loaded rule covers a required one.

        Args:
            have: A loaded rule.
            wanted: A required rule.

        Returns:
            True when action, watch path, and conditions match, and the loaded
            permissions and syscalls include the required ones.

        Raises:
            Nothing.

        >>> loaded = AuditRuleCheck.parse("-w /etc/passwd -p rwa -k a")
        >>> AuditRuleCheck._covers(loaded, AuditRuleCheck.parse("-w /etc/passwd -p wa"))
        True
        >>> AuditRuleCheck._covers(loaded, AuditRuleCheck.parse("-w /etc/group -p wa"))
        False
        """
        return (
            have.action == wanted.action
            and have.watch == wanted.watch
            and have.fields == wanted.fields
            and wanted.permissions <= have.permissions
            and ("all" in have.syscalls or wanted.syscalls <= have.syscalls)
        )
