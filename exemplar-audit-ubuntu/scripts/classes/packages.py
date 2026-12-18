"""Kinds of check that read the package database: package_absent and package_present."""

from __future__ import annotations

from records import EvidenceRecord

from classes.machine import Machine


class PackageAbsentCheck:
    """Require a package to be absent."""

    @staticmethod
    def run(check: dict) -> tuple[EvidenceRecord, ...]:
        """Return a record when the package is installed.

        A package removed with its configuration files left behind is not
        installed.

        Args:
            check: A package_absent check: package.

        Returns:
            Empty when absent; else one record with the package and its state.

        Raises:
            CheckError: If dpkg-query is missing or fails.
        """
        installed, state = Machine.installed(check["package"])
        if not installed:
            return ()
        return (EvidenceRecord(source="dpkg-query", text=f"{check['package']} {state}"),)


class PackagePresentCheck:
    """Require a package to be installed."""

    @staticmethod
    def run(check: dict) -> tuple[EvidenceRecord, ...]:
        """Return a record when the package is not installed.

        Args:
            check: A package_present check: package.

        Returns:
            Empty when installed; else one record with the package and its state.

        Raises:
            CheckError: If dpkg-query is missing or fails.
        """
        installed, state = Machine.installed(check["package"])
        if installed:
            return ()
        return (EvidenceRecord(source="dpkg-query", text=f"{check['package']} {state}"),)

