"""Kinds of check that ask systemctl: service_enabled, service_active, and service_masked."""

from __future__ import annotations

from exceptions import CheckError
from records import EvidenceRecord

from classes.machine import Machine


class ServiceEnabledCheck:
    """Require systemctl is-enabled to report enabled."""

    @staticmethod
    def run(check: dict) -> tuple[EvidenceRecord, ...]:
        """Return a record when the service is not enabled.

        Args:
            check: A service_enabled check: service.

        Returns:
            Empty when enabled; else one record with what systemctl reported.

        Raises:
            CheckError: If systemctl is missing or reports nothing.
        """
        return ServiceState.require("is-enabled", check["service"], "enabled")


class ServiceActiveCheck:
    """Require systemctl is-active to report active."""

    @staticmethod
    def run(check: dict) -> tuple[EvidenceRecord, ...]:
        """Return a record when the service is not active.

        Args:
            check: A service_active check: service.

        Returns:
            Empty when active; else one record with what systemctl reported.

        Raises:
            CheckError: If systemctl is missing or reports nothing, as it does
                when systemd is not running.
        """
        return ServiceState.require("is-active", check["service"], "active")


class ServiceMaskedCheck:
    """Require systemctl is-enabled to report masked."""

    @staticmethod
    def run(check: dict) -> tuple[EvidenceRecord, ...]:
        """Return a record when the unit is not masked.

        Args:
            check: A service_masked check: service.

        Returns:
            Empty when masked; else one record with what systemctl reported.

        Raises:
            CheckError: If systemctl is missing or reports nothing.
        """
        return ServiceState.require("is-enabled", check["service"], "masked")


class ServiceState:
    """Ask systemctl for a service's state."""

    @staticmethod
    def require(verb: str, service: str, expected: str) -> tuple[EvidenceRecord, ...]:
        """Return a record when systemctl reports a state other than the expected one.

        Args:
            verb: is-enabled or is-active.
            service: The unit name.
            expected: The state that passes.

        Returns:
            Empty when the state is expected; else one record with the state.

        Raises:
            CheckError: If systemctl is missing, or prints no state.
        """
        argv = ("systemctl", verb, service)
        finished = Machine.command(argv)
        state = finished.stdout.strip()
        if not state:
            raise CheckError(f"{' '.join(argv)} reported no state: {finished.stderr.strip()}")
        if state == expected:
            return ()
        return (EvidenceRecord(source=" ".join(argv), text=state),)

