"""Run a control's checks and turn their evidence into a result.

Auditor.CHECKS maps each kind of check to its class. A new kind of check is a
class in the file for its family, an entry in CHECKS, and a `$defs` entry in
the schema.
"""

from __future__ import annotations

from typing import ClassVar, Protocol

from exceptions import CheckError
from records import EvidenceRecord, ResultRecord, SummaryRecord

from classes.accounts import AccountLockedCheck, BlankPasswordCheck, UniqueUidCheck
from classes.audit import AuditRuleCheck
from classes.certificates import CertificateSubjectCheck
from classes.desktop import GsettingsCheck
from classes.files import (
    FileContainsCheck,
    FileLacksCheck,
    FileSha256Check,
    FileTextCheck,
    PathAbsentCheck,
)
from classes.firewall import UfwRateLimitCheck
from classes.kernel import KernelParameterCheck
from classes.lines import FileLinesCheck
from classes.machine import Machine
from classes.metadata import (
    FileGroupCheck,
    FileModeCheck,
    FileOwnerCheck,
    StickyBitCheck,
)
from classes.packages import PackageAbsentCheck, PackagePresentCheck
from classes.services import (
    ServiceActiveCheck,
    ServiceEnabledCheck,
    ServiceMaskedCheck,
    ServiceState,
)
from classes.settings import RemoteAddressCheck, SettingCheck, TimeZoneCheck
from classes.storage import PartitionsEncryptedCheck
from classes.tools import AideCheck, UfwActiveCheck


class Check(Protocol):
    """A kind of check: reads the machine and returns what makes the control a finding."""

    @staticmethod
    def run(check: dict) -> tuple[EvidenceRecord, ...]:
        """Return the evidence of a finding; empty means the check passes.

        Args:
            check: One check object from the data file.

        Returns:
            One record per thing that makes the control a finding.

        Raises:
            CheckError: If the check cannot read the machine.
        """
        ...


class Auditor:
    """Run one control's checks and turn their evidence into a result."""

    CHECKS: ClassVar[dict[str, type[Check]]] = {
        "file_lacks": FileLacksCheck,
        "file_contains": FileContainsCheck,
        "file_sha256": FileSha256Check,
        "package_absent": PackageAbsentCheck,
        "package_present": PackagePresentCheck,
        "service_enabled": ServiceEnabledCheck,
        "service_active": ServiceActiveCheck,
        "aide_check": AideCheck,
        "ufw_active": UfwActiveCheck,
        "remote_address": RemoteAddressCheck,
        "audit_rule": AuditRuleCheck,
        "file_mode": FileModeCheck,
        "file_owner": FileOwnerCheck,
        "file_group": FileGroupCheck,
        "sticky_bit": StickyBitCheck,
        "setting": SettingCheck,
        "gsettings": GsettingsCheck,
        "kernel_parameter": KernelParameterCheck,
        "service_masked": ServiceMaskedCheck,
        "blank_password": BlankPasswordCheck,
        "unique_uid": UniqueUidCheck,
        "account_locked": AccountLockedCheck,
        "partitions_encrypted": PartitionsEncryptedCheck,
        "ufw_rate_limit": UfwRateLimitCheck,
        "file_lines": FileLinesCheck,
        "certificate_subject": CertificateSubjectCheck,
        "file_text": FileTextCheck,
        "time_zone": TimeZoneCheck,
        "path_absent": PathAbsentCheck,
    }

    @staticmethod
    def audit(control: dict) -> ResultRecord:
        """Return the control's result.

        A control with requires_package is not applicable when that package
        is not installed, and one with not_applicable_service when that
        service is enabled and active. Otherwise every check runs: evidence from any check
        makes a finding; a check that cannot read the machine is recorded in
        errors and, with no evidence, makes an error.

        Args:
            control: One control that passed SchemaValidator.validate().

        Returns:
            The control's identifiers, status, evidence, and errors.

        Raises:
            Nothing: check failures are recorded in the result.
        """
        evidence: list[EvidenceRecord] = []
        errors: list[str] = []
        try:
            status = Auditor._status(control, evidence, errors)
        except CheckError as error:
            errors.append(str(error))
            status = "error"
        return ResultRecord(
            id=control["id"],
            stig_id=control["stig_id"],
            severity=control["severity"],
            title=control["title"],
            cci=tuple(control["cci"]),
            nist=tuple(control["nist"]),
            status=status,
            evidence=tuple(evidence),
            errors=tuple(errors),
        )

    @staticmethod
    def summarize(results: list[ResultRecord]) -> SummaryRecord:
        """Count the results by status.

        Args:
            results: The results of a run.

        Returns:
            How many ran, and how many ended in each status.

        Raises:
            Nothing.
        """
        statuses = [result.status for result in results]
        return SummaryRecord(
            count=len(statuses),
            passed=statuses.count("pass"),
            findings=statuses.count("finding"),
            not_applicable=statuses.count("not_applicable"),
            errors=statuses.count("error"),
        )

    # Private because audit() owns the result; this fills its evidence and errors.
    @staticmethod
    def _status(
        control: dict, evidence: list[EvidenceRecord], errors: list[str]
    ) -> str:
        """Run the control's checks into evidence and errors, and return its status.

        Args:
            control: One validated control.
            evidence: Filled with every check's evidence.
            errors: Filled with every check that could not read the machine.

        Returns:
            not_applicable, finding, error, or pass.

        Raises:
            CheckError: If the package database or systemctl cannot be read
                to decide applicability.
        """
        required = control.get("requires_package", "")
        if required:
            installed, state = Machine.installed(required)
            if not installed:
                evidence.append(
                    EvidenceRecord(source="dpkg-query", text=f"{required} {state}")
                )
                return "not_applicable"
        exempting = control.get("not_applicable_service", "")
        if exempting and Auditor._running(exempting):
            evidence.extend(
                EvidenceRecord(source=f"systemctl {verb} {exempting}", text=state)
                for verb, state in (("is-enabled", "enabled"), ("is-active", "active"))
            )
            return "not_applicable"
        for check in control["checks"]:
            try:
                evidence.extend(Auditor.CHECKS[check["kind"]].run(check))
            except CheckError as error:
                errors.append(str(error))
        if evidence:
            return "finding"
        return "error" if errors else "pass"

    # Private because only _status() decides applicability from a service.
    @staticmethod
    def _running(service: str) -> bool:
        """Return whether systemctl reports a service both enabled and active.

        is-active is asked only when is-enabled reports enabled, so a service
        that is not enabled needs no running systemd.

        Args:
            service: The systemd unit name.

        Returns:
            True when the service is enabled and active.

        Raises:
            CheckError: If systemctl is missing or reports no state, as
                is-active does when systemd is not running.
        """
        return not ServiceState.require("is-enabled", service, "enabled") and not (
            ServiceState.require("is-active", service, "active")
        )
