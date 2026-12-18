"""Records: the shape of the data the audit reads and reports.

Every record is a frozen dataclass; its fields are its whole state.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class InfoRecord:
    """The STIG the controls come from.

    >>> InfoRecord(title="Canonical Ubuntu 24.04 LTS STIG", release="Version 1, Release 4",
    ...     benchmark_date="22 Jan 2026").release
    'Version 1, Release 4'
    """

    title: str
    release: str
    benchmark_date: str


@dataclass(frozen=True)
class EvidenceRecord:
    """One thing on the machine that makes a control a finding, or not applicable.

    >>> EvidenceRecord(source="/etc/pam.d/common-auth:17", text="pam_unix.so nullok").source
    '/etc/pam.d/common-auth:17'
    """

    source: str
    text: str


@dataclass(frozen=True)
class ResultRecord:
    """The outcome of one control, with its evidence and the checks that could not run.

    status is pass, finding, not_applicable, or error. A control with
    evidence from any check is a finding, even when another check failed.

    >>> ResultRecord(id="SV-270647", stig_id="UBTU-24-100030", severity="high",
    ...     title="Ubuntu 24.04 LTS must not have the telnet package installed.",
    ...     cci=("CCI-000381",), nist=("CM-7 a",), status="pass", evidence=(), errors=()).status
    'pass'
    """

    id: str
    stig_id: str
    severity: str
    title: str
    cci: tuple[str, ...]
    nist: tuple[str, ...]
    status: str
    evidence: tuple[EvidenceRecord, ...]
    errors: tuple[str, ...]


@dataclass(frozen=True)
class SummaryRecord:
    """How many controls ran, and how many ended in each status.

    >>> SummaryRecord(count=3, passed=1, findings=1, not_applicable=1, errors=0).count
    3
    """

    count: int
    passed: int
    findings: int
    not_applicable: int
    errors: int


@dataclass(frozen=True)
class CommandRecord:
    """The command line, converted to typed values.

    ids and severity are empty unless the action is run and the user gave
    them; document is empty unless the action is show.

    >>> CommandRecord(action="run", ids=("SV-270714",), severity="", document="").ids
    ('SV-270714',)
    """

    action: str
    ids: tuple[str, ...]
    severity: str
    document: str

