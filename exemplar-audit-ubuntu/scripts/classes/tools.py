"""Kinds of check that run a security tool: aide_check and ufw_active."""

from __future__ import annotations

import shutil

from records import EvidenceRecord

from classes.machine import Machine

# aide --check exits 0 to 7 when it ran: 0 for no differences, 1 to 7 for
# added, removed, or changed files. Higher codes are errors.
AIDE_DIFFERENCES_MAX = 7
UFW_ACTIVE = "Status: active"


class AideCheck:
    """Run AIDE's check against its configuration."""

    @staticmethod
    def run(check: dict) -> tuple[EvidenceRecord, ...]:
        """Return a record when aide --check fails.

        Differences between the database and the file system are not a
        failure: aide exits 1 to 7 for them. The check reads the whole file
        system and can take minutes.

        Args:
            check: An aide_check check: config.

        Returns:
            Empty when aide ran; else one record with its exit status and the
            last line it wrote to standard error.

        Raises:
            CheckError: If aide is missing or cannot start.
        """
        finished = Machine.command(("aide", "-c", check["config"], "--check"))
        if finished.returncode <= AIDE_DIFFERENCES_MAX:
            return ()
        message = (finished.stderr.strip().splitlines() or [""])[-1]
        return (EvidenceRecord(
            source=f"aide -c {check['config']} --check",
            text=f"exited {finished.returncode}: {message}",
        ),)


class UfwActiveCheck:
    """Require ufw status to report Status: active."""

    @staticmethod
    def run(check: dict) -> tuple[EvidenceRecord, ...]:
        """Return a record when ufw is missing, fails, or is not active.

        Any error is a finding, as DISA's check text says.

        Args:
            check: A ufw_active check; it has no fields beyond kind.

        Returns:
            Empty when ufw reports Status: active; else one record saying why not.

        Raises:
            Nothing: a missing ufw is a finding.
        """
        if not shutil.which("ufw"):
            return (EvidenceRecord(source="ufw status", text="ufw is not installed"),)
        finished = Machine.command(("ufw", "status"))
        lines = [line.strip() for line in finished.stdout.splitlines()]
        if finished.returncode == 0 and UFW_ACTIVE in lines:
            return ()
        reported = (lines or finished.stderr.strip().splitlines() or [""])[0]
        return (EvidenceRecord(
            source="ufw status", text=f"exited {finished.returncode}: {reported}"
        ),)

