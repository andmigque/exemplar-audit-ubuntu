"""Kinds of check that ask the desktop's settings: gsettings."""

from __future__ import annotations

from records import EvidenceRecord

from classes.machine import Machine


class GsettingsCheck:
    """Require a GNOME setting's value, or whether users can change it, as gsettings reports it."""

    @staticmethod
    def run(check: dict) -> tuple[EvidenceRecord, ...]:
        """Return a record when the setting is missing or not allowed.

        With writable, runs `gsettings writable <schema> <key>`; otherwise
        `gsettings get <schema> <key>`. equals compares the whole output, such
        as `true` or `['']`. max reads the last word of the output, such as
        600 in `uint32 600`, as an integer.

        Args:
            check: A gsettings check: schema, key, and one of equals, max, or
                writable.

        Returns:
            Empty when the output is allowed; else one record with the output,
            or with the exit status when gsettings fails, as it does for a
            missing schema or key.

        Raises:
            CheckError: If gsettings is missing or cannot start.
        """
        verb = "writable" if "writable" in check else "get"
        argv = ("gsettings", verb, check["schema"], check["key"])
        source = " ".join(argv)
        finished = Machine.command(argv)
        if finished.returncode != 0:
            message = (finished.stderr.strip().splitlines() or [""])[0]
            return (EvidenceRecord(source=source, text=f"exited {finished.returncode}: {message}"),)
        output = finished.stdout.strip()
        if GsettingsCheck._allowed(output, check):
            return ()
        return (EvidenceRecord(source=source, text=output),)

    # Private because run() owns the evidence; this only judges one output.
    @staticmethod
    def _allowed(output: str, check: dict) -> bool:
        """Return whether gsettings output meets the check.

        Args:
            output: What gsettings printed, without surrounding spaces.
            check: The gsettings check, with equals, max, or writable.

        Returns:
            True when the output is allowed.

        Raises:
            Nothing.

        >>> GsettingsCheck._allowed("uint32 600", {"max": 600})
        True
        >>> GsettingsCheck._allowed("uint32 900", {"max": 600})
        False
        >>> GsettingsCheck._allowed("true", {"writable": False})
        False
        """
        if "writable" in check:
            return output == str(check["writable"]).lower()
        if "equals" in check:
            return output == check["equals"]
        words = output.split()
        return bool(words) and words[-1].isdigit() and int(words[-1]) <= check["max"]
