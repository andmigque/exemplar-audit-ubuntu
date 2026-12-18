"""Kinds of check that read the running kernel: kernel_parameter."""

from __future__ import annotations

from pathlib import Path

from records import EvidenceRecord

from classes.machine import Machine

# sysctl reads and writes kernel parameters as files under this directory.
PROC_SYS = Path("/proc/sys")


class KernelParameterCheck:
    """Require a running kernel parameter to have a value, as `sysctl <name>` shows it."""

    @staticmethod
    def run(check: dict) -> tuple[EvidenceRecord, ...]:
        """Return a record when the parameter is missing or has another value.

        Reads the parameter's file under /proc/sys, the file sysctl reads.
        Runs of spaces and tabs in the value count as one space.

        Args:
            check: A kernel_parameter check: name and equals.

        Returns:
            Empty when the value equals the expected one; else one record
            with the value, or saying the parameter is missing.

        Raises:
            CheckError: If the parameter's file exists but is unreadable.
        """
        name = check["name"]
        path = KernelParameterCheck.path(name)
        if not path.exists():
            return (EvidenceRecord(source=str(path), text=f"{name} is missing"),)
        value = " ".join(" ".join(Machine.read_lines(str(path))).split())
        if value == " ".join(check["equals"].split()):
            return ()
        text = f"{name} = {value}, expected {check['equals']}"
        return (EvidenceRecord(source=str(path), text=text),)

    @staticmethod
    def path(name: str) -> Path:
        """Return the file that holds a kernel parameter.

        Args:
            name: The parameter as sysctl names it, with dots.

        Returns:
            Its file under /proc/sys.

        Raises:
            Nothing.

        >>> KernelParameterCheck.path("kernel.dmesg_restrict")
        PosixPath('/proc/sys/kernel/dmesg_restrict')
        """
        return PROC_SYS.joinpath(*name.split("."))
