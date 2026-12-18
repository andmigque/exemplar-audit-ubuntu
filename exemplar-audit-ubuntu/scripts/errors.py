"""Exceptions: the failures the audit reports.

A class catches the low-level error where it happens and raises one of these
with `from error`, so the original stays attached.
"""

from __future__ import annotations


class DataError(Exception):
    """Raised when the controls or their schema are missing or unreadable."""


class SchemaError(Exception):
    """Raised when the controls fail validation against their schema."""


class RejectedError(Exception):
    """Raised when the command names a control the data does not hold, or selects none."""


class CheckError(Exception):
    """Raised when a check cannot read the machine."""

