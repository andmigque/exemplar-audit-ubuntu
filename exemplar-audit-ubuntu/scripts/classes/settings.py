"""Kinds of check that read settings: remote_address, setting, and time_zone."""

from __future__ import annotations

import ipaddress
import os
import re
import socket
from pathlib import Path

from exceptions import CheckError
from records import EvidenceRecord

from classes.machine import Machine

# A host name: dot-separated labels of letters, digits, and inner hyphens (RFC 1123).
HOST_LABEL = r"[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
HOST_NAME = re.compile(rf"^(?=.{{1,253}}$){HOST_LABEL}(\.{HOST_LABEL})*$")
# Digits and dots only: an IPv4 address that failed to parse, not a host name.
DIGITS_AND_DOTS = re.compile(r"^[0-9.]+$")
LOCAL_NAMES = ("localhost", "localhost.localdomain")
HOSTNAME_ADDRESSES = ("hostname", "-I")


class RemoteAddressCheck:
    """Require a key = value setting to name a valid address of another machine."""

    @staticmethod
    def run(check: dict) -> tuple[EvidenceRecord, ...]:
        """Return a record when the setting is missing, empty, invalid, or local.

        Lines are `key = value`; comment lines start with #. The key matches
        in any letter case, and the last line with the key wins. A local
        address is a loopback or unspecified address, localhost, this
        machine's host name, or an address `hostname -I` lists.

        Args:
            check: A remote_address check: file and key.

        Returns:
            Empty when the value is another machine's address; else one record
            saying what is wrong.

        Raises:
            CheckError: If the file exists but is unreadable, or `hostname -I`
                fails.
        """
        name, key = check["file"], check["key"]
        if not Path(name).exists():
            return (EvidenceRecord(source=name, text="missing"),)
        value = RemoteAddressCheck._value(Machine.read_lines(name), key)
        if not value:
            return (EvidenceRecord(source=name, text=f"{key} is not set"),)
        problem = RemoteAddressCheck._problem(value)
        if not problem:
            return ()
        return (EvidenceRecord(source=name, text=f"{key} = {value} {problem}"),)

    # Private because the file format is an internal detail of run().
    @staticmethod
    def _value(lines: tuple[str, ...], key: str) -> str:
        """Return the value of the last uncommented line that sets the key.

        Args:
            lines: The file's lines.
            key: The setting name.

        Returns:
            The value with surrounding spaces removed; empty when no line sets it.

        Raises:
            Nothing.

        >>> RemoteAddressCheck._value(("# remote_server = a", "remote_server = b"), "remote_server")
        'b'
        >>> RemoteAddressCheck._value(("remote_server =",), "remote_server")
        ''
        """
        values = [
            value.strip()
            for name, sep, value in (line.strip().partition("=") for line in lines)
            if sep
            and not name.startswith("#")
            and name.strip().casefold() == key.casefold()
        ]
        return values[-1] if values else ""

    # Private because run() decides what a problem means for the result.
    @staticmethod
    def _problem(value: str) -> str:
        """Return what is wrong with an address, or nothing.

        Args:
            value: An IP address or host name. Digits and dots that do not
                form an IPv4 address are invalid.

        Returns:
            "is not a valid address", "is a local address", or empty when the
            value names another machine.

        Raises:
            CheckError: If `hostname -I` fails.
        """
        try:
            address = ipaddress.ip_address(value)
        except ValueError:
            if DIGITS_AND_DOTS.match(value) or not HOST_NAME.match(value):
                return "is not a valid address"
            local = value.casefold() in (*LOCAL_NAMES, socket.gethostname().casefold())
            return "is a local address" if local else ""
        if address.is_loopback or address.is_unspecified:
            return "is a local address"
        return (
            "is a local address"
            if address in RemoteAddressCheck._local_addresses()
            else ""
        )

    # Private because only _problem() compares against this machine's addresses.
    @staticmethod
    def _local_addresses() -> tuple[ipaddress.IPv4Address | ipaddress.IPv6Address, ...]:
        """Return every address this machine's network interfaces hold.

        Returns:
            The addresses `hostname -I` prints.

        Raises:
            CheckError: If `hostname -I` fails.
        """
        finished = Machine.command(HOSTNAME_ADDRESSES)
        if finished.returncode != 0:
            raise CheckError(
                f"hostname -I exited {finished.returncode}: {finished.stderr.strip()}"
            )
        return tuple(
            ipaddress.ip_address(part.split("%")[0]) for part in finished.stdout.split()
        )


class SettingCheck:
    """Require a keyword's value in configuration files to be allowed, as `grep -ri` finds it."""

    @staticmethod
    def run(check: dict) -> tuple[EvidenceRecord, ...]:
        """Return a record for each line with a value that is not allowed.

        Each entry in files is a path, glob, or directory, read as
        Machine.files() names them. A line sets the key when its first word,
        in any letter case, is the key, followed by spaces or =; lines that
        start with # are comments. Values are compared with runs of spaces
        made one, equals in any letter case, min and max as integers.

        Args:
            check: A setting check: files, key, equals or min and max, and
                optionally required.

        Returns:
            Empty when every line that sets the key has the same allowed
            value, or no line sets it and required is false. Otherwise one
            record per line with a value that is not allowed, one when the
            lines disagree, and one when no line sets the key.

        Raises:
            CheckError: If a file exists but is unreadable.
        """
        key = check["key"]
        names = [name for path in check["files"] for name in Machine.files(path)]
        found = [
            (f"{name}:{number}", line.strip(), value)
            for name in names
            if Path(name).is_file()
            for number, line in enumerate(Machine.read_lines(name), start=1)
            for word, value in (SettingCheck._parse(line),)
            if word.casefold() == key.casefold()
        ]
        if not found:
            if not check.get("required", True):
                return ()
            return (
                EvidenceRecord(
                    source=", ".join(check["files"]), text=f"{key} is not set"
                ),
            )
        evidence = [
            EvidenceRecord(source=source, text=line)
            for source, line, value in found
            if not SettingCheck._allowed(value, check)
        ]
        values = sorted({value.casefold() for _, _, value in found})
        if len(values) > 1:
            evidence.append(
                EvidenceRecord(
                    source=", ".join(check["files"]),
                    text=f"{key} has conflicting values: {', '.join(values)}",
                )
            )
        return tuple(evidence)

    # Private because the line format is an internal detail of run().
    @staticmethod
    def _parse(line: str) -> tuple[str, str]:
        """Return a line's keyword and value.

        Args:
            line: One line of a configuration file.

        Returns:
            The first word and the rest, with a leading = removed and runs of
            spaces made one; two empty strings for a comment or blank line.

        Raises:
            Nothing.

        >>> SettingCheck._parse("ClientAliveCountMax  1")
        ('ClientAliveCountMax', '1')
        >>> SettingCheck._parse("kernel.dmesg_restrict = 1")
        ('kernel.dmesg_restrict', '1')
        >>> SettingCheck._parse("TMOUT=600")
        ('TMOUT', '600')
        >>> SettingCheck._parse("# Ciphers aes256-ctr")
        ('', '')
        """
        text = line.strip()
        if not text or text.startswith("#"):
            return "", ""
        word = re.split(r"[\s=]", text, maxsplit=1)[0]
        rest = text[len(word) :].strip().removeprefix("=")
        return word, " ".join(rest.split())

    # Private because run() owns the evidence; this only judges one value.
    @staticmethod
    def _allowed(value: str, check: dict) -> bool:
        """Return whether a value meets the check.

        Args:
            value: The value a line sets.
            check: The setting check, with equals or min and max.

        Returns:
            True when the value is one of equals, in any letter case, or an
            integer within min and max.

        Raises:
            Nothing.

        >>> SettingCheck._allowed("NO", {"equals": ["no"]})
        True
        >>> SettingCheck._allowed("601", {"max": 600})
        False
        >>> SettingCheck._allowed("ten", {"min": 1})
        False
        """
        if "equals" in check:
            return value.casefold() in (
                allowed.casefold() for allowed in check["equals"]
            )
        try:
            number = int(value)
        except ValueError:
            return False
        return check.get("min", number) <= number <= check.get("max", number)


class TimeZoneCheck:
    """Require the time zone /etc/localtime names to be one of a list, as timedatectl reads it."""

    @staticmethod
    def run(check: dict) -> tuple[EvidenceRecord, ...]:
        """Return a record when the time zone is not allowed or cannot be named.

        timedatectl names the time zone from the target of the /etc/localtime
        link: the part after zoneinfo/. A missing file, or a file that is not
        a link, names no time zone.

        Args:
            check: A time_zone check: file and zones.

        Returns:
            Empty when the zone is one of zones; else one record with the
            link's target and its zone, or why there is no zone.

        Raises:
            CheckError: If the link cannot be read.
        """
        name = check["file"]
        path = Path(name)
        if not path.is_symlink():
            text = "not a link to a time zone file" if path.exists() else "missing"
            return (EvidenceRecord(source=name, text=text),)
        try:
            target = os.readlink(name)
        except OSError as error:
            raise CheckError(f"Cannot read the link {name}: {error}") from error
        zone = TimeZoneCheck.zone(target)
        if zone in check["zones"]:
            return ()
        return (
            EvidenceRecord(
                source=name, text=f"links to {target}, time zone {zone or 'none'}"
            ),
        )

    @staticmethod
    def zone(target: str) -> str:
        """Return the time zone a link target names.

        Args:
            target: Where /etc/localtime points.

        Returns:
            The part after the last zoneinfo/; empty when there is none.

        Raises:
            Nothing.

        >>> TimeZoneCheck.zone("/usr/share/zoneinfo/Etc/UTC")
        'Etc/UTC'
        >>> TimeZoneCheck.zone("../usr/share/zoneinfo/America/New_York")
        'America/New_York'
        >>> TimeZoneCheck.zone("/tmp/UTC")
        ''
        """
        _, found, zone = target.rpartition("zoneinfo/")
        return zone if found else ""
