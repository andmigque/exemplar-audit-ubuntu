"""Kinds of check that compare listening ports with firewall rules: ufw_rate_limit."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from pathlib import Path

from exceptions import CheckError
from records import EvidenceRecord

from classes.machine import Machine

SS = ("ss", "--no-header", "--listening", "--numeric", "--tcp")
SS_LOCAL_FIELD = 3
TUPLE = re.compile(r"^### tuple ###\s*")
# The actions the check text accepts for a listening port.
COVERING_ACTIONS = ("limit", "deny")
COVERING_PROTOCOLS = ("tcp", "any")
# Tuple lengths that end with the direction; older tuples have none and are inbound.
DIRECTED_LENGTHS = (7, 9)


@dataclass(frozen=True)
class Listener:
    """One TCP port a socket listens on, and the IP versions it accepts.

    >>> Listener.parse("LISTEN 0 4096 0.0.0.0:22 0.0.0.0:*")
    Listener(port=22, versions=(4,), address='0.0.0.0:22')
    >>> Listener.parse("LISTEN 0 511 *:80 *:*").versions
    (4, 6)
    >>> Listener.parse("LISTEN 0 4096 127.0.0.53%lo:53 0.0.0.0:*").loopback()
    True
    """

    port: int
    versions: tuple[int, ...]
    address: str

    @staticmethod
    def parse(line: str) -> Listener:
        """Return the listener on one line of `ss --no-header --listening --numeric --tcp`.

        Args:
            line: One line of ss output.

        Returns:
            Its port, IP versions, and local address as ss printed it. An
            address of * accepts both versions.

        Raises:
            CheckError: If the line has no local address and port.
        """
        fields = line.split()
        if len(fields) <= SS_LOCAL_FIELD:
            raise CheckError(f"ss printed a line with no local address: {line}")
        local = fields[SS_LOCAL_FIELD]
        host, _, port = local.rpartition(":")
        if not port.isdigit():
            raise CheckError(f"ss printed a local address with no port: {local}")
        host = host.strip("[]").partition("%")[0]
        versions = (4, 6) if host == "*" else (ipaddress.ip_address(host).version,)
        return Listener(port=int(port), versions=versions, address=local)

    def loopback(self) -> bool:
        """Return whether only this machine can connect.

        Returns:
            True for an address in 127.0.0.0/8 or ::1.

        Raises:
            Nothing.
        """
        host = self.address.rpartition(":")[0].strip("[]").partition("%")[0]
        return host != "*" and ipaddress.ip_address(host).is_loopback


class UfwRateLimitCheck:
    """Require a ufw limit or deny rule for every TCP port a network address listens on."""

    @staticmethod
    def run(check: dict) -> tuple[EvidenceRecord, ...]:
        """Return a record for each listening port and IP version no rule covers.

        Ports come from `ss --listening --tcp`; loopback listeners are
        skipped. Rules come from the tuple lines ufw saves in its IPv4 and
        IPv6 rule files, which hold the ports of application profiles too. A
        rule covers a port when it is inbound, its action is limit or deny,
        its protocol is tcp or any, and its destination port list names the
        port. A missing rule file holds no rules.

        Args:
            check: A ufw_rate_limit check: rules and rules6.

        Returns:
            One record per uncovered port and IP version; empty when every
            listening port is covered.

        Raises:
            CheckError: If ss is missing or fails, or a rule file exists but
                is unreadable, as it is without root.
        """
        files = {4: check["rules"], 6: check["rules6"]}
        covered = {version: UfwRateLimitCheck._ports(name) for version, name in files.items()}
        evidence: dict[tuple[int, int], EvidenceRecord] = {}
        for listener in UfwRateLimitCheck._listeners():
            if listener.loopback():
                continue
            for version in listener.versions:
                if listener.port in covered[version] or (listener.port, version) in evidence:
                    continue
                evidence[(listener.port, version)] = EvidenceRecord(
                    source=files[version],
                    text=f"tcp port {listener.port}, listening on {listener.address},"
                    " has no limit or deny rule",
                )
        return tuple(evidence[key] for key in sorted(evidence))

    # Private because the ss output format is an internal detail of run().
    @staticmethod
    def _listeners() -> tuple[Listener, ...]:
        """Return every listening TCP socket.

        Returns:
            One listener per line of ss output.

        Raises:
            CheckError: If ss is missing, fails, or prints a line it cannot parse.
        """
        finished = Machine.command(SS)
        if finished.returncode != 0:
            raise CheckError(f"ss exited {finished.returncode}: {finished.stderr.strip()}")
        return tuple(Listener.parse(line) for line in finished.stdout.splitlines() if line.strip())

    # Private because run() owns the comparison; this only reads one file.
    @staticmethod
    def _ports(name: str) -> set[int]:
        """Return the ports the rules in one ufw rule file cover.

        Args:
            name: The absolute path of user.rules or user6.rules.

        Returns:
            Every port a covering rule names; empty for a missing file.

        Raises:
            CheckError: If the file exists but is unreadable.
        """
        if not Path(name).exists():
            return set()
        return {
            port
            for line in Machine.read_lines(name)
            if TUPLE.match(line)
            for port in UfwRateLimitCheck.covers(TUPLE.sub("", line))
        }

    @staticmethod
    def covers(rule: str) -> tuple[int, ...]:
        """Return the TCP ports one ufw rule tuple limits or denies inbound.

        A tuple is: action, protocol, destination port, destination,
        source port, source, optionally the two application names, and the
        direction, as ufw writes them. A logging action, such as limit_log,
        counts as its action; a route rule and a rule for any port cover
        nothing.

        Args:
            rule: The tuple, without its "### tuple ###" prefix.

        Returns:
            The ports the rule covers, ranges expanded; empty when it covers
            none.

        Raises:
            Nothing: a malformed tuple covers nothing.

        >>> UfwRateLimitCheck.covers("limit tcp 22 0.0.0.0/0 any 0.0.0.0/0 OpenSSH - in")
        (22,)
        >>> UfwRateLimitCheck.covers("deny_log any 80,6000:6002 ::/0 any ::/0 in_eth0")
        (80, 6000, 6001, 6002)
        >>> UfwRateLimitCheck.covers("allow tcp 22 0.0.0.0/0 any 0.0.0.0/0 in")
        ()
        >>> UfwRateLimitCheck.covers("limit udp 53 0.0.0.0/0 any 0.0.0.0/0 in")
        ()
        >>> UfwRateLimitCheck.covers("route:limit tcp 22 0.0.0.0/0 any 0.0.0.0/0 in")
        ()
        >>> UfwRateLimitCheck.covers("deny any any 0.0.0.0/0 any 177.60.7.4 in")
        ()
        """
        fields = rule.partition(" comment=")[0].split()
        if len(fields) < 6:
            return ()
        action, protocol, ports = fields[0], fields[1], fields[2]
        direction = fields[-1] if len(fields) in DIRECTED_LENGTHS else "in"
        if (
            ":" in action
            or action.split("_")[0] not in COVERING_ACTIONS
            or protocol not in COVERING_PROTOCOLS
            or direction.split("_")[0] != "in"
            or ports == "any"
        ):
            return ()
        found: list[int] = []
        for item in ports.split(","):
            first, _, last = item.partition(":")
            if not first.isdigit() or not (last or first).isdigit():
                return ()
            found.extend(range(int(first), int(last or first) + 1))
        return tuple(found)
