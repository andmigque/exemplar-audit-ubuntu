"""Kinds of check that read certificates: certificate_subject."""

from __future__ import annotations

import base64
import binascii
import re
from dataclasses import dataclass
from pathlib import Path

from exceptions import CheckError
from records import EvidenceRecord

from classes.machine import Machine

PEM = re.compile(rb"-----BEGIN CERTIFICATE-----(.+?)-----END CERTIFICATE-----", re.DOTALL)
SEQUENCE = 0x30
SET = 0x31
OBJECT_ID = 0x06
# The [0] tag that wraps a certificate's version, when it is not v1.
EXPLICIT_VERSION = 0xA0
# Fields of TBSCertificate before the subject: serial, signature, issuer, validity.
FIELDS_BEFORE_SUBJECT = 4
# Attribute types, by their encoded object identifier, as RFC 4514 names them.
ATTRIBUTE_NAMES = {
    bytes((0x55, 0x04, 0x03)): "CN",
    bytes((0x55, 0x04, 0x06)): "C",
    bytes((0x55, 0x04, 0x07)): "L",
    bytes((0x55, 0x04, 0x08)): "ST",
    bytes((0x55, 0x04, 0x0A)): "O",
    bytes((0x55, 0x04, 0x0B)): "OU",
    bytes((0x55, 0x04, 0x05)): "serialNumber",
    bytes((0x55, 0x04, 0x61)): "organizationIdentifier",
    bytes.fromhex("2a864886f70d010901"): "emailAddress",
}
# Characters RFC 4514 escapes with a backslash anywhere in a value.
SPECIAL = re.compile(r'([,+"\\<>;])')
# ASN.1 string tags and how their bytes decode.
STRING_ENCODINGS = {
    0x0C: "utf-8",
    0x13: "latin-1",
    0x14: "latin-1",
    0x16: "latin-1",
    0x1E: "utf-16-be",
}


@dataclass(frozen=True)
class Element:
    """One DER element: its tag, its content, and where the next element starts.

    >>> Element.read(bytes((0x13, 0x02)) + b"US", 0)
    Element(tag=19, content=b'US', end=4)
    """

    tag: int
    content: bytes
    end: int

    @staticmethod
    def read(data: bytes, start: int) -> Element:
        """Return the DER element that starts at an offset.

        Args:
            data: DER-encoded bytes.
            start: The offset of the element's tag.

        Returns:
            Its tag, its content bytes, and the offset just past it.

        Raises:
            ValueError: If the element runs past the end of the data.
        """
        if start + 2 > len(data):
            raise ValueError(f"no element at offset {start}")
        tag, length, offset = data[start], data[start + 1], start + 2
        if length & 0x80:
            count = length & 0x7F
            length = int.from_bytes(data[offset : offset + count], "big")
            offset += count
        if offset + length > len(data):
            raise ValueError(f"element at offset {start} runs past the end")
        return Element(tag=tag, content=data[offset : offset + length], end=offset + length)

    def children(self) -> tuple[Element, ...]:
        """Return the elements inside a constructed element, in order.

        Returns:
            Each element in the content.

        Raises:
            ValueError: If the content is not a run of whole elements.
        """
        found, offset = [], 0
        while offset < len(self.content):
            child = Element.read(self.content, offset)
            found.append(child)
            offset = child.end
        return tuple(found)


class CertificateSubjectCheck:
    """Require a certificate whose subject matches a regular expression."""

    @staticmethod
    def run(check: dict) -> tuple[EvidenceRecord, ...]:
        """Return a record when no certificate's subject matches the pattern.

        Each entry in paths is a path, glob, or directory, read as
        Machine.files() names them. Every PEM certificate in every file is
        read; files without one, such as Java keystores, are skipped, and so
        are links that point nowhere. A subject is written as RFC 4514 writes
        it, most specific attribute first, such as
        `CN=DoD Root CA 3,OU=PKI,OU=DoD,O=U.S. Government,C=US`.

        Args:
            check: A certificate_subject check: paths and subject.

        Returns:
            Empty when a subject matches; else one record with how many
            certificates were read.

        Raises:
            CheckError: If a file exists but is unreadable, or a directory
                cannot be listed.
        """
        pattern = re.compile(check["subject"])
        subjects = [
            subject
            for path in check["paths"]
            for name in Machine.files(path)
            for subject in CertificateSubjectCheck._subjects(name)
        ]
        if any(pattern.search(subject) for subject in subjects):
            return ()
        return (
            EvidenceRecord(
                source=", ".join(check["paths"]),
                text=f"no subject of {len(subjects)} certificates matches {pattern.pattern}",
            ),
        )

    # Private because run() owns the evidence; this reads one file.
    @staticmethod
    def _subjects(name: str) -> tuple[str, ...]:
        """Return the subject of every PEM certificate in a file.

        Args:
            name: The file's absolute path.

        Returns:
            One subject per certificate that parses; empty for a missing file
            or one without certificates.

        Raises:
            CheckError: If the file exists but is unreadable.
        """
        try:
            data = Path(name).read_bytes()
        except FileNotFoundError:
            return ()
        except OSError as error:
            raise CheckError(f"Cannot read {name}: {error}") from error
        subjects = []
        for block in PEM.findall(data):
            try:
                subjects.append(CertificateSubjectCheck.subject(base64.b64decode(block)))
            except (binascii.Error, ValueError, IndexError):
                continue
        return tuple(subjects)

    @staticmethod
    def subject(der: bytes) -> str:
        """Return a DER certificate's subject, as RFC 4514 writes it.

        Args:
            der: One certificate in DER.

        Returns:
            The subject's attributes, most specific first, joined by commas.
            An attribute with no short name shows its object identifier in
            hex, and a value that is not a string shows its bytes in hex.

        Raises:
            ValueError: If the bytes are not a certificate.
            IndexError: If the certificate has too few fields.

        >>> def der(tag, body):
        ...     return bytes((tag, len(body))) + body
        >>> def rdn(oid, text):
        ...     return der(0x31, der(0x30, der(0x06, bytes.fromhex(oid)) + der(0x13, text)))
        >>> name = der(0x30, rdn("550406", b"US") + rdn("55040a", b"U.S. Government")
        ...                + rdn("550403", b"DoD Root CA 3"))
        >>> empty = der(0x30, b"")
        >>> tbs = der(0x30, der(0x02, b"\x01") + empty + empty + empty + name)
        >>> CertificateSubjectCheck.subject(der(0x30, tbs))
        'CN=DoD Root CA 3,O=U.S. Government,C=US'
        """
        certificate = Element.read(der, 0)
        if certificate.tag != SEQUENCE:
            raise ValueError("not a certificate")
        fields = certificate.children()[0].children()
        if fields[0].tag == EXPLICIT_VERSION:
            fields = fields[1:]
        name = fields[FIELDS_BEFORE_SUBJECT]
        parts = [
            "+".join(
                CertificateSubjectCheck._attribute(attribute) for attribute in relative.children()
            )
            for relative in name.children()
            if relative.tag == SET
        ]
        return ",".join(reversed(parts))

    @staticmethod
    def dotted(oid: bytes) -> str:
        """Return an encoded object identifier in dotted decimal.

        Args:
            oid: The content of an OBJECT IDENTIFIER.

        Returns:
            The identifier, such as 2.5.4.3.

        Raises:
            Nothing.

        >>> CertificateSubjectCheck.dotted(bytes.fromhex("550403"))
        '2.5.4.3'
        >>> CertificateSubjectCheck.dotted(bytes.fromhex("0992268993f22c640119"))
        '0.9.2342.19200300.100.1.25'
        """
        if not oid:
            return ""
        arcs, value = [min(oid[0] // 40, 2), oid[0] - 40 * min(oid[0] // 40, 2)], 0
        for byte in oid[1:]:
            value = value << 7 | byte & 0x7F
            if not byte & 0x80:
                arcs.append(value)
                value = 0
        return ".".join(str(arc) for arc in arcs)

    # Private because subject() is the only caller; it formats one attribute.
    @staticmethod
    def _attribute(attribute: Element) -> str:
        """Return one name attribute as type=value.

        Args:
            attribute: An AttributeTypeAndValue: an object identifier and a value.

        Returns:
            The attribute, such as CN=DoD Root CA 3, with the characters
            RFC 4514 escapes preceded by a backslash. A type with no short
            name is its dotted object identifier.

        Raises:
            ValueError: If the attribute is not an identifier and a value.

        >>> attribute = Element.read(bytes.fromhex("3009060355040a13026124"), 0)
        >>> CertificateSubjectCheck._attribute(attribute)
        'O=a$'
        >>> attribute = Element.read(bytes.fromhex("3009060355040a13022c62"), 0)
        >>> CertificateSubjectCheck._attribute(attribute)
        'O=\\\\,b'
        """
        oid, value = attribute.children()[:2]
        if oid.tag != OBJECT_ID:
            raise ValueError("attribute without an object identifier")
        kind = ATTRIBUTE_NAMES.get(oid.content) or CertificateSubjectCheck.dotted(oid.content)
        encoding = STRING_ENCODINGS.get(value.tag, "")
        if not encoding:
            return f"{kind}=#{value.content.hex()}"
        text = SPECIAL.sub(r"\\\1", value.content.decode(encoding, "replace"))
        return f"{kind}={text}"
