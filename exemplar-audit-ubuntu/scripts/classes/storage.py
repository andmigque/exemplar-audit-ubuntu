"""Kinds of check that read disks: partitions_encrypted."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

from exceptions import CheckError
from records import EvidenceRecord

from classes.machine import Machine

LSBLK = (
    "lsblk",
    "--json",
    "--paths",
    "--output",
    "NAME,TYPE,FSTYPE,UUID,PARTUUID,LABEL,PARTTYPE,RM,MOUNTPOINTS",
)
# The GPT type of a BIOS boot partition, which holds GRUB's core image and no file system.
BIOS_BOOT = "21686148-6449-6e6f-744e-656564454649"
# Disks held in memory, whose data does not persist.
RAM_DISKS = ("/dev/zram", "/dev/ram")


@dataclass(frozen=True)
class Partition:
    """One partition, or one disk used without partitions, as lsblk lists it.

    >>> part = Partition(path="/dev/vda3", fstype="ext4", uuid="AB-1", partuuid="",
    ...                  label="", parttype="", removable=False, mounts=("/",))
    >>> part.names()
    ('/dev/vda3', 'uuid=ab-1', '/dev/disk/by-uuid/ab-1')
    """

    path: str
    fstype: str
    uuid: str
    partuuid: str
    label: str
    parttype: str
    removable: bool
    mounts: tuple[str, ...]

    def names(self) -> tuple[str, ...]:
        """Return every way /etc/crypttab can name this partition, in lowercase.

        Returns:
            The device path, and UUID=, PARTUUID=, and LABEL= with their
            /dev/disk/by-* links, for each identifier the partition has.

        Raises:
            Nothing.
        """
        names = [self.path]
        for tag, value, link in (
            ("uuid", self.uuid, "by-uuid"),
            ("partuuid", self.partuuid, "by-partuuid"),
            ("label", self.label, "by-label"),
        ):
            if value:
                names += [f"{tag}={value}", f"/dev/disk/{link}/{value}"]
        return tuple(name.casefold() for name in names)


class PartitionsEncryptedCheck:
    """Require every persistent partition, except boot ones, to have an entry in crypttab.

    A disk used whole, with no partition table, counts as one partition.
    """

    @staticmethod
    def run(check: dict) -> tuple[EvidenceRecord, ...]:
        """Return a record for each partition crypttab does not list.

        Partitions are listed with lsblk, and so is each disk in use with no
        partitions (section 3.16 of the data reference). Removable partitions, BIOS boot
        partitions, and partitions mounted on one of the boot mount points
        are skipped. A crypttab line lists a partition when its device field
        names it by path, UUID=, PARTUUID=, LABEL=, or a /dev/disk/by-* link.
        A missing crypttab lists nothing.

        Args:
            check: A partitions_encrypted check: crypttab and boot.

        Returns:
            One record per partition that is not listed; empty when every
            partition is.

        Raises:
            CheckError: If lsblk is missing or fails, or crypttab exists but
                is unreadable.
        """
        listed = PartitionsEncryptedCheck._listed(check["crypttab"])
        boot = set(check["boot"])
        return tuple(
            EvidenceRecord(
                source=" ".join(LSBLK[:3]),
                text=f"{part.path} ({part.fstype or 'no file system'}"
                f"{', ' + ', '.join(part.mounts) if part.mounts else ''})"
                f" has no entry in {check['crypttab']}",
            )
            for part in PartitionsEncryptedCheck._partitions()
            if not part.removable
            and part.parttype.casefold() != BIOS_BOOT
            and not boot & set(part.mounts)
            and not listed & set(part.names())
        )

    # Private because only run() reads the crypttab format.
    @staticmethod
    def _listed(crypttab: str) -> set[str]:
        """Return the device field of every crypttab entry, in lowercase.

        Args:
            crypttab: The absolute path of the crypttab file.

        Returns:
            The second field of each line that is not blank or a comment.

        Raises:
            CheckError: If the file exists but is unreadable.
        """
        if not Path(crypttab).exists():
            return set()
        return {
            fields[1].casefold()
            for line in Machine.read_lines(crypttab)
            for fields in (line.split(),)
            if len(fields) > 1 and not fields[0].startswith("#")
        }

    # Private because the lsblk format is an internal detail of run().
    @staticmethod
    def _partitions() -> tuple[Partition, ...]:
        """Return every partition lsblk lists, at any depth, and each disk used whole.

        Returns:
            The partitions and whole disks, in lsblk's order.

        Raises:
            CheckError: If lsblk is missing, fails, or prints no JSON.
        """
        finished = Machine.command(LSBLK)
        if finished.returncode != 0:
            raise CheckError(f"lsblk exited {finished.returncode}: {finished.stderr.strip()}")
        try:
            devices = json.loads(finished.stdout)["blockdevices"]
        except (ValueError, KeyError) as error:
            raise CheckError(f"lsblk printed no device list: {error}") from error
        return PartitionsEncryptedCheck.parse(devices)

    @staticmethod
    def parse(devices: list[dict]) -> tuple[Partition, ...]:
        """Return the partitions in lsblk's JSON device tree.

        A disk with no partitions counts as one when it is in use: it holds a
        file system, is mounted, or has children such as LVM volumes or an
        opened LUKS device. Disks held in memory, such as zram, do not count.

        Args:
            devices: The blockdevices list from `lsblk --json`.

        Returns:
            Every device of type part, children included, and every disk used
            whole.

        Raises:
            Nothing.

        >>> tree = [{"name": "/dev/vda", "type": "disk", "rm": False, "mountpoints": [None],
        ...          "children": [{"name": "/dev/vda1", "type": "part", "fstype": "vfat",
        ...                        "uuid": "1-2", "rm": "0", "mountpoints": ["/boot/efi"]}]}]
        >>> [(p.path, p.removable, p.mounts) for p in PartitionsEncryptedCheck.parse(tree)]
        [('/dev/vda1', False, ('/boot/efi',))]
        >>> whole = [{"name": "/dev/vdb", "type": "disk", "fstype": "ext4", "mountpoints": ["/"]},
        ...          {"name": "/dev/vdc", "type": "disk", "fstype": None, "mountpoints": [None]},
        ...          {"name": "/dev/zram0", "type": "disk", "mountpoints": ["[SWAP]"]}]
        >>> [p.path for p in PartitionsEncryptedCheck.parse(whole)]
        ['/dev/vdb']
        """
        found = []
        for device in devices:
            if device.get("type") == "part" or PartitionsEncryptedCheck._whole(device):
                found.append(
                    Partition(
                        path=device.get("name") or "",
                        fstype=device.get("fstype") or "",
                        uuid=device.get("uuid") or "",
                        partuuid=device.get("partuuid") or "",
                        label=device.get("label") or "",
                        parttype=device.get("parttype") or "",
                        removable=device.get("rm") in (True, "1"),
                        mounts=tuple(m for m in device.get("mountpoints") or () if m),
                    )
                )
            found.extend(PartitionsEncryptedCheck.parse(device.get("children") or []))
        return tuple(found)

    # Private because only parse() decides what counts as a partition.
    @staticmethod
    def _whole(device: dict) -> bool:
        """Return whether a device is a persistent disk in use with no partitions.

        Args:
            device: One device from lsblk's JSON tree.

        Returns:
            True for a disk outside memory with no partition children that
            holds a file system, is mounted, or has children.

        Raises:
            Nothing.
        """
        children = device.get("children") or []
        return (
            device.get("type") == "disk"
            and not (device.get("name") or "").startswith(RAM_DISKS)
            and not any(child.get("type") == "part" for child in children)
            and bool(device.get("fstype") or children or any(device.get("mountpoints") or ()))
        )
