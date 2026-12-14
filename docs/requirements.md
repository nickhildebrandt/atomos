# What a machine needs

atomos runs on exactly one machine type ([decision
0063](decisions/0063-one-machine-type.md), Q-405). A machine that lacks any
of the following does not run atomos; there is no fallback and no second
boot path.

| Requirement | What it means |
| --- | --- |
| **An x86-64 PC** | One processor architecture, as Debian's `amd64` |
| **UEFI** | The firmware starts the signed UKI; no legacy BIOS boot, no network boot (Q-404) |
| **Secure Boot under the project's keys** | Every project has its keys (`atomos keys secure-boot`), and the firmware enrols them; a machine whose firmware takes no key of the operator's is not supported (Q-323, Q-343) |
| **TPM 2.0** | The vault, device identity and attestation root in it; a virtual machine's vTPM qualifies, and QEMU gets one through swtpm (Q-343) |
| **Every boot disk at least 20 GB** | 17.5 GiB is fixed for the system -- an ESP of 1 GiB and two slots of 8 GiB with 256 MiB of verity each ([decision 0061](decisions/0061-the-system-on-partitions-of-its-own.md)) -- and the rest is for data. Several boot disks carry identical copies, for parity and availability. A `journal.size` set by hand raises it: the first pool's partition keeps the journal's reservation (Q-287), up to 1285 MiB for 1 GiB, and `atomos install` refuses a disk that cannot |

Storage is ZFS, Ceph or neither, as the machine's configuration needs
([decision 0054](decisions/0054-zfs-the-one-filesystem.md)). A virtual
machine is the same PC, delivered as a disk image instead of through the
installer (the `vm` target); the installer medium is a boot disk like any
other, and so 20 GB at least as well.

The build and the installer refuse a target that falls short, and
`atomos doctor` says which requirement a machine misses (roadmap M8.12).
