# 0063 -- One machine type

**Date:** 2026-12-13 · **Status:** amended; accepted 2026-12-13, by voice
(Q-404, Q-405); built 2026-12-13 but for M20.4, the vault opened by the TPM
alone, which waits for M8.4 (roadmap M20) · **Supersedes:** Q-404's interim
carried system, Q-016, Q-049 and Q-164; `network_boot` in §14a; Q-123 ·
**Amends:** [0061](0061-the-system-on-partitions-of-its-own.md) (no machine
without a slot; the boot disk's stated minimum),
[0054](0054-zfs-the-one-filesystem.md) (the early key sealed by the TPM
alone), [0027](0027-every-disk-from-one-layout.md), Q-014, Q-034, Q-093,
Q-323, Q-324 and [measurement
0089](../measurements/0089-the-memory-a-large-uki-boots-in.md);
[0062](0062-an-ovmf-variable-store-of-our-own.md) (no machine starts on
plain OVMF; 2026-12-26: the foreign host's empty store, no Secure Boot
enforced, no TPM) · **Amended by:**
[0079](0079-a-guest-s-vault-key-in-two-halves.md) (a guest's vault key also
needs the project's half) and [0080](0080-physical-access-and-the-pin.md)
(as amended 2026-12-30: every machine's vault opened by its TPM, with no
PIN beside it; before, TPM and PIN an unlock option, never the default), and
[0102](0102-the-image-s-own-command-line.md) (the tests of a boot entry's
load options start their firmware with Secure Boot switched off), and
[0377](0377-vm-sets-atomos-s-own-virtual-machines-are-stateless-instances.md)
(2026-12-25: a VM set's instance is the `vm` target's image delivered as a
containerDisk, with no vault and an ephemeral vTPM), and
D-20261230-0009 (the owner, 2026-12-30: no machine has a start PIN) ·
**Paragraphs:** §14a · **Supersedes in part:**
[0031](0031-the-vault-opened-at-boot.md) (its `passphrase` and `hypervisor`
ways)

> **Amended 2026-12-30** (D-20261230-0009, the owner: no machine has a
> start PIN; D-20261230-0026, the coordinator: no field of physical
> access): **every machine starts by itself.** The point the amendment of
> 2026-12-20 made here -- a PIN following the declared physical-access
> protection, a machine declared `open` waiting for it at every start (the
> owner, voice, the night of 2026-12-18, "Unlocking FINAL";
> D-20261223-0828) -- is void, and the text below holds in this: every
> machine opens its vault by the TPM and starts by itself, and a person's
> data stays closed until that person signs in ([decision
> 0080](0080-physical-access-and-the-pin.md) as amended 2026-12-30).

> **Amended 2026-12-20** (reconciliation R-38, R-39, R-44; Q-585). These
> parts below no longer hold, and their text stays for its reasons:
> - **There is no installer image.** "The installer image is built like
>   any atomos system ... with the installer role on top" is superseded by
>   Q-370 as amended (owner, voice 2026-12-18, read back and confirmed):
>   every image carries the installer, atomos Setup, but the VM images of
>   atomos's own VMs; a raw or QEMU image boots into it first; "No
>   separate installer image that wraps an image." Setup creates the
>   pools; the medium is the project's (Q-324, Q-534, [decision
>   0133](0133-the-installer-lays-out-the-disk-s-own-sectors.md)).
> - **Storage is ZFS or neither**: Ceph is dropped (owner, 2026-12-18,
>   confirmed by voice 2026-12-20; roadmap M5.10).
> - The amendment by 0079 (the project's half of a guest's vault key) is
>   void: 0079 is superseded (2026-12-20, F8).

> **Amended 2026-12-25** by [decision
> 0377](0377-vm-sets-atomos-s-own-virtual-machines-are-stateless-instances.md)
> (roadmap M5.121; the owner's F8, voice, 2026-12-20 about 02:50;
> research `stateless-ha.md` §4, §4.3, §8.3). **"The `vm` target stays"
> holds as written for a virtual machine with a disk -- one on a foreign
> hypervisor (F9) -- and not for an instance of a VM set in atomos's own
> cluster**: the same image, verified as every image is, but delivered as
> a containerDisk pinned by its digest, its writable overlay gone with the
> instance and its second slot unused; **no vault**, so nothing for a TPM
> to open; a vTPM made with the instance and gone with it, in which its
> identity is born at start. Secure Boot with the project's keys holds for
> it too, and which firmware the instances boot -- the one this record
> pins, or KubeVirt's launcher's -- is settled by roadmap M11.6's spike,
> since M11.10 predicts PCR 7 from it.

> **Amended 2026-12-26** (roadmap M0.88; D-20261223-0720-2). One kind of
> machine besides atomos's is named, which atomos neither supports nor
> runs, but which its CI starts: **the foreign host**
> (`atomos_qemu::machine::foreign::Host`), a vendor's cloud image -- Debian 13's,
> on which the release tier rehearses the README's install, a gate host's
> accounts and a release's install. It is the same PC on the same firmware,
> OVMF built for Secure Boot, so `atomos-qemu` still names no other; but
> its store is Debian's empty one, which enrols no key and so enforces no
> Secure Boot -- a vendor's image boots under its vendor's shim, not the
> project's keys -- and it has no TPM. Its disk is an overlay of the
> image, its second a NoCloud seed `atomos-fat`'s writer makes, and
> it is started by `atomos_qemu::launch` and watched by its one wait, as
> every other machine is: no script starts QEMU for it any more
> (`ci/cloud-machine.sh` is gone). "Every machine a test starts ... starts
> on OVMF built for Secure Boot, its store enrolling the project's db
> certificate or a run's own" holds for every atomos machine; the foreign
> host is the one machine whose store enrols nothing.
## Context

With the system on partitions of its own (decision 0061), every machine that
boots from a disk reads it from a verified slot. What was left beside that
path were special paths for other kinds of machine, each with its own
failure modes and its own tests:

- **`network_boot`**: a UKI fetched by UEFI HTTP boot, which has no disk and
  so no slot, and still carries its system in its initramfs (Q-404's interim
  answer, `deliver::Root::Carried`) -- with the firmware's load limit and
  measurement 0089's memory rule, the `large-boot-image` warning, a loop
  device in `atomos-init` and an HTTP boot server in the test kit. PXE with
  Kea and UEFI HTTP boot was planned for it (roadmap M9.12, round 15's V11).
- **The `hypervisor` unlock**: a virtual machine's vault opened by a
  passphrase its hypervisor passes as a credential (decision 0031, Q-123),
  and the passphrase typed at every start for the rest.
- **Projects without Secure Boot keys**: an unsigned build, warned (Q-164),
  and `atomos test` booting Debian's plain OVMF for it (roadmap M0.47).
- **A live medium** beside the installer, and a live system under the
  installer that is no atomos system of its own (Q-323, Q-324).

Q-343 had already made TPM 2.0, UEFI and Secure Boot prerequisites of every
device. These paths were what still did without them.

## Decision

**atomos supports exactly one machine type: an x86-64 PC that boots by UEFI
from one or more disks.** Several disks are for parity and availability; its
storage is ZFS, Ceph or neither, as the machine needs (decision 0054,
Q-344). There is no second kind of machine and no second boot path.

- **TPM always**, a hard requirement (Q-343). A virtual machine has a vTPM;
  QEMU gets one through swtpm, in `atomos test` and in every machine the
  tests start alike.
- **Secure Boot always.** Every project has its keys -- the db key and
  its certificate made by `atomos init`, PK and KEK with the enrolment
  (M8.5) -- and no path boots without them: no
  unsigned build, no plain firmware in a test. Every machine a test starts
  -- `atomos test`'s, the acceptance tests', the harness's own small images
  -- starts on OVMF built for Secure Boot, its store enrolling the project's
  db certificate or a run's own (decision 0062); `atomos-qemu` names no
  other firmware. A machine whose firmware takes
  no key of the operator's is not supported -- it is not started with Secure
  Boot off.
- **The `vm` target stays.** VM images are still built, but a virtual
  machine is the same PC: a vTPM, firmware that enrols the project's keys,
  slots and verity, the vault opened by its TPM. Only the delivery differs:
  a disk image instead of the installer.
- **The vault opens by the TPM.** The `hypervisor` unlock goes. The
  passphrase stays only as the recovery path -- the recovery key (Q-384,
  M18.28) -- never as the regular way a machine starts.
- **No network boot at all** (Q-404): no `network_boot` delivery, no UEFI
  HTTP boot, no PXE. A machine needs its disk and its slot anyway, so a
  network boot would only add risk and a second boot path.
- **The installer image is built like any atomos system** -- slots,
  verity, TPM, Secure Boot -- with the installer role on top; there is no
  live system of another kind under it, and no live medium beside it.
- **Every special path for other machine kinds goes**, in the code, the
  tests and the documentation (roadmap M20).

### What a machine needs

Stated once, in [the requirements](../requirements.md): an x86-64 PC, UEFI,
Secure Boot under the project's keys, TPM 2.0, and **every boot disk at
least 20 GB** -- 17.5 GiB fixed for the system (decision 0061's ESP of 1
GiB and two slots of 8 GiB with 256 MiB of verity each), the rest for data.

### What goes, and where

| What | Roadmap |
| --- | --- |
| `target: network_boot`, its checks and derived decisions, and `deliver::Root::Carried`; `atomos-init`'s loop-device path for a carried system | M20.1 |
| `large-boot-image` and measurement 0089's memory rule | M20.2 |
| The test kit's HTTP boot server and QEMU's network-boot arguments | M20.3 |
| `vault.unlock: hypervisor` and the regular passphrase at boot; the vault's QEMU tests on swtpm | M20.4 |
| A build without Secure Boot keys, its warning, and plain OVMF in `atomos test`, the acceptance tests and the test kit | M20.5, M0.47 |
| The kiosk example booted over the network, made an installed machine | M20.6 |
| PXE: Kea and UEFI HTTP boot | M9.12, dropped |
| A KubeVirt guest started from its UKI as a containerDisk | M11.5, dropped |

## Alternatives

- **Q-404's options for a machine without a disk**: (a) the system carried
  in the UKI, as built in the interim; (b) a disk image fetched by UEFI HTTP
  boot into a RAM disk; (c) `atomos-init` fetching the system over HTTPS.
  Each keeps a second boot path to build, test and secure for machines that
  need a disk and a slot anyway.
- **The `hypervisor` unlock kept for virtual machines.** A passphrase in a
  credential whoever runs the hypervisor reads, and a vault path no physical
  machine has; a vTPM gives a virtual machine the physical one's.
- **Unsigned builds kept for trying atomos out.** A path that boots without
  the keys is the path an attacker takes; a project's keys cost one command.

## Consequences

- One boot path to test and to harden: firmware, signed UKI, verified slot,
  TPM-sealed vault, on every machine and every virtual machine.
- A machine without a disk of 20 GB, a TPM or Secure Boot under the
  operator's keys does not run atomos. A diskless thin client is no atomos
  machine; a kiosk is an installed one.
- The installer medium is a boot disk like any other, so it is 20 GB at
  least, with its payload beside it: a 32 GB stick, not a 16 GB one.
- Every test machine gets swtpm and firmware enrolling the project's keys;
  the vault's tests no longer type a passphrase or pass a credential.
- Reversing it would mean building each removed path again, with its tests.
