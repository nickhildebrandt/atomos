# 0102 -- The image's own command line, which no boot entry replaces

**Date:** 2026-12-17 · **Status:** amended; accepted (the coordinator's decision of
2026-12-17, "both, as defence in depth", on QA's finding on the test
laptop; the mechanism the builder's) · **Amends:** [0061](0061-the-system-on-partitions-of-its-own.md)'s
"the root hash on the signed command line", the installer's boot entry
of M8.15, and [0063](0063-one-machine-type.md)'s "every test machine under
Secure Boot" for the tests of this decision · **Paragraphs:** §6a, §7, §12 ·
**Amended by:** [0260](0260-atomos-setup-the-uki-s-second-profile.md);
D-20261224-1352 (2026-12-24: no `atomos.rescue`, [below](#amendment-2026-12-24-d-20261224-1352))

> **Amended 2026-12-24** by D-20261224-1352 (Nick, 2026-12-24 13:52): the
> boot image carries no rescue shell, so `atomos.rescue` is no exception
> any more -- on the kernel's line and not the image's, it is a parameter
> added like any other and stops the boot.

> **Amended 2026-12-22** by [decision 0260](0260-atomos-setup-the-uki-s-second-profile.md):
> the kernel's line may end in `systemd.unit=atomos-setup.target` beyond the
> image's own, the line of atomos Setup, the UKI's second profile, which
> the stub measures into a PCR 11 of its own; anywhere else it is a
> parameter added like any other.

## Context

QA's test laptop, an HP EliteBook 650 G10 with Secure Boot off, stopped
after a plain reboot (2026-12-17): `atomos-init` said the initramfs carried
no system and the command line named no verified root. The UKI was intact.
The firmware's own entry for the disk, `Boot0003` ("SanDisk Portable SSD",
first in `BootOrder`), hands what it starts 24 bytes of vendor data as its
load options -- `4e ac 08 81 11 9f 59 4d ...`, the GUID
`8108ac4e-9f11-4d59-850e-e21a522c59b2` that EDK2's boot manager
(`UefiBootManagerLib`, `mBmAutoCreateBootOptionGuid`), on which HP's
firmware builds, puts first in every entry it makes itself for a device. QA's repair on the laptop: an entry of its own for
`\EFI\BOOT\BOOTX64.EFI` with no options, first.

What systemd 257 does with load options, read at its source (v257.9):

- **The stub** (`src/boot/stub.c`, `process_arguments` and
  `settle_command_line`) takes an image's load options for the kernel's
  command line where their first UCS-2 unit is above `0x1F`, and drops them
  only where Secure Boot is on and the UKI has a `.cmdline`. There is no
  switch that keeps a UKI's `.cmdline` with Secure Boot off -- not in 257,
  and not on systemd's main branch, which only widens the check of
  printable units to every unit before the first nought (HP's units pass
  it). HP's data begins `0xAC4E`, so the stub took 24 bytes of binary data
  for the command line, and the kernel booted without the root hash and
  without one word of the image's hardening.
- **The stub appends, even under Secure Boot**, the SMBIOS OEM string
  `io.systemd.stub.kernel-cmdline-extra` -- the hypervisor's, outside a
  confidential VM -- and the command lines of signed PE addons. The kernel
  keeps the later of two values of a parameter, so an appended
  `init_on_free=0` takes the image's back.
- **systemd-boot never hands the UKI it starts its own load options**
  (`src/boot/boot.c`, `image_start`): it sets a UKI's options only from an
  entry's, which a type #2 entry does not have, or from its editor. On
  every disk atomos lays out, `\EFI\BOOT\BOOTX64.EFI` is systemd-boot
  (`atomos_boot_disk::disk::BOOT_FILE`), so firmware data handed to it ends
  there -- the QEMU test below proves it. The laptop's report says its
  `BOOTX64.EFI` held a `.cmdline`, which is a UKI's: a disk written by an
  earlier layout, when the UKI was the fallback path. Whatever starts the
  UKI directly -- another boot manager, the UEFI shell, an entry somebody
  makes, systemd-boot's editor -- hands it options that reach the kernel.
- Whatever replaced the line is measured into PCR 12, so nothing sealed to
  the image's policy (decision 0065: PCR 12 all noughts) opens on such a
  boot. A secret stays safe; the hardening does not.

The coordinator decided on 2026-12-17: **both, as defence in depth.** What
an image needs never depends on a replaceable command line, every machine
runs with the image's hardening and never silently without it; and the
installer writes its own boot entry, without load options, first.

## Decision

### The image's line, carried where no boot entry reaches

- **The build writes the command line twice**: in the UKI's `.cmdline`, as
  before, and in the initramfs at `/atomos/cmdline`, the same bytes
  (`atomos_engine::deliver::COMMAND_LINE`, `atomos_init::boot::COMMAND_LINE`).
  The initramfs is the UKI's `.initrd`: signed and measured with it, and no
  load option, SMBIOS string or addon replaces it -- the sidecar archives
  the stub adds lie under `/.extra/`, paths the stub fixes. A test image's
  archive lays the test's line over it, as its `.cmdline` holds that.
- **`atomos-init` reads the root and its options from there**, and holds
  the kernel's line, `/proc/cmdline`, to it before it starts anything of
  the system: the same parameters in the same order, compared as the kernel
  reads each (`next_arg`: quotes taken off, any white space), ~~**but for
  `atomos.rescue`**~~ (superseded 2026-12-24, see the
  [amendment](#amendment-2026-12-24-d-20261224-1352)). Any other difference stops the boot, saying where the
  lines part -- a parameter changed, one missing, one added, or none of the
  image's there at all -- each shown with what is not printable ASCII
  escaped (`\u{ac4e}`), and what to do: start atomos by the entry its
  installer wrote, and turn Secure Boot on. A kernel started without the
  image's hardening never runs the system.
- ~~**`atomos.rescue` from either line**: it opens a shell where a boot
  failed, changes nothing a running system is, and is a person's request
  at the machine (master prompt section 17, Q-094). From outside the
  image's line it reaches the kernel only where Secure Boot is off or a
  hypervisor appends it; in either case whoever asks holds the machine's
  start already, and PCR 12 keeps every sealed secret shut.~~
  (superseded 2026-12-24, see the [amendment](#amendment-2026-12-24-d-20261224-1352))
- **The claim `hardening:kernel/command_line`**, on every machine: each
  word of `kernel_command_line` -- the words that harden the kernel, the
  one the image's ptrace scope decides among them (Q-577) -- is the last
  of its name on `/proc/cmdline`.
  The claims of measurement 0063 ask what the kernel made of each word and
  never read the line; this one asks that nothing after a word took it
  back, and is the only claim of the two words no kernel reports
  (`randomize_kstack_offset=on`, `hardened_usercopy=1`).

### The installer's entry, with no load options

- **`atomos install` onto disks of atomos's own** writes, where every disk
  is a device fixed in this machine and efivarfs is mounted, one entry per
  disk -- `"atomos"`, `<the disk's path>/HD(1,GPT,<ESP>,...)/File(\EFI\BOOT\BOOTX64.EFI)`,
  systemd-boot, no optional data -- first in `BootOrder`, the first disk
  first. Where it cannot, the summary says why; the firmware starts the
  disk by its fallback path.
- **`atomos install --beside`** writes its entry for `\EFI\atomos\atomos.efi`
  wherever this machine starts from the disk -- now also where atomos owns
  the fallback path -- with no optional data.
- **The disk's whole path, as the firmware names the disk itself** (QA,
  2026-12-17 21:45, a quirk of HP's firmware): HP's firmware deletes at its
  next start an entry it did not make whose path starts at the partition --
  the short form `efibootmgr` writes, which UEFI 2.11 section 3.1.2, *Load
  Option Processing*, lets the firmware expand (*amended 2026-12-30*,
  boottexts: the edition cited was 2.10) -- and puts its own entry first
  again (the laptop's `Boot0007`, and an earlier entry on 2026-12-09/10).
  An entry the firmware made through its own menu, by the whole path,
  stayed. So atomos's entry names the disk from the PCI root bridge down,
  as EDK2's bus drivers name it -- on which HP's firmware builds: its
  `Boot0003` carries EDK2's GUID -- read from sysfs (`atomos-cli`'s
  `install::device_path`): `PciRoot(<_UID>)`, a
  `Pci(<device>,<function>)` for every PCI device on the way, then the
  disk on its controller -- nothing more on virtio,
  `NVMe(<namespace>,<EUI-64>)`, `Sata(<port>,0xFFFF,<unit>)` on an AHCI
  controller, or on USB a
  `USB(<port>,<interface>)` for every hub and the disk, with `Unit(<unit>)`
  for a disk of several logical units. A USB root hub's port is numbered as
  the host controller numbers it, which the firmware's ACPI tables say
  (`_ADR`) and the kernel's port numbers do not: an xHCI controller counts
  its USB 3 and USB 2 ports in one row, the kernel in two (this host's
  controller numbers its USB 3 ports 1-6 and its USB 2 ports 7-18). A disk
  reached any other way -- behind a port multiplier, on another libata
  controller, on SCSI or SAS, an MMC card, `NVMe` multipath, a root port
  the ACPI tables do not number -- gets the short form, and the summary
  says why and that HP's firmware deletes it.
- **The path is written only where the firmware confirms it**
  (CONTRIBUTING §7, "What the installer binds, it proves"): EDK2's boot
  manager makes an entry of its own for every disk it can start, its GUID
  first in the optional data -- the laptop's `Boot0003` carries it, and
  OVMF's "UEFI Misc Device" entries, whose bytes the QEMU test reads back,
  name the disk's path and no more; firmware that names the partition and
  file after it is taken too, as which of the two `Boot0003` is was not
  read on the laptop. Where one of them names the disk by the very path
  read from sysfs, atomos's entry names it so, and the summary names
  that entry; where none does -- a path read wrongly, a quirk the kernel
  hides such as a zeroed EUI-64, firmware that makes no such entries -- the
  short form, said. A wrong path would start nothing; the short form starts
  the disk on every firmware that keeps it. Whether HP's firmware keeps the whole path is proven only on the
  laptop, at the first start after this is installed; **the entry is
  therefore not load-bearing**: the image's line in its initramfs is, and
  the firmware's own entry starts systemd-boot, which hands the UKI nothing.
- **Never a deletion, and idempotent**: atomos's own entry -- called
  `atomos` -- that names the same file on the same ESP is taken again, its
  value written anew -- its load options gone, a short form made whole --
  only where it differs. Every other entry, and the order of the rest,
  stays: the firmware's own entry for the disk among them, which rewritten
  would lose the mark by which the firmware knows it, and be made again.

### The alarm

Secure Boot off is said at the highest priority already (decision 0099).
Its words now say that a boot entry may hand the kernel a command line of its
own: `atomos doctor`, and `atomos-update hardware` at every start.

## Alternatives

- **kexec into the same kernel with the image's line.** A machine would
  boot hardened whatever the firmware hands over. It needs the kernel in
  the initramfs (12 MB more in every UKI, read and measured at every boot)
  or read from an ESP file the firmware need not have started; two
  `unsafe` syscalls in PID 1; and a second kernel start on real hardware
  -- graphics, IOMMU and firmware state -- for a path that only Secure Boot
  off reaches. Its boot keeps PCR 12 measured all the same, so sealed
  secrets stay shut. Not taken: halting, said, is the honest outcome of a
  start atomos's signature did not cover.
- **bootconfig** (`kernel.*` keys appended to the initrd). Debian 13's
  kernel is built without it (`# CONFIG_BOOT_CONFIG is not set`), it is
  read only with `bootconfig` on the command line unless
  `CONFIG_BOOT_CONFIG_FORCE`, and early parameters -- `init_on_free`,
  `lockdown`, `iommu.strict`, most of the image's -- are parsed before it.
- **A built-in command line** (`CONFIG_CMDLINE`): Debian's kernel has none
  (`# CONFIG_CMDLINE_BOOL is not set`), and atomos ships Debian's kernel
  (§12a).
- **A stub option, a `.profile`, or a section of our own**: systemd 257 has
  no option that keeps `.cmdline` against load options; a profile is chosen
  by load options and overridden by them; a section the stub does not read
  is invisible to `atomos-init`, which cannot read the UKI it was started
  from -- an ESP file names what the firmware may not have started.
- **Ignoring the kernel's line and taking only the root from the image's**:
  the system would start without its hardening, silently. Refused by the
  decision.
- **Allowing additions that look harmless** (`console=`, `quiet`): a list
  of the harmless kernel and systemd parameters cannot be closed --
  `rdinit=`, `systemd.debug_shell`, `module_blacklist=`, `nokaslr` are
  parameters too. The image's configuration is where a machine's line is
  said; ~~the only addition is the rescue shell~~ (superseded 2026-12-24:
  there is no addition but atomos Setup's target, decision 0260, see the
  [amendment](#amendment-2026-12-24-d-20261224-1352)).

## Consequences

- A UKI started directly by an entry that hands it options, with Secure
  Boot off, stops, saying where the kernel's line parts from the image's --
  where before it stopped saying the line named no verified root, or, had
  the options been a line that named the root, started without the image's
  hardening. Started through systemd-boot, as every atomos disk starts it,
  it boots.
- The testkit's firmware can be changed from the enrolled store
  (`Firmware::changed`): the tests of this decision start the same
  firmware, keys enrolled, with Secure Boot switched off -- the state an
  owner may leave a machine in, and the one this decision is about. Decision
  0063's rule that every test machine starts under Secure Boot stands for
  every other test.
- Proven: the comparison by unit and property tests and the fuzz target
  `read_cmdline` (two lines split at a nought); the build's two copies by
  `deliver`'s tests; the claim by an oracle against lines of the test's
  own; the entries against an efivarfs directory of the test's own; the
  disk's path against sysfs trees of the test's own, modelled on this
  host's USB and `NVMe` disks, its readers of sysfs's files by the fuzz
  target `read_hardware`, and each node's layout by `efibootdump`, which
  reads it as libefivar does; the entry `atomos install --beside` writes on
  OVMF, as root through efivarfs, against the entry OVMF made itself for
  the disk -- the same path -- and by starting atomos through it; and by
  booting, on OVMF: the firmware's vendor data handed to systemd-boot with
  Secure Boot off, the kernel running the image's line with every word;
  the same data handed to the UKI itself, the boot stopped with the
  departure said; and under Secure Boot, a hostile line handed to the UKI
  itself, dropped by the stub.
- Not covered: with Secure Boot off, a UKI or initramfs replaced whole is
  started as readily as a command line; that is the alarm's to say, and
  Secure Boot's to prevent.

## Amendment 2026-12-24 (D-20261224-1352)

The owner decided on 2026-12-24 at 13:52 (Nick, 2026-12-24 13:52) that the
rescue shell leaves the boot image and nothing takes its place there: a
version that does not start gives way to the version before, then comes
atomos Setup, and in Setup itself a rescue shell may be offered; Setup is
built by atomos throughout, nothing of it from Debian (Q-094 as amended,
roadmap M8.42). With the shell, `atomos.rescue` goes: the initramfs carries
no `busybox-static` and no program but `atomos-init` and the loader and
libraries it names, and nothing on either
line opens a shell. So the kernel's line is held to the image's with one
exception only, atomos Setup's target as its last parameter (decision
0260); `atomos.rescue` on the kernel's line and not on the image's is a
parameter added like any other and stops the boot, saying where the lines
part, as every other departure does. A test image's line no longer carries
it. A boot that stops says what it was doing, the cause and the next step
in one sentence -- the version before on a version on trial, atomos Setup
from the boot menu otherwise ([atomos-init](../boot/atomos-init.md#if-it-fails-one-sentence-says-why-and-what-comes-next)).
The rest of this decision stands.
