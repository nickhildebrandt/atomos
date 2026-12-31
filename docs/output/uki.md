# The Unified Kernel Image

The file a machine starts: kernel, initramfs, command line and OS metadata in
one `.efi`, which systemd-boot starts from the ESP. The system it boots is not
in it: it lies in a slot of its own, read through dm-verity, and the UKI names
it by the root hash on its signed command line
([decision 0061](../decisions/0061-the-system-on-partitions-of-its-own.md)).
A build writes the UKI beside the system image, its verity partition and the
boot loader; the installer lays them out on a disk, and an update writes the
next UKI and its system into the other slot.

## What it is made of

A UKI is systemd's `linuxx64.efi.stub` with our payloads appended as PE
sections. The stub is the program the firmware actually starts; it finds the
sections by name, sets up the command line and hands control to the kernel.

| Section | Contents |
| --- | --- |
| `.linux` | The kernel image |
| `.initrd` | [The initramfs](initramfs.md): the init and the drivers that find the system's slot and read it through dm-verity ([decision 0061](../decisions/0061-the-system-on-partitions-of-its-own.md)). Never the system itself: no machine boots without a slot ([decision 0063](../decisions/0063-one-machine-type.md), Q-404) |
| `.cmdline` | The kernel command line, as text: among it the system's root hash and how it is read through dm-verity, so that Secure Boot covers every block of the system ([below](#the-root-hash-on-the-command-line)). A section a boot entry's load options replace where Secure Boot is off, so the initramfs carries it again ([below](#the-command-line-carried-twice)) |
| `.osrel` | `os-release` contents, so a boot menu can name the entry |
| `.uname` | The kernel version string, as `uname -r` would print it |
| `.claims`, `.nets`, `.world` | What the image says of itself to whoever tests it — its claims, its networks and their sockets, the world it expects — which the stub does not read and [`atomos test`](../planning/atomos-test.md) does, without booting it |
| `.pcrpkey`, `.pcrsig` | The machine's first PCR policy key's public half, and PCR 11 signed by each of its two keys for its own phase: as the stub will leave it once it has measured this image, the moment the vault's seal opens at, by the first, and in the `ready` phase, where a person's wraps open, by the second, whose public half ends the initramfs ([below](#the-signed-pcr-policy)) |
| `.profile` | What a profile of the image says of itself; it begins the profile, and the sections after it, up to the next, are the profile's own ([below](#two-profiles-the-system-and-atomos-setup)) |

The list is closed, and it is closed in the type rather than in a comment. The
stub looks its payloads up *by name*, which means a misspelled section does not
fail: it produces an image that builds, signs, boots, and quietly ignores its
command line. Naming the sections in an enumeration means the compiler refuses
what the firmware would merely ignore ([CONTRIBUTING §11b](../../CONTRIBUTING.md)).

## What a build puts in it, and where each piece comes from

| Section | Where it comes from |
| --- | --- |
| `.linux` | `/boot/vmlinuz-<version>`, **taken out of** the image being built |
| `.initrd` | Built here: first the processor microcode, where the kernel's early loader looks for it, then `atomos-init`, the command line again at `atomos/cmdline` and the drivers that find the slot, read it through dm-verity and mount the root |
| `.cmdline` | `atomos.upper_size=50%`, and the words that harden the kernel — `lockdown=integrity module.sig_enforce=1` and what the Kernel Self-Protection Project recommends that an atomos machine can afford ([hardening](../modules/hardening.md#the-kernels-command-line)); `pstore.backend=efi_pstore`, the firmware's variable store as the one place a kernel that panics writes its record ([decision 0250](../decisions/0250-crash-evidence-in-the-firmware-s-store-read-into-the-journal.md)); `sysctl.kernel.pid_max=4194304`, the most process IDs set by the kernel before its first program, so that systemd works every share of tasks out against one figure ([layers](../modules/layers.md)); for a virtual machine the console on `tty0` and `ttyS0`; and, in the image a test boots of one that names no console, a serial console of the test's own, `ttyS1`, and the first virtual terminal after it, still `/dev/console` ([below](#a-test-image-is-made-from-the-image-that-ships)) |
| `.osrel` | `/usr/lib/os-release` in the image, which the [`identity` module](../modules/identity.md) wrote and the build, after every module, stamped with the version, `IMAGE_VERSION=` -- the moment of the build's locked inputs (Q-325) -- and, for a machine that takes updates, `ATOMOS_DECLARATION_SHA256=`, the SHA-256 of the project's declaration lines: the administrators, the recovery key and the velocity brake's limits ([decision 0078](../decisions/0078-the-tpm-anchored-minimum-version.md)). Its `IMAGE_ID=`, the machine's name, sorts no boot entry: the version's entries say the one sort key of every machine and version, `atomos`, so that the version alone decides which system starts first ([decision 0067](../decisions/0067-atomos-writes-its-own-updates.md), amended 2026-12-30) |
| `.uname` | The kernel version, taken from the name of the kernel that was installed |
| `.claims`, `.nets`, `.world` | Derived from the configuration, in the formats [the test daemon's specification](../boot/testd.md) gives: the same claims a test image carries for its daemon, on every image, because an image is tested where it is, not only where it was built |
| `.pcrpkey`, `.pcrsig` | The machine's `pcr-policy.key` in its directory of the project's keys ([the CLI](../../manual/src/concepts/the-keys-of-a-build.md#signed-for-secure-boot)); the policy worked out from the image laid out without `.pcrsig`, started in its first profile, then signed, and the image laid out again with it -- `.pcrsig` in the first profile's own sections |
| `.profile` and the profiles' own sections | Written here: the system's profile, `ID=system`, carrying `.pcrsig`; atomos Setup's, `ID=setup` and `TITLE=atomos Setup`, carrying a `.cmdline` of its own, the image's line and `systemd.unit=atomos-setup.target` after it, and every other section, the `.osrel` among them, the base's |

**Everything but the init comes out of the image.** The kernel, the modules
beside it and the EFI stub are installed into the image by the `kernel` module
and read back out of it — not taken from the machine running the build. So an
image does not depend on which distribution the operator happens to run, and
the kernel, its modules and the stub are one set that was installed together.

The kernel is **taken out** rather than copied: on a machine that boots a UKI
nothing reads `/boot/vmlinuz`, so a second copy would be twelve megabytes of
every slot the system is written to, read by nothing. Its configuration stays
beside where it was, because that is small and tools do read it. The modules
stay too, and deliberately: hardware changes and a disk can move to another
machine ([Q-041](../QUESTIONS.md)).

`atomos-init` is the exception, because it is this project's own program and
cannot come out of a Debian archive. It is handed in by whoever runs the build
([what a build delivers](../../manual/src/concepts/what-a-build-delivers.md#programs-of-atomoss-own) says where the CLI looks for it) and checked before it is
used. It is linked dynamically against Debian's C library, as every program
atomos ships is ([decision 0039](../decisions/0039-linked-against-debian.md)),
so the initramfs carries the loader and every library it names, out of the
image, at the paths the image holds them at; an init that is no program this
machine runs, or one that needs a library the image does not have, is refused
where somebody can still read the message.

## What is asked before anything is assembled

A kernel that cannot mount the root filesystem produces a machine that stops
with a message somebody has to interpret at four in the morning, with no shell
and no journal. The kernel says what it can do — its own configuration is in
the image, beside it, and so is the tree of its modules `depmod` wrote:

| Asked | Of | Because |
| --- | --- | --- |
| `CONFIG_SQUASHFS_ZSTD=y` | the configuration | The root filesystem is compressed with zstd. A driver that cannot read it fails before it can say why |
| `CONFIG_DM_VERITY_FEC=y` | the configuration | The slot is read through dm-verity with its parity, which corrects what the disk got wrong ([decision 0061](../decisions/0061-the-system-on-partitions-of-its-own.md)). It is a part of dm-verity, no module of its own, and a dm-verity without it refuses the table that names the parity: the machine stops before its system is mounted. `atomos-init` declares it beside the table it writes (`atomos_boot_disk::verity::SETTINGS`), as it declares the modules it loads |
| every module `atomos-init` loads: squashfs and the overlay, dm-verity with the device mapper, `dm-bufio` and `reed_solomon`, the kernel's hash for programs, and the EFI variables | `modules.dep` and `modules.builtin` | Each is either built in -- nothing to carry -- or a module, and then the initramfs carries it with what it needs. Neither is the third case, and the third case is the one that produces a machine nobody can start: the build is refused, naming the module and the kernel |

Each refusal names the setting or the module and the kernel the image
installed. The kernel is Debian's until atomos builds its own (roadmap
M24.13), and Debian's has dm-verity as a module, with its parity built in.

## A test image is made from the image that ships

No build makes a test image (Q-184, Q-185). The image a test boots is made
from the UKI a build wrote, on whichever machine wrote it
(`atomos_test_image::tested`), and laid out by the same function as every
UKI (`atomos_engine::deliver::laid_out`): the stub it was made from,
recovered from its headers, and every section it carries as it is — but
for two. Each way it differs is a fitting, declared once with the decision
that makes it (`atomos_test_image::fitting::Fitting`), and the test image is
the shipped image and exactly the fittings a test asks for: its tests read
the shipped image's sections back profile by profile and hold the test
image to them and to the declaration. Its command
line is the image's own and the test fitting's after it -- every console
the image names kept; where it names no serial console, a serial console
of the test's own, `ttyS1`, named before the console the machine shows
(the first virtual terminal, which the kernel takes where none is named),
so that `/dev/console` stays the screen and the first serial line the
machine's own, as it ships, and the journal and the test's units are
written to `ttyS1` by name; a virtual machine's `ttyS0` is the harness's
itself, as Linux binds one serial port; and the journal on the console --
in `.cmdline` and over the initramfs's copy alike
([below](#the-command-line-carried-twice)); its signed PCR policy is not
carried at all, so that nothing a test makes opens what a machine sealed
([below](#the-signed-pcr-policy)); and its initrd is the shipped one with
the test's parts after it:
the [assertion daemon](../boot/testd.md), the claims it reads — the ones the
UKI carries — and the unit that starts it; and the files the operator's tests
place (roadmap M3.151), below the daemon's own directory,
`/usr/lib/atomos/fixtures` -- root's alone, `0700` -- each at the path it is
placed at and with its mode, which `atomos test` reads from the
configuration it has just read and the daemon copies into
place just before it asks each test ([a test's files](../boot/testd.md#a-tests-files)).
The image that ships names them in its world by test, place, mode and owner,
and never holds their sources or a byte of one (Q-146): the build never reads
them. A test image made with them is the run's own and never kept in the
cache, as one carrying the copy of a vault is not: a file a test places may
be a project's secret. Without them, made again from the same image, it is
the same bytes; [`atomos test`](../../manual/src/concepts/how-a-machine-is-tested.md) keeps it in the
cache by the shipped image's digest. Where the test was handed the project,
it carries too the record of what each file the image copies was copied
from (roadmap M3.227), `/usr/lib/atomos/sources` -- root's alone, `0600`,
each source's SHA-256 and mode, never its bytes -- which the daemon holds
the copies' claims to
([what each copy was copied from](../boot/testd.md#what-each-copy-was-copied-from)),
and is kept by that record's digest besides.

**The root it boots is the one that ships, byte for byte.** The test's parts
are an archive of their own, written after the image's archive in the same
initrd, below `atomos/test/`. The kernel unpacks both, and
[`atomos-init`](../boot/atomos-init.md) lays the test's parts over the root
before it enters it, where they land in the writable layer -- because the
test image's own line, signed with it, ends in the test fittings' words, and
under no other line: a test's parts in the initramfs of any other image are
an archive a boot loader handed its kernel before the image's own, and stop
its start (REQ-BOOT-254). Every section but
those two -- and the policy, which it does not carry -- is the shipped
image's, byte for byte, and the shipped initrd is the start of the test image's (`crates/atomos-test-image/tests/fitted.rs`).

**Not signed with the db key**: a test image is no machine's, and the build's
signature covers bytes it no longer has. Signing one with the db key would make an image with a daemon that runs
what it is asked, which every
machine that trusts the key would start. `atomos test` starts every machine
under Secure Boot, and signs the test image with a key of the run's own, which
only that run's firmware trusts ([decision
0062](../decisions/0062-an-ovmf-variable-store-of-our-own.md)).

**SELinux first, a development switch until SELinux enforces.** atomos's
mandatory access control is SELinux (D-20261229-2247), and until it enforces
on every image the line's kernel builds it beside AppArmor, which stays the
exclusive module its order starts (`LSM`, `linux.yaml`). The SELinux blocks'
guests develop the policy before that: a test image that asks for it
(`TestFitting::exclusive_module`, the fitting `SelinuxFirst`) carries
`lsm=landlock,lockdown,yama,selinux,ipe,bpf` on its own line -- the line
kernel's order with `selinux` in `apparmor`'s place, every other module kept,
held to the recipe by atomos-base-line's tests -- so that its kernel starts
SELinux and not AppArmor. It is a word of the test image's signed line, so
`atomos-init` holds the kernel to it as to every word (decision 0102), and no
image that ships names `lsm=` (REQ-TESTIMAGE-15). Such a test image runs without AppArmor: the
claims that read AppArmor -- its profiles, `hardening:nothing_refused`,
which reads AppArmor's audit mode -- cannot hold there, so a guest that starts
SELinux first asks the claims of SELinux's blocks, not AppArmor's. The line's
kernel has no permissive mode (`SECURITY_SELINUX_DEVELOP` off): a guest that
traces a program makes that one domain permissive in its own policy, never
the machine. Until test images boot the line's kernel they boot Debian's,
whose SELinux keeps the permissive mode the line's lacks. The switch ends
with the block that makes SELinux enforce (brief selinuxenforce), which puts
`selinux` in `apparmor`'s place in the order itself (roadmap M24.103).

## Why we write the PE ourselves

[§3](../../CONTRIBUTING.md) forbids invoking an external command on any build
path, which rules out `ukify` and `objcopy`. That is less of a loss than it
sounds. Appending a section is a short, closed operation on a format that has
not changed in thirty years, and the alternative is a build that fails
differently depending on which binutils the operator happens to have installed.

What we do is read the stub's headers, find the first free virtual address and
the first free file offset, write the payloads there with the stub's own
alignment, add one section-table entry each, and bring `NumberOfSections`,
`SizeOfImage` and `SizeOfInitializedData` back into agreement with the table.

The PE checksum is recomputed. Firmware rarely verifies it, but a signing tool
does, and a stale checksum is the kind of thing that works everywhere until it
meets the one implementation that checks.

## Signed, last

Where the keys directory holds the operator's db key, the finished UKI is
signed for Secure Boot as the last thing done to it (Q-137): zero-padded to
eight bytes, its Authenticode hash taken over the headers but their checksum
and the certificate table's entry, each section in file order, the
initramfs among them, and what follows, and a PKCS #7 signature appended as
its certificate table, the headers pointing at it and the checksum made right
again ([decision 0037](../decisions/0037-authenticode.md),
[the build](../../manual/src/concepts/the-keys-of-a-build.md#signed-for-secure-boot)). An image signed already is
refused rather than signed twice. `sbverify` and OVMF enforcing Secure Boot
are what it is held to; one changed byte of the initramfs is an image the
firmware refuses. The system in its slot is outside the signature and held
by it all the same: dm-verity reads it against the root hash on the signed
command line ([below](#the-root-hash-on-the-command-line)).

## The signed PCR policy

A machine seals what must open without anybody there -- the vault's unlock
key (M8.4, decision 0258), from which the pools' early key is derived
(Q-399) -- to its TPM, and a secret sealed to PCR
values would not open after the next update. So it is sealed to a **key**
instead, and to PCR 7, the Secure Boot state, and PCR 12, what configured
the kernel from outside the image, by their values: the TPM opens it where
PCR 7 is as it was, where PCR 12 holds noughts, and where PCR 11 holds a
value the key signed
([decision 0065](../decisions/0065-the-signed-pcr-policy.md), roadmap M8.13).
Every build signs what its own image will measure:

- **What the stub measures** (`atomos_image::pcr`): every section of the
  image systemd 257's stub knows and that is not empty loaded, in its own
  order -- `.linux`, `.osrel`, `.cmdline`, `.initrd`, `.uname`, the stub's
  own `.sbat`, `.pcrpkey` -- each as its name with a nought and then its
  bytes as loaded, extended into PCR 11 from noughts. `.pcrsig` is the one
  it leaves out; the claims, which it does not know, too. A stub whose
  `.sdmagic` does not name systemd 257 is refused: another release measures
  other sections.
- **A stub that takes a registered initrd** (systemd 261 on: it hands the
  kernel an initrd a boot loader registered, unverified, ahead of the UKI's
  own, `acquire_previous_initrd`) builds no image (`deliver::stub_held`,
  REQ-BOOT-256), read by the stub's own `.sdmagic`; a stub that names no
  release is refused too. Nothing of the image could hold such a start to
  its own archive: `atomos-init`'s dynamic loader reads the earlier
  archive's `/etc/ld.so.preload` and `glibc-hwcaps` libraries before
  `atomos-init` runs (measured in QEMU, 2026-12-29), and a directory it
  lays at `/init`, which the kernel's unpacker cannot replace by the
  image's file (`clean_path`, init/initramfs.c), turns the kernel to that
  archive's `/sbin/init` (`kernel_init`, init/main.c). And no profile of a
  UKI of atomos's says more of itself in its `.profile` than its `ID=` and its
  `TITLE=` -- from release 263 the stub trusts unsigned add-ons on first use
  for a profile that names a `TOFU=` token (src/boot/tofu.c@v263), which
  none of atomos's names (REQ-BOOT-256).
- **The moment the first key signs**: PCR 11 as the stub leaves it, which
  is where the initramfs and the system's early units run -- `atomos-init`
  is the initramfs and measures no phase. `systemd-pcrphase-sysinit.service`
  extends `sysinit` before `basic.target`, before anything with systemd's
  default dependencies starts, every daemon on a network among them: what is
  sealed to the first key opens in the early boot, and never once anything
  reachable from outside runs.
- **The `ready` phase, by a second key**: PCR 11 once `sysinit` and `ready`
  are measured after the stub (`systemd-measure`'s `--phase=sysinit:ready`),
  signed by the machine's second key, `pcr-policy-ready.key`, which a
  person's wraps are sealed to and nothing else (M6.27). Neither key's
  signature covers the other's phase, so the vault never opens on the
  running system and a person's data never in the early boot. Its public
  half ends the initramfs, in an archive of its own at
  `/atomos/tpm2-pcr-ready-public-key.pem`, measured with `.initrd`.
- **The policy and the signature**: TPM2's `PolicyPCR` digest of PCR 11 in
  the SHA-256 bank, signed with RSA PKCS #1 v1.5 over SHA-256 by each of the
  machine's own RSA-2048 keys (`atomos_engine::pcr_policy`), in
  systemd-measure's short JSON -- the PCR, the key's fingerprint, the policy,
  the signature -- the first key's entry and then the second's in the one
  list of the bank, as `ukify` joins what `systemd-measure` signs per key.
- **Handed to systemd**: the stub lays both into the initramfs under
  `/.extra/`, and [`atomos-init`](../boot/atomos-init.md) copies them to the
  new root's `/run/systemd/`, the second key's public half beside them as
  `tpm2-pcr-ready-public-key.pem`, where `systemd-creds` and the service
  manager look for them once the system runs, and where the keyring reads them to
  open the vault's seal ([decision 0258](../decisions/0258-the-vault-sealed-to-the-tpm-at-installation.md)
  as amended 2026-12-23). Started as atomos Setup, the stub
  lays the first key alone, and `atomos-init` hands that key alone
  ([below](#two-profiles-the-system-and-atomos-setup)).

The image is laid out twice: without `.pcrsig`, measured and signed, and
again with it -- which measures the same, since the stub does not measure
it. `systemd-measure sign`, told of every section of the image's own table
it has an option for, writes the same bytes for the same image on Debian's
own stub; and a software TPM, its PCR 11 extended as the stub measures and
held to `systemd-measure calculate`, opens what `systemd-creds` sealed to
the image's key and to PCR 7 and 12, and refuses it once `sysinit` is
extended, once PCR 12 is extended once, or once PCR 7 changes; what is
sealed to the second key it opens once `sysinit` and `ready` are extended
and at no other phase, and `systemd-measure sign` per key, with its phase,
gives each of the two entries byte for byte
(`crates/atomos-engine/tests/deliver.rs`, the oracles).

## Two profiles: the system and atomos Setup

Every image's UKI carries two profiles (systemd 257's multi-profile UKI, the
UAPI Group's UKI specification; storage design §9.1, roadmap M8.24): the
system, and atomos Setup, the installer every image carries. One file, one
version, one signature: Setup always matches the system it serves.

- **The layout.** The sections the build lays out and the initramfs are the
  *base*, every section before the first `.profile`. Each profile follows:
  its `.profile`, then the sections it carries in place of the base's, up to
  the next `.profile`. Started in a profile, the stub takes the profile's own
  section where it carries one and the base's for the rest
  (`pe_locate_profile_sections`); profiles are numbered from nought in their
  order. `atomos_boot_disk::uki` writes them after the initramfs, which belongs
  to the base, and reads a section as a profile sees it (`carried_in`).
- **The system's, profile 0**, `ID=system`: started by the version's system
  entry, `loader/entries/atomos_<version>.conf`, which carries the
  version's count of tries and is systemd-boot's default while it has a
  try left, and the one profile the PCR policy is signed for.
  It carries `.pcrsig`, so a start in another profile is handed no
  signature at all.
- **atomos Setup's, profile 1**, `ID=setup`, `TITLE=atomos Setup`:
  started by an entry of its own, `loader/entries/atomos_<version>-setup.conf`,
  which hands the stub `@1`, counts nothing and is sorted after every
  system entry (`sort-key atomos-setup`; roadmap M8.32). The UKI lies once,
  as `EFI/atomos/atomos_<version>.efi`, out of `EFI/Linux/`, so that
  systemd-boot lists neither profile again by itself.
  It carries one section of its own and takes every other from the base,
  the image's `.osrel` among them: the order of the menu is the entries'
  own sort keys, not a profile's `os-release` ([decision
  0260](../decisions/0260-atomos-setup-the-uki-s-second-profile.md#amendment-2026-12-28-setup-reached-by-an-entry-of-its-own)).
  Its `.cmdline` is the image's line and
  `systemd.unit=atomos-setup.target` after it, the one parameter
  [`atomos-init`](../boot/atomos-init.md#the-images-own-command-line) lets
  the kernel's line end in beyond the image's own. The target is
  `sysinit.target` alone, as systemd's `rescue.target` is, isolated to: no
  listener, timer or login of the image's, no keyring, no vault, no network
  ([`setup`](../modules/setup.md)). Setup is handed `.pcrpkey`, the base's, without
  `.pcrsig`, and `atomos-init` hands the key on alone: the key a credential
  staged in Setup is sealed to.
- **Each profile measures its own PCR 11, and Setup's PCR 12 is not
  noughts.** The stub measures the profile's `.profile` and its own sections
  with the base's others, in its order, so Setup's PCR 11 is no value the
  policy signs. And PCR 12, which every seal of the image's binds at
  noughts, is extended twice at Setup's start, as the TPM's event log on
  OVMF with Debian 13's systemd-boot and stub (257.13) shows: systemd-boot
  measures the load options it hands the UKI, `@1` (`EV_IPL`), and the stub
  the profile it started, `1` (`EV_EVENT_TAG`), each UTF-16 with its nought
  (the QEMU test
  `atomos_setup_starts_as_the_uki_s_second_profile_and_measures_apart_from_the_system`,
  which reads PCR 12 at the value of exactly these two). So nothing sealed
  to the image's key opens in Setup, by either PCR alone. The oracle
  `systemd_measure_works_out_each_profile_s_pcr_11_as_the_build_does` holds
  the build's model of each profile to `systemd-measure calculate
  --profile`, and a software TPM refuses, started as profile 1, what it
  opens started as profile 0 -- with Setup's PCR 12, and with PCR 12 at
  noughts too.

A test image keeps both profiles: its Setup's line is the test's and the
target after it, and a run's own policy is signed for its profile 0 alone.

## The root hash on the command line

The system image lies on a partition of its own, its slot, read through
dm-verity ([decision 0061](../decisions/0061-the-system-on-partitions-of-its-own.md),
Q-403). The UKI names it by the root hash of its hash tree, in
`veritytab(5)`'s words: `roothash=`, and `systemd.verity_root_options=`
with every parameter, the salt, the block counts and the parity's place
among them, so that nothing on the disk is believed that the signature does
not cover. It names no partition: `atomos-init` finds the slot whose verity
partition's top block hashes to the root hash, wherever an update wrote it
([decision 0067](../decisions/0067-atomos-writes-its-own-updates.md)). It names no version: the version is in
`.osrel` and in the system's own `os-release`, which the root hash binds as
it binds every block, and it is the moment of the build's locked inputs
(Q-325), so two builds of the same inputs are still one UKI. A machine reads
the version it runs from there and from nothing on the ESP, and the writer
holds an update's manifest to the version and the declaration's digest its
UKI's `.osrel` says
([decision 0078](../decisions/0078-the-tpm-anchored-minimum-version.md)). A test image keeps these words:
what a test boots is the system that ships.

## The command line carried twice

systemd 257's stub takes the load options of whatever started it for the
kernel's command line, in place of `.cmdline`, wherever Secure Boot is off
-- and firmware fills its own boot entries' load options with vendor data
([decision 0102](../decisions/0102-the-image-s-own-command-line.md)). There
is no switch of the stub's that keeps `.cmdline`. So the build writes the
same bytes into the initramfs too, at `atomos/cmdline`, inside `.initrd`,
which no boot entry reaches; [`atomos-init`](../boot/atomos-init.md#the-images-own-command-line)
reads the root and its options from there and stops a boot whose kernel was
given any other line, but for atomos Setup's target at its end ([above](#two-profiles-the-system-and-atomos-setup)). A test image's archive lays
the test's line over it, as its `.cmdline` holds that. Both copies come
from one string: `crates/atomos-engine/tests/deliver.rs` holds them equal
in the shipped image, and `crates/atomos-test-image/tests/fitted.rs` in the
tested one.

## The size limit

**4 GiB − 1 byte**, enforced as a hard failure: a PE image says where its
sections are in the file in 32-bit numbers, so a larger one cannot describe
itself. Nobody chose it. FAT32's largest file is the same number, and was the
reason once ([decision 0002](../decisions/0002-efi-size-limit.md)); since the
system left the UKI for its slot
([decision 0061](../decisions/0061-the-system-on-partitions-of-its-own.md)),
a UKI is a kernel, a small initramfs and a command line -- about forty
megabytes -- and nothing a build makes comes near it. The ESP it is placed on
is 1 GiB, and a disk refuses a UKI it cannot hold. No UKI carries its
system (decision 0063).

The size is checked twice — once from the declared payload lengths, before
anything is laid out, and once section by section as it is, because alignment
padding is not visible in the first sum.

A second limit comes with the format: loaded, the image's size is a 32-bit
number, and each section starts on a page of its own in memory but only on a
sector in the file — so the image in memory runs a few dozen kilobytes ahead of
the file, and one just under 4 GiB on disk is past 4 GiB loaded. That is refused
as well, by its own message, rather than added up until it wraps.

## What is refused, and what the message says

| Refused | Because |
| --- | --- |
| The same section twice in the base, or twice within one profile | The firmware would read one of them and ignore the other; the same section in the base and in a profile is what a profile is for |
| `.profile` given as a section of its own (`Misplaced`) | It begins a profile, so a profile is given whole: its `.profile` and the sections it carries |
| A stub with no room in its headers | The section table grows into the space before the first section's data, and how much there is was fixed when the stub was linked — smaller payloads do not help, and the message says so |
| Anything that is not PE32+ | Named by the part that was wrong: the MZ signature, the PE signature, the 32-bit magic, a truncated file |
| A stub with something past its last section | The first new section goes there and would cut it off — a certificate table, in a stub signed for its own use, and the security directory would then point into a payload. A UKI is made from the unsigned stub and signed as a whole. Zero padding is cut off without a word |
| A stub over 16 MiB, or one whose sections end past 2 GiB | No real stub comes near either, and refusing them is what keeps the offsets read out of one from wrapping when they are added up |
| An image past the size limit | As above |

## Reading a section back

`atomos test` reads `.claims`, `.nets` and `.world` out of an image it is
handed, without booting it: `uki::carried` finds a section by its name in the
section table and answers its bytes -- as many as the section says it holds,
not the padding the file aligns it to -- as the system's profile, profile 0,
sees it. `uki::carried_in` reads a section as any profile sees it: the
profile's own where it carries one, the base's otherwise, as the stub
locates them; `uki::profiles` says how many the image carries, the base
alone counting as one. The whole section table is read first, so a section
header cut short anywhere refuses every lookup, not only one that reaches
it. What is not a PE file, a section header cut short, a section whose
bytes run past the end of the file, a section the image does not carry, and
a profile it does not carry (`NoProfile`) are each refused by name. A disk's
UKI is read off it first, by [the disk reader](disks.md#read-back).

## What is checked

The assembler is a pure function, so most of it is proven without a machine:
every payload comes back out byte for byte, the header agrees with the table it
describes, alignment gaps are zeroes rather than whatever was in the buffer,
and the same inputs give the same bytes twice over ([§13](../../CONTRIBUTING.md)).

The checksum is checked against an oracle written from the specification rather
than from the implementation — a round-trip against the code's own inverse
would prove only that it agrees with itself.

Fixtures are built in the test rather than read from disk. A test that needs
systemd's stub installed is a test that skips on half the machines that run it,
and the awkward cases — a stub with a full header table, a 32-bit one, one
truncated after sixty-four bytes — are not shapes you can keep a binary around
for. The real stub is exercised where the claim is about firmware rather than
about bytes: the QEMU acceptance tests, which boot the result.

## Related

- [decision 0002](../decisions/0002-efi-size-limit.md) — where the size limit once came from
- [decision 0005](../decisions/0005-own-squashfs-writer.md) — the same reasoning, applied to squashfs
- [The initramfs](initramfs.md) — what goes into `.initrd`
- [The disks](disks.md) — every build writes its UKI, and the installer lays it onto a machine's disks, a virtual machine's among them
