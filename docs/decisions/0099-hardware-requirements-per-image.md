# 0099 -- What an image needs of a machine's hardware, derived, signed and held everywhere

**Date:** 2026-12-16 · **Status:** amended; accepted 2026-12-16, the owner's
decision by voice (extending Q-289, Q-318 and Q-343, M8.12); revised
2026-12-17 after its review -- the reader by key, the machine an
installation is for, an update refused only for what it adds, the processor
by CPUID, Secure Boot's state, one disk rule, the risk analysis's tiers;
built by the builder; amended 2026-12-20: Debian's kernel enables Intel's
IOMMU by default, the integrated GPU excepted; the owner's order; amended
2026-12-24 (D-20261224-0220): facts in four states, the rule table, what is
not judged, an acknowledgement in advance ·
**Paragraphs:** §3, §7, §12, §13, §15 · **Amended by:** reconciliation R-38
and R-44 (2026-12-20: the Ceph contributor gone; the disk rule by the disk's
role); D-20261224-0220 (2026-12-24, roadmap M8.45: hardware fitness, below);
roadmap M0.634 (2026-12-29: the kernel's command line handed to the reading
unit by systemd, below); the coordinator's rulings of 2026-12-30 and
2026-12-31 (roadmap M4.202: memory encryption, below)
· **Amended by:** [0302](0302-what-a-machine-says-of-itself.md) (proposed:
`doctor` folded into `atomos status`) · **Amended by:**
[0407](0407-no-nvidia-graphics-in-atomos-1-0.md) (2026-12-27: the
capability `graphics`, a card other than NVIDIA's or none in PCI at all,
for a session on the screen; the inventory's graphics cards)

> **Amended 2026-12-23** by [decision 0302](0302-what-a-machine-says-of-itself.md)
> (proposed; the owner, voice, 2026-12-23 03:43, D-20261223-0343, decided
> that the doctor is a part of `atomos status`; where its parts go is
> the record 0299's (corecommands') and the study statusview's proposal, which 0302
> records): `doctor` is no command any more. A machine is held to
> an image by `lshardware requirements [--image]` (the record 0299), with the
> same one comparison as the installer and the updater; the build host's
> own checks are `atomos status build` on the administrator's computer; the
> unit that reads on every image says its alarm in the journal and in
> `atomos status`. Where the text below names the doctor, read those
> (roadmap M3.21, M3.127, M17.53).

> **Amended 2026-12-20** (reconciliation R-38, R-44): **Ceph is gone**
> (owner, 2026-12-18, confirmed by voice 2026-12-20): the contributor
> "Ceph M5.10" below names a dropped row and contributes nothing, ever.
> **The disk rule follows the disk's role** (owner, voice, the night of
> 2026-12-18: only boot disks carry the boot region): the 20 GB and the
> fixed share of a boot disk hold for the disks of the boot set, a
> data-only disk carries the pool alone, and `boot.disks` and the number of
> disks enter the requirements (research `storage-design.md` §3.2, §14;
> roadmap M19.31). The text below stays for its reasons.
>
> **Amended 2026-12-23** (requirementshares; makeshift C1-08, the owner,
> 2026-12-23 07:20, and the coordinator's ruling of 23:10): **no built part
> waits for a measurement, and nothing is counted twice.** The gibibyte a
> machine ran in (Q-289) is gone: it was measured with every part running
> in it. In its place the rest of the machine -- the kernel and what it
> keeps for itself, systemd and every unit no part counts -- is measured in
> the acceptance runs as the memory the machine was given less what it has
> available and less what the parts hold then. The services of the networks
> a machine serves, the packet filter with the threat feeds, ZFS, and the
> journal, the vault and the updater -- a push and the writer of a slot
> among it -- count by their units' peaks in those runs; each, and the rest,
> with a quarter to spare in whole mebibytes, which every run reads on the
> daemon's `memory` line and holds them to
> ([measurement 0240](../measurements/0240-the-memory-each-built-part-holds.md)).
> Parts add up where it is not known whether their peaks meet; the keyring,
> which peaks at a machine's start, and a push with its writer, which peak
> after it, never meet, so the phase that needs more counts, not both. The
> writer settles what it writes -- a slot's parts and the UKI it stages --
> and drops it from the kernel's cache every 8 MiB, so a push holds a few
> mebibytes of the cache, not the slot; it holds the UKI whole, to read the
> command line of the very bytes it verified, which counts as the image's
> own UKI, exactly. ZFS
> adds the ARC's floor, a 32nd of the whole and 32 MiB at the least,
> derived from OpenZFS's `arc_c_min`; the keyring's key derivation counts
> as exactly the 128 MiB every vault atomos makes asks for. Units no run
> has seen hold anything yet -- the fallback for a boot that hangs, the
> clocks a push reads and its report -- count in their parts from the
> first run that reads them (measurement 0240). A contributor waits only
> for a part not built yet, on an open row of the roadmap a test holds
> live. `atomos test` boots a version in the minimum its build's record
> says, and refuses a record that says none (build it again): no manifest
> beside the UKI proves a version since decision 0078's amendment of
> 2026-12-23. The list's "(M3.14)" below
> is of before.

> **Amended 2026-12-23** (roadmap M9.56, Q-513, Q-622): **a sixth
> dimension, the least `NVMe` disk** -- the bytes of the largest disk a
> machine must have on `NVMe`, 0 where it needs none. It is a floor the
> owner set for the Management Plane's machine (16 GiB of memory, an `NVMe`
> disk of 256 GB), raised to and never added to. It holds from the day it
> is written: the rule for a part not built yet is for a number a part is
> measured to need, and a floor the owner sets is no part's measured need,
> so it waits for nothing (the coordinator's ruling of 2026-12-23 on the
> block's review). The manifest lines carry it after the disks --
> `... disks <bytes,...> nvme <bytes> ports <n> ...` -- and the hardware
> record marks a disk on `NVMe` by its controller (`disk <name> <bytes>
> nvme`). Only a controller on PCI Express counts, every one of them under
> native multipath: the plane's disk is a local disk of its own machine,
> and a namespace reached over a fabric (`tcp`, `rdma`, `fc`, `loop`) is
> another machine's disk lent over the network.
>
> **Amended 2026-12-24** (the owner, typed, 02:20, D-20261224-0220; the
> study hardwarefitness of 2026-12-24; roadmap M8.45): **hardware is judged
> against the image before it is installed -- impossible, possible with what
> must be acknowledged, or fine -- from sources and certain facts, without
> false alarms.** This decision's engine is extended for it; no second one
> stands beside it.
>
> - **Facts in four states** (`atomos_hardware::fact`): *known* -- read from
>   its authority, corroborated where its reader requires; *not reported*
>   -- the platform, driver or firmware does not say it; *unread* --
>   decision 0308's `unread`, detected and warned of as `hardware-unread`
>   (operational); and *the host's* -- what only a virtual machine's host
>   can say (today the processor's flaws, which the guest sees only as the
>   host lets it), decided by any sign of a hypervisor (the processor's
>   hypervisor bit, the kernel's `/sys/hypervisor`, Hyper-V's bus, a
>   hypervisor's name in the firmware), each a one-way veto. Their words
>   are `lshardware`'s: `known`, `not-reported`, `error`, `host`. A known
>   fact has no public constructor; two public paths make one, and no
>   other: `atomos-hardware`'s readers (`Inventory::of`), and
>   `inventory::read`, which reads back the record the hardware unit wrote
>   with them, each fact in its state. `Inventory::default()`, a machine of
>   nothing that tests build from, says every capability known absent and
>   no other fact: its flaws are not reported.
> - **The capabilities a map**, each capability a fact in its state
>   (`Inventory.capabilities`); the hardware's record writes those known
>   there, then `capabilities-not-known`, and the processor's flaws
>   (`flaws`).
> - **What is not judged** (`Judgement::not_judged`): a capability a level
>   asks for and that is not known is neither met nor short -- listed once,
>   with why, by the lowest level that asks it, and only where a level asks
>   it; so is each fact a rule that applies needed and that is not known.
>   An update is held to it the same way: a capability not known neither
>   refuses it nor contradicts the version that runs.
> - **The rule table** (`atomos_hardware::fitness::RULES`): each rule its
>   finding's identifier, its source quoted with its place -- a field no
>   rule compiles without --, when it applies by what the configuration
>   contains (never by a role, D-20261223-0828), what it reads and how sure,
>   and decision 0154's kind (refused, held, information, silent; no advice
>   tier). A finding is made only from a known fact
>   (`Finding::raised`). The rules apply by what the configuration says
>   (`fitness::Configuration`, derived by
>   `atomos_config::requirements::configuration` and carried in the
>   build's record as `hardware_configuration`), and are judged by the
>   installer and `atomos doctor`; the unit that reads the hardware at
>   every start knows no configuration and judges none. The first rule,
>   `processor-vulnerable` (held, the hardware): a machine of its own whose
>   kernel says a flaw `Vulnerable` -- "CPU is affected and no mitigation in
>   effect" (the kernel's ABI, `sysfs-devices-system-cpu`, v6.12) -- one
>   finding for the processor, every flaw in it; never in a virtual
>   machine, nor where the running kernel was started with
>   `mitigations=off`. A flaw the kernel says lacks microcode lacks the
>   microcode running now: on an image that takes none (`proprietary:
>   false`) it is `proprietary-left-out`'s, one root cause. On one that
>   takes it, it is judged where the image runs -- the installed machine,
>   or the project's installer medium, which starts the image's own UKI --
>   like any other flaw: the image's early microcode is loaded and the flaw
>   still open, so it is a finding, with its remedy (the maker's newest
>   firmware, or that the flaw stays open and what that means). Where
>   another system runs, it is said as not judged, naming `atomos doctor
>   --image` on the machine once it runs the image. Whether the image runs
>   is decided by the running system's identity -- `IMAGE_ID` and
>   `IMAGE_VERSION` of `/etc/os-release`, which `atomos-init` writes from
>   the measured image, against the record's configuration and version
>   (`fitness::Running`) -- never guessed from `proprietary: true`; an
>   identity not known is another system's. The rules' documentation is
>   generated from the table into [the requirements](../requirements.md)
>   and the manual's page "Hardware for atomos".
> - **An acknowledgement in advance**: a configuration may acknowledge a
>   finding of the hardware's before its machine was read, from the build's
>   advice. The installer refuses it as `acknowledged-but-not-raised` only
>   where the facts its finding reads are known and contradict it -- a
>   dimension known and not short; never where a fact is not reported,
>   unread or the host's, and never where its finding may since have been
>   mended (a flaw a later microcode, firmware or kernel mitigates: no
>   reading contradicts `processor-vulnerable`).
> - **One hold, in the hardware's crate** (the coordinator's ruling of
>   2026-12-27, moving M8.45 onto the one installation of `atomos install`
>   and atomos Setup): the hold -- the minimum, what is held until
>   acknowledged, and the acknowledgement in advance that answers nothing
>   -- is `atomos_hardware::judged::held`, which the installation's one
>   sequence calls for both front ends, with the same sentence. It lives
>   there and not with the configuration because no configuration is at
>   hand when a machine is installed: the command line installs from the
>   build's record, Setup from what the image declares
>   (`/usr/lib/atomos/installation`), and each carries what the
>   configuration acknowledged, by the finding's identifier, and what the
>   rules judge by -- the record's `hardware_configuration`, the declared
>   file's `microcode`. A record that says neither is refused, naming the
>   build to make again; a declared file without an acknowledgement
>   acknowledges nothing, and every rule is judged all the same.
> - **Open, by 2026-12-29: one reading of a disk's facts.** The disk's
>   record reads its facts as `disk::Reading`, the judge's as
>   `fact::Reading`; `fact::Reading` stays and `disk::Reading` goes, with
>   one set of words (`not-reported`, `error`, `host`), as the first block
>   of the next line (the coordinator's ruling of 2026-12-27). Built
>   2026-12-28: a disk's facts are `fact::Reading`s, each not known with
>   its reason -- an unread one's the file and its error, never what a
>   file says -- which its record line writes as every line of the record
>   writes a state, `not-reported:<why>`, `error:<why>` or `host`; the word
>   `unread` is gone.
> - **The update stays this decision's**: it refuses only a shortfall of
>   the minimum it adds.
>
> Built in M8.45; the devices without a driver (M8.46), error-correcting
> memory (M19.10) and an update that would lose a driver (M9.80) are rules
> of the same table, each its own row.

> **Amended 2026-12-31** (roadmap M4.202, attack-r33-4 and attack-r34-2;
> the coordinator's rulings of 2026-12-30 23:34 and 2026-12-31 03:25):
> **two facts and two rules more, and the record two lines longer.**
> The facts: whether memory is encrypted, and the kernel's use of AMD's
> SME, two facts of their own (`atomos_hardware::memory_encryption`: the
> processor's own CPUID answer for Intel's TME or AMD's SME, the running
> kernel's features in `/sys/devices/system/cpu/modalias` corroborated by
> that answer, and the platform security processor's `tsme_status` for
> AMD's TSME; the host's in a virtual machine) -- where SME is not in use
> and nothing says TSME, the encryption of memory is not reported and the
> kernel's use of SME known, never a known value that means "not known".
> AMD's Raven graphics are told among the graphics cards decision 0407
> reads (`atomos_hardware::graphics`), which read through the one reader
> of the PCI functions the parts read through too. Intel's TME said on means
> switched on and locked by the firmware: its bypass, which leaves the
> system's memory unencrypted, neither the kernel nor a confined reader
> reads. The rules:
> `memory-readable-after-reset`, held until acknowledged where the
> processor can encrypt memory and the firmware has it off, and the plain
> fact, no finding, where it cannot; and
> `graphics-refused-by-memory-encryption`, held where the kernel encrypts
> memory with SME and amdgpu refuses AMD's Raven graphics under it, as
> every image's line now asks for SME (`mem_encrypt=on`) -- its remedy,
> and the memory rule's beside a Raven, Transparent SME with SME off, as
> amdgpu reads the kernel's SME mask alone. It applies only to an image
> that carries a session on the machine's own screen, as the capability
> `graphics` is required (the coordinator's ruling of 2026-12-31 16:0x on
> review 2's decision 2): `fitness::Configuration` gains `desktop`,
> derived from `schema::desktop::carried`, carried in the build's record's
> `hardware_configuration` and the declared file's `desktop` line. The record writes
> `memory-encryption <state>` and `kernel-sme <state>` after the
> processor's flaws and before the disks. `Inventory::default()` says, of
> them too, what is known absent: no way to encrypt memory offered, so no
> SME the kernel uses.

> **Amended 2026-12-23** (the coordinator's fourth ruling on the owner's
> decision D-20261223-0641-3; [decision
> 0078](0078-the-tpm-anchored-minimum-version.md) as amended that day,
> roadmap M9.76): **an update is held to its own minimum on the machine as
> read** (`atomos_hardware::judged::judged_level`). What the version that
> runs needs was known on the machine only from the build's proof beside
> its UKI, which is removed; no image carries its own requirements, as
> they depend on the size of the UKI they would be written into. So the
> update refused only for a shortfall it *adds* (`judged::Update`,
> `for_an_update`) is gone: a version whose minimum the machine as read
> does not meet is refused before anything is written, and one whose
> machine was not read is held to nothing it has -- written only where it
> asks nothing of it -- the reason said at the highest priority.
> **The check at start is dropped**: `atomos-update-hardware.service`
> reads the machine and records it for the writer, and no longer holds the
> reading to the running version's minimum; it fails where the hardware
> could not be read or recorded, or where Secure Boot is off or in setup
> mode, each said at the highest priority. **The cost, stated**: a reader
> of atomos's that misreads a machine now refuses every update that asks
> what it misreads, the one that would mend the reader among them -- the
> case the comparison with the running version guarded against. The
> requirements stay signed in the update's manifest, `atomos publish`'s;
> the build's proof that carried them too is gone.

> **Amended 2026-12-26** (the coordinator's ruling of that day, keeping the
> owner's Q-513 and REQ-PLANE-14; the effect of foldtrain4's pin 67f493f77c,
> where the plane's machine in 8 GiB was held at start): **the image
> carries its floor, and the machine is held to it at every start.** The
> floor is what the configuration alone holds the machine to
> (`atomos_config::requirements::floor`): the Management Plane's machine's
> 16 GiB and its local `NVMe` disk of 256 GB, and nothing on any other
> machine. The updates module writes it into the image's own tree,
> `/etc/atomos/hardware-floor` (`atomos_hardware::requirements::FLOOR_IN_IMAGE`),
> as the two lines a manifest writes, the floor at both -- so it is signed
> with the UKI that verifies that tree. `atomos-update-hardware.service`
> holds the machine as read to it: a machine short of it, or whose floor
> does not read, fails the unit and says so at the highest priority, and is
> recorded for the writer all the same, as no update is refused for it. The
> figures that depend on the UKI's size stay unknown on the machine, as the
> ruling of 2026-12-23 above has it: the floor is no part of them, and the
> check at start compares nothing else.

## Context

Until now a build said one requirement, the memory to boot and run
(Q-289), in its summary alone; nothing held a machine to it. The floor of
the one machine type (Q-343, Q-405, [decision 0063](0063-one-machine-type.md))
was written in [the requirements](../requirements.md) by hand. The owner
decided on 2026-12-16 that every image carries what it needs of a machine,
derived and never written by hand, at two levels, in its signed manifest,
and that the installer, every update and `atomos doctor` hold a machine to
it with the same code.

## Decision

### One record, derived

- **Five dimensions**: memory (to boot, the peak, and to run), logical
  processors, capabilities, disks (a size each, largest first) and wired
  network ports. The capabilities are x86-64-v3; AES-NI with PCLMULQDQ,
  the carry-less multiplication AES-GCM's GHASH needs; VT-x or AMD-V; an
  IOMMU; TPM 2.0; UEFI; Secure Boot.
- **Two levels**: the *minimum*, refused; the *recommended*, below which
  each dimension is the warning `below-recommended-<dimension>` (category
  *the hardware*).
- **What every image needs at its minimum**: x86-64-v3, AES-NI with
  PCLMULQDQ, TPM 2.0, UEFI and Secure Boot, one processor, memory derived
  from the UKI, and a disk by the one rule below. Every processor of
  x86-64-v3 known has AES-NI; it is required all the same, said rather
  than assumed. The SHA extensions are no capability: nothing measured
  that atomos needs them.
- **One disk rule** for every disk of a machine: the larger of 20 GB
  (Q-405) and the fixed share of a boot disk -- the table, the ESP, both
  slots -- plus the smallest member a pool keeps on the disk. The `vm`
  target lays its one disk out at that size, the space beyond what it
  holds a hole in the file, so a virtual machine is held to the rule it
  was built by.
- **Derived in one place**, `atomos_config::requirements`: each part of a
  machine is a contributor -- a function of the configuration and of what
  the build made (the UKI's size, the fixed share of a boot disk) -- with
  the basis of each of its numbers said beside it. A part whose numbers
  wait for a measurement names the row that takes it (M3.14); a part not
  built yet contributes nothing and names its roadmap row (the IDS M5.58,
  containers M5.1, virtual machines M11.1, Ceph M5.10, monitoring M7.6): no
  number nobody measured. `docs/requirements.md` and the manual's
  requirements page end with the list, generated from it.
- **Its own crate**, `atomos-hardware`, a leaf: the requirements, the
  machine's hardware as its kernel and its processor say it
  (`Inventory::of`, `cpuid`), what carries a disk (`transport`), and the
  one comparison (`judged`). The updater on the device reads and compares
  with it, and it has none of the configuration's dependencies.

### The recommended level, tiered by the risk analysis

A shortfall of the recommended level is a warning of the catalogue, and
how it is said is the risk analysis's (Q-338), as for every warning: one
mechanism. Its weight is what runs short with the machine -- the traffic
it carries for others, and the data it keeps (`risk::below_recommended`).
Where the weight requires it, the installer refuses until the
configuration acknowledges the warning with a reason; below that it is
said, and installed.

The build's record carries the weight and every acknowledgement of the
hardware's warnings, with its reason (`hardware_warnings`), so that
`atomos doctor`, which reads the record and no configuration, says them as
the installer does -- grey, with the reason, where acknowledged.

A newer version that raises its recommended level is written with each
new shortfall said as a warning nobody acknowledged: the acknowledgements
are the configuration's at the build, and a machine cannot tell a raised
level from one its configuration answered. The warning says so; the
installer and doctor, which read the configuration's record, tell the two
apart.

### Signed

- The build's record (`<machine>.manifest.json`) carries `requirements`,
  and the build's summary shows both levels.
- The **update manifest** carries them as two lines after the UKI's and
  before `expires`, each named by its key -- `hardware-minimum boot <bytes>
  memory <bytes> cores <n> disks <bytes,...> ports <n> capabilities
  <word,...>`, then `hardware-recommended ...` -- under the signature, in
  both of decision 0078's purposes: the build's proof and `atomos
  publish`'s update (since 2026-12-23 the update's alone: the build's
  proof is removed). The reader takes each line by its key in its place,
  never by an absolute number, so a line added before them moves nothing.
  Each line has one way of being written; anything else is refused, and
  the recommended level below the minimum anywhere is refused.
- **A barrier on the way** ([decision 0098](0098-versions-pushed-without-a-management-server.md)):
  `atomos publish` signs each hop of a chain with its own requirements
  raised, in every dimension, to those of the version the chain ends at.
  A machine that cannot carry the version asked for refuses the first hop
  and stays where it was; it is never left on an intermediate barrier it
  can neither leave nor be told to leave.

### Held in three places, by the same comparison

- **The installer**, before it writes anything, holds *the machine the
  disks are for*. That is this machine only where every disk it writes is
  a device fixed in it; a disk that is a file, a disk carried by what
  anybody takes out -- USB, a card reader, Thunderbolt, FireWire, a
  removable medium, as `atomos_hardware::transport` reads it, the one
  definition the pools' check of their members reads (Q-370) -- or a
  command that says `--for-another-machine`, on either install path, makes
  it another machine's. Another machine's hardware is not judged here,
  and the installer says why and that its updates and `atomos doctor` on
  it check it. This machine below the minimum is refused; below the
  recommended level, as the risk analysis tiers it.
- **Every update, before it is written**, is refused only for a shortfall
  it *adds*: the machine as it is read, raised to the minimum the running
  version's proof signs -- the machine is running that version, so it
  carries it -- and judged against the new version. A reader that reads
  wrongly, or a record that could not be made, can then never lock a
  machine out of the update that fixes the reader. Where the reading
  contradicts the running version's minimum, or cannot be read, that is
  said at the highest priority -- the unit that reads fails, an alarm --
  and the update is written. One below its recommended level alone is
  written, each shortfall said as a warning. A refusal is said in the
  journal and counted as every refusal is, the running version untouched.
  *Amended 2026-12-23* (above): the version is held to its own minimum on
  the machine as read; the running version's minimum is not known and not
  taken into account.
- **`atomos doctor --image <uki>`**, on the machine: what it has beside
  what the image needs; exit 4 below the minimum; `--json`, its envelope
  the command's own (version 1).
- **At build time** a machine is checked only where its inventory is known;
  none is recorded yet (M17.3), so the build shows the profile alone.

### The unit that reads, on every image

`atomos-update-hardware.service` runs at every start on every image that
has administrators -- a machine that takes no push included, since what it
says is the machine's own. It removes the last record, reads the hardware
into `/run/atomos-update-hardware/inventory`, and holds the reading to the
minimum of the version that runs, as its proof signs it. A shortfall
there, Secure Boot not enforced, a record it could not write or a version
nothing proves is said; each but the last fails the unit, an alarm.
*Amended 2026-12-23* (above): the reading is held to no minimum here; a
machine not read or not recorded, and Secure Boot off or in setup mode,
fail the unit.

Every instance of each slot's writer, `atomos-update-push-<slot>@.service`,
wants the unit, starts after it and is shown the record read only. The writer
keeps decision 0063's confinement whole: it reads no hardware itself.

The unit itself keeps the baseline's `ProcSubset=pid`. Nothing in `/proc`
is read: the processor's capabilities come from the processor, by CPUID.

*Amended 2026-12-29* (roadmap M0.634, REQ-SEC-259): the one thing of
`/proc` the reading needs, the kernel's command line, which says whether a
`Vulnerable` line of the processor's flaws is the kernel's own
`mitigations=off`, is read by systemd as it starts the unit and handed to
it as a credential (`LoadCredential=kernel-command-line:/proc/cmdline`);
the unit itself still reads nothing in `/proc`, and where the copy is not
there such a line is unread, never judged.
`std::is_x86_feature_detected!` is not used, since the build's
`target-cpu=x86-64-v3` folds it to true. The bits are the psABI's list for
x86-64-v3, OSXSAVE standing for the operating system's support of AVX.
XCR0 is not read, since `xgetbv` is unsafe and atomos-hardware has no
`unsafe`, and a kernel of atomos's enables AVX's state on every processor
that has it.

Five claims of level 2 hold the unit on every booted image, each with a
breaker: the record is made and the machine held (`updates:hardware`,
broken by hiding the TPMs), Secure Boot's state read
(`updates:hardware_secure_boot`), the disks (`updates:hardware_disks`), the
memory (`updates:hardware_memory`), and the unit confined as decided
(`updates:hardware_confined`, broken by lifting `ProcSubset`). A processor
cannot be broken by a drop-in, and no claim pretends to. On a machine that
draws a session on its screen, a sixth holds the graphics cards
(`updates:hardware_graphics`, broken by hiding `/sys/bus/pci`; decision
[0407](0407-no-nvidia-graphics-in-atomos-1-0.md), 2026-12-27).

### Seeing the whole of /proc is said, and audited

The build's audit has a tenth rule: a unit of an image that keeps the
baseline (`NoNewPrivileges=yes`) has `ProcSubset=pid`, or says
`X-AtomosWholeProc=` -- which the systemd module writes only beside a
granted exception of CONTRIBUTING §15 that lifts it (the browser, the
journal's sealing). A new unit that lifts it unsaid fails the build.

### The machine's hardware, as its kernel and processor say it

- **Memory** is the memory blocks online (`/sys/devices/system/memory`)
  times their size: what the firmware hands over, as QEMU's `-m` and the
  installed modules say it. `MemTotal` is less by the kernel's own share,
  and would refuse a machine of exactly the size asked for. The reading
  overcounts in two cases and never undercounts. A virtio balloon without
  deflate-on-OOM shrinks `MemTotal` and not the blocks, so a ballooned
  virtual machine passes. With memory blocks of 2 GiB (machines of more
  than 64 GiB), a block only partly populated counts whole.
- **Processors** are `/sys/devices/system/cpu/online`.
- **The processor's capabilities** come by CPUID, as above.
- **The platform's capabilities**:
  - virtualisation: the kernel registered `kvm` (`/sys/class/misc/kvm`). It
    does not where the firmware disables VT-x or AMD-V, which `vmx` and
    `svm` in `/proc/cpuinfo` do not say alike.
  - an IOMMU: a group in `/sys/kernel/iommu_groups`. Debian's kernel
    enables Intel's by default (`CONFIG_INTEL_IOMMU_DEFAULT_ON_INTGPU_OFF`),
    as it does AMD's, and leaves only Intel's integrated GPU -- a display
    device on the root bus -- in a one-to-one domain, untranslated.
    `intel_iommu=on` would translate that GPU too; whether images set it
    is to be measured per hardware (the peripheral-security research, P5).
  - a TPM of `tpm_version_major` 2, and `/sys/firmware/efi`.
- **Secure Boot** is one of four states, read from the data bytes of the
  firmware's `SecureBoot` and `SetupMode` variables:
  - *absent*: no variable;
  - *setup mode*: no platform key, anybody's keys enrolled;
  - *off*;
  - *on*.

  The capability is the firmware having it, in any state: an installation
  is how the project's keys are enrolled, which takes setup mode. On an
  installed machine any state but *on* is said at the highest priority, by
  the unit that reads and by `atomos doctor`, and updates are not refused
  for it (the owner, 2026-12-17).
- **Disks** are the block devices that are a device's and are not carried
  by what anybody takes out, by the definition above.
- **Ports** are the interfaces that are a device's and are Ethernet. Not
  counted: a radio (`wireless`, `phy80211`), a modem (`DEVTYPE=wwan`), a
  virtual function (`device/physfn`), or a switch's conduit (`dsa`).
  Their names are recorded with every byte that is not printable ASCII,
  and the backslash, escaped as `\xNN`, since the kernel allows any bytes
  but `/`, `:` and white space.
- Each reader of text is fuzzed: `read_hardware` (the sysfs fields, the
  processor list, the record), `read_requirements` and
  `read_update_manifest`.

## Alternatives

- **The requirements beside the manifest, unsigned**: whoever stands between
  the update address and the machine could lower them and have a machine
  stage a version it cannot run. Signed with the rest, they cost two lines.
- **`MemTotal`** for memory: simpler, and wrong by the kernel's share, which
  varies with the kernel and the machine.
- **A second acknowledgement for hardware**: the warnings' mechanism and
  the risk analysis already say, tier, record and hold a reason; a second
  would be patchwork.
- **`/proc/cpuinfo` for the processor**: it needs `ProcSubset` lifted, a
  §15 exception nobody granted, for what CPUID says without it.
- **Refusing every update below the minimum as read**: a reader that
  misreads -- a kernel that names a file anew -- would hold every machine
  on the version whose reader is wrong, the fix included. The version
  that runs proves the machine carries its minimum. *Taken 2026-12-23*
  (the amendment above): with the proof removed, the version that runs
  proves nothing a machine can read, and this cost is accepted.
- **Refusing updates with Secure Boot off**: it would leave an exposed
  machine on an old version as well; the owner chose the alarm.
- **Judging the machine `atomos install` runs on** for every disk it
  writes: a stick written on a workstation for a gateway would be held to
  the workstation.

## Consequences

- A build of an atomos before this one has no requirements in its record;
  `atomos publish` and `atomos install` refuse it and ask for a build again
  (no compatibility before 1.0). A machine running a version from before
  the manifest's two lines cannot take one that has them: it is installed
  again, not updated.
- A manifest of twelve lines before its signatures.
- The recommended level is the minimum's in every dimension until
  measurements raise it; each contributor's basis says where its numbers
  come from, and those that wait for a measurement say for which.
- A machine whose firmware has Secure Boot and does not enforce it runs
  with an alarm, never silently.
