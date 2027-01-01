# 0416 -- No firmware updates before 1.0: a BIOS is updated at the machine, by its maker's way

**Date:** 2026-12-28 · **Status:** accepted: the owner's (chat, 2026-12-28
03:20, D-20261228-0320-2, which replaces his D-20261228-0305-8 of 03:05,
itself replacing D-20261227-1912-5 of the evening before); what atomos says
about firmware until then, the carriers of a BIOS updated by hand and the
fwupd rows the coordinator's (2026-12-28), recorded by the block
firmwarerecord; the note of 2027-01-01 on `old_microcode` the
coordinator's (decisions-r22 N2 (4), ruled 2026-12-30), recorded by the
block microcodefloor · **Paragraphs:** §6a, §11e, §12 · **Evidence:** the
studies firmwareupdates (2026-12-27) and firmwareregistry (2026-12-28),
kept outside the repository · roadmap M9.9, M17.3, M9.64 · **Amends:**
[0308](0308-the-hardware-s-parts-read-from-the-kernel.md) (its open
question on M9.9: no firmware is updated before 1.0),
[0075](0075-the-vulnerability-scan.md) (a firmware is no finding before
1.0), [0162](0162-one-software-advisory-step.md) (the step reads no
firmware before 1.0)

## Context

Under atomos lies each machine's firmware -- the mainboard's BIOS (UEFI)
with its embedded controller and management engine, a disk's, a graphics
card's -- and it receives security fixes. Decision 0308 reads its versions
from the kernel and kept fwupd out of every image; M9.9 asked how atomos
would update it. Two studies answered with designs: firmwareupdates
(2026-12-27) an updater of atomos's own fed from LVFS, handing capsules to
the firmware at the next start; firmwareregistry (2026-12-28) a registry of
the project's own, filled by an administrator with the makers' files. The
owner took the first at 19:12, replaced it by the second at 03:05, and
replaced that at 03:20: a mainboard's BIOS update is done by hand, and
anything beyond it needs an integration thought through to the end, which
is not 1.0's.

## Decision

1. **Nothing updates firmware before 1.0.** No connection to LVFS, no
   registry of the project's own, no capsule, and no NVMe, graphics or
   peripheral firmware. A BIOS update is done at the machine, by its
   maker's way. The question is looked at again after 1.0; the two
   studies are where it starts (above), and nothing of them is copied
   here.

2. **What atomos says about firmware until then: the version a machine
   has, nothing more.** The hardware record (decision 0308) shows the
   system firmware's version and date, each processor's microcode, each
   disk's firmware revision and the ESRT's entries, as the kernel gives
   them. atomos claims nothing about a newer or an unsafe version: no
   advisory feed reads firmware (decisions 0075 and 0162 as amended here),
   and no finding, warning or dashboard says that a firmware is old or
   affected.

3. **A machine comes through a BIOS updated by hand.** A person may update
   the BIOS at any time; each thing that meets the machine then has its
   carrier:
   - **The sealed vault and keys when the measured start changes** (PCR 7,
     decision 0065 as amended, 0258): the machine runs on without secrets,
     with an alarm (Q-499, M7.34; the block vaultdegraded, built and handed
     2026-12-24); the change is read
     from the firmware's event log and shown whole, an administrator
     authorises it by permission alone (D-20261227-1912), and the journal's
     anchor tells the unsigned start (the brief 06-firmwarepcr7, cut down to
     this case).
   - **A start order or Secure Boot keys the update reset**: Setup from the
     medium enrols the project's keys again where the firmware is in setup
     mode, and says what to set where it is not (the brief 05-bootkeysets).
   - **The person before the update**: the manual's page *Before you update
     the BIOS* says what to have at hand -- the recovery key and the Setup
     medium -- and what the machine does afterwards. The page stands
     planned in the manual from this decision; it is written when the
     start it describes works, by 06-firmwarepcr7, which builds that start's
     last part.

4. **fwupd's facts of Debian.** The generated tables of Debian's archive
   (`program-behaviour.tab`, `package-accounts.tab`) keep fwupd's rows:
   they are measured facts of the archive, never edited by hand, and go
   with the Debian path. The authority model's hand-written right for
   fwupd's actions goes: no image carries the program.

## Note of 2027-01-01: the kernel's `old_microcode`, kept true at the build

Since Linux 6.15 the kernel says `Vulnerable` in
`/sys/devices/system/cpu/vulnerabilities/old_microcode` where an Intel
processor runs microcode older than the kernel's own table names for it
(`arch/x86/kernel/cpu/microcode/intel-ucode-defs.h`). Said by fitness's
`processor-vulnerable` (M8.45), which reads that directory whole, it
would amount to saying a firmware is old, which point 2 rules out. It
never is said: the kernel's step holds the Intel microcode every real
machine takes to the table of the line's kernel at the build, and an
image whose microcode that kernel would call old is not built (roadmap
M8.45, `atomos_kernel_firmware::minimum`). So `old_microcode` stays one
of the kernel's lines like any other, with no exception, and it is kept
true by the build -- never reported as an old firmware. What is judged is
what can run an image (decision 0301): an Intel processor of family 6
from Haswell on, or of a family above 15. The kernel keeps no such table
for AMD's processors. A virtual machine's host loads the microcode, and
the kernel judges none there.

The bound by the processor level is kept as the review of microcodefloor
recommended (2027-01-01, its decision 1, option a), the coordinator's
ruling pending: the brief's words would judge every processor the table
names, and Linux 7.3.10's table holds eleven of them -- Prescott's
0f-04-07 and 0f-04-0a by its family-15 model wildcard, the Pentium II's
06-03-02 to an update carrying the OverDrive processor's signature -- to
what no release of Intel's meets; none of them can run an image (decision
0301), so none reads `old_microcode` on one.

## Alternatives

- **atomos's own updater fed from LVFS** (the study firmwareupdates, about
  33 work-days): taken at 19:12, replaced at 03:05.
- **A registry of the project's own, filled by an administrator** (the
  study firmwareregistry): taken at 03:05, replaced at 03:20.
- **The Windows Update catalogue as a second source**: out for good
  (D-20261227-2310).
- **fwupd built from source**: GLib in every image after decision 0393, and
  a second XML, cabinet and signature reader beside atomos's
  (D-20261226-2153).

## Consequences

- M9.9 leaves the road to 1.0 and keeps its row; REQ-UPDATE-159 and
  REQ-SIGN-45 are superseded here; the first wave's window no longer
  mentions firmware (M9.64, REQ-UPDATE-152).
- A firmware fix reaches a machine only when a person applies it at the
  machine; atomos neither prompts for it nor knows that one exists.
- Taking the question up again after 1.0 starts from the two studies, the
  hardware record's versions and the carriers of point 3, which an updater
  would need as well.
