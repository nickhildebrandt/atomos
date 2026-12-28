# 0308 -- The hardware's parts, read from the kernel

**Date:** 2026-12-23 · **Status:** amended 2026-12-28 by 0416 (M9.9's
question answered: no firmware is updated before 1.0; below); accepted
2026-12-23, the implementation
details of roadmap M17.3's reader, decided by the developer session within
Q-594, Q-497, Q-319 and Q-630; the departures from the row named below
settled by the coordinator, 2026-12-23, on the owner's standing rules ·
**Paragraphs:** §3, §5d rule 28, §7 ·
roadmap M17.3, M8.40, M9.9 · [decision
0099](0099-hardware-requirements-per-image.md) · [decision
0046](0046-cyclonedx-only.md) · **Amended by:**
[0416](0416-no-firmware-updates-before-1-0.md)
(M9.9's reopened question: no firmware updated before 1.0; the record
shows the version and claims nothing about newer or unsafe ones)

## Context

Every machine keeps a record and a history of its hardware, every change
with its serial numbers, logged, centralised and evaluated in Grafana, and
its firmware's versions are tracked (Q-594, the owner, 2026-12-20). Roadmap
M17.3 reads it from the kernel -- DMI and SMBIOS, PCI, USB, disks,
batteries, network, TPM, firmware -- reports changes alone, and gives each
device a hardware bill in CycloneDX. The peripheral research (§10.3) asks
for one reader beside decision 0099's inventory, so that the hold of
unknown parts (M8.40) and the fleet's record read a machine one way. What a
record holds, how it is written, how a change is told and where firmware
versions come from were open.

## Decision

**One reader, in the crate of what a machine has.** `atomos_hardware::parts`
reads each part under a root it is handed, as `inventory` does, and
`Parts::of` is the one function M8.40's hold and the fleet's record read a
machine with. `atomos-hardware` stays a leaf: the SHA-256 it digests the
Secure Boot databases with is handed to it by its caller, the one
cryptography library's (decision 0074), as the processor's answer to
CPUID is.

**A part is what it is, never how it is doing.** The record holds the
platform's maker, model, board, chassis, serials and firmware; each
processor package with its microcode; each memory module (SMBIOS type 17:
place, size, type, speed, maker, serial, part number); each PCI function
-- a network card among them, by its class and driver --; each USB device
of the machine's own; each disk of the machine's own (model, serial,
firmware revision, size); each battery of the system's in its slot; each
TPM; the Secure Boot databases; the firmware the platform lists as
updatable; and the firmware's settings, read and never written (the owner,
2026-12-18). A battery's remaining capacity and cycles, a disk's wear, a
temperature, how many threads are online and an address the system set
are readings or choices of the moment (M7.3, M17.13): a record that held
them would report a change that is none.

**A part is keyed by what stays.** A disk by its identity, since the kernel
names disks in the order they answer; a PCI function by its address, a USB
device by its port path, a processor by its package, a memory module by its
SMBIOS entry. A device a person plugs in is theirs and no part of the
machine, as an external disk is none (decision 0099's transport rule): a
USB device in a port the firmware calls removable, and anything below a PCI
function or USB port the kernel marks `removable` -- a Thunderbolt or USB4
dock's bridges, its controllers and network cards, an external graphics
card, the USB devices on a dock's controller; a peripheral's battery
likewise.

**A disk's identity has one reader.** Decision 0099's `inventory::Disk`
carries each disk's identity -- its serial; for an `NVMe` namespace, the
controller's serial with the namespace's NGUID, else its EUI-64, else its
namespace number -- and `parts` takes its disks from it, so that the
inventory and the record never name one disk two ways. Two disks that say
one identity are both kept, each keyed by its identity and its kernel name
(`<identity>@<name>`), and the repetition is said as a warning naming both;
neither overwrites the other (review decision 4(a)).

**A processor by the one CPUID answer it has.** CPUID's vendor, brand,
family, model and stepping are those of the processor the reading ran on; a
board with several sockets gives its other packages the same. Each
package's microcode is its own.

**One form, closed.** A record is a line a value, `<kind> <key> <field>
<value>`, the kinds and each kind's fields a closed list, keys and values
written as decision 0099's record writes a name (each byte that is no
printable ASCII, the space and the backslash as `\xNN`), in one order. The
reader refuses any other spelling at its line, so that one machine's parts
have one text (fuzz target `read_hardware_parts`).

**A change names its part.** `parts::changes` says each part removed, each
part added, and each field of a part both readings have that differs --
with the part's identifying fields (its serials and UUID), so that a disk
replaced by one of the same model is the one removed and the other added,
each with its serial. The history is the sequence of changes, one event per changed
field (fleet-management-complete §4.1). A part marked unread (below) is
never said removed or changed, and `Parts::keeping(last)` keeps an unread
part's fields from the last record, so that a file that failed once costs
no false event.

**Firmware versions from the kernel.** The system firmware's version and
date from DMI, the microcode each package runs, each disk's firmware
revision, and the ESRT: the firmware's own table of what it can update, by
the class GUIDs LVFS keys its releases by -- the versions fwupd's UEFI
capsule plugin reads, read without fwupd, which no image carries (below).

**Secure Boot by digest and fingerprint.** Each of `PK`, `KEK`, `db` and
`dbx` is recorded by the SHA-256 of its data -- so that a fleet tells a
current `dbx` from an old one -- its signatures and certificates counted,
and the generations of Microsoft's authorities it holds (2011, 2023) --
trusted in `PK`, `KEK` and `db`, revoked in `dbx` -- each
authority known by the SHA-256 of its certificate as Microsoft publishes it,
never by the name in a certificate anybody can write.

**An unread part is marked, never the reading refused.** Every kind's last
field is `unread`, the path of the file that failed: a file that is there
and cannot be read, or says what its writer never writes, marks its part
unread, and a kind whose directory cannot be listed is marked unread as a
whole, by a line with an empty key. The reading returns a warning for each,
naming the file and the error, for the journal: a fault is detected and
said, never repaired, and a record that left a part out silently would
report it removed. Only a record over its bound of 4 MiB still refuses the
reading (review decision 5(b); detect and warn, the owner, 2026-12-23).
The serials, the SMBIOS entries and the ESRT are root's (mode 0400, read
on the build VM on 2026-12-23), so the program that reads a machine holds
`CAP_DAC_READ_SEARCH` while it runs, a oneshot (fleet-management-complete
§4.1, Q-497).

**The hardware bill is the record in CycloneDX 1.7.** `Parts::bill` makes
the machine the bill's subject and each part a `device` or `firmware`
component, every field a property `atomos:hardware:<field>`; it carries no
time, so the same parts make the same bill.

**Amended 2026-12-27** (cyclonedxone, roadmap M4.242; D-20261226-2153,
each core technology once): the bill is made of CycloneDX's form,
`atomos-cyclonedx-form`, and written by its one writer, the image's bill's
too; `Parts::bill` returns that form's `Document`, and the crate's own
types of a bill are gone. `atomos-hardware` links that leaf, on serde and
atomos-json, and beside it only `atomos-error`, the leaf every crate may
reach: it still reaches no cryptography, which is what "stays a leaf"
above keeps.

## Departures from the row

Each departure says what the row says, what was built and why; the two
the block's report raised -- fwupd and a person's devices -- were
settled by the coordinator, 2026-12-23, on the owner's standing rules.
Nothing here waits for the owner.

- **fwupd is not run.** The row says "firmware through fwupd" and
  "`fwupdtool` without a resident fwupd daemon". atomos's code may not
  start it (§3), and a unit that did would bring fwupd and what it links --
  GnuTLS through libjcat and libcurl-gnutls, libxmlb, libarchive, the modem
  libraries -- into every image, which the base of 2026-12-23 takes GnuTLS
  out of and the Debian exit (decision 0300) would have to build. The ESRT
  gives the versions LVFS matches for the system's firmware and the devices
  it updates by capsule. Ruling (the coordinator, 2026-12-23, on the owner's
  standing rules): firmware is read from the ESRT and the kernel's files,
  and fwupd is not added to images. The management engine's, a network
  card's or an SSD's firmware through fwupd's other plugins is not read;
  M9.9, which updates firmware through `fwupdtool`, is reopened on the same
  tension and reads its versions from this reader's ESRT either way.
- **No network adapter part yet.** A network card is recorded as its PCI or
  USB function. Its permanent address is the kernel's through rtnetlink
  (`IFLA_PERM_ADDRESS`) alone: sysfs's `address` is the one the system set
  where NetworkManager randomises it, which would flap. When it is read, it
  is recorded as it is, not hashed as the research (§4.1) proposes "for the
  directory's join": a 48-bit address whose maker's prefix is public is
  reversed from its hash in seconds, so a hash protects nothing and costs the
  join.
- **A person's devices are not recorded** (above). The row says "PCI, USB"
  without a bound. Built first: USB devices in ports the firmware calls
  removable left out. Ruling (the coordinator, 2026-12-23, on the owner's
  standing rules; finding 1 of the block's review): own hardware only, so
  that anything below a PCI function or USB port the kernel marks
  `removable` is left out too -- a Thunderbolt or USB4 dock's bridges,
  controllers and network cards, an external graphics card, the USB
  devices on a dock's controller. The marks are the firmware's and the
  kernel's and not always right (peripheral-security §4.2): a person's
  device in a port called `fixed` or `unknown` is recorded, and M8.40's
  hold, not this record, is where a device that should not be there is
  found.
- **One CPUID for every package.** The row asks for each processor. The
  reader asks CPUID on the processor it runs on, so a board with several
  sockets records the same vendor, brand, family, model and stepping for
  each package; each package's own answer needs a reader pinned to it,
  which the program of the block inventory2 can do and a library under a
  root cannot.
- **No location.** Nothing the record holds says where a machine is: no
  network it sees and no position (Q-630).

## Consequences

The program that runs the reader on every machine -- at every start once
the devices have settled, and on a change of them, keeping the last record,
writing each change to the journal and the record where `atomos-node`
reads it -- the heartbeat's digest, the QEMU claim and the bill through
`atomos export` (M7.27) are the block inventory2's, the program half of
the row, which also writes the reading's warnings -- an unread part, two
disks saying one identity -- to the journal, keeps an unread part's last
fields through `Parts::keeping`, and pins a reader to each package of a
board with several sockets for its own CPUID; the history evaluated in
Grafana and the firmware's known vulnerabilities (LVFS's metadata matched
against the ESRT's GUIDs and versions) are the plane's (M7, M9.9). RAPL's
counters, root's like the serials, are energy readings (M17.35), no part.
No image carries fwupd for the record: the firmware's versions are this
reader's, and whether M9.9 brings `fwupdtool` to update firmware is that
row's question, reopened. A disk's identity changes in one place,
decision 0099's inventory, for the build, the installer and the record
alike. A TPM's manufacturer and endorsement certificate are the
TPM's to answer (M18.4); an adapter whose address the system set gets its
permanent one through rtnetlink (`IFLA_PERM_ADDRESS`), and a network card's
firmware through ethtool, when the program that reads them holds a netlink
socket.

**Amended 2026-12-28** ([decision 0416](0416-no-firmware-updates-before-1-0.md);
the owner, 2026-12-28 03:20, D-20261228-0320-2): M9.9's question is
answered: no firmware is updated before 1.0, by fwupd or any other way; a
BIOS is updated at the machine, by its maker's way. This reader's versions
are what atomos says about firmware until then: the record shows the
version a machine has and claims nothing about a newer or an unsafe one,
so the firmware's known vulnerabilities above are no longer the plane's
before 1.0.
