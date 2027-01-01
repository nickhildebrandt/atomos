---
type: reference
---

# Hardware for atomos

Before atomos installs a machine, it judges the machine's hardware against
the image: whether the image cannot run there, whether it can and something
must be acknowledged first, or whether all is well. `atomos install` does
it before it writes anything, and `atomos doctor --image` does it on a
running machine. [The requirements](requirements.md) say what every image
needs at its minimum; this page says what is judged beyond that, and what
no reader of the hardware can know.

## No false alarms

A finding about the hardware stands only where three things hold:

- a rule applies to the image, by what its configuration contains -- never
  by a role the machine is given;
- the rule cites its source, quoted with its place;
- every fact the rule reads is known: read where it is authoritative, and
  corroborated where one source can be wrong.

A fact can be in one of four states. It is **known**. It is **not
reported**: the platform, a driver or the firmware does not say it. It is
**unreadable**: a file was there and could not be read, which is said as
a warning naming the file. Or it is **the host's**: on a virtual machine,
what only the host can say, such as the processor's flaws. A fact that is
not known is judged neither way. It is said once, as not judged, and only
where a rule that applies needed it.

So a virtual machine is never told that its processor is vulnerable. Its
kernel may say so -- an Azure VM's says three flaws are `Vulnerable`,
because the hypervisor hides the microcode -- but that is the host's to
answer.

The flaws are read from the kernel that runs. A real machine's image
carries the processor's microcode; a virtual machine's carries none, as
its host loads it. Where a real machine's image is the system that runs
-- the installed machine, or the project's installer medium, which starts the
image's own UKI -- its microcode is loaded and the flaw is still open: it
is a finding like any other, and it tells you to update the machine's
firmware. Where another system runs, the flaw is not judged yet, and
atomos names the command that judges it: `atomos doctor --image` on the
machine once it runs the image. atomos tells which system runs by its
identity, the image's name and version that `/etc/os-release` holds,
never by guessing.

## Memory encryption

A sleeping or a running machine holds every key and your open files in
memory. Whoever resets it into a program of their own, or takes a memory
module out, can read them -- unless the processor encrypts memory under a
key it makes at each power-on and never shows. Intel's processors call it
Total Memory Encryption (TME), which the firmware switches on; AMD's call
it Secure Memory Encryption (SME), which atomos asks the kernel for on
every image, and Transparent SME (TSME), which the firmware switches on.

Where the processor can encrypt memory and the firmware has it off,
atomos holds the installation until the machine's file acknowledges it,
`memory-readable-after-reset`, and names the setting to switch on in the
firmware. Where the processor cannot, atomos says so and holds nothing: no
setting can change it. A virtual machine's memory is its host's to
encrypt, and is judged neither way. On AMD's Raven graphics (in some Ryzen
2000 and 3000 processors with graphics), the kernel's GPU driver refuses to work
while SME encrypts memory; atomos holds that too,
`graphics-refused-by-memory-encryption`, for an image with a desktop or a
kiosk on the screen. Where the firmware offers
Transparent SME, switch SME off and TSME on: memory stays encrypted and the
driver takes the graphics. Where it does not, you choose which you keep.

Intel's TME counts as on where the firmware switched it on and locked it.
A firmware may also set TME's bypass, which leaves memory unencrypted;
neither Linux nor atomos can read that setting, so check it in the
firmware's settings yourself.

## What a finding asks of you

Each finding is one of the kinds every finding of atomos has
([warnings](../reference/warnings.md)):

- **refused**: the image cannot run here, and nothing is installed;
- **held**: the image runs, and the installation waits until the machine's
  file acknowledges the finding with a reason;
- **information**: said, and nothing waits.

You may acknowledge a held finding before the machine is read, from what
the build advises. Such an acknowledgement is refused only where the
installer reads facts that contradict it. A fact it cannot read, or a flaw
that a newer microcode may have mended since, never makes it wrong.

## What no reader can know

No file of the kernel's tells whether a machine stands in a locked room,
hangs on one power feed or on two, or runs behind a UPS. These are yours
to provide, and they matter most for a machine others depend on.

- **Physical security.** A server relies on physical security: a locked
  rack and room, and access control. Whoever can open the machine can
  take its disks, its TPM and its time.
- **No machine has a start PIN.** No machine asks for a PIN when it
  starts, and no setting makes it ask. Today a person's data has no key of
  its own yet and opens with the machine's, and a disk taken out gives
  what its pools hold unless a pool is written `encrypted: true`. Once
  04-encrypteddefault and 39-personkeys have landed, this holds. After a
  power cut every machine starts by itself, its vault opened by its TPM,
  and the data of its persons stays closed until each of them signs in
  (roadmap M6.27). What atomos claims against a stolen machine, and
  nothing beyond it, is said in [Encryption at
  rest](../foundations/storage/encryption-at-rest.md). [A lost or stolen
  device](../guides/secrets/a-lost-or-stolen-device.md) says what to do
  when a machine is lost or stolen.
- **Power.** Give a machine others depend on two power supplies on two
  separate feeds, two switches, and an uninterruptible power supply (UPS).
- **A network that blocks UDP.** A machine of atomos reaches its project
  over UDP, on WireGuard's port. On a network that blocks UDP, atomos
  reports the network by name. There is no way round it, and atomos 1.0
  supports no further protocol.

## Advice for buying

What the rules imply, said once for whoever buys a machine for atomos:

- A machine others depend on wants memory with error correction (ECC) that
  this kernel can see. That is AMD Ryzen or EPYC with ECC modules on a
  board that enables it, Intel Xeon Scalable, or Xeon E-2100 and E-2200.
  Intel W680 and Xeon E-2400 run ECC, but the kernel of atomos does not
  report it yet. They are not judged, so you get no warning and no
  confirmation either.
- Disks with conventional magnetic recording (CMR), such as WD Red Plus
  and Red Pro, Seagate IronWolf, Toshiba N300, as their makers list them.
  Avoid shingled recording (SMR) in a pool.
- A host bus adapter (HBA), not a RAID controller.
- Network cards whose drivers are part of the Linux kernel.
- The newest firmware of the machine's maker, which brings the processor's
  microcode its mitigations need.
- A processor that encrypts memory, with the firmware's setting for it
  (Intel's Total Memory Encryption, or AMD's Secure Memory Encryption).

A machine below the image's minimum learns it before any disk is planned:
the refusal comes first.
