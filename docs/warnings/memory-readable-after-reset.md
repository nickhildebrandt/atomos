# memory-readable-after-reset

**The memory is not encrypted where the processor can encrypt it.** ·
Category: the hardware · Kind: [held until
acknowledged](README.md#four-kinds) -- [acknowledged in the
configuration](README.md#acknowledging-a-finding), the machine's file;
`atomos install` writes nothing until it is.

## What it says

The machine's processor can encrypt its memory under a key it makes at
each power-on and never shows, and the firmware has it off. The finding
names the processor's way and what switches it on:

```text
warning[memory-readable-after-reset]: the memory is not encrypted, so that a reset into a program of a thief's own, or a memory module taken out, reads every key and every open file it holds: the processor has Intel's Total Memory Encryption (TME), and it is off -- switch Total Memory Encryption on in the firmware's settings
```

On an AMD processor:

```text
warning[memory-readable-after-reset]: the memory is not encrypted, so that a reset into a program of a thief's own, or a memory module taken out, reads every key and every open file it holds: the processor has AMD's Secure Memory Encryption (SME), and it is off -- switch Secure Memory Encryption, or Transparent SME, on in the firmware's settings
```

On an AMD processor beside AMD's Raven graphics, whose driver refuses them
under SME and not under TSME, for an image with a desktop or a kiosk on the
screen (an image that draws on no card is told the line above):

```text
warning[memory-readable-after-reset]: the memory is not encrypted, so that a reset into a program of a thief's own, or a memory module taken out, reads every key and every open file it holds: the processor has AMD's Secure Memory Encryption (SME), and it is off -- switch Transparent SME on in the firmware's settings, and Secure Memory Encryption off: amdgpu refuses AMD's card 1002:15dd at 0000:05:00.0, of AMD's Raven family, under SME, never under TSME, which encrypts memory all the same
```

It is raised where the machine's hardware is known: by `atomos install`
before it writes anything, and by `atomos doctor --image` -- never by a
build, which knows no machine's hardware ([the
requirements](../requirements.md), [decision
0099](../decisions/0099-hardware-requirements-per-image.md)). `atomos
doctor`'s summary says the fact on every machine, its row "Memory
encryption"; `lshardware` will say it once roadmap M24.41 builds its
summary.

## When it is raised, and when not

Only on a fact read where it is authoritative (D-20261224-0220), on every
machine of its own:

- **Intel's Total Memory Encryption (TME)** is the firmware's alone to
  switch on. The processor says it can (CPUID leaf 7, ECX bit 13); the
  kernel keeps its feature `tme` only where the firmware switched it on and
  locked it, and otherwise says `x86/tme: not enabled by BIOS` and drops it
  (Linux 7.3.10, `arch/x86/kernel/cpu/intel.c`:157-184). Judged whatever
  system runs. **Its bypass is not read**: firmware may switch TME on with
  its bypass (`TME_ACTIVATE` bit 31), which leaves the system's memory
  unencrypted; the kernel does not look at that bit, and the register is
  no file a confined reader reads. TME said on means switched on and
  locked by the firmware, nothing more.
- **AMD's Secure Memory Encryption (SME)** is the kernel's to switch on,
  where the firmware allows it: every image's command line asks for it
  (`mem_encrypt=on`, [hardening](../modules/hardening.md)), and the kernel
  keeps its feature `sme` only where it did. It is judged where the image
  runs -- the installed machine, or the project's installation medium, which
  starts the image's own UKI; where another system runs, it is said as not
  judged, naming `atomos doctor --image`.
- **AMD's Transparent SME (TSME)** is switched on by the firmware alone and
  hidden from the kernel; the platform security processor says it
  (`tsme_status`) where its driver reports security. Memory it encrypts is
  encrypted, whatever else is said. Where SME is not in use and nothing
  says whether TSME is on, the memory's encryption is not reported -- the
  kernel's use of SME is known all the same -- and it is said as not
  judged.

The kernel's word is read from its CPU modalias,
`/sys/devices/system/cpu/modalias`, and believed only where it agrees with
the processor's own answer on the features both say; a list that does not
is warned of as [`hardware-unread`](hardware-unread.md).

- **Never where the processor cannot encrypt memory.** Then the fact is
  said, "none", and nothing is held: no setting can mend it.
- **Never in a virtual machine.** Its memory is its host's to encrypt; the
  reading is the host's and is said once as not judged, never as a
  warning.

## Why it is held

A sleeping or a running machine holds every key -- the vault's among them
-- and its person's open data in memory. A thief who resets the machine
into a program of the thief's own, or takes a memory module out, reads
them: the firmware's clearing of memory at a reset is undone by rewriting
the firmware's settings. Where the processor encrypts memory under a key it
makes at each power-on and never shows, both read ciphertext. The remedy is
a person's: a setting of the firmware's.

## What to do

Switch the processor's memory encryption on in the firmware's settings --
"Total Memory Encryption" on Intel's machines; "Secure Memory Encryption"
(SMEE) or "Transparent SME" (TSME, on some machines "Memory Guard") on
AMD's; beside AMD's Raven graphics, for an image with a desktop or a kiosk
on the screen, Transparent SME with SME off, as amdgpu refuses Raven under
SME alone
([`graphics-refused-by-memory-encryption`](graphics-refused-by-memory-encryption.md))
-- and run `atomos doctor --image` again. Where the firmware offers
no such setting, acknowledge it with why this machine is right anyway. The
acknowledgement is the machine's configuration's:

```yaml
acknowledge:
  - warning: memory-readable-after-reset
    because: <why this machine is right anyway>
```

`atomos install` writes nothing until the warning is acknowledged. The
build's record carries the acknowledgement, so `atomos doctor` says it as
the installer does.
