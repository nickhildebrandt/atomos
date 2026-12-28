# processor-vulnerable

**The processor has a flaw the kernel leaves unmitigated.** · Category: the
hardware · Kind: [held until acknowledged](README.md#four-kinds) --
[acknowledged in the configuration](README.md#acknowledging-a-finding), the
machine's file; `atomos install` writes nothing until it is.

## What it says

The machine's kernel says, for one flaw of its processor or more, that the
processor is affected and no mitigation is in effect, and names each flaw
with what the kernel says of it -- one finding for the processor, every
flaw in it:

```text
warning[processor-vulnerable]: the kernel says the processor is affected, and no mitigation in effect, by spec_store_bypass (Vulnerable)
```

Where a flaw lacks microcode on the image that runs, it says what that
means and what mends it:

```text
warning[processor-vulnerable]: the kernel says the processor is affected, and no mitigation in effect, by tsa (Vulnerable: Clear CPU buffers attempted, no microcode) -- the image's microcode is loaded and lacks the fix: update the machine's firmware to its maker's newest; until then the flaw stays open, and a program on the machine may read what another keeps
```

It is raised where the machine's hardware is known: by `atomos install`
before it writes anything, and by `atomos doctor --image` -- never by a
build, which knows no machine's hardware ([the
requirements](../requirements.md), [decision
0099](../decisions/0099-hardware-requirements-per-image.md)).

## When it is raised, and when not

Only on a fact read where it is authoritative (D-20261224-0220): each line
the kernel writes in `/sys/devices/system/cpu/vulnerabilities` that begins
with `Vulnerable` -- in the kernel's own words (its ABI,
`Documentation/ABI/testing/sysfs-devices-system-cpu`), "CPU is affected and
no mitigation in effect". The lines are the running kernel's: where it
was started with `mitigations=off`, they say that, and the flaws are not
judged. atomos sets no `mitigations=off`, so on it such a line is the
processor's, or the microcode's that runs now. The command line is read
only where a line says `Vulnerable`: from `/proc/cmdline` by `atomos doctor`
and `atomos install`, and by the updater's hardware unit and atomos Setup
from the copy systemd hands each, since their units' `ProcSubset=pid` hides
`/proc/cmdline`; where it is not there, the flaws are unread, never judged as if the kernel had been
started with its mitigations on.

- **Never in a virtual machine.** Its processor is its host's, and what the
  guest's kernel says of it is the host's to answer: an Azure VM's kernel
  says three flaws `Vulnerable`, two of them for want of a microcode the
  hypervisor hides. Any sign of a hypervisor makes the machine a virtual
  one -- the processor's hypervisor bit, the kernel's `/sys/hypervisor`,
  Hyper-V's bus, a hypervisor's name in the firmware -- and the flaws are
  then said once as not judged, never as a warning.
- **A flaw the kernel says lacks microcode is judged where the image
  runs.** It lacks the microcode that runs now. On a machine whose project
  writes `proprietary: false` it is
  [`proprietary-left-out`](proprietary-left-out.md)'s: one root cause, one
  finding ([decision 0154](../decisions/0154-one-taxonomy-of-findings.md)).
  Where the project takes the microcode and the image runs -- the
  installed machine, or the project's installation medium, which starts the
  image's own UKI -- the image's early microcode is loaded and the flaw is
  still open: it is raised like any other, with what mends it. Where
  another system runs, it is said as not judged, naming the command that
  judges it: `atomos doctor --image` on the machine once it runs the
  image. Whether the image runs is told by the running system's identity,
  the `IMAGE_ID` and `IMAGE_VERSION` that `atomos-init` writes into
  `/etc/os-release` from the measured image, against the build's record --
  never guessed from `proprietary: true`; an identity that is not known is
  another system's.
- **Not where the kernel lists no flaws**: then nothing is known, and the
  flaws are said as not judged, with why. A file of the list that cannot
  be read is warned of as [`hardware-unread`](hardware-unread.md).

## Why it is held

A program on the machine may read what another program, or the kernel,
keeps -- a key among it. It is a limit of this processor or of its
firmware, not of atomos: the kernel and the microcode the machine runs have
no mitigation for it.

## What to do

Update the machine's firmware to its maker's newest, which usually brings
the microcode the mitigation needs, and take the processors' microcode in
the project (`proprietary: true`); or use another machine. Where neither is
possible, acknowledge it with why this machine is right anyway. The
acknowledgement is the machine's configuration's:

```yaml
acknowledge:
  - warning: processor-vulnerable
    because: <why this machine is right anyway>
```

`atomos install` writes nothing until the warning is acknowledged. The
build's record carries the acknowledgement, so `atomos doctor` says it as the
installer does.
