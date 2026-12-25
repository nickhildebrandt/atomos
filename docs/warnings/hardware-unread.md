# hardware-unread

**A fact of the machine's hardware could not be read.** · Category: the
hardware · Kind: [operational](README.md#four-kinds) -- recorded and shown,
never acknowledged: it is about one reading of one machine, which nothing
in the configuration can answer for.

## What it says

A fact of the machine's hardware that its image or one of the hardware's
rules needed was there and could not be read, or said what its writer
never writes. The finding names each such fact, what needed it, the file
and the error:

```text
warning[hardware-unread]: the processor's flaws, for processor-vulnerable: could not be read: /sys/devices/system/cpu/vulnerabilities/mds cannot be read: Permission denied (os error 13)
```

It is raised where the machine's hardware is read: by `atomos install`
before it writes anything, and by `atomos doctor --image`.

## Why it warns

A fact that could not be read is not known, so it is judged neither way:
it neither meets what the image needs nor falls short of it, and no rule
raises a finding on it (D-20261224-0220,
[decision 0099](../decisions/0099-hardware-requirements-per-image.md)). A
failure is detected and said, never repaired
([decision 0308](../decisions/0308-the-hardware-s-parts-read-from-the-kernel.md)):
staying silent would leave the fact unjudged with nobody knowing why.

A fact that the platform simply does not report, or that is a virtual
machine's host's, is no failure: it is said once, neutrally, as not
judged.

## What to do

Read the error. A permission error means the command did not run as root;
a file that says what the kernel never writes points at the kernel or a
driver. Run `atomos doctor --image` again once it is mended, to have the
fact judged.
