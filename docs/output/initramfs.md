# The initramfs

What the kernel unpacks into a tmpfs before anything else runs: `atomos-init`
as PID 1, the kernel modules for a squashfs under an overlay, the drivers
that find the system's slot on any disk and read it
through dm-verity -- below `modules`, with their own `modules.dep`,
`modules.softdep` and `modules.alias`, chosen from the disks' drivers and
atomos-init's declarations as roots (roadmap M15.71), about 2.5 MB ([the init](../boot/atomos-init.md#the-system-from-its-slot-through-dm-verity),
decision 0061) -- the image's own command line at
`atomos/cmdline` -- the bytes of the UKI's `.cmdline` again, where no boot
entry replaces them, which the init reads the root from and holds the
kernel's line to ([decision 0102](../decisions/0102-the-image-s-own-command-line.md),
[the init](../boot/atomos-init.md#the-images-own-command-line)) — and, first
of all, the processor's microcode, on a real machine whose project consents
to what is proprietary. The root filesystem is not in it: it lies in its slot on the disk
([decision 0061](../decisions/0061-the-system-on-partitions-of-its-own.md)),
on every machine (decision 0063).

**No shell, and no program but `atomos-init` and the loader and libraries
it names** (D-20261224-1352, Q-094 as amended): a root shell on a console is
root without a credential, and a machine whose version does not start gives
way to the version before by itself, then to the version before or its
atomos Setup chosen in the boot menu
([the init](../boot/atomos-init.md#if-it-fails-one-sentence-says-why-and-what-comes-next)).
A check of class S holds every program of the initramfs to `atomos-init`
and what it names (`crates/atomos-engine/tests/deliver.rs`, and on a built
image `crates/atomos-cli/tests/acceptance/building.rs`).

It travels inside the [UKI](uki.md) as the `.initrd` section, so it is never a
file on a disk anywhere.

## The format is not a choice

A **newc cpio archive**. That is the one format the
kernel's own unpacker understands, and has been since 2.6. A 110-byte header
of eight-digit hexadecimal fields, a NUL-terminated name, padding to four
bytes, the data, padding to four bytes, and a final entry named `TRAILER!!!`
that tells the kernel to stop.

We write it ourselves for the same reason we write the PE ourselves:
[§3](../../CONTRIBUTING.md) forbids invoking a command on a build path, so
`cpio`, `find | cpio` and `mkinitramfs` are all out. That is not much of a
loss — the format is smaller than the argument about which cpio implementation
the operator happens to have.

## What determinism means here

Every field that is not about content is fixed:

| Field | Value | Why |
| --- | --- | --- |
| `mtime` | 0 | A recorded clock makes every build differ from the last for no reason anybody can act on |
| `uid`, `gid` | 0 | The build machine's identity is not the image's |
| `nlink` | 1 | Hard links are not expressible here and claiming otherwise would be a lie in the header |
| inode | assigned in order | Sequential from the entries, not from the filesystem the files came off |

So the same tree gives the same bytes ([§13](../../CONTRIBUTING.md)), which is
what lets the same configuration built again give the same UKI, byte for
byte -- and so the same signature, the same update manifest and the same
measured boot a seal predicts.

## Parents are created for you

An archive whose files arrive before their directories unpacks into the wrong
shape, quietly. So every entry's parent directories are written first, mode
`0755`, once each however many entries need them.

A directory that is *declared* keeps the mode it was given — an explicit entry
is a decision, an implied one is a default:

```
run          declared 1777  ->  drwxrwxrwt
run/lock     implied        ->  drwxr-xr-x
```

## Written in place

The archive is written once, where it stays, straight into the image: its
entries, then the trailer.

## What is refused

| Refused | Because |
| --- | --- |
| A path with `.`, `..` or an empty component | The archive has no working directory for a relative name to be relative to |
| A trailing slash | An entry is a name, not a directory listing |
| The same path twice | The second would silently win |
| A path beneath a file or a link | Written as the directory the path needs, the file would lose its contents without a word |
| A file of 4 GiB or more | The header records a size in eight hexadecimal digits; this is the width of the field, not a policy |

A leading slash is *dropped* rather than refused: absolute is how people write
these paths and how they read them back, and the archive simply does not store
the slash.

## What is checked

The archive is read back by a newc parser written from the format description
rather than from the writer — a round trip against the writer's own inverse
would prove only that it agrees with itself. On top of that: the order in which
directories appear, that one directory is written once however many entries
need it, that nothing records the machine it was built on, and that the same
tree twice gives the same bytes.

Verified by hand against GNU `cpio` as well: it lists and extracts the archive
with the right modes, sizes, owners and symlink targets.

## It is not compressed, and that is measured

Most of an initramfs here is compressed already or must not be: the
kernel's modules are Debian's `.ko.xz`, and the processor's microcode, on a
machine that takes it the larger part of the archive (22.5 MB of a UKI of
40 MB, [decision 0061](../decisions/0061-the-system-on-partitions-of-its-own.md)),
is read by the kernel's early loader only from an uncompressed archive. When
this was measured the archive still carried the system's squashfs, at level
15, and compressing it again bought
**0.67 % for twenty-eight seconds of every build**
([measurement 0007](../measurements/0007-the-initramfs-compressor.md)) and cost
the machine the same work again at every boot; the system has since left it
for its slot. The writer once offered zstd at
level 19 behind a trait, and only the boot tests used it; they now build their
images the way a build does, and the compressor is gone.

## The microcode goes first

`kernel/x86/microcode/GenuineIntel.bin` and `kernel/x86/microcode/AuthenticAMD.bin`
are the first entries in the archive on every real machine whose project
consents to what is proprietary ([§12c](../../CONTRIBUTING.md), Q-521,
[decision 0118](../decisions/0118-one-consent-for-everything-proprietary.md)).
The kernel applies a microcode update before it does anything else, and
it finds one only in an **uncompressed** archive at the **start** of the initrd,
under exactly those names. The archive is uncompressed anyway (above), so one
archive is both — no second one prepended to it.

Each file is every update the Debian package ships, concatenated in name order,
which is what Debian's own initramfs hook does: the kernel picks the update that
matches the processor it finds, and the wrong vendor's file is inert. An image
that should carry them and lacks either is refused rather than shipped, because
the `kernel` module installs both there and an image without them is one in
which that step did not run.

A virtual machine's archive has none: Linux keeps its microcode loader off
under a hypervisor (`check_loader_disabled_bsp()` in
`arch/x86/kernel/cpu/microcode/core.c`), and the processor runs what its host
loaded. A project that writes `proprietary: false` has none either, and says
so by [`proprietary-left-out`](../warnings/proprietary-left-out.md).

## Related

- [The squashfs image](squashfs.md) — the system it finds on its slot
- [The UKI](uki.md) — where this ends up
