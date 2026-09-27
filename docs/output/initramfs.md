# The initramfs

What the kernel unpacks into a tmpfs before anything else runs: `atomos-init`
as PID 1, the handful of kernel modules needed to reach a squashfs on a loop
device, the root filesystem itself — and, first of all, the processor's
microcode.

It travels inside the [UKI](uki.md) as the `.initrd` section, so it is never a
file on a disk anywhere.

## The format is not a choice

A **newc cpio archive**, optionally compressed. That is the one format the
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
what lets the UKI baked into a live image be bit-identical with the one shipped
beside it.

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

## The compressor is behind a trait, and that is not an invitation

zstd is linked, not written
([decision 0008](../decisions/0008-link-libzstd.md)). The trait exists so the
writer can be exercised without compressing anything, and so a test can watch
what the compressor is handed. It is not a configuration point: there is no
field anywhere that selects a compressor, and there is not going to be one
([§11b](../../CONTRIBUTING.md)).

`Stored` is the implementation that does not compress. It is for tests, and for
the one real case where it is right — an archive the kernel unpacks from memory
anyway, where compression costs time at boot to save nothing at rest.

### The level is 19, and not because higher is better

Level 19 is the highest that stays inside zstd's ordinary range, with a window
of eight megabytes. Everything above it is the *ultra* range, which widens the
window past what a decompressor is obliged to allocate — and the decompressor
here is the kernel's, unpacking the archive before anything else has run. A
smaller image that some kernels cannot unpack is not a smaller image.

Within that range the answer is the top of it, because build time is cheap and
`.efi` size is not. The window the frame actually records is asserted in the
tests, so a later change to the level cannot quietly cross that line.

## What is refused

| Refused | Because |
| --- | --- |
| A path with `.`, `..` or an empty component | The archive has no working directory for a relative name to be relative to |
| A trailing slash | An entry is a name, not a directory listing |
| The same path twice | The second would silently win |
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

The writer ships zstd at level 19 and the archive atomos builds does not use
it. Almost all of an initramfs here is the squashfs, which was already
compressed at level 15; compressing it again buys **0.67 % for twenty-eight
seconds of every build**
([measurement 0007](../measurements/0007-the-initramfs-compressor.md)) and
costs the machine the same work again at every boot. This is the case the
`Stored` compressor was written for, and the first one to turn up.

## The microcode goes first

`kernel/x86/microcode/GenuineIntel.bin` and `kernel/x86/microcode/AuthenticAMD.bin`
are the first entries in the archive, on every image ([§12c](../../CONTRIBUTING.md),
Q-068). The kernel applies a microcode update before it does anything else, and
it finds one only in an **uncompressed** archive at the **start** of the initrd,
under exactly those names. The archive is uncompressed anyway (above), so one
archive is both — no second one prepended to it.

Each file is every update the Debian package ships, concatenated in name order,
which is what Debian's own initramfs hook does: the kernel picks the update that
matches the processor it finds, and the wrong vendor's file is inert. An image
without either is refused rather than shipped, because the `kernel` module
installs both on every image and an image without them is one in which that step
did not run.

## Related

- [The squashfs image](squashfs.md) — what it carries
- [The UKI](uki.md) — where this ends up
- [decision 0008](../decisions/0008-link-libzstd.md) — why the compressor is linked rather than written
