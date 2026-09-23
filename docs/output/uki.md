# The Unified Kernel Image

The last thing a build produces, and the only file a machine needs: kernel,
initramfs, command line and OS metadata in one `.efi` that UEFI loads
directly. No bootloader, no boot partition layout to get wrong, one file to
copy and one file to replace.

## What it is made of

A UKI is systemd's `linuxx64.efi.stub` with our payloads appended as PE
sections. The stub is the program the firmware actually starts; it finds the
sections by name, sets up the command line and hands control to the kernel.

| Section | Contents |
| --- | --- |
| `.linux` | The kernel image |
| `.initrd` | [The initramfs](initramfs.md), which holds the whole root filesystem as squashfs |
| `.cmdline` | The kernel command line, as text |
| `.osrel` | `os-release` contents, so a boot menu can name the entry |
| `.uname` | The kernel version string, as `uname -r` would print it |

The list is closed, and it is closed in the type rather than in a comment. The
stub looks its payloads up *by name*, which means a misspelled section does not
fail: it produces an image that builds, signs, boots, and quietly ignores its
command line. Naming the sections in an enumeration means the compiler refuses
what the firmware would merely ignore ([CONTRIBUTING §11b](../../CONTRIBUTING.md)).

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

## The size limit

**4 GiB − 1 byte**, enforced as a hard failure. This is not a threshold anybody
chose and there is no second, softer one: the UKI lives on the EFI System
Partition, an ESP is FAT32, and FAT32 cannot hold a file of 4 GiB or more. A
larger image could not exist in the only place it would ever be read from. See
[decision 0002](../decisions/0002-efi-size-limit.md).

The size is checked twice — once from the declared payload lengths, before
anything is laid out, and once from the finished image, because alignment
padding is not visible in the first sum.

## What is refused, and what the message says

| Refused | Because |
| --- | --- |
| No payloads at all | That would copy the stub and call it an image |
| The same section twice | The firmware would read one of them and ignore the other |
| A stub with no room in its headers | The section table grows into the space before the first section's data, and how much there is was fixed when the stub was linked — smaller payloads do not help, and the message says so |
| Anything that is not PE32+ | Named by the part that was wrong: the MZ signature, the PE signature, the 32-bit magic, a truncated file |
| An image past the size limit | As above |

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

- [decision 0002](../decisions/0002-efi-size-limit.md) — where the size limit comes from
- [decision 0005](../decisions/0005-own-squashfs-writer.md) — the same reasoning, applied to squashfs
- [The initramfs](initramfs.md) — what goes into `.initrd`
- [The schema](../schema/README.md) — where `output` decides whether a UKI is shipped on its own
