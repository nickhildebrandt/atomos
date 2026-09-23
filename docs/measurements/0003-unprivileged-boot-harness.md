# 0003 — Can the test harness run unprivileged, and do our images boot?

**Date:** 2026-09-23
**Question:** [Q-020](../QUESTIONS.md) — the master prompt says an unprivileged
harness "would be the nicer variant" and asks for it to be investigated. Can
QEMU, KVM and the simulated networks run without root? And, once they can: does
an image built by our own encoders actually boot?
**Answer:** Yes to the first, on this machine, with one group membership and
one ACL. And the second found a defect that every test on the build machine had
passed.

---

## Environment

| Item | Value |
| --- | --- |
| CPU | AMD Ryzen 7 PRO 8700G |
| Kernel | Linux 6.12.107+deb13-amd64 |
| QEMU | qemu-system-x86_64, Debian 13 |
| Firmware | OVMF, `/usr/share/OVMF/OVMF_CODE_4M.fd` |
| User | uid 1000, **not** in the `kvm` group |

---

## Part 1 — What an unprivileged user can do

| Capability | Result | How |
| --- | --- | --- |
| Open `/dev/kvm` read-write | **yes** | Through a POSIX ACL (`user:nick:rw-`), not group membership. `getfacl /dev/kvm` |
| Create a user namespace | **yes** | `unshare --user --map-root-user`; `/proc/sys/user/max_user_namespaces` is 246769 |
| Create a network namespace inside it | **yes** | `unshare --user --map-root-user --net` |
| Create a `veth` pair inside it | **yes** | `ip link add veth0 type veth peer name veth1` |
| Create a `tap` device inside it | **yes** | `ip tuntap add dev tap0 mode tap` |
| Boot QEMU with KVM | **yes** | OVMF started and ran to the boot manager |

So the pieces a harness needs are all reachable without privilege: the
accelerator, a namespace to put the simulated networks in, and the two kinds of
virtual interface those networks are built from.

**The one thing that is not portable** is the `/dev/kvm` ACL. On a machine
without it the user must be in the `kvm` group, which is a one-line
administrative step and not something the harness can do for itself. That is
the sentence a skip should print when it cannot open the device.

**What was not measured:** whether a bridge between two namespaces works
without privilege in the *host* namespace (it does not), and how the harness
reaches the guest for assertions. The intended answer to the second is
virtio-serial, which needs no network at all, so the question may not arise.

---

## Part 2 — Booting an image built by our own encoders

A UKI assembled by `atomos-image::uki` from Debian's `linuxx64.efi.stub` and
Debian's kernel, carrying an initramfs written by `atomos-image::initramfs`,
carrying a squashfs written by `atomos-image::squashfs`. Booted under OVMF in
QEMU with KVM, serving the ESP from a directory with QEMU's VVFAT.

### It boots

```
BdsDxe: starting Boot0001 "UEFI QEMU HARDDISK QM00001 "
ATOMOS-PROBE: init reached, kernel unpacked our initramfs
ATOMOS-PROBE: kernel 6.12.107+deb13-amd64
ATOMOS-PROBE: cmdline console=ttyS0 panic=1 quiet
```

Real firmware loads the PE we assembled, the stub finds our sections, the
kernel unpacks our cpio and execs our init, and the command line we put in
`.cmdline` arrives intact.

### The squashfs mounts, and is byte-exact

```
ATOMOS-PROBE: mounted by the kernel
ATOMOS-PROBE: hostname atomos-probe
ATOMOS-PROBE: symlink hostname
ATOMOS-PROBE: links 2
ATOMOS-PROBE: inodes 1 1
ATOMOS-PROBE: owner 1000:1000
ATOMOS-PROBE: mode 750
ATOMOS-PROBE: size 900000
ATOMOS-PROBE: md5 6b9523d132868428345f186b3a1a1c1c
ATOMOS-PROBE: overlay writable, lower still atomos-probe
ATOMOS-PROBE: merged md5 6b9523d132868428345f186b3a1a1c1c
```

Contents, symlink target, hard-link identity (one inode, two names), ownership,
mode, and a 900 000-byte file spanning six whole blocks and a fragment tail,
byte-identical to the source. Then a tmpfs overlay on top of it, writable, with
the lower layer unchanged and the same file still reading correctly through the
merge — which is the arrangement the running system actually uses.

---

## The defect this found

The first run did not mount:

```
SQUASHFS error: zstd decompression error: 64
SQUASHFS error: zstd decompression failed, data probably corrupt
SQUASHFS error: Failed to read block 0x5eb0: -5
```

**64 is `ZSTD_error_memory_allocation`, not corruption.** Every image failed,
including the simplest one, on the very first metadata block.

The cause: `zstd::encode_all` compresses as a *stream*, and a stream does not
know how much is coming, so it writes the level's default window into the frame
header — **four megabytes at level 15, for an eight-kilobyte metadata block.**
The kernel's squashfs decompressor works from a workspace sized for one block
and refuses a frame that asks for more.

`unsquashfs` allocates as it goes and read the same image perfectly. So the
image passed the round-trip tests, passed the differential tests against the
reference implementation, and could not be mounted by the kernel it was built
for.

**The fix** is to compress in one call with the size known, which shrinks the
declared window to fit the data. Every frame the writer now emits is a
single-segment frame, whose window *is* its content.

**What is now pinned:** a test walks the finished image, finds every zstd frame,
and fails if any of them declares a window at all. It is the shape the bug's
absence looks like, and it is checkable without a kernel.

### What this says about the test strategy

The round trip was the right property and it was not sufficient. Two readers
agreed with each other and the image was still unmountable, because both of them
allocate freely and the one that matters does not. A reader with the same
constraints as the real one is the missing oracle, and until the QEMU harness
exists there is nothing here that would have caught this.

---

## Related

- [Q-020](../QUESTIONS.md) — the question this answers
- [decision 0005](../decisions/0005-own-squashfs-writer.md) — the writer, and the round-trip requirement
- [decision 0008](../decisions/0008-link-libzstd.md) — why the compressor is linked
- [The squashfs image](../output/squashfs.md), [the initramfs](../output/initramfs.md), [the UKI](../output/uki.md)
