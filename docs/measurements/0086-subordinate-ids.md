# 0086 — Real ids instead of the owners emulation

**Date:** 2026-12-12
**Question:** The build sandbox now maps a range of subordinate ids and lets
the kernel keep every owner, where it kept them as data and answered the
programs' calls itself ([decision 0055](../decisions/0055-packages-extracted-and-installed-by-dpkg.md),
M15.20, M15.23). What does a package-heavy build cost now, and is the image
the same, path for path?
**Answer:** **The root filesystem is the same to the byte, and the package
steps take about a tenth less.** `examples/ci` built before and after gave one
`rootfs.squashfs`, byte for byte -- every path, owner, mode and capability
of its 14,688 entries. The eleven steps that run programs in the sandbox
took 34.5 s at the median instead of 38.6 s, and the build 42.2 s instead of
46.3 s.

---

## Input and hardware

- `examples/ci`, machine `runner`, one copy of the project shared by both
  sides (so the keys it keeps are the same), built with `--cache` in a
  directory of each side's own, `-y -v`. Before every run the step results
  and the sandbox's directory were emptied (`rm -rf cache/steps
  cache/sandbox`): every step ran, and every package came from the warm
  package cache. A first round each, which filled it, is left out.
- Before: `atomos` and `atomos-init` at `7c8e2f63`, release build. After:
  the same with this change, release build.
- AMD Ryzen 7 PRO 8700G (16 threads), 60 GiB, NVMe, Linux
  6.12.121+deb13-amd64; the person building has the subordinate range
  100000:65536. Every build ran under `nice -n 19` on a machine other work
  shared (load average 3 to 5), so single runs stray by up to 6 s.

## What a build took

Rounds interleaved, before then after. "Sandboxed" is the sum of the eleven
steps that run programs in the sandbox (13 to 23 of 41: the upgrade, then
the package steps), from each step's line in the build's output; "build" is
the summary's `Took`.

| Round | Before: sandboxed, build | After: sandboxed, build |
| --- | --- | --- |
| 1 | 38.2 s, 46.3 s | 34.5 s, 42.2 s |
| 2 | 38.6 s, 46.3 s | 39.9 s, 48.8 s |
| 3 | 43.0 s, 51.2 s | 33.2 s, 42.2 s |
| Median | **38.6 s, 46.3 s** | **34.5 s, 42.2 s** |

After's second round is the one that strayed: its chrony step took 11.2 s,
against 6.3 and 6.6 s in the other two. Step by step, at the median, each
of the eleven was as fast after or faster; most chrony's
(8.5 s before, 6.6 s after), which makes an account and gives it files, and
the kernel's (9.0 s before, 8.4 s after).

## The image

The UKI's initrd, taken off each disk image's ESP, unpacked:

```sh
mcopy -i runner.img@@1048576 ::/EFI/BOOT/BOOTX64.EFI runner.efi
objcopy -O binary --only-section=.initrd runner.efi initrd
cpio -id < initrd
cmp before/rootfs.squashfs after/rootfs.squashfs   # the same
```

`rootfs.squashfs` is identical, and so is `unsquashfs -lln` of it,
14,688 entries. Every other section of the UKI -- `.linux`, `.cmdline`,
`.osrel`, `.uname`, `.sbat` -- is identical too; the initrd differs in
`/init` alone, `atomos-init` compiled from the two checkouts, whose crate
hashes differ with their paths.

## What it means

- The emulation's cost was about 4 s of a 46 s build here, in the steps
  that run programs; it is gone, and so is its code (about 4,900 lines,
  libseccomp and `nix`).
- What a package's maintainer scripts made, the kernel kept: no owner, mode
  or capability of this image depended on the emulation's answers being
  right.
- A build now needs `newuidmap`, `newgidmap` and a range; where
  `no_new_privs` is set, only steps in the cache build ([the
  sandbox](../build/sandbox.md#two-processes-and-a-range-of-ids)).
