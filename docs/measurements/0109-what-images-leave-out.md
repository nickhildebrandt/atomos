# 0109 — What images leave out, and what keeping translations costs

**Date:** 2026-12-20
**Question:** How much does an image grow when it keeps every package's
translations, ships what OpenZFS installs beyond the old whitelist, and
leaves out the kernel modules it blocks (the owner, 2026-12-20; Q-519)?
**Answer:** **The translations cost 10.2 MB in the CI runner's image,
21.8 MB in a desktop's and 28.2 MB in a kiosk's, compressed. Leaving out
the 68 blocked modules saves 2.78 MB in each. On a pool machine, the ZFS
additions cost 32.7 MB, 29.6 MB of them OpenZFS's own test suite. The
runner grows by 40.1 MB (22.1 %), the desktop by 19.0 MB (4.0 %), the
kiosk by 25.4 MB (4.4 %).**

Three examples, each built before and after the change, the root file
system's squashfs image (`root.raw`) compared:

| Image | Before | After | Change |
|---|---:|---:|---:|
| `examples/ci` `runner` (a pool machine) | 181,661,696 B | 221,724,672 B | +40,062,976 B |
| `examples/studio` `desk` (a desktop, Firefox ESR) | 473,563,136 B | 492,515,328 B | +18,952,192 B |
| `examples/lobby` `kiosk01` (a kiosk, Chromium, `de_DE`) | 571,748,352 B | 597,139,456 B | +25,391,104 B |

What makes up each change, every part compressed on its own as atomos
packs it (zstd level 15, 128 KiB blocks):

| Image | `/usr/share/locale` | Blocked modules left out | ZFS additions |
|---|---:|---:|---:|
| `runner` | 670 files, 34,839,139 B; 10,190,848 B packed | 68 files, 2,770,324 B; 2,777,088 B packed | 3,153 files, 52,969,087 B; 32,657,408 B packed |
| `desk` | 1,512 files, 75,410,555 B; 21,753,856 B packed | the same 68 | none: no pool |
| `kiosk01` | 2,138 files, 94,506,108 B; 28,205,056 B packed | the same 68 | none: no pool |

For the runner, 10,190,848 + 32,657,408 − 2,777,088 = 40,071,168 B:
within 8 KiB of the measured change, which is what packing the parts apart
rather than together moves.

The blocked list names 69 modules (`crate::blocklist`); Debian's kernel
6.12.122+deb13-amd64 builds 68 of them as files (`cramfs` is not built).
After the change none of the 68 is in the image, and `modules.dep` names
none: the kernel's postinst ran `depmod` over what dpkg unpacked. The
module tree goes from 4,232 files (96,087,784 B) to 4,164
(93,317,456 B) on the runner; xz-compressed modules pack no smaller, so
their packed and unpacked sizes nearly agree.

The ZFS additions are everything OpenZFS installs but its Python
diagnostics, the unsigned copies of its modules, the initramfs hooks and
the PAM module's profile ([zfs](../modules/zfs.md#what-it-ships-and-what-it-leaves-out)).
By place, unpacked and packed alone:

| Place | Files | Unpacked | Packed |
|---|---:|---:|---:|
| `/usr/share/zfs`: the test suite (2,594 paths under `zfs-tests`, the runner and its run files) with `compatibility.d` | 2,427 | 36,336,219 B | 29,585,408 B |
| `/usr/src/zfs-2.4.5`: the module's build files and headers | 273 | 3,117,573 B | 417,792 B |
| `/usr/include`: the libraries' headers | 233 | 2,859,848 B | 376,832 B |
| `libzfs*.a`, `libzpool*.a` and the libtool records (`*.la`) of the libraries' directory | | 8,857,029 B | |

Besides: `ztest` (178,488 B) and `raidz_test` (31,336 B), the manual
pages (85 in section 8, 6 in 7, 5 in 1, 3 in 4, 1 in 5), the 56 scripts of
`zpool.d`, `zhack`, `zpool_influxdb`, `pkg-config`'s four files, the bash
completions, the presets, the generator, `modules-load.d/zfs.conf`, the
PAM module, the three `vdev_id.conf` examples and `/etc/default/zfs`.

A first version of the change, which also left out the test suite, what a
compiler reads, the presets, the generator, `modules-load.d` and the PAM
module, measured 189,267,968 B for the runner: the ZFS additions then cost
208,896 B packed. What the owner's "everything but the Python diagnostics"
adds over that is 32.4 MB, 29.4 MB of it the test suite.

The kiosk installed `chromium-l10n` before as well, as its locale is
`de_DE`. For a kiosk in `en_US`, which did not, the package is the
further cost: Chromium's locale files other than `en-US.pak`,
119,872,062 B unpacked and 11,583,488 B packed.

No image ships atomos's own catalogues yet: the ported desktop apps
(`atomos-calculator`, `atomos-clocks`, ...) are not installed by any
module. The path they take is proven in `tests/apt.rs`: a local package
carrying `/usr/share/locale/de/LC_MESSAGES/atomos-test.mo` reaches the
image.

---

## Input and hardware

atomos-build3: an Azure VM, AMD EPYC 9V45 (64 vCPUs), 251 GiB of memory,
Debian 13. Before is develop at `9e797d50b`; after is the change as it
is handed over (the runner built again after the review, 2026-12-20, its
before image again byte for byte the same). Both built with `cargo build --release --workspace
--bins`; each example's keys generated for the measurement alone, the
desktop and the kiosk given settings with one untagged network each.
Debian's mirror as of the build, kernel 6.12.122+deb13-amd64.

## Method

For each of before and after:

```sh
atomos build examples/ci/runner.atomos.yaml --output out/runner
atomos build examples/studio/desk.atomos.yaml --settings desk.settings.yaml --output out/desk
atomos build examples/lobby/kiosk01.atomos.yaml --settings kiosk01.settings.yaml --output out/kiosk01
```

Then `unsquashfs` of each `root.raw`, and on the two trees: `du -sb`, the
paths of each (`find | sort`, `comm`), the files under
`/usr/share/locale` and under `/usr/lib/modules/<release>`, and
`grep` of `modules.dep` for a blocked name. Each part's packed size is
`mksquashfs <part> -comp zstd -Xcompression-level 15 -b 131072` of that
part alone.

## What it does not show

- Packing the parts alone is not packing them in the image; the sum
  agrees with the change within 16 KiB for the runner, which is the
  check.
- The languages are those Debian's packages carry: 94 on the runner, 134
  on the desktop, 188 on the kiosk. An image with more packages carries
  more.
- Boot and run time are not measured: what an image does not load cannot
  be slower, and a translation is read only when a program speaks.
