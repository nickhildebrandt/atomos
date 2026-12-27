# 0365 -- the firmware a kernel's drivers ask of linux-firmware, per family

**Date:** 2026-12-25
**Question:** What does each of Q-466's hardware families take from
linux-firmware 20261124 when the set is chosen from the kernel's own
drivers -- the `firmware` names in each carried module's `.modinfo`, and
the files of the `WHENCE` stanzas whose `Driver:` names that module -- and
how much do the names alone miss (roadmap M24.15, decision 0300)?
**Answer:** On Debian's 7.3.8 kernel the families together take **2,870
files, 1,058.4 MiB** (licences admitted). By the modules' own names alone
they would take far less, and miss what drivers load by computed names:
**wifi 297 files (158.5 MiB) by names, 618 (521.2 MiB) with the stanzas**;
bluetooth 51 against 179; intel graphics 57 against 140. Network is
**185.2 MiB**, of which **nfp alone keeps 140.1 MiB**; storage 29.5 MiB.
**74 modules** ask for firmware outside every family (369 files, 31.4
MiB), radeon (232 names) the largest. 6.12.122 differs little but in
audio (26 against 692 files: it lacks 7.3's Cirrus amplifier patterns).

---

## Input and hardware

- **Hardware:** Azure build VM `atomos-build8`, AMD EPYC 9V45, 64 vCPUs,
  Linux 6.12.122 (Debian 13 cloud kernel); the second run on
  `atomos-build19`, the same size. The selection's numbers are counts and
  sizes, the same on any machine; the laying's time and peak memory (the
  last table) are this VM's, in the release profile.
- **Toolchain:** rustc 1.101.0, the workspace's test profile.
- **Kernels:** Debian's `linux-image-7.3.8+deb13-amd64_7.3.8-1~bpo13+1`
  (trixie-backports; its modules from
  `linux-modules-7.3.8+deb13-amd64_7.3.8-1~bpo13+1`) and
  `linux-image-6.12.122+deb13-amd64_6.12.122-1`, unpacked by
  `dpkg-deb -x`, 7.3.8's with its `linux-binary-` and `linux-base-`
  packages beside (`modules.builtin` and `modules.order` are theirs); each
  tree's `modules.dep`, `modules.softdep` and `modules.alias` written by
  kmod 34.2's `depmod -b`, as the kernel package's postinst writes them on
  installation (the packages ship none).
- **Release:** `linux-firmware-20261124.tar.xz` from cdn.kernel.org
  (verified against its `.tar.sign` by the recipe's pinned key), its
  `WHENCE`, and its listing as `tar -tvJf` prints it, the sizes read from
  the listing.

```
b6e5eabff8717b407b9720d3adbe012ffdc704a360b8888482777a0622264aa6  linux-modules-7.3.8+deb13-amd64_7.3.8-1~bpo13+1_amd64.deb
c12f7f1c761deb0b3cbc51b19f4961e9b21fe16917e085ebeab6cd11349ae235  linux-image-7.3.8+deb13-amd64_7.3.8-1~bpo13+1_amd64.deb
b2245e022bfe5771501b7fb577d8bd9a4b526328c01c29396526d12a5b9a5b74  linux-binary-7.3.8+deb13-amd64_7.3.8-1~bpo13+1_amd64.deb
215af138a31e88f6a0204f2cce24b4b16607cecae9713e8878ddbc815b339d4d  linux-base-7.3.8+deb13-amd64_7.3.8-1~bpo13+1_amd64.deb
0a8bcdd2e6177a15a3226a1e0e51b9b2d1d7b8f7a4c803fbcf934534f94350f1  linux-image-6.12.122+deb13-amd64_6.12.122-1_amd64.deb
2cabe10253005f55bf4bbc0ebb25c0964d66f7c4121ffa47853ff1e70ea1aa54  linux-firmware-20261124.tar.xz
f95275f9be3c1dfd6fcebdeb01e6aa38f568ae3a0ebd3fc1f7f7d6ad655f746c  linux-firmware-20261124.tar.sign
783450053f1668b80783e50dc84ddc1dc17379ee80cd3e7f55e8f77d5359cfdc  WHENCE
```

- **What a family carries:** the modules under its directories
  (`atomos_kernel_firmware::families`) and what they need by `modules.dep`
  (`families::carried`, the one closure the build uses).
- **The selection:** `atomos_kernel_firmware::selection::select`, as the
  kernel step runs it, with `Admitted::Proprietary` (the consent given)
  and, for the "free" column, `Admitted::Free`.

## Command lines

The harness is the ignored test `what_a_kernel_s_drivers_ask_of_the_release_is_measured`
of `crates/atomos-kernel-firmware/tests/measured.rs`, run through
`vm-run.sh <worktree> -- bash -c '...'` with the evidence under the
worktree's copy on the VM:

```
E=$PWD/target/evidence
for pair in k73:7.3.8+deb13-amd64 k612:6.12.122+deb13-amd64; do
  r=${pair%%:*}; v=${pair#*:}
  ATOMOS_FIRMWARE_MODULES=$E/$r/usr/lib/modules/$v \
  ATOMOS_FIRMWARE_WHENCE=$E/WHENCE \
  ATOMOS_FIRMWARE_LISTING=$E/lf.list \
  cargo test --locked -p atomos-kernel-firmware --test measured -- --ignored --nocapture
done
```

The evidence was laid by `dpkg-deb -x` of the packages above into `k73`
and `k612`, a link `lib -> usr/lib` in each and
`/usr/sbin/depmod -b $E/<tree> <release>`,
`tar -tvJf linux-firmware-20261124.tar.xz > lf.list` and
`tar -xJOf linux-firmware-20261124.tar.xz linux-firmware-20261124/WHENCE > WHENCE`.
The three pinned releases (linux-firmware's tar above, Intel's
`microcode-20261110.tar.gz` and `sof-bin-2026.09.2.tar.gz`, each its
pinned SHA-256) lie beside, under the names their URLs end in, for the
second harness:

```
for pair in k73:7.3.8+deb13-amd64 k612:6.12.122+deb13-amd64; do
  r=${pair%%:*}; v=${pair#*:}
  ATOMOS_FIRMWARE_MODULES=$E/$r/usr/lib/modules/$v ATOMOS_FIRMWARE_RELEASES=$E \
  cargo test --locked --release -p atomos-modules --lib -- --ignored --nocapture \
    kernel::firmware::tests::the_pinned_releases_lay_every_family_whole
done
```

Taken again on 2026-12-25 on `atomos-build19` (the same VM size), after
the review of the block found that a link to a directory a `Driver:`
stanza keeps -- nouveau's sixteen, `nvidia/ad103 -> ad102` among them --
was named unlisted and not laid: the tables below are that run's, and
differ from the first only in nvidia-graphics' unlisted (16, now 0) and
6.12's links (172, now 177).

With linux-firmware's `.tar.sign` beside them, the same directory holds
the three releases to their projects' word at the moment each says it was
released (block kernelfirmware2's fix round 1, 2026-12-25, `atomos-build14`,
on the block's final tree: the four files fetched from their URLs into
`$E`, the three releases each its pinned SHA-256 by `sha256sum`, and
linux-firmware's `.tar.sign`, which has no pin of its own, the SHA-256
listed above, `f95275f9...`):

```
ATOMOS_FIRMWARE_RELEASES=$E cargo test --locked -p atomos-engine --test release -- \
  --ignored --nocapture the_line_s_finished_releases_hold_to_their_projects_word_at_their_moments

intel-microcode 20261110: unsigned, signed by [], released 2026-11-10T17:00:14Z (1794330014)
linux-firmware 20261124: signature, signed by [4CDE8575E547BF835FE15807A31B6BD72486CFD6], released 2026-11-24T21:19:46Z (1795555186)
sof-bin 2026.09.2: unsigned, signed by [], released 2026-10-07T16:10:52Z (1791389452)
test the_line_s_finished_releases_hold_to_their_projects_word_at_their_moments ... ok
```

The test took 14.8 s in the debug profile, linux-firmware's tar of
680,349,928 bytes decompressed and its signature checked over it. (The
block's first run, on an earlier tree of the same day, gave the same
three lines.)

## Raw numbers

"Names" are the `firmware` names the carried modules ask for; "by names"
the files those names reach; "with stanzas" adds the files of the stanzas
whose `Driver:` names a carried module; "unlisted" are names `WHENCE`
does not list; "beside" are files in the reached directories that neither
reaches (other versions no driver names). MiB as the listing's sizes sum.

### 7.3.8+deb13-amd64 (4,225 modules, 221 ask for firmware, 2,574 names, 20 patterns)

| Family | Roots | Carried | Names | By names: files (MiB) | With stanzas: files (MiB) | Links | Unlisted | Free files (MiB) | Beside (MiB) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| network | 192 | 217 | 110 | 105 (49.5) | 187 (185.2) | 45 | 4 | 31 (3.7) | 9 (0.0) |
| storage | 206 | 236 | 39 | 34 (7.2) | 68 (29.5) | 6 | 3 | 17 (0.3) | 1 (0.0) |
| wifi | 164 | 185 | 417 | 297 (158.5) | 618 (521.2) | 289 | 133 | 30 (0.1) | 59 (45.7) |
| bluetooth | 19 | 26 | 75 | 51 (8.7) | 179 (37.3) | 100 | 13 | 0 (0.0) | 178 (43.2) |
| audio | 384 | 409 | 125 | 671 (7.7) | 692 (10.1) | 769 | 105 | 15 (0.1) | 284 (36.4) |
| amd-graphics | 2 | 19 | 725 | 687 (108.7) | 739 (118.9) | 4 | 38 | 0 (0.0) | 0 (0.0) |
| intel-graphics | 3 | 26 | 102 | 57 (17.3) | 140 (34.8) | 4 | 0 | 0 (0.0) | 0 (0.0) |
| nvidia-graphics | 3 | 19 | 519 | 259 (151.3) | 303 (151.9) | 177 | 0 | 0 (0.0) | 0 (0.0) |
| **every family** | | | | | **2,870 (1,058.4)** | | | | |
| outside every family | | 74 modules | | | 369 (31.4) | | | | |

### 6.12.122+deb13-amd64 (4,230 modules, 220 ask for firmware, 2,355 names, 12 patterns)

| Family | Roots | Carried | Names | By names: files (MiB) | With stanzas: files (MiB) | Links | Unlisted | Free files (MiB) | Beside (MiB) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| network | 194 | 222 | 103 | 99 (49.4) | 190 (185.2) | 45 | 3 | 34 (3.7) | 7 (0.0) |
| storage | 205 | 238 | 38 | 33 (5.3) | 68 (29.5) | 6 | 3 | 17 (0.3) | 1 (0.0) |
| wifi | 149 | 170 | 399 | 270 (117.1) | 609 (516.8) | 289 | 137 | 30 (0.1) | 66 (48.3) |
| bluetooth | 22 | 31 | 76 | 51 (8.7) | 179 (37.3) | 100 | 14 | 0 (0.0) | 178 (43.2) |
| audio | 349 | 371 | 108 | 1 (0.6) | 26 (4.8) | 8 | 98 | 15 (0.1) | 105 (34.2) |
| amd-graphics | 2 | 17 | 646 | 638 (95.0) | 738 (115.2) | 4 | 8 | 0 (0.0) | 1 (3.7) |
| intel-graphics | 3 | 22 | 91 | 49 (13.6) | 140 (34.8) | 4 | 0 | 0 (0.0) | 0 (0.0) |
| nvidia-graphics | 1 | 16 | 431 | 237 (61.8) | 303 (151.9) | 177 | 0 | 0 (0.0) | 0 (0.0) |
| **every family** | | | | | **2,197 (1,045.1)** | | | | |
| outside every family | | 79 modules | | | 365 (29.4) | | | | |

### What single modules keep by their stanzas (both kernels)

nfp 140.1 MiB, qed 20.4, ice 5.3 (network); iwlwifi 309.6, ath11k 75.9,
ath12k 47.2, mt7996e 20.8 (wifi); amdgpu 115.2; i915 27.0, xe 7.8;
nouveau 151.9.

The whole output, every unlisted name, every file beside and every
module outside a family, is kept with the block's report
(`kernelfirmware-measurement-0365.txt` in the offload logs).

### The releases laid whole, every family, both kernels

What the kernel step's `laid` makes of the three pinned releases for every
family a real machine can take, the whole tree held to its record file by
file (every file's SHA-256 in the record, every record line laid). "Files"
are every file of the result -- firmware, licence texts, `WHENCE`, the
microcode, SOF and the record --, "time" one laying in the release
profile, the peak the test process's `VmHWM` after both:

| Kernel | Consent | Modules asking | Files | Links | Size | Record lines | Time |
|---|---|---:|---:|---:|---:|---:|---:|
| 7.3.8 | `proprietary: true`, microcode | 1,069 | 3,667 | 1,431 | 1,120.4 MiB | 5,080 | 13.7 s |
| 7.3.8 | `proprietary: false` | 1,069 | 95 | 45 | 4.5 MiB | 139 | 12.6 s |
| 6.12.122 | `proprietary: true`, microcode | 1,017 | 2,992 | 670 | 1,106.9 MiB | 3,644 | 13.3 s |
| 6.12.122 | `proprietary: false` | 1,017 | 98 | 45 | 4.5 MiB | 142 | 11.7 s |

Peak resident size of the test process: 1,887 MiB on 7.3.8, 1,855 MiB on
6.12.122 -- the 649 MiB tar held once, the laid tree, and the kernel's
module tree (about 110 MiB) the harness loads as the image would hold it. Every licence text `WHENCE`
names for what is laid is in the tar, and every link reaches a file laid.
The step's limit of 20 minutes (`kernel::firmware::LIMIT`) stands on
these 14 s, a fetch of the three releases (about 717 MB, 72 s at a slow
line's 10 MB/s) and the install's two minutes, fivefold for a slow
machine; the review of the block had estimated a peak of about 3.4 GB,
and the measured one is 1.9 GB.

### Unpacked once, taken by hash: before and after (2026-12-27)

The coordinator's ruling of 2026-12-27 keys the step's recipe by the
releases and the epoch alone: the releases are unpacked once, every file
the step admits kept in the build's store by its hash, and each machine
takes the files its selection names from the store. Measured on one build
VM (atomos-build21, 6.12.122+deb13-amd64, the same three pinned releases)
in one run, twice each, by the ignored test above: before, the step as
the block first had it (the releases laid per machine, under a key of the
machine's own); after, the manifest unpacked once (`unpacked`), then taken
under either consent (`taken`), the peak set back between the two
(`/proc/self/clear_refs`, 5). The kept files are written by four threads
while the archive is read on (`kept_beside`); one after the other, on
atomos-build14 the same day, the unpacking took 19.3 and 19.2 s.

| | Run 1 | Run 2 |
|---|---:|---:|
| Before, `proprietary: true` with the microcode, per machine | 16.5 s | 15.8 s |
| Before, `proprietary: false`, per machine | 14.5 s | 14.7 s |
| Before, peak resident size | 1,853 MiB | 1,850 MiB |
| After, unpacked once (8,557 manifest entries, 4,637 files kept) | 15.9 s | 14.9 s |
| After, peak resident size while unpacking | 836 MiB | 837 MiB |
| After, taken from the store, `proprietary: true` with the microcode | 1.2 s | 1.2 s |
| After, taken from the store, `proprietary: false` | 0.0 s | 0.0 s |
| After, peak resident size while taken | 1,104 MiB | 1,103 MiB |

What a machine takes is the same tree as before but for NVIDIA's files,
which the step no longer takes (D-20261227-1051): under
`proprietary: true` 2,690 files, 493 links and 954.7 MiB where before
2,992, 670 and 1,106.9 MiB -- the difference nouveau's 151.9 MiB above --
and under `proprietary: false` 98 files and 45 links as before, 4.0 MiB
where 4.5 MiB with `WHENCE`, which the image no longer carries: each
release's licence table, `files.tsv`, names the files it holds instead.

Reading: the first build of a base line's releases unpacks them in about
the time one machine took before (15 s against 15 to 16.5 s; with the
selection taken after it, 16.1 to 17.1 s, at most a second more), and at
less than half the memory; every build after it, of any machine and
either consent, takes 1.2 s or less where it took 14.5 to 16.5 s, with
1.1 GB at its peak where 1.9 GB. The acceptance tests' warming unpacks
the releases once for every example's machine.

## Reading

- **The names alone are not the set.** Drivers that build a file's name
  at run time (iwlwifi's API versions, rtw89 and ath1xk boards, amdgpu's
  per-chip blobs, Bluetooth's patch files by chip) name a pattern or a
  prefix, or nothing, in `.modinfo`; their stanzas in `WHENCE` list what
  the release keeps for them. The kernel step therefore takes both, and
  never a file `WHENCE` does not list.
- **Unlisted names** are firmware the driver may load that this release
  does not ship (older or newer API versions, files of other vendors'
  repositories); the step says them in its log and lays nothing for them.
- **The weight is a few drivers'.** nfp (Netronome SmartNICs) is three
  quarters of the network family; iwlwifi more than half of wifi; nouveau
  all of nvidia-graphics. A machine takes network and storage always (Q-466)
  and the rest by its `hardware:` categories.
- **The audio families differ by Cirrus's amplifiers.** 7.3's HDA
  side-codec drivers name patterns (`cirrus/cs35l41-*.bin`, `*.wmfw`, and
  the same for cs35l54 and cs35l56) that reach about 670 tuning files; 6.12's
  name none. In both, most of the unlisted names are old PCI and USB sound
  cards' (Echo Audio's `ea/`, `pcxhr/`, `vx/`, `asihpi/`: 6.12's 98), which
  this release does not ship. SOF's firmware comes from sof-bin, not
  linux-firmware, and is not in these numbers.

## Conclusion

Selecting by the drivers and their stanzas keeps the image to what its
families' drivers can load: on 7.3.8 a real machine with every family
takes 1,058 MiB of linux-firmware's files, one with network and storage
only at most 215 MiB (the two share qed's and cxgb4's files). Measure
again when the kernel or the release of linux-firmware changes: run the
ignored test as above. Two questions stay with the owner (the block's
report): whether the "small" network and storage families should keep
nfp's 140 MiB on every real machine, and whether iwlwifi's API versions
are pruned to the kernel's range.
