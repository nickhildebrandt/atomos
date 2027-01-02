# 0350 — A program's start to readiness, at 64 against 128 KiB blocks

**Date:** 2026-12-24
**Question:** [Measurement 0196](0196-the-system-read-from-its-slot.md)
found that 64 KiB squashfs blocks read a random page of the system in 28
to 36 % less time than 128 KiB, and that no block size from 64 to 256 KiB
moved a program's cold start *to its version* -- the program and its
libraries loaded, little of either run. A start to readiness -- a window's
first frame, a server's serving -- runs far more of a program, and more of
it out of order, and was not measured. With the block at 64 KiB
([Q-024](../QUESTIONS.md), D-20261222-2056-14): what does a cold start to
readiness take at 64 against 128 KiB -- the Files and the Text Editor to
their first window's first frame, a gateway's Unbound to its readiness?
**Answer:** **Whether a start to readiness gains or loses at 64 KiB is
not resolved within the spread of a shared machine; each such start reads
12 to 17 % less of the disk.** On the desktop, drawn in software in QEMU,
the Files' first window's first frame came at 1.36 against 1.06 s pooled,
but paired by round from 0.88 to 1.33 (median 1.02), the larger ratios in
rounds 4 and 5 at loads alike (21.9 and 16.3, 74.4 and 85.9) -- fifteen
starts a side do not tell a cost of up to a third from none; the Text
Editor's paired 1.00 (0.98 to 1.15; 0.77 against 0.74 s pooled). They read
**17 and 13 % fewer bytes** (32.0 against 38.7 MiB, 33.0 against 38.1
MiB). On the gateway, Unbound is ready in **241 against 298 ms** (paired
0.77, faster at 64 KiB in four rounds of five), reading 12.5 % fewer bytes
(4.1 against 4.7 MiB). The random 4 KiB read of 0196 again: 0.78 and 0.63
of 128 KiB's median time, paired. The images: 3.6 % (desktop) and 2.3 %
(gateway) larger. The decision stands, and rests on the bytes and the
random reads, not on a window's start.

---

## Input

- `atomos` of develop `247899385a` (2026-12-24) with this block's change
  (the block at 64 KiB, `read-cost`'s starts to readiness), release
  binaries, built on each build VM; a scratch patch, never committed, makes
  the block size a build's environment, `ATOMOS_MEASURED_BLOCK`, as
  0196's `patch.py` did ([appendix](#appendix-the-scratch-patch-and-the-runs)).
- Two of 0196's reference machines, built by its harness
  `crates/atomos-cli/tests/qemu/slot_reads.rs` from the repository's own
  fixtures: the **gateway** (`examples/office`, `gw01`) and the
  **desktop** (`crates/atomos-cli/data/machines/bounded` with `desktop:
  users: [ada]`, the release's manual and desktop).
- The starts asked of `atomos-testd read-cost`
  ([the test daemon](../boot/testd.md#what-reading-the-system-costs)),
  three rounds each in every boot:
  - gateway: `unbound -V` (0196's start to the version, again) and
    `service:unbound.service`, Unbound started to its readiness;
  - desktop: `atomos-text-editor --version` (0196's, again),
    `window:ada:/usr/bin/atomos-files` and
    `window:ada:/usr/bin/atomos-text-editor`, each started in ada's session
    to its first window's first frame.
- The guest as in 0196: Debian's kernel, systemd 257, OVMF with the test's
  Secure Boot keys, swtpm, QEMU with KVM, `-cpu host`, two processors,
  3 GiB.

## Hardware

Two Azure build VMs of the same size, one machine on each so that no
comparison crosses VMs: the gateway on `atomos-build15`, the desktop on
`atomos-build20` -- AMD EPYC, 64 virtual processors, a local NVMe RAID 0
under XFS, Debian 13. **Not idle:** other lanes built and tested on them;
the one-minute load is named with each run.

## Method

1. **Builds and boots** as 0196's: each run copies a seed cache (built
   once at 32 KiB, so that it holds no block of a measured packing) and
   builds the machine afresh at the run's block size, every package step
   from the cache and the image packed anew; the disk is copied by
   reflink, let go from the host's page cache, and booted with fresh pool
   disks and a TPM of its own.
2. **Interleaved rounds.** Five rounds; each builds and boots both block
   sizes once, the order turned each round (64 first in odd rounds, 128
   first in even ones), so that a shared machine's load and any order
   effect fall on both alike.
3. **The starts to readiness** (`read-cost`, the test daemon's):
   - **a service**, `service:<unit>`: the unit stopped, the page cache,
     dentries and inodes dropped, then `systemctl start` timed to its
     return -- the start job done, which for Unbound's `Type=notify` is its
     `READY=1`, sent once it has read its configuration, its trust anchor
     and its zones and bound its ports;
   - **a window**, `window:<person>:<program>`: `read-cost` first waits,
     beside the default target, for ada's graphical session to be up (her
     manager's `graphical-session.target`, which her session reaches once
     the compositor serves: a desktop reaches `graphical.target` about a
     second before); every app of the session stopped (`systemctl --user
     stop 'app-*.service'`, the units of apps and nothing else -- her bus
     and sound server stay), the caches dropped, then the program started
     in ada's service manager as an app is (`systemd-run --user --pipe
     --slice=app.slice --unit=app-atomos-read-cost-<n>-<round>`, through
     `setpriv` as ada with her runtime directory), its libwayland log of every message
     (`WAYLAND_DEBUG=client`) read as it is written, and timed to the line
     that says the compositor is done with the frame callback of the first
     commit of the window's surface with a buffer -- the first frame of its
     window shown; then the session's apps stopped again. The time
     includes `setpriv`, `env`, `systemd-run` and the user manager's start
     of the unit, read cold from the same squashfs too (a service's,
     `systemctl`): the same work at both block sizes, part of what is
     compared and of what a person's click costs;
   - each with what the dm-verity device and the slot read meanwhile.
   Comparisons are given as the median of the fifteen starts of each block
   size (three a boot, five boots) and as the median of the five per-round
   ratios of each round's medians ("paired").
4. **The instrument as these runs had it.** `read-cost` as committed
   times a service's start to the end of `systemctl start` within a tenth
   of a millisecond, and a window's start to the moment its reader tells
   the frame; the runs of this record timed a service's start by the
   daemon's general runner, which looks for a program's end every 10 ms,
   and a window's start to the return of the reader, after its starter
   (`systemd-run`) was killed and reaped. Both are the same at either block
   size, the first a uniform 0 to 10 ms on each service start of about
   250 ms; the review of this block moved the committed instrument to the
   finer times after the runs, and had a service's start wait for its
   stop to leave it `inactive` or `failed`. The instrument as committed
   then ran once on each machine, on the tree to be committed (develop
   `c533a1e053` with this block, Rust 1.101, 64 KiB; the desktop on
   atomos-build20, the gateway on atomos-build18, one boot each,
   2026-12-24), and every start said `ready`; its lines, as `read-cost`
   wrote them (`<devices>` left out):

   ```
   ready  window:ada:/usr/bin/atomos-files        1  1652229196  ready
   ready  window:ada:/usr/bin/atomos-files        2  1067813267  ready
   ready  window:ada:/usr/bin/atomos-files        3   897980999  ready
   ready  window:ada:/usr/bin/atomos-text-editor  1  1142774225  ready
   ready  window:ada:/usr/bin/atomos-text-editor  2   750098489  ready
   ready  window:ada:/usr/bin/atomos-text-editor  3   752219661  ready
   ready  service:unbound.service                 1   324990061  ready
   ready  service:unbound.service                 2   360584207  ready
   ready  service:unbound.service                 3   268659934  ready
   ```

   They are a proof of the instrument on real libwayland, `systemd-run`
   and Unbound, not samples of this record: one boot, three starts each.
5. **The gateway starts twice.** Its vault is opened by its TPM (decision
   0258), so its first start is the test's stand-in for atomos Setup,
   which seals the vault's passphrase and starts the machine again
   (`TestParts::setup`, as `atomos test` does); `read-cost` measures the
   second start, whose slot the host had partly read in the first -- the
   reads of the guest's page cache are cold, the host's page cache under
   the disk file is not wholly. Its boot's times are therefore not 0196's,
   and the gateway reached `multi-user.target` about two minutes after the
   kernel started in every run, at either block size.

## Results

### Starts to readiness

Milliseconds; the median of the fifteen starts of each block size (three
a boot, five boots), and the median of the five per-round ratios of each
round's medians, 64 against 128 KiB ("paired"), with the five ratios:

| | 64 KiB | 128 KiB | Paired | Per round |
| --- | --- | --- | --- | --- |
| desktop, the Files to the first frame | 1,355 | 1,058 | 1.02 | 1.02, 0.88, 0.98, 1.20, 1.33 |
| desktop, the Text Editor to the first frame | 769 | 740 | 1.00 | 1.00, 1.01, 0.98, 1.15, 0.98 |
| gateway, Unbound to its readiness | 241 | 298 | 0.77 | 1.15, 0.76, 0.69, 0.97, 0.77 |

The first frame is the processor's: QEMU has no GPU, and the compositor
and GTK draw with Mesa's software renderer, so a frame takes the better
part of a second whatever the disk does, and the start of the Files
varied from 0.79 to 2.2 s with the machine's load (the one-minute load
went from 13 to 161). Within that spread the block size's effect on a
window is not resolved: the Files' rounds range from 0.88 to 1.33. Unbound's start -- its configuration, its trust anchor and its
zones read, its ports bound, `READY=1` -- is mostly reading, and was
faster at 64 KiB in four rounds of five.

### What the starts read

What the dm-verity device read during each start, the median of the
fifteen, mebibytes:

| | 64 KiB | 128 KiB | 64 against 128 |
| --- | --- | --- | --- |
| desktop, the Files to the first frame | 32.0 | 38.7 | 0.83 |
| desktop, the Text Editor to the first frame | 33.0 | 38.1 | 0.87 |
| desktop, `atomos-text-editor --version` | 8.7 | 9.3 | 0.94 |
| gateway, Unbound to its readiness | 4.1 | 4.7 | 0.87 |
| gateway, `unbound -V` | 1.0 | 1.3 | 0.78 |

A start reads its program and libraries mostly in runs, so the smaller
block wastes less of what it decompresses at the end of each run; where
a program reads more of itself out of order -- a start to readiness
against one to its version -- the saving does not shrink.

### Starts to the version, and the random reads, again

| | 64 KiB | 128 KiB | Paired |
| --- | --- | --- | --- |
| desktop, `atomos-text-editor --version`, ms | 163 | 160 | 0.97 |
| gateway, `unbound -V`, ms | 18.8 | 23.0 | 0.86 |
| desktop, a random 4 KiB read, the median, us | 261 | 335 | 0.78 |
| gateway, a random 4 KiB read, the median, us | 243 | 392 | 0.63 |

0196's finding holds on today's machines: a random read that misses the
page cache takes about two thirds of 128 KiB's time at 64 KiB.

### Sizes and the page cache

| | 64 KiB | 128 KiB | 64 against 128 |
| --- | --- | --- | --- |
| desktop, root image, bytes | 648,355,840 | 625,958,912 | +3.58 % |
| gateway, root image, bytes | 316,612,608 | 309,497,856 | +2.30 % |
| desktop, root image, megabytes (10^6 bytes) | 648 | 626 | +3.58 % |
| gateway, root image, megabytes (10^6 bytes) | 317 | 309 | +2.30 % |
| desktop, the page cache after the boot, KiB (median) | 323,800 | 354,776 | 0.91 |
| gateway, the page cache after the boot, KiB (median) | 172,680 | 178,544 | 0.97 |

The sizes are each build's; the desktop's were the same in every round,
the gateway's at 64 KiB once 4,096 bytes smaller (316,608,512 in round
2), at 128 KiB the same in every round.

## What it means

**The block size decided in Q-024 reads less for every start, and its
effect on a window's start is not resolved here.** The fear a smaller
block raises -- more blocks, more decompressions and more of dm-verity's
hashing for a start that reads a program whole -- is not seen in the
bytes, nor in Unbound's start: a start reads in runs, and 64 KiB blocks
waste less at the end of each run than they cost in number. What 0196 measured for random reads
-- about two thirds of the time, half the bytes -- shows in a start as
12 to 17 % fewer bytes read and, where the start is mostly reading
(Unbound), as a faster start; where the start is mostly drawing (a
window in QEMU's software rendering), the drawing's spread hides what
the reading changes, either way. On a laptop, whose GPU draws a first frame in milliseconds, the
reading is a larger part of a window's start, so what is saved here in
bytes is the more likely to show in time there; that is a claim on the
laptop (stage 3), not on this record.

## What is not measured here

- **Real hardware.** As in 0196, the disk is a file on the build VM's NVMe
  through virtio, and the processor a shared VM's; the desktop draws in
  software (no GPU in QEMU), which makes a first frame slower than on a
  laptop and dilutes what reading costs in it. The ratios between the
  block sizes are what carries over.
- **A quiet machine.** The times are a shared build VM's.
- **A program's start with other apps open.** Every app of the session is
  stopped first, so that each start is cold; with other GTK apps running,
  their mapped libraries stay in the page cache and a start reads less.
- **WAYLAND_DEBUG's own cost.** Logging every message to a pipe costs the
  client time, the same at either block size.

## Raw numbers

The median of each start's three in a boot, milliseconds, and of the
2,048 random reads, microseconds; the host's one-minute load when the
boot began. Round 1's 64 KiB boot, first in its round as in every odd
round, is also the run that showed the instrument working on each
machine.

#### desktop

| Round | Block | Load | `atomos-text-editor --version` | Random read | The Files | The Text Editor |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | 64 KiB | 22.0 | 163.2 | 262.1 | 1,732.0 | 742.4 |
| 2 | 64 KiB | 19.3 | 178.1 | 254.1 | 840.2 | 697.0 |
| 3 | 64 KiB | 25.5 | 134.9 | 236.7 | 813.9 | 699.8 |
| 4 | 64 KiB | 21.9 | 163.3 | 260.7 | 1,194.6 | 779.2 |
| 5 | 64 KiB | 74.4 | 173.8 | 443.5 | 1,444.7 | 828.6 |
| 1 | 128 KiB | 160.6 | 171.9 | 382.8 | 1,703.8 | 740.0 |
| 2 | 128 KiB | 60.3 | 136.4 | 327.7 | 953.8 | 689.3 |
| 3 | 128 KiB | 13.5 | 122.9 | 335.2 | 828.4 | 713.8 |
| 4 | 128 KiB | 16.3 | 174.5 | 320.3 | 998.4 | 679.4 |
| 5 | 128 KiB | 85.9 | 179.3 | 372.8 | 1,088.8 | 844.4 |

#### gateway

| Round | Block | Load | `unbound -V` | Random read | Unbound to its readiness |
| --- | --- | --- | --- | --- | --- |
| 1 | 64 KiB | 126.0 | 23.8 | 306.3 | 315.5 |
| 2 | 64 KiB | 146.4 | 18.8 | 241.9 | 236.6 |
| 3 | 64 KiB | 24.6 | 18.4 | 259.7 | 246.6 |
| 4 | 64 KiB | 88.5 | 15.8 | 234.1 | 226.1 |
| 5 | 64 KiB | 46.1 | 20.3 | 242.7 | 240.7 |
| 1 | 128 KiB | 47.7 | 18.4 | 517.7 | 274.6 |
| 2 | 128 KiB | 140.5 | 21.9 | 392.3 | 310.7 |
| 3 | 128 KiB | 61.2 | 25.5 | 415.5 | 356.6 |
| 4 | 128 KiB | 110.8 | 14.5 | 326.6 | 231.9 |
| 5 | 128 KiB | 18.5 | 27.1 | 373.3 | 312.3 |

## Appendix: the scratch patch and the runs

The measurement tree was this block's staged tree with the patch below,
staged for the runs alone and never committed; it is given verbatim, its
one pair that changes nothing (the method call derefs by itself) among it.

```python
# Scratch patch for the squashblock measurement: never committed. The block
# size a build packs with read from ATOMOS_MEASURED_BLOCK (bytes), 64 KiB
# where it is unset, as measurement 0196's patch.py did.
import sys
p = sys.argv[1] + "/crates/atomos-image/src/squashfs/write.rs"
s = open(p).read()
for old, new in [
    ("pub const BLOCK_SIZE: u32 = 64 * 1024;",
     "pub static BLOCK_SIZE: std::sync::LazyLock<u32> = std::sync::LazyLock::new(|| std::env::var(\"ATOMOS_MEASURED_BLOCK\").ok().and_then(|v| v.parse().ok()).unwrap_or(64 * 1024));"),
    ("        let block = BLOCK_SIZE as usize;\n        let mut units", "        let block = *BLOCK_SIZE as usize;\n        let mut units"),
    ("&BLOCK_SIZE.to_le_bytes()", "&BLOCK_SIZE.to_le_bytes()".replace("BLOCK_SIZE", "(*BLOCK_SIZE)")),
    ("u16::try_from(BLOCK_SIZE.trailing_zeros())", "u16::try_from(BLOCK_SIZE.trailing_zeros())"),
    ("    let block = BLOCK_SIZE as usize;\n    data[..", "    let block = *BLOCK_SIZE as usize;\n    data[.."),
]:
    assert s.count(old) == 1, old
    s = s.replace(old, new)
open(p, "w").write(s)
print("patched")
```

Each run was one run of the harness on the build machine named above,
[as a QEMU test is run](README.md#running-a-records-commands), with
`ATOMOS_MEASURED_BLOCK` (65536 or 131072, and 32768 for the seed),
`ATOMOS_SLOT_READS_MACHINE`, `_INTO`, `_SEED`, `_PROGRAMS`, and
`ATOMOS_SLOT_READS_BUILDS=1` and `ATOMOS_SLOT_READS_BOOTS=1`:

```
cargo test --locked -p atomos-cli --features qemu --test qemu -- \
    --ignored --exact \
    slot_reads::the_system_read_from_its_slot_costs_what_its_packing_makes_it \
    --nocapture
```

## Related

- [Measurement 0196](0196-the-system-read-from-its-slot.md): the random
  reads, the boot and the starts to the version, by block size.
- [Measurement 0005](0005-block-size.md): 128 KiB for an image held in
  RAM.
- [Q-024](../QUESTIONS.md): the block size.
- [Decision 0061](../decisions/0061-the-system-on-partitions-of-its-own.md):
  the system on a slot of its own.
