# 0538 -- A walk's directories opened name by name

**Date:** 2026-12-29
**Question:** `atomos-tree-walk` opened each directory beneath its root
by its path with `openat2(2)` (`RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS`).
systemd's `RestrictSUIDSGID=`, which Files' and its thumbnailer's units
keep, answers that call `ENOSYS` as a whole, so the block confinedwalk
opens each directory name by name with `openat(2)`, `O_NOFOLLOW` on every
name (`atomos_syscall::fs::open_beneath`). What does that cost against
`openat2`, cold and warm, on a tree of 100,000 files: from the root each
time, and from the directories a thread's descent keeps on its way down
(`atomos_tree_walk::Descent`, asked by the coordinator after the first
three rounds) -- and what does the least a walk can open, each directory
by its name from its parent's descriptor held, cost?
**Answer:** **The descent takes `openat2`'s time by one thread; from the
root, twice it.** By the caller's thread alone, Files' way, the walk
through a descent took 0.94 and 0.98 of `openat2`'s time warm and 0.96
and 0.99 cold (rounds 4 and 5); each directory opened from the root took
2.00 to 2.09 of it warm and 1.73 to 1.81 cold (all five rounds), about 10
to 17 microseconds more for each directory, whose path holds 6.7 names on
average. By eight threads, the index's way, the figures spread with the
machines' load: from the root 0.48 to 0.84 of `openat2`'s time warm, 0.84
to 1.54 cold; the descent 0.71 and 1.05 warm, 1.12 and 1.15 cold. The
walk takes the descent. The parent's descriptor held, the floor, took 0.81
to 0.84 of `openat2`'s time on one thread warm -- but it holds a
descriptor for every directory waiting to be read, 4,096 in this tree's
widest level, so it is no way the walk may take.

---

## Input and hardware

- **Machines:** atomos-build8 (round 1), atomos-build18 (rounds 2
  and 3) and atomos-build20 (rounds 4 and 5), build VMs of 64 cores (`nproc`), Debian 13, kernel
  6.12.122+deb13-cloud-amd64, the tree on `/srv/work`, XFS on a RAID of
  the VMs' NVMe disks (`findmnt`: `xfs /dev/md127`; the test's `statfs`
  says `0x58465342`, XFS). Shared: the load at the start of each round
  is said below. Rust and the release profile as the workspace has them
  (`--release`, fat LTO, one codegen unit, overflow checks on,
  `x86-64-v3`).
- **The tree,** laid by the test in its target's temporary directory on
  that disk: four directories in each directory down to a depth of seven
  -- 21,845 directories, the root's own among them -- and 100,000 empty
  files dealt among them in turn (4 or 5 a directory). A directory's
  path holds 6.67 names on average (the sum of `k * 4^k` over `k` from 0
  to 7, over 21,845), deeper than most of a home and so a hard case for a
  way whose cost grows with the depth.
- **The four ways,** each with `O_RDONLY | O_DIRECTORY | O_NOFOLLOW |
  O_CLOEXEC` on the directory it opens and its entries read by
  `atomos_tree_walk::entries` (getdents64, types as XFS writes them):
  - *Descent*: `Descent::opened`, the walk's way, one descent for each
    reading thread: the directories on the way to the last one opened
    kept (32 at most, `O_PATH`), and the next opened from the deepest
    kept that its path shares, by the names that differ alone -- one
    `openat(2)` for a sibling of the last, and `statx(2)` for its mount.
    Measured from round 4 on.
  - *Named*: `Root::opened`, from the root each time: `k` calls of
    `openat(2)` for a directory `k` names deep, the names before the
    last with `O_PATH`, and `statx(2)` for its mount.
  - *Whole*: the path from the root by one `openat2(2)` beneath it and
    through no link, and the mount judged by `statx(2)` -- the walk
    before the block.
  - *Held*: one `openat(2)` of the directory's name in its parent's
    descriptor, held by the walk until each directory the parent named
    is opened. The test raises its limit of descriptors to the hard one
    for it: the widest level waits with 4,096 parents held.

## Method

`crates/atomos-tree-walk/tests/measured.rs`, ignored (CONTRIBUTING.md
§5d rule 33), run alone in a release build, each round in a run of its
own on the build machine from a checkout of the commit:

```
cargo test --release --locked -p atomos-tree-walk --test measured -- --ignored --nocapture --test-threads=1
```

Each walk is checked to see all 121,844 entries; a round walks the tree in each way it measures. **Warm:** fifteen
rounds, each walking the tree once in each way in an order that turns
each round; by the caller's thread alone (threads 0), timed by the
thread's own time (`atomos_testkit::own_time`: the clock less what the
thread waited for a processor), and by eight threads, timed by the
clock. **Cold:** seven rounds the same way, the test's own control group
emptied before each walk by writing `64G` to its `memory.reclaim`
(cgroup v2; the vm-run unit's group is the lane user's): that frees
the directory entries and inodes charged to the group -- the group's
`slab_reclaimable` fell from 140 MB to 23 MB at the first reclaim and
the page cache (`file`) from 786 MB to 0.9 MB, and each walk after
brought back about 13 MB of `slab_reclaimable` that the next reclaim
freed again. XFS keeps its metadata buffers outside the group's
account, so "cold" here is the kernel's caches of names and inodes
emptied, not a disk read of every directory block: the cost of the
lookups themselves, which is what differs between the ways. Each
figure is the median of a way's samples, with the fastest and the
slowest.

## Results

Time of one walk of the tree, in ms: the median, (fastest, slowest).

**Warm, the caller's thread alone (own time):**

| Round | Load at its start (1, 5, 15 min) | Named | Whole (`openat2`) | Held | Named / Whole | Held / Whole |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | 166.62, 149.38, 154.69 | 559.8 (525.8, 665.5) | 276.5 (254.8, 329.6) | 226.9 (210.6, 258.5) | 2.02 | 0.82 |
| 2 | 61.36, 66.20, 73.50 | 473.2 (452.9, 500.1) | 226.2 (216.6, 239.5) | 185.8 (179.6, 201.6) | 2.09 | 0.82 |
| 3 | 32.96, 56.94, 69.70 | 453.4 (442.6, 560.1) | 226.2 (216.8, 265.6) | 182.5 (168.4, 241.9) | 2.00 | 0.81 |

**Warm, eight threads (clock):**

| Round | Named | Whole (`openat2`) | Held | Named / Whole |
| --- | --- | --- | --- | --- |
| 1 | 240.3 (183.9, 385.9) | 497.7 (337.7, 674.8) | 509.6 (378.0, 626.9) | 0.48 |
| 2 | 176.7 (85.5, 211.5) | 211.0 (120.1, 298.1) | 188.1 (118.9, 259.3) | 0.84 |
| 3 | 195.5 (170.0, 209.5) | 240.3 (112.0, 290.5) | 227.7 (110.3, 285.8) | 0.81 |

**Cold, the caller's thread alone (clock):**

| Round | Named | Whole (`openat2`) | Held | Named / Whole |
| --- | --- | --- | --- | --- |
| 1 | 771.0 (743.9, 800.2) | 446.7 (418.2, 467.1) | 367.6 (343.1, 404.7) | 1.73 |
| 2 | 569.5 (536.7, 604.2) | 321.9 (316.2, 344.1) | 278.1 (272.8, 316.2) | 1.77 |
| 3 | 544.0 (521.5, 551.0) | 313.3 (300.4, 327.4) | 277.0 (250.8, 289.5) | 1.74 |

**Cold, eight threads (clock):**

| Round | Named | Whole (`openat2`) | Held | Named / Whole |
| --- | --- | --- | --- | --- |
| 1 | 200.2 (182.2, 226.5) | 170.6 (101.0, 215.2) | 203.8 (174.5, 232.2) | 1.17 |
| 2 | 193.8 (165.3, 212.6) | 210.3 (171.3, 247.5) | 181.3 (128.3, 242.8) | 0.92 |
| 3 | 202.5 (189.9, 207.3) | 240.4 (198.8, 248.2) | 208.8 (178.7, 240.1) | 0.84 |

Round 1 ran at a load of 140 to 167 on 64 cores (round 1's own load at
its end: 139.72, 150.29, 154.77); its eight-thread figures spread
widely (warm, `openat2`'s slowest twice its fastest) and its warm
eight-thread ratio, 0.48, is the one figure far from the others. Rounds 2
and 3 ran at 23 to 66.

**Rounds 4 and 5, with the descent** (atomos-build20; load at round 4's
start 78.14, 98.33, 104.09, at round 5's end 131.14, 101.70, 103.32),
each way's figure over `openat2`'s (Whole) in the same round:

| Round | Walk | Descent | Named | Whole (`openat2`) | Held | Descent / Whole | Named / Whole |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 4 | warm, one thread | 234.5 (200.8, 303.1) | 517.4 (431.5, 605.0) | 250.0 (208.5, 298.9) | 202.0 (171.0, 245.5) | 0.94 | 2.07 |
| 5 | warm, one thread | 289.1 (269.2, 311.4) | 615.0 (590.5, 657.7) | 295.2 (282.5, 320.8) | 247.0 (233.4, 266.3) | 0.98 | 2.08 |
| 4 | cold, one thread | 402.2 (358.4, 428.4) | 760.1 (710.7, 806.5) | 419.8 (381.1, 440.6) | 364.6 (299.8, 372.7) | 0.96 | 1.81 |
| 5 | cold, one thread | 438.3 (421.6, 454.7) | 802.8 (757.1, 841.3) | 442.6 (425.1, 446.6) | 381.2 (377.2, 404.4) | 0.99 | 1.81 |
| 4 | warm, eight threads | 292.3 (161.2, 492.3) | 202.2 (173.7, 299.8) | 412.0 (188.6, 501.1) | 396.9 (183.7, 543.1) | 0.71 | 0.49 |
| 5 | warm, eight threads | 403.0 (272.3, 524.7) | 219.5 (109.1, 372.5) | 383.5 (304.4, 519.8) | 452.0 (327.3, 558.0) | 1.05 | 0.57 |
| 4 | cold, eight threads | 201.8 (159.9, 220.8) | 241.9 (206.8, 260.8) | 175.2 (151.4, 188.5) | 152.2 (133.6, 230.3) | 1.15 | 1.38 |
| 5 | cold, eight threads | 230.3 (195.9, 310.2) | 318.2 (240.2, 507.5) | 206.5 (172.8, 254.3) | 199.2 (150.7, 381.0) | 1.12 | 1.54 |

## Conclusion

- **One thread:** from the root, a directory `k` names deep costs `k`
  opens and closes where `openat2` costs one, its lookups done in the
  kernel in one walk: twice the time, 10 to 17 microseconds more a
  directory at this depth. The descent opens a sibling of the last
  directory by one `openat`, and a walk reads a directory's directories
  together, so it pays about one open a directory: 0.94 to 0.99 of
  `openat2`'s time, warm and cold. Files' live walk, which runs on one
  thread, takes the descent and loses nothing against the walk before.
- **Eight threads:** the figures spread with the load (rounds 1 and 4 to 5
  ran at 70 to 167 on 64 cores), and no way is ahead in every round.
  From the root was the fastest warm in all five rounds (0.48 to 0.84 of
  `openat2`), not cold (0.84 to 1.54); the descent sits between (0.71 to
  1.15). The cause is not proven here; one candidate is contention on the
  shared upper directories, whose references every thread's path walk
  from the root takes in turn -- a guess this measurement does not test.
  The index's walk takes the descent too, one way for both: at eight
  threads its figures lie within the spread of `openat2`'s.
- **The floor,** the parent's descriptor held, is 0.81 to 0.88 of
  `openat2` on one thread -- 0.81 to 0.84 warm, 0.82 to 0.88 cold: the
  cheapest, but it holds a descriptor for every directory waiting --
  4,096 in this tree's widest level, beyond the 1,024 a unit's soft limit
  grants by default. The descent holds 32 at most a thread.
- **What the descent gives up:** a kept directory renamed out of the tree
  leads the walk on where it went until the walk leaves its path, as a
  held descriptor does (the coordinator's ruling, 2026-12-29); a link put
  in its place is never walked through.
- **No bound or default changes with it.** `openat2` cannot be the walk's
  way in a unit that keeps `RestrictSUIDSGID=`, so the comparison prices
  the ways that remain.
