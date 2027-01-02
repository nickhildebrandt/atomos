# 0518 -- Files' folder listing by the folder's descriptor

**Date:** 2026-12-29
**Question:** archreview-r101 P101-3 moves Files' listing of a folder
(`crates/atomos-files-model/src/listing.rs`) onto the descriptor walk: the
folder opened once, its names read from that descriptor, each entry's
information read against it (`fstatat(2)`, `statat`) rather than by its
path (`fs::symlink_metadata`), so that a folder replaced while it is listed
is never read through. What does that cost, or save, on a folder of 10,000
entries?
**Answer:** **It saves time.** The listing by the folder's descriptor
takes 0.63 to 0.72 of the time the listing by path took, in three rounds
on one machine: a median of 18.9 to 25.3 ms a listing after, against 30.0
to 35.4 ms before. The machine was heavily loaded throughout (a load of
70 to 133 on 64 cores), so the figures themselves spread; every round's
after is below every round's before, fastest samples too.

---

## Input and hardware

- **Machine:** atomos-build10, a build VM of 64 cores (as the build
  machines' runner says of it), Debian 13, Rust 1.101.0 (`rustc 1.101.0 (4fe83d837
  2026-12-22)`), the workspace's release profile (`opt-level = 3`, fat LTO,
  one codegen unit, overflow checks on) and its `-C target-cpu=x86-64-v3`.
  Shared: the load per core at the start of each round is said with it
  below; the processor and the kernel were not read on the machine.
- **Before:** the tree of develop `fb96b963e00` (`git archive`), where
  `listing::read` reads a folder with `fs::read_dir` and each entry with
  `fs::symlink_metadata` of its path, built in a target directory of its
  own beside the block, with this block's `tests/measured.rs` copied into
  it (the test asks only `listing::read` and `Bounds`, which both trees
  have alike).
- **After:** the block `filesonsearch` as staged at 05:16 on 2026-12-29:
  the folder opened once, its names read through a copy of its
  descriptor (`Dir::new`), each entry read by `statat` against it, a link
  followed by `statat` against it too.
- **The folder**, laid by the test in the target's temporary directory:
  9,999 entries and a `.hidden` list -- files of 0 to 3,072 bytes
  (`photo-NNNNN.jpg`), one in ten a folder, one in a hundred a link to a
  file of the folder, one in a hundred hidden by a dot -- 10,000 entries
  in all, every one listed (`Bounds::DEFAULT`).

## Method

`crates/atomos-files-model/tests/measured.rs`, ignored (CONTRIBUTING.md
§5d rule 33): three listings to warm, then 41 samples of the own time of
the thread (`atomos_testkit::own_time`: the clock less what the thread
waited for a processor), each over as many listings as fill 200 ms; a
sample's figure is its time over its listings, the median of the 41 the
round's figure. Before and after ran one after the other in each round,
before first, in one run on the build VM, from the root of the block's
tree:

```
cargo test --release --locked -p atomos-files-model --test measured -- --ignored --nocapture --test-threads=1
```

(before: the same in the base tree with `CARGO_TARGET_DIR` its own).

## Results

Own time of one listing, in ns: the median of 41 samples, the fastest and
the slowest.

| Round | Load at its start (1, 5, 15 min) | Before: median (fastest, slowest) | After: median (fastest, slowest) | After / before |
| --- | --- | --- | --- | --- |
| 1 | 105.37, 133.02, 117.50 | 33,906,144 (26,326,888, 37,099,096) | 24,420,330 (19,295,415, 27,028,123) | 0.72 |
| 2 | 79.60, 117.98, 113.97 | 30,007,480 (27,480,897, 40,460,495) | 18,941,506 (16,075,062, 25,108,144) | 0.63 |
| 3 | 70.14, 114.02, 112.74 | 35,426,175 (27,617,247, 42,535,665) | 25,284,922 (19,678,131, 28,114,883) | 0.71 |

The listings a sample held: 6, 6 and 7 before; 7, 10 and 10 after.

## Conclusion

Reading each entry against the folder's descriptor costs nothing: it is
faster than reading it by its path, the kernel resolving one name in the
folder held rather than the whole path each time, and it closes the window
in which a folder replaced during its listing was read through. No bound
or default changes with it. The machine's load was high, so a later
measurement on a quiet machine may move the figures; the direction held in
every round and in every round's fastest sample.
