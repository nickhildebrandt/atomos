# 0333 -- The operations service's copy against `cp`

**Date:** 2026-12-24
**Question:** Does the operations service's copy (decision 0335) -- its
program started again as the copy's confined helper, with its journal,
its staging names, its barriers and its publishing by rename -- cost
measurable speed against `cp -a`, as the owner's Q-629 says it must not?
**Answer:** **Not for large files; yes, for a tree of many small
files.** One large file is copied as fast as `cp -a` followed by one
`syncfs(2)` -- the service puts every copy on the disk before it gives
it its name, which `cp` does not do at all, so against `cp` alone it
pays the disk's time to write (about 0.55 s for 2 GiB here). A file the
file system can share (`copy_file_range(2)` on XFS) costs about 10 ms
more than `cp`, the helper's start and confinement. **A tree of 10,000
files of 4 KiB costs about 0.3 s more than `cp -a` with one `syncfs`,
about 35 % (medians 1.158 s against 0.824 s), beyond the spread of either
way**: so Q-629's "no measurable cost" holds for large files and does
not yet hold for many small ones. Where the time goes is not measured
here; the candidates are named under "Conclusion".

---

## Input and hardware

- **Hardware:** Azure build VMs `atomos-build` and `atomos-build2`, 64
  vCPUs each, Linux 6.12.122+deb13-cloud-amd64, the destination on XFS
  over `/dev/md127` (local NVMe in RAID 0), the large file's other file
  system `/dev/shm` (tmpfs). Both machines carried other lanes' builds and
  tests: the load average before the second run was **124.68** on 64
  cores, so the absolute times are those of a busy machine; each case's
  three ways ran interleaved, round by round, so that the comparison is
  between ways under the same load.
- **`cp`:** GNU coreutils 9.7, `cp -a` (on XFS it clones where it can,
  as `copy_file_range` does).
- **The service's way:** the release build of `atomos-operations`, its
  helper confined as it ships (Landlock beneath the handed folders, the
  system-call filter of `data/copy-system-calls`, its limits), four
  streams (the device is no rotating disk), a barrier every 5 s.
- **Cases**, each made once before the rounds, the source's pages warm
  for every way:
  - `large-across`: one file of 2 GiB of bytes no file system shrinks
    (xorshift), on `/dev/shm`, copied onto XFS: every byte read and
    written;
  - `large-within`: the same file on the destination's XFS: the blocks
    may be shared;
  - `small-tree`: 100 folders of 100 files of 4 KiB each, on XFS.

## Command

```
ATOMOS_MEASURE=1 vm-run.sh <worktree> -- \
  cargo test --release -p atomos-operations --test speed
```

`crates/atomos-operations/tests/speed.rs`: for each case, five rounds;
in each round each way once, into a fresh destination, the first way
turning in each round (`(round + way) % 3`), the destination's file
system synced untimed before each way so that no way pays for another's
writing. Timed: from the start of `cp` or of the helper to the end it
says.

- `service`: the helper started as the service starts it
  (`Helpers::run`), handed the journal and the two folders, the work
  begun as the service begins it;
- `cp`: `cp -a <source> <destination>`;
- `cp+syncfs`: the same, then `syncfs(2)` of the destination's file
  system -- what the service's copy is before it publishes.

## Raw numbers

Seconds of each of the five rounds. **Run 2** is the build measured
(after the helper's progress thread was made to end at once and a file's
copy to look its path up fewer times); **run 1** the build before that
last change, kept for the spread.

| Case | Way | Run 1 (`atomos-build`) | Run 2 (`atomos-build2`) |
|---|---|---|---|
| large-across | service | 1.164 1.236 1.192 1.118 1.039 | 1.315 1.333 1.162 1.100 1.232 |
| large-across | cp | 0.658 0.504 0.726 0.619 0.570 | 0.964 0.497 0.596 0.702 0.540 |
| large-across | cp+syncfs | 1.081 1.206 1.210 0.985 1.177 | 1.481 1.107 0.832 1.269 1.122 |
| large-within | service | 0.012 0.012 0.012 0.013 0.012 | 0.012 0.023 0.018 0.016 0.016 |
| large-within | cp | 0.002 0.002 0.002 0.002 0.002 | 0.002 0.002 0.002 0.002 0.002 |
| large-within | cp+syncfs | 0.004 0.004 0.004 0.008 0.004 | 0.005 0.003 0.012 0.004 0.008 |
| small-tree | service | 1.140 1.258 1.277 1.148 1.477 | 1.169 1.168 1.158 1.061 1.056 |
| small-tree | cp | 0.967 0.816 0.968 0.772 0.650 | 0.916 0.679 0.787 0.748 0.655 |
| small-tree | cp+syncfs | 1.021 0.989 0.827 0.821 0.760 | 0.888 0.824 0.790 0.825 0.793 |

Medians of run 2: large-across 1.232 / 0.596 / 1.122; large-within
0.016 / 0.002 / 0.005; small-tree 1.158 / 0.748 / 0.824 (service / cp /
cp+syncfs).

An earlier run, before the helper's progress thread ended at once, showed
**0.10 s more on every case** (large-within 0.102 in every round): the
thread slept its tick of 100 ms out after the copy was done. That cost is
gone.

## Conclusion

- **Large files:** the service's copy takes what `cp -a` and one sync
  take, within the spread (1.232 against 1.122, the rounds overlapping
  from 1.100 to 1.333 against 0.832 to 1.481). What it costs against `cp`
  alone is the sync -- the price of the owner's promise that what has its
  name is whole on the disk, not a cost of the service.
- **A file the file system shares:** about 10 ms more, the helper's start
  as a confined process; constant, whatever the size.
- **Many small files:** about 30 µs more a file than `cp -a` with one
  sync; the rounds do not overlap. Candidates, none measured: the sources
  are walked twice (once to count the bytes for the progress, once to
  copy); every item is reached from its handed folder by `openat2(2)`
  along its whole path, three to four times an item, where `cp` works
  relative to an open folder; four streams create files in one folder at
  once. The work to close it -- one walk that holds each folder open, the
  count taken beside the copy -- and a measurement of where the time goes
  are roadmap row M12.98's, with the measurements on ZFS (OPS-8).
- Re-examine when the walk changes, when the destination is ZFS (row
  M12.98), or when a new kernel changes `openat2`'s cost.
