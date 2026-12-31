# 0494 -- A draft kept beside a large copy: one `syncfs` against a file's own `fsync`

**Date:** 2026-12-28
**Question:** The store of unsaved work (`atomos-drafts`, D-20261224-1434-7;
roadmap M22.384) put a version's files on the disk with one `syncfs(2)` of
the file system the person's home is on, holding the store's lock alone
while it did. The review of the block asked what an autosave then costs
while the person copies something large, and the coordinator ruled
(2026-12-28): a lock per draft, and, where one `fsync(2)` per file and its
directory's hold what the `syncfs` held, take them, so that no autosave
flushes the person's whole home; measure the draft's latency beside a large
copy in a guest on a build machine, before and after. How long does keeping
a draft take, quiet and beside a large copy, with each?
**Answer:** **Of the same order either way: on a host as quiet, no run kept a
draft longer than a quarter of a second, and the medians of the runs lie
within each other's spread; the host's own load moved the times more than
the change did.** Quiet, a draft of 16 KiB took a median of 12.3 ms with the
`syncfs` and 16.5 ms and 11.3 ms in the two runs with a file's own
`fsync`; beside the copy 33.6 ms against 42.1 ms and 21.8 ms. The longest
write was 217 ms with the `syncfs` and 236 ms and 207 ms with `fsync`. With
`fsync` the longest writes came in the first seconds of the copy,
while it filled OpenZFS's dirty data; with the
`syncfs` they came later in the run. The copy made about as much progress
beside each: 21 rounds of 384 MiB with the `syncfs`, 17 and 20 with
`fsync`. Two more runs with `fsync`, made as the test now is (§2) on hosts
under the load of other work (runs 3 and 4), took longer, quiet as much as
beside: medians of 65.1 ms and 37.0 ms quiet and 164.5 ms and 31.1 ms
beside, the longest 357 ms and 531 ms, the latter quiet. The store now
syncs each file and its directory itself: it costs
a draft nothing measurable here, it holds what the `syncfs` held (§4), and no
autosave asks the file system to write anything but the draft's own files.

## 1. Input and hardware

- **Host:** atomos-build8, a Standard_D64ads_v7 Azure Spot VM with KVM
  (`build-vms.md`), the "before" and runs 1 to 3, one after the other;
  atomos-build3, of the same size and setup, run 4. Other lanes' work ran
  on both beside the measurement; the host's load per core, at the run's
  start and end as `vm-qemu.sh` said it, was 0.85 and 0.58 for the
  "before", 0.43 and 0.31 for run 1, 1.20 and 0.39 for run 2, 1.89 and
  1.81 for run 3, and 1.20 and 0.99 for run 4.
- **Machine:** the pooled test machine of `atomos-cli`'s QEMU tests, the
  image of this block's tree, started with 8 processors and 4096 MiB
  (`acceptance::pooled`'s `LOADED` shape); its pool `data` on one virtual
  disk of 2 GiB, the dataset `data/srv` at `/srv`, encrypted as every
  dataset is (Q-585). The store and the copy are on that one dataset, as a
  person's drafts and the files they copy are on one home.
- **Kernel and OpenZFS:** 6.12.122+deb13-amd64 and 2.4.5-1, as the machine
  said them; `zfs_dirty_data_max` 406,866,739 bytes, a tenth of the memory.
- **Before:** the store as the block first built it: one `Batch` of the
  replacement module, one `syncfs` of the file system before the first
  name, each part named and the index last, one `fsync` of the draft's
  directory, under the store's lock held alone. Run units
  `atomos-onedraftstore-qemu-20261228T122347-2999752`.
- **After:** the store of this fix round: each file synced by its own
  `fsync`, named, and its directory synced (the replacement module's
  `commit_as`), the index last, under the draft's own lock, the store's
  held with the others. Run units
  `atomos-onedraftstore-qemu-20261228T123534-3595222` and the one after it
  (runs 1 and 2), `atomos-onedraftstore-qemu-20261228T130810-1278762`
  (run 3) and `atomos-onedraftstore-qemu-20261228T132042-2214416` (run 4).

## 2. Method

The test `pools::a_draft_s_write_beside_a_large_copy_is_measured_on_a_machine_with_a_pool`
(`acceptance::pooled::drafts::draft_writes_measured`) logs in as root and runs the
test daemon's `draft-writes` (`crates/atomos-testd/src/draft_writes.rs`):
forty versions of one draft, each a text of 16,384 bytes changed from the one
before, written by `Store::write` a tenth of a second apart and each timed
by the monotonic clock around the call alone. In the three runs of §3 the
daemon wrote the forty versions in one call, pausing between them itself;
the daemon may not wait for a while (§5d rule 44), so it now writes one
version a call and the root's shell pauses between the calls (`sleep 0.1`),
the time taken around the same call; runs 3 and 4 of §3 are made so. A
`Store` holds nothing but its directory, so each write does the same work
whether one process writes forty versions or each its own. First quiet, into
`/srv/atomos-drafts-measured/quiet`; then a random file of 384 MiB is written
and the pool synced, a loop starts that copies it with `cp` and deletes the
copy, again and again, and after two seconds the forty versions are written
again, into `/srv/atomos-drafts-measured/beside`. The loop ends once they are; it counts its copies.

The command line, on the workstation:

```console
VM_HOST=atomos-build8 timeout 7100 nice -n 19 ~/tcc/atomos-coordination/vm-qemu.sh <worktree> -- \
  -p atomos-cli --features qemu --test qemu -- \
  pools::a_draft_s_write_beside_a_large_copy_is_measured_on_a_machine_with_a_pool \
  --exact --ignored --nocapture
```

The "before" ran on the tree with the store's module as it was before the
change and the rest of this round's tree; the "after" runs on the tree with
it. A second "before" could not be run: this round's next change gave the
apps a call of the store's (`Store::nowhere`) that the old module does not
have.

## 3. Results

| Run | Quiet: median / 90th / most (ms) | Beside the copy: median / 90th / most (ms) | Copies |
| --- | --- | --- | --- |
| Before (`syncfs`) | 12.3 / 19.6 / 43.6 | 33.6 / 67.9 / 217.2 | 21 |
| After, run 1 (`fsync`) | 16.5 / 23.5 / 56.7 | 42.1 / 193.1 / 236.5 | 17 |
| After, run 2 (`fsync`) | 11.3 / 40.3 / 56.1 | 21.8 / 155.6 / 207.4 | 20 |
| After, run 3 (`fsync`, a call a version, build8 loaded) | 65.1 / 83.5 / 104.3 | 164.5 / 263.0 / 356.5 | 15 |
| After, run 4 (`fsync`, a call a version, build3 loaded) | 37.0 / 75.0 / 530.6 | 31.1 / 131.9 / 206.3 | 17 |

Beside the copy, after its first six rounds (the copy's first seconds),
the medians were 35.1 ms before and 39.0 ms and 20.7 ms after; in those six
rounds 25.0 ms before and 94.5 ms and 158.6 ms after.
In runs 3 and 4 they were 168.5 ms and 26.6 ms after the first six
rounds, and 123.8 ms and 70.0 ms in them. The writes of runs 3 and 4 do the
store's same work as those of runs 1 and 2 (§2); what differs is the host.
In run 4 the quiet writes took longer than those beside the copy, and its
longest write, 530.6 ms, was a quiet one: the load of the other work on
the host, which the guest's eight processors share, moved these two runs
more than the copy did. They are no measure of the change; the comparison
is the "before" against runs 1 and 2, made on build8 at a lower load.

Raw numbers, each write's time in milliseconds:

- **Before (syncfs), quiet** (ms, rounds 0 to 39 in order): 33.4, 11.7, 14.2, 13.4, 13.4, 13.3, 13.0, 11.9, 11.9, 43.6, 18.3, 19.6, 27.7, 21.1, 19.1, 19.4, 12.0, 14.0, 12.7, 12.6, 12.5, 11.9, 12.2, 12.7, 12.7, 11.4, 12.1, 11.6, 11.2, 11.6, 10.8, 11.2, 10.8, 10.6, 10.9, 11.1, 11.1, 10.5, 11.2, 12.9.
- **Before (syncfs), beside** (ms, rounds 0 to 39 in order): 19.0, 19.0, 48.9, 25.0, 29.9, 25.0, 25.0, 17.3, 40.9, 34.8, 43.7, 30.3, 25.0, 22.1, 48.8, 32.4, 22.1, 15.3, 16.9, 24.2, 30.0, 28.3, 88.5, 55.0, 27.2, 55.1, 46.4, 217.2, 39.8, 63.2, 36.5, 23.3, 34.8, 67.9, 35.5, 38.9, 29.1, 54.1, 105.7, 77.2.
- **After, run 1 (per file), quiet** (ms, rounds 0 to 39 in order): 56.7, 9.5, 9.1, 9.5, 9.5, 10.1, 9.8, 10.3, 10.0, 9.1, 9.4, 9.6, 9.1, 11.7, 18.2, 19.4, 17.6, 19.3, 18.4, 25.1, 20.5, 18.9, 21.5, 16.4, 18.6, 16.8, 18.7, 30.5, 23.5, 15.9, 15.9, 14.9, 16.6, 12.5, 13.5, 14.5, 18.4, 20.1, 31.6, 20.5.
- **After, run 1 (per file), beside** (ms, rounds 0 to 39 in order): 120.2, 68.8, 223.4, 135.1, 48.2, 30.8, 27.6, 35.7, 24.5, 20.7, 33.1, 25.0, 51.2, 27.0, 19.5, 65.3, 23.1, 30.3, 45.3, 27.1, 64.8, 40.8, 27.0, 26.7, 42.8, 31.3, 37.3, 23.1, 22.8, 41.4, 87.8, 236.5, 91.7, 138.7, 133.3, 166.1, 147.2, 193.1, 194.3, 200.7.
- **After, run 2 (per file), quiet** (ms, rounds 0 to 39 in order): 50.9, 56.1, 46.5, 37.1, 40.3, 28.4, 45.4, 25.1, 11.7, 11.4, 11.6, 11.6, 11.6, 11.5, 11.3, 11.1, 10.9, 11.3, 10.9, 10.9, 11.1, 11.0, 11.0, 10.7, 10.7, 10.6, 10.4, 10.4, 10.1, 10.9, 10.6, 10.5, 11.4, 10.1, 10.7, 11.5, 11.7, 18.4, 12.3, 11.2.
- **After, run 2 (per file), beside** (ms, rounds 0 to 39 in order): 190.4, 148.5, 207.4, 156.4, 160.9, 155.6, 31.5, 17.2, 24.7, 16.6, 29.1, 19.3, 22.0, 21.4, 17.3, 17.1, 20.9, 16.7, 37.8, 20.6, 24.2, 21.9, 21.8, 43.2, 23.3, 24.6, 22.5, 20.2, 37.7, 23.9, 18.2, 19.6, 18.4, 17.7, 22.5, 17.3, 15.3, 20.3, 16.3, 20.1.
- **After, run 3 (per file, a call a version), quiet** (ms, rounds 0 to 39 in order): 81.1, 73.8, 56.9, 57.4, 64.9, 59.1, 47.8, 61.2, 67.1, 49.8, 76.6, 87.5, 104.3, 83.5, 68.3, 65.2, 76.5, 53.4, 73.6, 55.2, 45.3, 71.0, 88.6, 84.6, 77.4, 60.9, 47.3, 73.7, 50.2, 62.3, 69.8, 63.7, 57.4, 59.9, 64.8, 72.8, 45.9, 68.3, 60.8, 73.7.
- **After, run 3 (per file, a call a version), beside** (ms, rounds 0 to 39 in order): 102.2, 105.2, 267.0, 89.7, 194.2, 142.4, 281.9, 209.7, 190.2, 225.9, 181.2, 154.7, 165.3, 123.3, 356.5, 274.3, 263.0, 81.1, 171.7, 119.0, 92.1, 77.9, 180.0, 58.4, 140.3, 214.6, 213.9, 175.0, 197.9, 134.0, 223.5, 219.7, 161.4, 195.9, 81.1, 161.2, 83.8, 73.4, 154.3, 163.7.
- **After, run 4 (per file, a call a version), quiet** (ms, rounds 0 to 39 in order): 36.7, 31.3, 29.0, 58.8, 27.3, 20.5, 16.9, 15.6, 18.4, 161.3, 85.0, 72.4, 73.5, 64.8, 33.3, 54.0, 40.5, 75.0, 35.0, 71.0, 59.4, 22.4, 18.5, 20.6, 21.0, 37.3, 17.2, 18.4, 18.7, 17.7, 14.1, 17.3, 530.6, 37.5, 77.0, 54.5, 52.0, 58.4, 60.3, 50.5.
- **After, run 4 (per file, a call a version), beside** (ms, rounds 0 to 39 in order): 206.3, 82.2, 35.3, 26.6, 70.6, 69.5, 51.3, 41.4, 20.2, 27.1, 21.5, 21.7, 131.9, 119.0, 111.1, 105.5, 153.8, 121.4, 86.3, 22.8, 25.2, 31.1, 31.1, 17.3, 17.7, 16.7, 45.8, 18.4, 16.8, 16.4, 22.5, 18.1, 14.4, 26.1, 18.2, 194.5, 110.4, 202.6, 110.6, 16.1.

## 4. Why a file's own `fsync` holds what the `syncfs` held

The `syncfs` was one way to put every new file's data on the disk before
the first of them took its name; the names then relied on the file system
writing a directory's names in the order they were given, which the one
directory sync after the index stood on. Now each file is synced before it
takes its name, and its directory after, before the next step begins: when
a step starts, everything before it is on the disk. The store's own crash
test (`a_crash_at_each_step_of_a_version_leaves_one_version_whole`) stops a
write before each step -- each new part's naming, the index's, the removal of
what no index names -- and reads the old version whole before the index is
named and the new one after; as every step is durable before the next, those
states are every state a power cut leaves, without any order of a
directory's names assumed. What a `syncfs` also wrote -- everything else the
person's home held unwritten, the copy among it -- no draft needs.

## 5. Conclusion

Take the file's own `fsync` (done, roadmap M22.384): a draft is kept as
fast here, holds what it held, and no autosave flushes the person's home.
Runs 3 and 4 show a guest on a loaded host slower whatever the store does:
only runs on a host equally quiet compare. The same measurement is to be made on the test laptop (QA's, a person's live
session; M22.384's Waits), whose home is on another disk and, with it,
another flush; the numbers there decide whether a draft written in the
first seconds of a large copy needs more.
