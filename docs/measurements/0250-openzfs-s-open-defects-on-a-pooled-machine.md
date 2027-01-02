# 0250 -- OpenZFS 2.4.5's open defects on a pooled machine: their loads, and what AES-GCM's implementations cost

**Date:** 2026-12-24
**Question:** Do three open defects of OpenZFS 2.4.5 happen on an atomos
machine with a pool, under atomos's kernel and settings? They are #19235
(writers at once in an encrypted dataset: `EIO`, or a NULL dereference in
`arc_release`), #19643 (a NULL dereference in `gcm_decrypt_final` under
AES-GCM's AVX2 code with VAES) and #19739 (writers at once into a file
cloned in the same transaction group: `list_add double add`). Does a
parameter OpenZFS documents avoid one of them? And what do AES-GCM's
implementations cost at the record sizes atomos uses (4K, 16K, 128K)?
This decides what the list "Known defects of the pinned release"
([zfs.md](../modules/zfs.md#known-defects-of-the-pinned-release)) says and
does about each defect.
**Answer:** **No load met its defect.** The loads ran on eight processors,
under the image's kernel with `DEBUG_LIST`, `LIST_HARDENED` and
`BUG_ON_DATA_CORRUPTION`. #19739's load ran 110 minutes with cloning, 20 of
them in its final form. #19235's ran 32 minutes, 10 of them in its final
form. #19643's ran 33 minutes under `avx2-vaes` and 31 under `avx`
(section 3). Every comparison a load makes held, every scrub after a
writing load was clean, and the kernel said no `BUG`, `Oops`, panic or
`list_add`. Zero events in a time T bound the rate only from above: below
3/T with 95 % confidence (Poisson, the rule of three). That is below 9 an
hour for #19739 in its final form (1.6 over all its forms), 18 for #19235
(5.6), and 5.5 for #19643 under `avx2-vaes` and 5.8 under `avx` -- bounds far
above a defect reported after days of nightly backups, which minutes here
cannot exclude. **Not done yet, of what the brief asked:** the final forms
for hours, and atomos's real loads -- PostgreSQL, a container's layers, the
build's store -- on the pooled machine (section 5).
**Only `zfs_bclone_enabled=0` is a parameter that avoids one of them**
(#19739, by turning cloning off, which Q-510 rules out: the owner's
question; amended 2026-12-24: off, roadmap M19.63). For #19643, `icp_gcm_impl=avx` keeps the bulk routine off VAES
and costs about what `avx2-vaes` costs (section 4). But the reported crash
site, `gcm_decrypt_final_avx`, is the same function under both names. So
`avx` is not shown to avoid the defect, and atomos does not set it (the
coordinator's ruling of 2026-12-24). `pclmulqdq`, the implementation without AVX, costs 2.5 to
28 times the processor time of `avx2-vaes` (section 4).

## 1. Input and hardware

- **Hosts:** Azure Spot VMs with AMD EPYC 9V45 processors, 64 of them, and
  KVM. The smoke run ran on atomos-build8, the cost run before the loads'
  change (run 4) on atomos-build10, and every other run on atomos-build15
  (251 GiB).
- **Machine:** the pooled test machine of `atomos-cli`'s QEMU tests (the
  image signed by its own build, a pool `data` on one virtual disk), started
  with 8 processors and 4096 MiB (`acceptance::pooled`'s `LOADED` shape).
- **Kernel:** Debian's 6.12.122+deb13-amd64, the image's. Its configuration
  is read from the cached `linux-image` package: `CONFIG_DEBUG_LIST=y`,
  `CONFIG_LIST_HARDENED=y`, `CONFIG_BUG_ON_DATA_CORRUPTION=y`, so a corrupted
  list ends the kernel where it is noticed. Preemption: `PREEMPT_VOLUNTARY`
  with `PREEMPT_DYNAMIC`.
- **OpenZFS:** 2.4.5-1, the module atomos builds and signs. The parameters
  are those the image runs with: `icp_gcm_impl` `fastest` (OpenZFS's
  default, which atomos does not set; on this processor `avx2-vaes`),
  `zfs_bclone_enabled` 1, `zfs_txg_timeout` 5. The machine said each of them
  before every load.
- **Datasets:** each load makes its own below `data`
  (`data/atomos-openzfs-defects-*`). Where encrypted, it uses `aes-256-gcm`
  with a raw key, as every atomos dataset is encrypted (Q-585).

## 2. Method

The loads are the tests of `crates/atomos-testkit/tests/openzfs_defects.rs`.
They follow the upstream reproducers and atomos's own uses:

| Load | Test | What it does |
| --- | --- | --- |
| 19739-cloning | `writes_at_once_into_a_file_just_cloned_land_as_written` | A 64 MiB file (512 blocks of 128K) is cloned (`cp --reflink=always`) right after a `zpool sync`. Then 32 writers write into the clone at once, in the transaction group that holds the clone. Rounds alternate the ZFS test suite's sweep (each writer its own 4K of every block) and the issue's `repro.sh` (random 4 s of writes, `fsync` every 40). After each round, every slice of the clone, as a snapshot taken then holds it, and every block of the source are compared with what was written |
| 19739-minute | the same | As 19739-cloning, with `zfs_txg_timeout` 60. Each round still ends its group by its `zpool sync`, but the clone and the writes after it are never split by a timed sync |
| 19739-copying | the same | As 19739-cloning, with `zfs_bclone_enabled` 0 and the file copied, not cloned: the control, and what the avoidance costs |
| 19235 | `small_files_rewritten_at_once_in_an_encrypted_dataset_are_written_without_an_error` | 16 writers, four a file, rewrite four 128K files of an encrypted dataset. Of each file's four, two truncate it and write 512 B to 8 KiB, and two write as much at a random place inside. The load counts every write that fails and reads each file back whole; the content is not compared, as the writers overwrite each other |
| 19643 | `blocks_read_at_once_from_an_encrypted_dataset_are_what_was_written` | 16 readers (twice the processors) read random 16K to 128K pieces of a 256 MiB file of an encrypted dataset with `recordsize=16K` and `primarycache=metadata`, so every read decrypts, and compare each with what was written |
| 19643-avx | the same | As 19643, under `icp_gcm_impl=avx` |
| gcm-cost | `encrypted_blocks_are_written_and_read_back_at_a_measured_cost` | At `recordsize` 4K, 16K and 128K, compression off, `primarycache=metadata`: a 256 MiB file written, synced and read back in 1 MiB pieces, each piece compared as it is read, 5 rounds, unencrypted and under each of `avx2-vaes`, `avx` and `pclmulqdq`. It records the wall-clock seconds and the kernel's ticks (`/proc/stat`'s system, irq and softirq time of all processors together, 100 a second) |

Each load ran as root in the machine, under `ATOMOS_OPENZFS_DEFECTS_FOR`
seconds. After each writing load (the three of #19739 and #19235), the pool
was scrubbed (`zpool scrub -w`) and its status read. The driver read the
kernel's console from the load's start alone and stopped at the first of
`BUG: `, `Oops`, `Kernel panic`, `PANIC at ` or `list_add`. After such an
ending it would restart the machine for the next load.

The command line, run on the hosts above [as a QEMU test is
run](README.md#running-a-records-commands):

```console
ATOMOS_OPENZFS_DEFECTS_FOR=600 cargo test --locked -p atomos-cli \
  --features qemu --test qemu -- \
  pools::openzfs_s_open_defects_are_met_by_their_loads_on_a_machine_with_a_pool \
  --exact --ignored --nocapture
```

Five runs:

1. a smoke run of 120 s per load (4 loads, 128 MiB cost files, 3 rounds);
2. a run of 1500 s per load, which the daily reconnect of the workstation's
   line ended after its first two loads;
3. a run of 1200 s per load, whose cost load the machine killed (section 3);
4. the cost run after that load's change, with 60 s for every other load;
5. the final run of 600 s per load, after a review changed two loads:
   - #19739's comparison now reads the clone from a snapshot, as the pool
     wrote it. Before, it read the clone through the buffers the writers had
     just written, where a write the sync lost could still show.
   - #19235's writers of the two kinds now meet on every file. Before, a
     file had writers of one kind.

Runs 1 to 4 ran the loads in their earlier forms.

## 3. The loads

| Load | Run | Seconds | Work | Defect said | Scrub |
| --- | --- | --- | --- | --- | --- |
| 19739-cloning | 1 | 120 | 619 rounds, in an earlier form of the load, before its random rounds | none | clean |
| 19739-cloning | 2 | 1503 | 628 rounds | none | clean |
| 19739-cloning | 3 | 1201 | 500 rounds | none | clean |
| 19739-cloning | 5 | 601 | 236 rounds | none | clean |
| 19739-minute | 2 | 1500 | 633 rounds | none | clean |
| 19739-minute | 3 | 1202 | 494 rounds | none | clean |
| 19739-minute | 5 | 601 | 250 rounds | none | clean |
| 19739-copying | 3 | 1204 | 504 rounds | none | clean |
| 19739-copying | 5 | 603 | 240 rounds | none | clean |
| 19235 | 1 | 120 | 20,867,747 writes, none failed | none | clean |
| 19235 | 3 | 1200 | 138,787,738 writes, none failed | none | clean |
| 19235 | 5 | 600 | 26,655,922 writes, none failed | none | clean |
| 19643 | 1 | 120 | 63,443,976,192 bytes read and compared | none | -- |
| 19643 | 3 | 1200 | 992,662,880,256 bytes | none | -- |
| 19643 | 4 | 60 | 59,172,388,864 bytes | none | -- |
| 19643 | 5 | 600 | 450,041,511,936 bytes | none | -- |
| 19643-avx | 3 | 1200 | 1,166,988,328,960 bytes | none | -- |
| 19643-avx | 4 | 60 | 43,286,134,784 bytes | none | -- |
| 19643-avx | 5 | 600 | 684,088,983,552 bytes | none | -- |

Run 4's loads of #19739 and #19235 (60 s each, clean) are left out of the
table.

**In all:**

- #19739 with cloning: 6,608 s, run 1's earlier form left out (1,202 s in
  the final form).
- #19235: 1,920 s (600 s in the final form, 1,320 s with one kind of writer
  a file).
- #19643: 1,980 s and 1.57 TB decrypted under `avx2-vaes`, 1,860 s and
  1.89 TB under `avx`.

Copying the 64 MiB file instead of cloning it took 35 ms a round where
cloning took 4.5 to 5.8 ms: in run 5, 8.293 s over 240 rounds, against
1.361 s over 236 and 1.131 s over 250. The rounds a load fits in its time
do not differ beyond their spread. A round is bound by its writes, not by
how the file came about.

The kernel said, besides its boot, only the markers the driver wrote at
each load's end (`atomos-openzfs-defects ended <load> 0`) and the UDF
warnings of the image's loop device at 65 s.

**Run 3's cost load was killed by the machine.** That load held the whole
file twice, 512 MiB written and 512 MiB read back. A memory cgroup of the
machine killed it in its first `read(2)`, at 764,972 kB resident
(`Memory cgroup out of memory: Killed process ... (openzfs-defects)`). This
was the test's own memory, not a defect of OpenZFS. The test now holds the
file once, 256 MiB, and reads it back in pieces of 1 MiB, comparing each as
it comes.

## 4. What AES-GCM's implementations cost

Run 5, 256 MiB, 5 rounds. Kernel ticks of writing / reading back: the
median of the five rounds, and the rounds' range below it.

| Record | Unencrypted | `avx2-vaes` | `avx` | `pclmulqdq` |
| --- | --- | --- | --- | --- |
| 4K | 213 / 162 | 309 / 343 | 305 / 348 | 1174 / 854 |
| | 183-240 / 159-235 | 282-337 / 301-401 | 285-361 / 319-370 | 1155-1187 / 847-891 |
| 16K | 108 / 92 | 111 / 104 | 127 / 115 | 965 / 774 |
| | 95-117 / 82-123 | 105-113 / 91-136 | 116-148 / 96-127 | 950-990 / 746-791 |
| 128K | 65 / 22 | 53 / 26 | 56 / 30 | 831 / 736 |
| | 49-74 / 17-23 | 52-61 / 20-29 | 50-72 / 26-35 | 800-874 / 728-777 |

Run 4 (atomos-build10), the same test:

| Record | Unencrypted | `avx2-vaes` | `avx` | `pclmulqdq` |
| --- | --- | --- | --- | --- |
| 4K | 281 / 220 | 348 / 272 | 315 / 268 | 1190 / 951 |
| | 248-298 / 191-239 | 344-352 / 248-315 | 279-378 / 240-307 | 1173-1200 / 945-965 |
| 16K | 117 / 80 | 133 / 95 | 136 / 98 | 961 / 805 |
| | 93-131 / 61-85 | 130-140 / 79-100 | 129-147 / 84-103 | 948-973 / 800-814 |
| 128K | 68 / 20 | 66 / 33 | 71 / 34 | 864 / 758 |
| | 59-73 / 18-28 | 62-74 / 26-38 | 60-77 / 30-38 | 860-873 / 750-759 |

The wall-clock seconds of run 5, medians, writing / reading back, in the
order unencrypted, `avx2-vaes`, `avx`, `pclmulqdq`:

- 4K: 0.752 / 0.710, 1.142 / 1.350, 1.071 / 1.650, 2.432 / 1.391;
- 16K: 0.458 / 0.426, 0.478 / 0.483, 0.531 / 0.395, 1.977 / 1.348;
- 128K: 0.358 / 0.090, 0.312 / 0.112, 0.347 / 0.107, 1.603 / 1.336.

`avx` and `avx2-vaes` lie within each other's range at every size in both
runs, but for run 5's writing at 16K. There `avx` took 116 to 148 ticks
against 105 to 113, a median 14 % more (127 against 111), while run 4
shows no difference there. On this processor the bulk routine is not what
most of the time goes to.

Against `avx2-vaes`, `pclmulqdq` costs, in run 5 and run 4:

- writing: 3.8 and 3.4 times the processor time at 4K, 8.7 and 7.2 at 16K,
  16 and 13 at 128K;
- reading: 2.5 and 3.5 times at 4K, 7.4 and 8.5 at 16K, 28 and 23 at 128K.

The smoke run (128 MiB, 3 rounds, the file then read back whole) agrees.
Its ticks, writing / reading back, per round:

| Record | Unencrypted | `avx2-vaes` | `avx` | `pclmulqdq` |
| --- | --- | --- | --- | --- |
| 4K | 104 / 99, 140 / 149, 139 / 95 | 132 / 99, 133 / 108, 135 / 116 | 107 / 102, 135 / 119, 140 / 101 | 474 / 364, 628 / 489, 515 / 358 |
| 16K | 33 / 27, 39 / 27, 34 / 26 | 37 / 35, 43 / 34, 42 / 33 | 33 / 38, 38 / 28, 35 / 33 | 359 / 307, 355 / 310, 354 / 309 |
| 128K | 10 / 7, 8 / 6, 7 / 6 | 10 / 13, 13 / 10, 13 / 11 | 14 / 11, 10 / 10, 11 / 10 | 326 / 296, 324 / 294, 322 / 292 |

## 5. Conclusion

- None of the three defects happened in their loads under atomos's
  settings: 31 to 110 minutes each, each on eight processors. Their rates
  are bounded only from above, at 1.6 to 18 an hour with 95 % confidence
  (section 3's times, 3/T). They stay listed, since each has independent
  reports on 2.4.x, and minutes of load exclude no defect seen after days.
- Left (roadmap M19.60): the final forms of the loads for hours each, and
  atomos's real loads on the pooled machine -- PostgreSQL's writes, a
  container's layers cloned and written, the build's store -- each with its
  rate bound.
- #19739: `zfs_bclone_enabled=0` avoids it by turning cloning off. Q-510
  keeps cloning on, so this is the owner's question, with the copying
  load's numbers. The change is ready, not made: one module option, with
  the issue and its end named beside it (where it goes is the amendment's).
  **Amended 2026-12-24:** the owner turned cloning off (14:24,
  D-20261224-1424, Q-510 as amended; roadmap M19.63): the image
  of every machine with ZFS gives the module the option as it loads
  (`/etc/modprobe.d/atomos-zfs.conf`, made by the storage module). The loads of
  #19739 with cloning now turn it on for themselves, and the copying load
  is atomos's own; what a copy costs is [measurement
  0348](0348-what-a-copy-costs-with-block-cloning-off.md).
- #19643: `icp_gcm_impl=avx` costs about what `avx2-vaes` costs here, a
  median 14 % more in one of twelve comparisons of the two runs. It is not
  shown to avoid the defect, since the reported crash site is shared, so it
  is not set (the coordinator's ruling of 2026-12-24).
- #19235: no parameter avoids it.
- **Note 2026-12-30** (roadmap M19.60, D-20261230-0913): two defects of
  Direct I/O, which this measurement did not load, joined the list:
  [#20459](https://github.com/openzfs/zfs/issues/20459), a kernel panic
  under parallel `O_DIRECT` writers into a new file, and
  [#20257](https://github.com/openzfs/zfs/issues/20257), a Direct I/O
  write `fsync` acknowledged lost at a power failure. Direct I/O is off
  from the module's load (`zfs_dio_enabled=0`, claim
  `storage:direct_io_off`) until a pinned release mends #20459; its
  reproduction on 2.4.5 is M19.60's, and #20257 on a stripe of several
  members is measured by a block of its own, 48-stripedirectwrite
  (D-20261230-0948). The findings above are unchanged.
- Measured again when OpenZFS's pin moves or the list is read again: a
  test holds the release the list says it was read for to `zfs::VERSION`.

## Amendment of 2026-12-31: #19235 is mended in the pinned release

#19235 was not an open defect of 2.4.5 when this measurement ran: the
release carries its mend, pull request
[#19234](https://github.com/openzfs/zfs/pull/19234) (merged on master on
2026-10-06 as f1f96f5e7 for #19185, in 2.4.5 as 4ce40a6df and in 2.3.10),
which restores the check for a hole after `dnode_block_freed()` in
`dbuf_read_hole()` that 2.3.9 and 2.4.4 lost. The study upstreamreports
proved it on 2026-12-27 three ways: by the code and its history, by its
own reproducer on the unmodified releases, which met the defect in each of
three guests of 2.4.4 and in none of three of 2.4.5 or of master, over 39
to 80 million writes each, and by 2.4.4 with #19234's one line alone, which
met it no more. The mend was filed for #19185 and never linked to
#19235, whose page the list was read from. Its load's 32 minutes without
the defect (section 3) fit a release that holds the mend; the load never
ran on a release with the defect, so it is not shown to meet one. The
findings above are unchanged; the list "Known defects of the pinned
release" says it is mended, the load stays the check a pin move runs, and
the row leaves at the next pin's reading (roadmap M19.60).
