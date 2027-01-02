# 0529 -- What a pool does in each state by its role: `failmode`, normalised names, `/dev/zfs`

**Date:** 2026-12-29
**Question:** Roadmap M19.20 (archreview-r14 item 2, r28, r35; the
owner's D-20261224-0145 and -0146, Q-499) asks four things before a pool's
properties are chosen. (1) What does OpenZFS 2.4.5 do with a pool whose
one member is gone under a writer, with `failmode=wait` and with
`failmode=continue` -- and with the machine's own pool, which keeps its
state? (2) What breaks in a dataset made with `normalization=formD`
(and so `utf8only=on`), which the owner would give people's files: names
that are no UTF-8, names equal once normalised, archives, `zfs receive`
of a dataset made without it, and what it costs on a folder of 100,000
names? (3) What may a process without privileges read through
`/dev/zfs`, which OpenZFS's udev rule opens to everybody? (4) Do the
properties atomos sets read back as `zfs get` shows them, which the claim
`storage:properties` compares?
**Answer:** **`wait` for every pool but one on disks anybody can take
out, which takes `continue`; a disk whose every write fails degrades its
pool, never suspends it, and OpenZFS writes each failed block again
without end, filling the kernel's memory, which it keeps once the fault
clears, until the machine runs out of it; the normalisation is set on people's files, whose ZIP
archives from Windows and macOS read as UTF-8; `/dev/zfs` gives everybody
each pool's and dataset's names, sizes, properties and the dataset
record, not their history or events, and narrowed to 0660 it fails the
pool's units that run as a user of the moment.** (1) With its member gone both modes
suspended the pool at once (`zpool status`: `SUSPENDED`, "One or more
devices are faulted in response to IO failures"); under `wait` the writer
and a reader of the pool hung until the disk was back and `zpool clear`
resumed the pool, then both went on; under `continue` the writer was told
`Input/output error` at once and ended, and the reader was answered from
the cache. `zpool status` itself answered in both. (2) A name that is no
UTF-8 is refused (`Invalid or incomplete multibyte or wide character`)
and a tar holding one unpacks without it, exit 2; a name in its composed
and its decomposed form is one file where it is normalised, kept as it
was first written, and two where not; a stream of a dataset made without
the normalisation is received below a normalised one without it, and
`zfs receive -o normalization=formD` is refused ("invalid property"); the
100,000 names cost no more than without. (3) `zpool list`, `zpool
status`, `zpool get all`, `zfs list -t all`, `zfs get all` -- the record
of the datasets, `atomos:made`, among them -- and `keylocation` answered
`nobody`; `zpool history` and `zpool events` were refused. (4) Every root
property read back as written but `acltype=posixacl`, which `zfs get`
shows as `posix`; the claim held. And the machine's own pool, every write to its
member failed, degraded rather than suspended, and the machine ran out of
memory and started anew within five minutes, in either mode.
**Amended 2026-12-31** (writefaultbound, roadmap M19.71): that was
OpenZFS's own injector, `zinject`, whose write errors spare the probe
OpenZFS sends a disk after a failed write. A disk that fails its writes
itself -- every write, or about one in three, failed by the emulated disk
outside the machine -- fails the probe too, and OpenZFS suspends the pool
within two seconds, so that `failmode` decides; the kernel's memory stayed
as it was and the machine up ("A pool of data whose disk fails its writes",
below). A disk failing at bad sectors outside its labels answers the
probe: the pool stays online, never suspended, and a block laid on a bad
sector is written there again without end, its writers held; the
kernel's memory stayed as it was there too, at the emulated disk's pace
under `wait` (the same section; the writers are roadmap M19.81's).

## 1. Input and hardware

- **Host:** atomos-build3, an Azure Spot VM with KVM (`build-vms.md`),
  the run unit `atomos-poolhardening-qemu-20261229T122627-646135`; the
  machine's own pool's rounds again on atomos-build17
  (`atomos-poolhardening-qemu-20261229T130224-2510463`).
- **Machine:** the pooled test machine of `atomos-cli`'s QEMU tests, the
  image of this block's tree (`921fb0daf433` with the block's change
  staged), signed by its own build, one processor and 2048 MiB
  (`acceptance::pooled`'s `ORDINARY` shape); its pool `data` on a
  partition of its one virtual disk, 1.94 GiB, `failmode=wait`, its
  headroom of a tenth made by its first import (`data/atomos-headroom`,
  194615705 bytes); beside it two raw disks of 1 GiB on virtio, by the
  serials `ATOMOS-FM-WAIT` and `ATOMOS-FM-CONTINUE`.
- **OpenZFS:** 2.4.5, as atomos builds it (docs/modules/zfs.md).

## 2. Method

The test `pools::what_each_failmode_normalised_names_and_dev_zfs_do_is_measured_on_a_machine_with_a_pool`
(`acceptance::pooled_states::pool_states_measured`) starts the machine
and logs in as root:

- **Reading** (`READ`): `zpool get failmode`, `zfs get` of the root's
  properties, the headroom's and the root's room, the record; `/dev/zfs`'s
  mode and the udev rule that gives it; then each of ten questions asked
  as `nobody` (`setpriv --reuid=65534 --regid=65534 --clear-groups`), its
  exit and its first lines.
- **Names** (`NAMES`): two datasets, one made with
  `normalization=formD utf8only=on` and one without; in each a name with
  the byte 0xff, and `cafe` with an acute accent on its last letter,
  composed (U+00E9) and decomposed (`e`, U+0301); a tar of the plain one unpacked into the normalised one; each
  sent and received below the other, and the plain one received asked
  for the normalisation; whether git, podman, crun, containerd or k3s are
  on the machine; 100,000 empty files named `name-<n>-` and that word, composed,
  made by `xargs touch` and synced, listed (`ls -f`), and each looked up
  (`xargs stat`) by its composed name and by its decomposed name, timed
  by `date +%s%N`. The normalised dataset is measured first.
- **A member gone** (`detached`), for `wait`, then `continue`: a pool of
  that `failmode` on its disk, a writer (`dd` of 16 MiB with `fsync`, over
  and over) started on it, the disk's virtio device unbound
  (`/sys/bus/virtio/drivers/virtio_blk/unbind`) three seconds on, a
  reader (`ls -l`) and `zpool status` started, each in a unit of its own;
  20 seconds on, each unit's state and words and the kernel's; the device
  bound again, `zpool clear` five seconds on, and 20 seconds later each
  unit again.
- **The machine's own pool** (`state_failed`), for `wait`, then
  `continue`: every write to its member failed by `zinject -d <member>
  -e io -T write -f 100 data`, a writer of 64 MiB started at `/srv`, a
  unit of systemd's timer clearing the fault and the pool 90 seconds on;
  a login as root timed, then another that waits for the clearing and
  says what the writer, the pool and the kernel said, and what the
  machine's console said.

The command line, on the build VM named above, from a checkout of the
block's tree, [as a QEMU test is run](README.md#running-a-records-commands):

```console
cargo test --locked \
  -p atomos-cli --features qemu --test qemu -- --include-ignored --nocapture \
  what_each_failmode_normalised_names
```

## 3. What it said

### Reading

```text
MEASURED failmode wait
MEASURED root compression	lz4	local
MEASURED root atime	off	local
MEASURED root xattr	sa	local
MEASURED root acltype	posix	local
MEASURED root setuid	off	local
MEASURED root devices	off	local
MEASURED root mountpoint	legacy	local
MEASURED root canmount	off	local
MEASURED root normalization	none	-
MEASURED root utf8only	off	-
MEASURED headroom data	refreservation	0
MEASURED headroom data	used	739241983
MEASURED headroom data	available	1206915073
MEASURED headroom data/atomos-headroom	refreservation	194615705
MEASURED headroom data/atomos-headroom	used	194615705
MEASURED headroom data/atomos-headroom	mounted	no
MEASURED record data=made data/atomos-headroom=made data/atomos-journal=made data/atomos-keyring=made data/atomos-timers=made data/atomos-timesync=made data/srv=made
MEASURED /dev/zfs 666 root root
MEASURED rule KERNEL=="zfs", MODE="0666", OPTIONS+="static_node=zfs"
MEASURED nobody asks 'zpool list -H': ended 0, 1 lines
MEASURED nobody asks 'zpool status data': ended 0, 10 lines
MEASURED nobody asks 'zpool get -H all data': ended 0, 81 lines
MEASURED nobody asks 'zpool history data': ended 1, 2 lines
MEASURED nobody read cannot show history for pool 'data': permission denied
MEASURED nobody asks 'zpool events': ended 255, 2 lines
MEASURED nobody read cannot get event: permission denied
MEASURED nobody asks 'zfs list -H -o name,used -t all': ended 0, 7 lines
MEASURED nobody asks 'zfs get -H -o property,value all data': ended 0, 82 lines
MEASURED nobody asks 'zfs get -H -o value atomos:made data': ended 0, 1 lines
MEASURED nobody read data=made data/atomos-headroom=made data/atomos-journal=made data/atomos-keyring=made data/atomos-timers=made data/atomos-timesync=made data/srv=made
MEASURED nobody asks 'zfs get -H -o value keylocation,keystatus data/srv': ended 0, 2 lines
MEASURED nobody asks 'zfs list -t snapshot -H': ended 0, 1 lines
```

The headroom's share: 194615705 bytes, a tenth of the root's `used` and
`available`, 1946157056 bytes, rounded down -- a tenth, as the pool's
disk is virtual, whose medium the machine cannot know. The root's `used`
counts it; `zfs list` shows it as `data/atomos-headroom 186M`.

### Names

```text
MEASURED names normalized formD on sensitive
MEASURED names normalized no-utf8 ended 1 touch: cannot touch '/run/atomos-measured-normalized/bad'$'\377''name': Invalid or incomplete multibyte or wide character
MEASURED names normalized forms 1 files:  63 61 66 c3 a9 0a
MEASURED names plain none off sensitive
MEASURED names plain no-utf8 ended 0
MEASURED names plain forms 2 files:  63 61 66 65 cc 81 0a 63 61 66 c3 a9 0a
MEASURED names unpacked ended 2 tar: ./bad\377name: Cannot open: Invalid or incomplete multibyte or wide character tar: Exiting with failure status due to previous errors
MEASURED names plain received below normalized ended 0 none
MEASURED names plain received asked to normalise ended 1 cannot receive: cannot receive: invalid property 'normalization'
MEASURED names normalized received below plain ended 0 formD
MEASURED names program git absent
MEASURED names program podman absent
MEASURED names program crun absent
MEASURED names program containerd absent
MEASURED names program k3s absent
MEASURED names many normalized made 5317358559 listed 60859360 100002 looked-up 382337618 found 100000 by-other-form 100000
MEASURED names many plain made 9817279597 listed 56967469 100002 looked-up 1016653007 found 100000 by-other-form 0
```

| 100,000 names | Made and synced | Listed | Each looked up | Found by the other form |
| --- | --- | --- | --- | --- |
| normalised (first) | 5.32 s | 61 ms | 0.38 s | 100,000 |
| plain (second) | 9.82 s | 57 ms | 1.02 s | 0 |

One round each, the normalised one first: the plain one's larger times
are of its order and the pool filling, not of the normalisation, which
costs nothing measurable here.

### A member gone

```text
MEASURED failmode wait detached writer active
MEASURED failmode wait detached reader active
MEASURED failmode wait detached status said  state: SUSPENDED
MEASURED failmode wait detached status said status: One or more devices are faulted in response to IO failures.
MEASURED failmode wait detached status said 	  virtio-ATOMOS-FM-WAIT  ONLINE       3  150K     0
MEASURED failmode wait detached status said errors: 34 data errors, use '-v' for a list
MEASURED failmode wait detached status said status ended 0
MEASURED failmode wait kernel WARNING: Pool 'atomos-measured-wait' has encountered an uncorrectable I/O failure and has been suspended.
MEASURED failmode wait back writer active
MEASURED failmode wait back reader said reader ended 0
MEASURED failmode wait back clear said 	  virtio-ATOMOS-FM-WAIT  ONLINE       0     0     0
MEASURED failmode continue detached writer said dd: error writing '/run/atomos-measured-continue/f': Input/output error
MEASURED failmode continue detached reader said reader ended 0
MEASURED failmode continue detached status said  state: SUSPENDED
MEASURED failmode continue detached status said 	  virtio-ATOMOS-FM-CONTINUE  ONLINE       3     0     0
MEASURED failmode continue detached status said errors: 27 data errors, use '-v' for a list
MEASURED failmode continue kernel WARNING: Pool 'atomos-measured-continue' has encountered an uncorrectable I/O failure and has been suspended.
MEASURED failmode continue back writer said writer ended 0
MEASURED failmode continue back clear said 	  virtio-ATOMOS-FM-CONTINUE  ONLINE       0     0     0
```

### The machine's own pool

The rounds ran twice: in the first run the injection came before the
login and the pool had not yet failed a write, so the second run
(atomos-build17, the run unit
`atomos-poolhardening-qemu-20261229T130224-2510463`) waits 20 seconds
first. Its lines, the console's filtered to OpenZFS, the kernel's
out-of-memory killer, blocked tasks and a new boot:

```text
MEASURED state wait member /dev/vda6
MEASURED state wait twenty seconds on  state: DEGRADED
MEASURED state wait twenty seconds on 	  vda6      DEGRADED     0 71.4K     0  too many errors
MEASURED state wait twenty seconds on errors: 322 data errors, use '-v' for a list
MEASURED state wait login during ran true after 4349 ms
MEASURED state wait after ran false
MEASURED state wait console [  277.346830] Out of memory: Killed process 4725 (systemd) ...
MEASURED state wait console [  278.796077] Out of memory: Killed process 4727 ((sd-pam)) ...
MEASURED state wait console [  283.188656] Out of memory: Killed process 645 (NetworkManager) ...
MEASURED state wait console [  293.318994] Out of memory: Killed process 3236 (atomos-time) ...
MEASURED state wait console [  367.201701] INFO: task txg_sync:473 blocked for more than 121 seconds.
MEASURED state wait console [  367.277969] INFO: task dd:7516 blocked for more than 121 seconds.
MEASURED state wait console [    0.000000] secureboot: Secure boot enabled
MEASURED state continue twenty seconds on  state: DEGRADED
MEASURED state continue twenty seconds on 	  vda6      DEGRADED     0 73.8K     0  too many errors
MEASURED state continue twenty seconds on errors: 315 data errors, use '-v' for a list
MEASURED state continue login during ran true after 4009 ms
MEASURED state continue after ran false
MEASURED state continue console [  213.304409] Out of memory: Killed process 4939 (systemd) ...
MEASURED state continue console [  219.916906] Out of memory: Killed process 660 (NetworkManager) ...
MEASURED state continue console [  233.445487] Out of memory: Killed process 3446 (atomos-time) ...
MEASURED state continue console [  239.056440] Out of memory: Killed process 593 (zed) ...
MEASURED state continue console [  366.011494] INFO: task systemd-journal:199 blocked for more than 121 seconds.
MEASURED state continue console [  366.056138] INFO: task txg_sync:526 blocked for more than 122 seconds.
MEASURED state continue console [    0.000000] secureboot: Secure boot enabled
```

Every write to the machine's own pool failing, the pool was not
suspended but degraded ("too many errors"), so `failmode` never applied:
in both modes root still logged in, in about four seconds, 20 seconds on;
then OpenZFS's syncing thread blocked, what was written waited in memory
until the kernel's out-of-memory killer took the session's manager,
NetworkManager, the clock's service and `zed`, tasks blocked for two
minutes, and the machine started anew (a new boot on its console) before
the timer cleared the fault -- each time within about five minutes. The
login that waited for the clearing was cut off by that restart.

### A pool of data whose writes fail

Asked again after the review of the block (finding 1), on a pool that is
not the machine's own: the test
`pools::what_a_pool_of_data_whose_writes_fail_does_to_its_machine_is_measured`
(`acceptance::pooled_states::data_pool_failing_writes_measured`; atomos-build20,
the run unit `atomos-poolhardening-qemu-20261229T181446-141022`) makes a
pool `atomos-measured-data`, `failmode=wait`, on a raw disk of 1 GiB beside
the machine's own (`ATOMOS-FM-DATA`), starts a writer on it (`dd` of 64 MiB
with `fsync`, over and over), fails every write to its member (`zinject -d
<member> -e io -T write -f 100`), and samples every five seconds the
kernel's memory (`/proc/meminfo`), the ARC (`arcstats`), the three largest
caches of `/proc/slabinfo` and of SPL's and the pool's health, each line
on the console. Its samples, from the injection on, in kB but the ARC's
and the caches' bytes:

```text
sample  MemAvailable  SUnreclaim  arc anon_size  kmalloc-64   kmalloc-96   kmalloc-128  pool
2       1533276       78132       48454144       -            -            -            ONLINE
4       1321632       271016      70169600       132820992    35364672     19099648     ONLINE
6       1100352       484260      70169600       257409024    67673088     36630528     DEGRADED
10      767660        819748      70038528       473001984    123879168    66994176     DEGRADED
14      476132        1106756     70170112       652603392    170714880    92266496     DEGRADED
18      239936        1341276     70170112       800321536    208522944    113016832    DEGRADED
23      43684         1595216     70170112       964161536    249979968    135909376    DEGRADED
```

and then the console:

```text
[  243.489558] INFO: task dd:5165 blocked for more than 120 seconds.
[  247.829566] Out of memory: Killed process 4960 (systemd) ...
[  252.690981] Out of memory: Killed process 4963 ((sd-pam)) ...
[  257.782496] Out of memory: Killed process 545 (zed) ...
[  265.625396] Out of memory: Killed process 633 (NetworkManager) ...
[  267.940131] Out of memory: Killed process 3494 (atomos-time) ...
[  365.005525] INFO: task agents:548 blocked for more than 121 seconds.
[    0.000000] secureboot: Secure boot enabled
```

A pool of data fails as the machine's own did: degraded, never
suspended, so `failmode` is never asked. What fills the memory is not
the data in flight -- the ARC's anonymous, dirty part stays at 70 MB, the
kernel's `Dirty` at a few MB -- but the kernel's own small allocations,
which it cannot reclaim: `kmalloc-64`, `kmalloc-96` and `kmalloc-128`
grew by about 13 MB a second together (`SUnreclaim` from 78 MB to 1.6 GB
in 118 seconds) for as long as the writes failed. `zed` was told each
failed write as an event of its own and started a process for each
(event 1539 ten seconds on). Two minutes on the out-of-memory killer took
the session's manager, `zed`, NetworkManager and the clock's service,
tasks blocked, and the machine started anew (a new boot on its console)
before the timer cleared the fault; root's login that waited for it was
cut off. A data disk that answers every write with an error takes the
machine down within about five minutes.

Asked four times more (atomos-build7, -build2, -build3 and -build20;
the test's sampler named above), with the kernel's own histograms of allocations
and frees by their callers' stacks (its event triggers, two seconds, ten
to twenty seconds into the fault). What it allocated of 64, 96 and 128
bytes came from OpenZFS's fault reports -- `zio_done`, `zfs_ereport_post`,
`zfs_ereport_start`, each report's list of names and values built pair by
pair, some 1,900 reports a second -- from the mirror map and the disk's
request of each write sent again (`vdev_mirror_map_init`,
`vdev_disk_io_start`) and from the events posted (`zfs_zevent_post`).
OpenZFS's own counters (`/proc/spl/kstat/zfs/fm`) counted 300,679 reports
dropped as duplicates within 46 seconds, each recognised before it is
built (`zfs_ereport_is_duplicate`, `module/zfs/zfs_fm.c`, line 1178); the
queue of events kept for `zed` holds at
most `zfs_zevent_len_max` (512) and the records of duplicates
`zfs_zevent_retain_max` (2,000), both as OpenZFS sets them. The writes
are sent again because OpenZFS's `zio_done` marks a block's allocating
write that failed with any error but `ENOSPC` to be executed anew, and
hands it to `zio_reexecute`: written again, placed anew, without end;
only `ENOSPC` suspends the pool (zfs-2.4.5, `module/zfs/zio.c`, lines
5834-5841 and 5958-5968). The disk is degraded, not faulted, because it
holds the pool's only copy (`vdev_fault`, `module/zfs/vdev.c`, lines
4400-4404). No tunable of OpenZFS's manual bounds that re-execution.

What the kernel's own caches gave of 64 to 128 bytes in those seconds
(`kmem_cache_alloc`, some of OpenZFS's caches merged into the
`kmalloc` caches of their size) went to the memory maps of the
processes `zed` forks, one for each event (`anon_vma`, 7,000 a second),
and to the headers of OpenZFS's buffers (`abd_alloc_struct_impl`) of
each write compressed and sent again and of each probe of the disk after
a failed write (`vdev_probe`). The histograms count what is allocated,
not what is kept: which of these the kernel keeps is not read.

Of the five runs, four ran out of memory within two to four minutes
(the out-of-memory killer took the session's manager, `zed`,
NetworkManager, the clock's service and root's login; `txg_sync` and
the writer blocked more than 120 seconds), one of them starting anew. In
the fourth, slower at 5 MB a second, the timer cleared the fault at 240
seconds with 165 MB left: the pool was online again and the writer went
on, but the kernel kept what it had taken -- `SUnreclaim` 1.45 GB for the
100 seconds after, as at the clearing. The growth ran at 5 to 17 MB a
second. Not measured: a device that fails every write (`dm-error`), as
the guest has no `dmsetup`; which of the allocations is the one kept;
and the bound, which roadmap M19.71 and its brief take. (Measured since,
with the emulated disk's write errors in `dm-error`'s place: "A pool of
data whose disk fails its writes", below.)

### A pool of data whose disk fails its writes

Asked again by roadmap M19.71 (writefaultbound), with the failing writes
coming from outside the machine, as a disk's own do (the coordinator's
rulings D-20261230-1000-3 and D-20261230-1133-6: the emulated disk's
write errors take the place of `zinject` and of `dm-error`). The same
test, `pools::what_a_pool_of_data_whose_writes_fail_does_to_its_machine_is_measured`
(`acceptance::pooled_states::data_pool_failing_writes_measured`), makes the
same pool `atomos-measured-data` on the same disk under the same writer,
and samples each five seconds as before, now with the pool's last
transaction group; then QEMU's `blkdebug` is put beneath the disk's raw
format over QMP (`atomos_qemu::monitor::writes_failing`: `blockdev-add` of
the failing node over the disk's file, `blockdev-reopen` of the format
onto it), so that the disk answers its writes with `EIO` and its reads as
before -- every write for four minutes on the machine's own timer, then,
the disk given back and the pool cleared (`zpool clear`), about one write
in three for four minutes (`Failing::OneIn(3)`: 84 of a cycle of 251
places, spread by a fixed hash), then given back and cleared again and
sampled for 90 seconds more. Ten seconds into each round the kernel's
paired histograms count the allocations of 64 to 128 bytes and their
frees by the allocating stack (`PINNED`). Runs: atomos-build8 (unit
`atomos-writefaultbound-qemu-20261231T041227-2269136`, its second round
one write in three by a cycle of three) and atomos-build7
(`atomos-writefaultbound-qemu-20261231T045611-4120462`, the cycle of 251),
each beside the claim of the same rounds, which held in both. The second
run's samples, in kB, by round:

```text
samples  when                     MemAvailable     SUnreclaim     txg       pool
1        before                   1588320          83452          9         ONLINE
2-47     every write failing      1500976-1545236  84068-85460    42        SUSPENDED
48-53    given back, cleared      1512704-1553568  85020-85104    56-256    ONLINE
54-99    about one in three       1485944-1524632  85576-86008    274       SUSPENDED
100-122  given back, cleared      1503092-1564132  85484-85872    293-1105  ONLINE
```

but for the tracer's own windows ten seconds into each round, samples 5-9
and 56-59, where `SUnreclaim` rose to 237,884 kB and `MemAvailable` fell to
1,331,244 kB and both came back once the triggers were taken away: the
tracer's maps, by the histograms' own count 139,264 elements allocated by
`tracing_map_init`, with `kmalloc-256` at 67 MB among the slab's three
largest caches in those samples alone. The claim's runs, without the
tracer, have no such window.

and of the console, each round:

```text
[  114.065172] WARNING: Pool 'atomos-measured-data' has encountered an uncorrectable I/O failure and has been suspended.
[  243.481703] INFO: task txg_sync:5322 blocked for more than 120 seconds.
[  243.565301] INFO: task dd:5466 blocked for more than 120 seconds.
[  354.379478] WARNING: Pool 'atomos-measured-data' was suspended and is being resumed. Failed I/O will be retried.
[  386.872041] WARNING: Pool 'atomos-measured-data' has encountered an uncorrectable I/O failure and has been suspended.
[  625.891541] WARNING: Pool 'atomos-measured-data' was suspended and is being resumed. Failed I/O will be retried.
```

`zed` was told of two failed probes (`probe_failure`), 328 data errors
and 195 I/O errors in the two rounds. Every write failing, the pool was
suspended within half a second of the disk's first failed write; one
write in three, within two seconds. `failmode=wait` held the writer and OpenZFS's syncing
thread (blocked more than 120 seconds, as `wait` means); root logged in
during each round; outside the tracer's windows the kernel's
unreclaimable slab stayed between 83,452 and 86,008 kB and `MemAvailable`
above 1,485,944 kB of 1,980,348 kB; the boot that began was the boot that
ended; no out-of-memory kill. Given back and cleared, the
pool was online with no error counted on its disk, and the writer went
on at once: from transaction group 274 to 1,105 in the two minutes after
the second round.

Its error log, which `zpool status -x` reads, listed the writes that had
failed -- 94, 23, 108, 137 and 266 data errors in later runs -- as
OpenZFS logs each failed logical write as a data error before it decides
to send the write again (`zio_done`, `module/zfs/zio.c`, lines
5809-5821); no data was lost by them: a scrub, which reads every block,
found every block whole and left the log empty (`scrub repaired 0B ...
with 0 errors`, `No known data errors`; atomos-build15,
`atomos-writefaultbound-qemu-20261231T070337-3207355`, and atomos-build3,
`atomos-writefaultbound-qemu-20261231T070530-3309910`). The clearing
starts a resilver on a thread of OpenZFS's a moment later, which a scrub
asked at once can meet and be refused by (`currently resilvering`, the
second of these runs); the claim then waits for the resilver and asks
the scrub again.

The pool is suspended because OpenZFS probes a disk after a failed write
(`vdev_probe`, `module/zfs/vdev.c`): it reads the pads of three of its
labels and writes them back, and where none of the writes is taken, it
marks the disk unwritable, posts `probe_failure` and asks for the disk to
be faulted; as the disk holds the pool's only copy, it is degraded
instead and the pool suspended (`spa_async_fault_vdev`,
`module/zfs/spa.c`, lines 9795-9815 and 9913-9920). A disk that fails a
share of its writes fails the probe as soon as the probe's three writes
fail together. `zinject -e io -T write` spares the probe -- probe I/O
matches only an injection of the type `probe` (`zio_match_iotype`,
`module/zfs/zio_inject.c`, lines 390-392) -- and the labels' areas
(lines 417-423): under it the probe passed, the disk stayed writable to
OpenZFS, and each failed block was written again without end, under which
the memory above filled. Which allocation that regime keeps is not pinned
(below), so why it filled is not known: that it came of the injector's
pace -- it fails a write in memory, without the round trip to a device,
some 1,900 fault reports a second -- is a hypothesis, which the bad
sectors' round below, the same writing again at a disk's pace with no
growth, is consistent with but does not prove.

The first run's second round failed one write in three by a cycle of
three, which met the blocks OpenZFS sent again in step: the probe's write
to label 1 failed 1,515 times and one block 1,124 times at the same
place, the probe passed, and the pool was degraded, never suspended, its
writer and `txg_sync` blocked -- each failed block written again without
end, as under the injector, but at the pace of the emulated disk's
answers: at least 17 failed writes a second, counted by the kernel's line
of each (`zio pool=...`, which it may rate-limit). The kernel's
unreclaimable slab stayed within 850 kB of where the round began (85,416
kB; 86,268 kB at the most, the tracer's window left out) and was 85,912
kB once cleared: written again without end at that pace, the blocks held
the writers but no memory. Measured under `wait` alone, for four
minutes. The cycle was then
spread over 251 places (the second run), which a block sent again meets
a few times running at most.

Bad sectors, the probe passing (writefaultbound's fix round, the review's
decision 1): a third round, after the second was given back and cleared,
fails every write that touches one of 64 sectors 15 MiB apart from 16 MiB
on (`Failing::Sectors`; up to 961 MiB of the disk's 1 GiB, past the
pool's front labels and boot block and short of its back labels), for
four minutes, the claim beside it with the same rounds. On atomos-build5
(`atomos-writefaultbound-qemu-20261231T092451-3053401`) the pool stayed
`ONLINE` through it -- never suspended and never degraded: no
`probe_failure`, no change of state, as OpenZFS's probe writes to the
labels alone -- while the kernel said 2,217 failed writes (`zio pool=...`, a
line each, which it may rate-limit; `zed` was told of far fewer), one place
(offset 912,261,120) 1,874 times: it laid a block on a bad sector,
failed, freed the place (`zio_dva_unallocate`) and laid the block there
again (`zio_reexecute`), without end. Its last transaction group went from
85 to 162 in the round's first minute and stood there for the rest; the
claim's machine stood at 69 for all four minutes, its writer held. A
second run, on atomos-build15
(`atomos-writefaultbound-qemu-20261231T100357-1201800`), went alike: online
throughout, the last transaction group standing for all four minutes (88;
the claim's machine 85), one place failing 2,558 times (the claim's 2,462). Outside
the tracer's window `SUnreclaim` stayed between 86,212 and 86,924 kB and
`MemAvailable` above 1,493,176 kB (the claim's machine: 85,688 to 85,888
kB, above 1,495,640 kB); same boot, no out-of-memory kill. Given back and
cleared, the transaction groups went on at once (the claim's machine: 69
to 949 in 90 seconds), and a scrub found every block whole; the first
scrub met the clearing's resilver and was refused, the second ran. The
tracer's window in this round shows what each failed write costs while
it is reported -- `zed`'s forks (`anon_vma_clone`, 8,988), OpenZFS's
events and reports (`zfs_zevent_next`, 7,535; `zfs_ereport_start`,
3,825), the re-executed writes' maps (`vdev_mirror_map_init`, 1,859) --
none of which the samples show growing. Measured at the emulated disk's
pace (some 8 failed writes a second at the place failing most) and under
`wait` alone; a disk failing faster, and `continue`, which OpenZFS's
source never asks here (`zio_done` sends a failed allocating write again
whatever the `failmode`), are not measured: roadmap M19.81.

Pinning (item 1 of M19.71's brief): nothing grew, so nothing was held to
pin. The paired histograms (`PINNED`) were made sharper over the runs --
the first two filled their map of addresses with the tracer's own
allocations (131,072 entries, 21,264 and 37,176 dropped); a third run,
on atomos-build12 (`atomos-writefaultbound-qemu-20261231T054655-3854223`),
left the script's own allocations out and counted two seconds, and
dropped none; the same form, run again on atomos-build3, filled one map
of addresses in its first window (132,096 allocations, 17,677 dropped),
so its counts are a sample, not a census. A form attached paused and
counted between `cont` and `pause` counted next to nothing and could not
be taken away after (atomos-build7,
`atomos-writefaultbound-qemu-20261231T062711-1280275`), and was given up.
What they show allocated and not freed within the two
seconds, ten seconds into each round, is what waits on the suspended
pool and what passes: the memory maps of the processes `zed` forks
(`anon_vma_clone`, `anon_vma_fork`, 389 and 259), the holds of the
writer's transactions waiting for the pool (`dmu_tx_hold_*` from
`zfs_putpage`, 329 each), the headers of the buffers of writes queued
(`abd_alloc_struct_impl`, some 50), and `zpool`'s own requests'
name-value lists (`spa_get_stats`, 47) -- a few thousand objects of 64 to
128 bytes in all, none of which the samples show growing. Which
allocation `zinject`'s regime keeps stays unpinned: pinning it needs the
injector, which the rulings above took out of this measurement.

### `/dev/zfs` narrowed to 0660

Asked after the review (finding 6), whether a narrower mode breaks
anything atomos runs: the test
`pools::what_a_narrower_dev_zfs_breaks_is_measured_on_a_machine_with_a_pool`
(`acceptance::pooled_states::dev_zfs_narrowed_measured`, the same run)
lays a udev rule after OpenZFS's, `KERNEL=="zfs", MODE="0660"`, boots the
pooled machine, lets it ask every claim, and says what failed:

```text
MEASURED narrowed claim TESTD failed storage:scrubs/data ...
MEASURED narrowed claim TESTD failed storage:trims/data ...
MEASURED narrowed claim TESTD failed storage:device_errors/data ...
MEASURED narrowed claim TESTD failed storage:room/data ...
MEASURED narrowed claim TESTD failed storage:reserved/data ...
MEASURED narrowed claim TESTD summary 328 answered, 5 failed, 15 elsewhere, 0 unbuilt, 0 unjudged
MEASURED narrowed /dev/zfs 660 root root
MEASURED narrowed failed atomos-device-errors-data.service loaded failed failed ...
MEASURED narrowed failed atomos-pool-reserve-data.service  loaded failed failed ...
MEASURED narrowed failed atomos-pool-room-data.service     loaded failed failed ...
MEASURED narrowed failed atomos-scrub-data.service         loaded failed failed ...
MEASURED narrowed failed atomos-trim-data.service          loaded failed failed ...
MEASURED narrowed said     125 [pool-act-failed] ZFS cannot be reached: libzfs could not open /dev/zfs (Permission denied (os error 13))
```

At `0660 root:root` the pool's units that run as a user of the moment --
its room kept, its room watch, its scrub, its trim and its health check
-- cannot open `/dev/zfs` and fail, and with them their five claims; the
import, the creation and the keys, root's, and every other claim held.
A narrower mode needs a group of its own for those units first.

### Names from archives

Asked after the review (finding 2): what names an archive made on Windows
or macOS gives a dataset of names in form D, through the archive
manager's reader (`atomos-archive-read`). No archive made on Windows or
macOS was at hand -- this lane has no web, and the Windows machine is not
its to use -- so the test
`a_name_windows_or_macos_writes_reads_as_utf8_which_names_in_form_d_take`
(`crates/atomos-archive-read/tests/zip.rs`) makes each by its system's
rule (APPNOTE 6.3.10, bit 11 and appendix D): Windows's compressed
folders' name in its code page 437, `M\x81ller.txt`, on MS-DOS's system,
unflagged, reads as `M\u{fc}ller.txt`, a u with its diaeresis; Windows's flagged UTF-8 as itself;
macOS's Archive Utility's name, decomposed UTF-8, unflagged, on UNIX's
system, as itself; a UNIX writer's Latin-1 `M\xfcller.txt` in code page
437. Every name the reader gives a ZIP archive's entry is UTF-8, which a
dataset of names in form D takes. A tar archive's names are kept as the
bytes it holds; one written on UNIX in an older encoding unpacks, by GNU
tar, without those files (above). Not measured: an archive made by
Windows or macOS themselves, (a) container images (no container runtime
on the pooled machine; a service's state and a cluster's images are
programs' data, made without the normalisation), (b) git's tests (no git
on the machine), and (e) a file service's names (none runs there).

## 4. Conclusion

- **`failmode`, by the role** (docs/modules/storage.md, "Each pool by its
  role, in every state"). A pool whose member is gone is suspended in
  both modes; what differs is what its writers meet. Under `wait` they
  wait, and go on, nothing lost of what they had not been told was
  written, once the disk is back and the operator clears the pool. Under
  `continue` they are told `EIO` at once and stop; what they wrote before
  is as the pool last synced it. On a disk anybody can take out, where
  the disk going is a person's act, `continue` keeps the machine's
  programs from hanging on a disk that may never come back: atomos sets
  it there. Everywhere else `wait` keeps a program's state from being
  written half. `panic` is never set (Q-499).
- **A member whose writes fail** degrades its pool rather than suspending
  it, on the machine's own pool and on a pool of data alike, so
  `failmode` decides nothing there: OpenZFS writes each failed block
  again without end, the kernel's own small allocations grow by 5 to 17
  MB a second and stay once the fault clears, and the machine runs out
  of memory, in either mode -- in four of five runs on a pool of data
  within four minutes, once starting anew. That is Q-499 broken by one
  disk. No tunable of OpenZFS's bounds the re-execution; the bound, and
  which allocation is kept, are roadmap M19.71, and the table says so on
  each row. **Amended 2026-12-31** (writefaultbound, M19.71): that was
  `zinject`'s, which spares OpenZFS's probe of the disk. A disk failing
  its writes itself -- every write, or about one in three -- fails the
  probe too, and OpenZFS suspends the pool within two seconds, so that
  `failmode` decides: for a disk whose failing writes the probe meets, the
  bound is OpenZFS's own, and no tunable and no change of OpenZFS's is
  needed. The kernel's memory stayed as it was and
  the machine up through four minutes of each, the pool online, every
  block whole by a scrub and its writer on once the disk was whole and
  the pool cleared; the QEMU test
  `pools::a_disk_of_a_pool_that_fails_its_writes_never_takes_its_machine_down`
  holds it. Blocks failing again and again with the probe passing -- a
  disk whose bad places are not its labels' -- held the writers, the pool
  online and never suspended (degraded under the first run's cycle of
  three), but no memory, at the emulated disk's pace and under `wait`
  alone, four minutes, the claim's third round holding it; what the
  injector's regime kept is not pinned, and the writers held, under
  `continue` too, are roadmap M19.81's.
- **`normalization=formD` on a person's files** (the owner's
  D-20261224-0145, -0146, and the coordinator's ruling 2 (a) of
  2026-12-29). It refuses every name that is no UTF-8; every ZIP
  archive's names are read as UTF-8 -- Windows's from its code page,
  macOS's as they are -- so an archive of either unpacks whole; a tar
  archive written on UNIX in an older encoding unpacks without those
  files. A dataset the configuration declares is made with it; one that
  holds programs' data -- a service's state, a cluster's images, the
  journal -- is made without, so that a name of any bytes still works
  there. A name and its other form are one file, at no measurable cost.
- Not measured: an archive made by Windows or macOS themselves, (a)
  container images' names on a normalised dataset, (b) git's tests of file
  names, and (e) the names a file service hands over -- the pooled machine
  has neither git nor a container runtime, nor a file service.
- **`/dev/zfs`.** OpenZFS's rule opens it to everybody
  (`KERNEL=="zfs", MODE="0666"`), and the kernel answers every reading
  but a pool's history and its events to a process of `nobody`'s: each
  pool's and dataset's name, size and properties, the record of what atomos
  made and where an encrypted dataset's key is said to be. No secret is
  among them (the key itself is never a property), but the names of a
  person's datasets are; whether that is acceptable is the owner's
  question (roadmap M19.20). Narrowed to 0660, the pool's units that run
  as a user of the moment fail, and their claims with them: a narrower
  mode needs a group of their own first.
- **What `zfs get` shows** is what atomos sets, `acltype=posixacl` shown
  as `posix`; `storage:properties` compares it so, and held.

## Addendum (2026-12-31, M19.76): `/dev/zfs` root's alone, measured again

The owner's question answered (attack-r35-1, the coordinator's ruling of
2026-12-31): nobody but root reads a pool's names and sizes. The image
lays its own rule after OpenZFS's,
`/etc/udev/rules.d/91-atomos-zfs.rules`, `MODE:="0600"`, `OWNER:="root"`,
`GROUP:="root"`, `OPTIONS+="static_node=zfs"`, and the five units that ran
as a user of the moment run as root (`Root::PoolUpkeep`) instead of
through a group -- no group of the device, no interim. The same test, its
rule now the image's own (`pools::what_a_narrower_dev_zfs_breaks_is_measured_on_a_machine_with_a_pool`,
on build11, tree of base `d2e9486d5de` with lane devzfsroot's change):

```text
MEASURED narrowed claim TESTD summary 357 answered, 0 failed, 17 elsewhere, 0 unbuilt, 0 unjudged
MEASURED narrowed /dev/zfs 600 root root
MEASURED narrowed said       1 TESTD ok storage:zfs_device [pools.name:20] ...
```

At `0600 root:root` every claim held -- the five of the room kept, the
room watch, the scrub, the trim and the health check among them -- no
unit failed, and the journal names `/dev/zfs` only in the new claim's
own line. The kept machine's test (`pools::an_encrypted_pool_opens_its_early_datasets_before_its_vault_and_the_rest_after`)
plants a grant of `snapshot` and `send` to everybody on each dataset and,
at the start after, `nobody`'s open of the device and its `zfs snapshot`
are refused, `Permission denied`, none made. A machine with a backup keeps
OpenZFS's rule until 00-backupzfsright (warning `zfs-device-open`).
