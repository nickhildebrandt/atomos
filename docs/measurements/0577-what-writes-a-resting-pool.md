# 0577 -- What writes a resting pool

**Date:** 2026-12-31 (block poolrest; roadmap M19.78)
**Question:** A pooled atomos server at rest took 3,378 to 3,414 writes
and 29 to 41 MiB an hour on its disk where Debian's resting ZFS pool took
none (speed-r3's finding 1), and a desktop installed by atomos Setup took
the same (speed-r14's finding 2). Which partition takes them, which
program makes them, and what is left once that program's writes go?
**Answer:** **The pool's partition alone, and atomos's time service: it
saved the clock every minute, and each save -- an `fchmod(2)` and a
`utimensat(2)` of `/var/lib/systemd/timesync/clock` on the pool's dataset
`atomos-timesync` -- is a transaction group of its own, 32 to 36 writes
and some 310 KiB of the pool's disk: about 1,950 writes and 18,700 KiB
(18.3 MiB) an hour, half of what the disk took, and the only writer of a minute in
which the journal took no line.** The rest are the journal's lines (a
timer's run, the time service's retries offline, the compositor's report
of its frames every ten minutes on a desktop), each written within the
transaction groups they dirty. Empty transaction groups -- 103 of 120 in
ten minutes -- write nothing, as on Debian (`uberblock_update()` answers
unchanged; `vdev_config_sync()` then returns at once). The ESP and the
image's partitions took no write. OpenZFS's own threads issue every
write, so the processes that issue block requests do not name the
writer; the transactions assigned do. The test image's follower of the
journal assigned no transaction.
**Consequence:** the time service saves the clock every hour while it is
synchronised, reckoned on the wall clock, which runs on while the machine
sleeps, and as it stops (REQ-TIME-274; decision 0207's "at most every 60
seconds" kept), as Debian's `fake-hwclock` saves a clockless machine's;
while synchronised it still reads the kernel's word on the clock every
minute, which writes nothing to the pool; the QEMU test
`a_pooled_machine_at_rest_writes_nothing_to_its_pool_while_its_journal_takes_no_line`
holds a pooled machine to no write of its pool's disk in a rest of ten
minutes in which its journal takes no line and the time is not saved
(REQ-STORAGE-352). By the coordinator's ruling of 2026-12-31 the
compositor says each output's frames every ten minutes only where they
dropped a frame or missed a refresh, else at the session's end, before a
sleep and as the output goes (roadmap M7.75, REQ-COMPOSITOR-27), and the
brake's keeper writes nothing to the ESP where its hourly round changes
nothing (REQ-UPDATE-281): the same test holds the installed desktop,
`clocked::rested::an_installed_desktop_at_rest_writes_nothing_to_its_pool_while_its_journal_takes_no_line`.

## Input

- **The server:** the QEMU tests' pooled machine
  (`crates/atomos-cli/tests/acceptance/pooled.rs`, `data/machines/pooled`):
  the pool `data` on the partition `vda6` (2 GiB) of its one disk, the
  journal on `data/atomos-journal`, the clock's file on
  `data/atomos-timesync`; started on 1 processor with the plane's floor of
  memory its image carries (16 GiB), its claims answered.
- **The desktop:** speed-r14's machine, the test
  `clocked::a_desktop_on_trial_offline_is_marked_good_without_waiting_for_the_clock`'s
  (`saved` with a desktop for `ada`, installed on its pool `data` on
  `vda6`), its cable to its time servers pulled, the hypervisor's clock
  synchronising it, `ada`'s session running, no app open; the desktop's
  memory and processors as that test starts it.
- **The tree:** develop d2e9486d5de, before the change and with it.
- **The lab (never committed):** a QEMU test of each machine that, after
  the boot and a settling rest (5 minutes on the server, 10 on the
  desktop), runs a root script in the guest: kprobes on OpenZFS's
  `dbuf_dirty`, `dmu_tx_assign`, `dsl_sync_task`, `dsl_sync_task_nowait`,
  `spa_history_log_internal`, `zfs_putpage`, `zfs_dirty_inode`,
  `spa_sync` and `vdev_config_sync`, a return probe on
  `uberblock_update`, and the block layer's `block_rq_issue`, each counted
  by tracefs histograms by program and by kernel stack; then windows, each
  one login of root's that waits 45 s, reads `/proc/diskstats` for every
  partition, the pool's object-set kstats, its `txgs` (history widened to
  2,000) and `zpool history -il`, clears the histograms, rests, and reads
  again with the journal's lines of the window (the script whole below).
  The windows in order, each
  after the one before stopped one more candidate: `all` (600 s),
  `nofollower` (the test image's `atomos-test-journal.service`, 600 s),
  `nohealth` (`atomos-node-health.service`, 120 s), `nozed`
  (`zfs-zed.service`, 120 s), `notestd` (`atomos-testd.service` and the
  test's slice, 120 s), `nojournald` (`journalctl --relinquish-var`, 120 s),
  `nothing` (600 s). Read before the windows: `multihost=off`,
  `autotrim=off`, no hold, the user property `atomos:made` set once at the
  pool's creation; `zpool history` took no line in any window.

## Hardware

- **Hosts:** Azure build VMs of 64 cores: atomos-build12 (the server
  before, load 2.42 a core at the start) and atomos-build16 (the desktop
  before, 2.12), and those the runs after name below; the processors'
  model was not recorded with these runs. Writes counted in the guest do
  not depend on the host's load.
- **Guests' kernel:** the image's own; its version is not in the runs'
  logs.
- **Guests:** QEMU with KVM, virtio disks; OpenZFS 2.4.5 as the image
  builds it; `zfs_txg_timeout` 5, `vm.dirty_writeback_centisecs` 500,
  `vm.dirty_expire_centisecs` 3000.

## Results

### Before: the pool's partition, by window

Writes completed by `vda6` (`/proc/diskstats`); written transaction groups
are `uberblock_update()`'s changed answers; the programs are those that
assigned transactions (`dmu_tx_assign`), kernel writeback workers being
journald's pages written back.

| Machine | Window | s | Writes | KiB | Writes/h | KiB/h | TXGs written / empty | Journal lines | Transactions by program |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| server | all | 600 | 688 | 7,592 | 4,125 | 45,522 | 17 / 103 | 14 | writeback 184, atomos-time 20, systemd-journald 20, journal-offline 5, systemd 1 |
| server | nofollower | 600 | 518 | 5,152 | 3,106 | 30,889 | 14 / 106 | 8 | writeback 68, atomos-time 20, systemd-journald 13, journal-offline 5, systemd 2 |
| server | nohealth | 120 | 65 | 624 | 1,944 | 18,664 | 2 / 24 | 0 | atomos-time 4 |
| server | nozed | 120 | 128 | 1,016 | 3,828 | 30,384 | 3 / 23 | 0 | journal-offline 5, atomos-time 4 |
| server | notestd | 120 | 71 | 624 | 2,123 | 18,662 | 2 / 24 | 0 | atomos-time 4 |
| server | nojournald | 120 | 66 | 624 | 1,974 | 18,659 | 2 / 24 | 0 | atomos-time 4 |
| desktop | all | 601 | 813 | 8,228 | 4,873 | 49,322 | 20 / 100 | 12 | writeback 187, systemd-journald 24, atomos-time 20, journal-offline 14 |
| desktop | nofollower | 601 | 574 | 5,560 | 3,441 | 33,328 | 15 / 105 | 5 | writeback 80, atomos-time 20, journal-offline 10, systemd-journald 8, systemd 1 |
| desktop | nohealth | 120 | 130 | 1,596 | 3,884 | 47,681 | 3 / 23 | 4 | writeback 58, systemd-journald 5, atomos-time 4, systemd 1 |
| desktop | nozed | 120 | 71 | 636 | 2,121 | 19,002 | 2 / 24 | 0 | atomos-time 4 |

`vda1` (the ESP) and every other partition took no write in any window.
atomos-time's transactions, by their stacks: `zfs_setattr` from
`fchmod(2)` and from `utimensat(2)`, ten of each in 600 s: one save a
minute (`crates/atomos-time/src/saved.rs`, `Saver::kept`), both in the
same transaction group. In the windows without a journal line it is the
only program that assigned one, and its two transaction groups took all
65 to 71 writes. `journal-offline` is journald's thread that closes its
files at its sync, five minutes after a line (`SyncIntervalSec=`): in the
`nozed` window it closed the files the login before had written to.

### The follower of the test image

`atomos-test-journal.service` (`journalctl --follow`, test images only)
assigned no transaction and dirtied no buffer in any window: it reads.
The windows with it and without it differ by their journal lines (14 and
8 on the server), each of which journald writes into its files' pages,
some 13 writes of the dataset's a line; speed-r3's figures with and without
it (170 and 53 writes of the journal's dataset in a minute) were of
minutes with different lines, the lab's own logins among them.

### The writes left at rest

What writes a pool at rest once the clock's file is saved once an hour
are the journal's lines, which carry something to keep: on both machines
the timers' runs and their units' lines (`atomos-time-retain-journal`
hourly, `atomos-update-brake-keep` hourly, `systemd-tmpfiles-clean`,
`atomos-update-fallback`, `atomos-pool-room-data` and
`atomos-device-errors-data` once after the boot and then daily); on the
offline desktop the time service's key exchange retries (every 1,024 s a
server, `no keys agreed`); and on every desktop the compositor's
`frames-presented`, each output's frames every ten minutes "also where
nothing was shown" (roadmap M7.75), which keeps a desktop's pool from a
rest of ten minutes in which the journal takes no line.

### After

The same lab on the tree with the change (the time saved every hour), the
server on atomos-build18 and the desktop on atomos-build17, 2026-12-31:

| Machine | Window | s | Writes | KiB | Writes/h | TXGs written / empty | Journal lines | Transactions by program |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| server | all | 600 | 211 | 2,736 | 1,265 | 5 / 115 | 9 | writeback 120, systemd-journald 14, journal-offline 5 |
| server | nofollower | 600 | 42 | 368 | 252 | 1 / 119 | 0 | journal-offline 5 |
| server | nohealth | 120 | 0 | 0 | 0 | 0 / 26 | 0 | none |
| server | nozed | 120 | 46 | 380 | 1,375 | 1 / 25 | 0 | journal-offline 5 |
| server | notestd | 120 | 0 | 0 | 0 | 0 / 26 | 0 | none |
| server | nojournald | 120 | 0 | 0 | 0 | 0 / 26 | 0 | none |
| server | nothing | 600 | 77 | 660 | 462 | 2 / 118 | 16 (in memory) | systemd 2 |
| desktop | all | 601 | 446 | 5,568 | 2,674 | 10 / 110 | 11 | writeback 175, systemd-journald 22, journal-offline 14 |
| desktop | nofollower | 601 | 152 | 1,540 | 911 | 4 / 116 | 1 | writeback 20, journal-offline 10, systemd-journald 5 |
| desktop | nohealth | 121 | 0 | 0 | 0 | 0 / 26 | 0 | none |
| desktop | nozed | 121 | 0 | 0 | 0 | 0 / 26 | 0 | none |
| desktop | nojournald | 121 | 0 | 0 | 0 | 0 / 26 | 0 | none |
| desktop | nothing | 601 | 0 | 0 | 0 | 0 / 120 | 3 (in memory) | none |

atomos-time assigned no transaction in any window. What wrote is the
journal: its lines, and `journal-offline` closing at journald's sync the
files the lab's own login before the window wrote to (the lab waited 45 s
after the login, journald's sync comes five minutes after it; the test
below asks the sync first). The one line of the desktop's `nofollower`
window is the compositor's `frames-presented`. In the desktop's `notestd`
window the hourly `atomos-update-brake-clock` and
`atomos-update-brake-keep` ran (11 lines; "0 leaves before, 0 now"), and
the ESP (`vda1`) took 35 writes: the velocity brake's ledger kept there
every hour, which the lab did not follow further. Read in the code after
it (not measured): a round that changes nothing appends no leaf and signs
no new minimum, but the ledger's store, opened by its writer, took its
staging directory away and made it anew, and synced the directory above
it, at every opening; it does so now only where something lies staged
(REQ-UPDATE-281, a unit test at the keeper's round and one at the
store's opening, each by the modification times of what they leave).
In the server's `nothing` window, the journal in memory, the same two
hourly units ran: the ESP took 35 writes, and the pool 77 in the two
transaction groups systemd's own transactions dirtied, at the moment the
two units ran -- likely the persistent timers' stamps
(`/var/lib/systemd/timers`, on the pool's dataset `atomos-timers`), a
guess the lab did not prove.

**The QEMU test** (`vm-qemu.sh`, atomos-build3, exit 0 in 1,941 s): the
first rest after the claims took 18 journal lines and 177 writes, the
second 8 lines and 222 writes (the boot's timers), the third no line, the
time not saved, and **0 writes of `vda6`**.

**The desktop's rest** (the same test on the installed desktop, after the
compositor's ruling): its first runs found a rest with no journal line
taking 78 to 143 writes of `vda6`. The lab again, on that desktop
(atomos-build10, 2026-12-31, a kprobe on `zpl_dirty_inode` naming the
inode and the program, windows begun as the test begins its rests:
`journalctl --sync`, `sync`, `zpool sync`): the one window without a line
took 94 writes in one transaction group opened 292 s after it began,
assigned by journald's `journal-offline` thread, which wrote the header
of the system journal's file (the dataset's inode 3) and synced it; the
window after it the same, 292 s in. That is journald's own sync, five
minutes after a line (`SyncIntervalSec=`, its default): of the lines about
the reading's own login, which `journalctl --sync` does not leave without
one more. The pool's other datasets on the desktop (`atomos-keyring`,
`atomos-timers`, `atomos-timesync`, `srv`) took no transaction. The test
therefore begins each rest only once the journal has taken no line for
five and a half minutes, the rest's lines counted from the last before
it. A lead of a fixed five and a half minutes after `journalctl --sync`
was tried first (atomos-build18, 2026-12-31): the server's fifth rest
was quiet and took **0 writes of `vda6`**, but none of the desktop's ten
was. The offline desktop's time service says it agreed no keys every
1,024 seconds, and a lead, a rest and their login took as long, so each
rest met it. Besides, a rest met the units on the hour, or a period of
ten minutes in which the compositor missed a refresh (the ruling's line).
What the journal writes for its lines is left to the brief
04-journalcommits (speed-r16).

**The persistent timers' stamps** (review 2's decision 2, the
coordinator's ruling of 2026-12-31; atomos-build21, 2027-01-01). The
server's window across the full hour had taken pool writes from
systemd's own transactions. The hourly units wrote their own lines too,
so the test passed over each such rest. The lab, on the tree with the
change, gave one hourly timer its `Persistent=yes` back by a runtime
drop-in (`atomos-update-brake-keep.timer`) and left the other as the
change writes it (`atomos-time-retain-journal.timer`, no `Persistent=`).
It then watched the pool from two minutes before 01:00 UTC to six
minutes after:
- The persistent timer fired at 01:01:15. Its stamp
  `/var/lib/systemd/timers/stamp-atomos-update-brake-keep.timer`, on the
  pool's `atomos-timers`, took that moment as its time. systemd (PID 1)
  assigned its one transaction of the window to the pool
  (`dmu_tx_assign` 1, `dbuf_dirty` 7).
- The other fired at 01:04:07. It left no stamp, and systemd no second
  transaction.
- A stamp is touched by `utimensat(2)`, which reaches ZFS through
  `zfs_setattr`, not `zpl_dirty_inode`: the inode probe names journald
  alone, and the transactions by program name systemd.

So each timer with `Persistent=` costs the pool a transaction each time
it fires. The build now writes `Persistent=` only for a timer whose
moments are more than an hour apart (REQ-STORAGE-354). One that fires
every hour or more often comes back within the hour of a start anyway.
In the same window the brake's keeper, its round changing nothing, said
no `update-brake-ledger-kept` line (REQ-UPDATE-281).

Two hourly timers of the desktop are unit files shipped by their crates,
each persistent by a decision of its own, and the build's rule does not
reach them: the weather's sweep (`OnCalendar=hourly`, decision 0206) and
the exchange rates' fetch (`OnCalendar=*-*-* *:20:00 UTC`, decision 0369).
They are left to the coordinator.

speed-r15's lab of the same day (its report, finding speed-r15-1) counts
the time service as about 2,981 of the server's 4,324 writes an hour, by
stopping it whole: the figure this change takes away.

## Command lines

Each run, from the lane's worktree, the lab's test laid beside the tree's
(never committed):

```
vm-qemu.sh <worktree> -- -p atomos-cli --features qemu --test qemu -- --ignored --nocapture --exact pools::poolrest_server_lab
vm-qemu.sh <worktree> -- -p atomos-cli --features qemu --test qemu -- --ignored --nocapture --exact clocked::poolrest_desktop_lab
vm-qemu.sh <worktree> -- -p atomos-cli --features qemu --test qemu -- --ignored --nocapture --exact clocked::rested::poolrest_desktop_lab
vm-qemu.sh <worktree> -- -p atomos-cli --features qemu --test qemu -- --nocapture --exact pools::a_pooled_machine_at_rest_writes_nothing_to_its_pool_while_its_journal_takes_no_line
vm-qemu.sh <worktree> -- -p atomos-cli --features qemu --test qemu -- --nocapture --exact clocked::rested::an_installed_desktop_at_rest_writes_nothing_to_its_pool_while_its_journal_takes_no_line
```

The lab's test runs the script below as root over the secure shell, first
with `MODE=start POOL=data`, then for each window with the window's stop
command (`systemctl stop <unit>`, or `journalctl --relinquish-var`) before
`MODE=window LABEL=<window> POOL=data SECONDS_AT_REST=<seconds>`:

```sh
# poolrest's lab (never committed): who writes a resting machine's pool.
# MODE=start lays kprobes and histograms (tracefs) and widens the txg
# history; MODE=window reads, clears the histograms, waits SECONDS, reads
# again; every line starts with its kind. LABEL names the window.
MODE=${MODE:-window}
LABEL=${LABEL:-w}
T=/sys/kernel/tracing
[ -d "$T/events" ] || mount -t tracefs nodev "$T" 2>/dev/null
POOL=${POOL:-data}
# Each histogram: its event and its spec, one per line.
SPECS='lab/dbuf_dirty hist:keys=common_pid.execname:size=2048
lab/dbuf_dirty hist:keys=stacktrace:size=4096
lab/tx_assign hist:keys=common_pid.execname:size=2048
lab/tx_assign hist:keys=stacktrace:size=4096
lab/sync_task hist:keys=stacktrace:size=2048
lab/sync_task_nowait hist:keys=stacktrace:size=2048
lab/history_log hist:keys=stacktrace:size=2048
lab/putpage hist:keys=common_pid.execname:size=2048
lab/dirty_inode hist:keys=stacktrace:size=4096
lab/spa_sync hist:keys=common_pid.execname:size=256
lab/ub_update hist:keys=ret:size=256
lab/mmp_write hist:keys=common_pid.execname:size=256
lab/config_sync hist:keys=common_pid.execname:size=256
block/block_rq_issue hist:keys=comm,rwbs:size=2048
block/block_rq_issue hist:keys=dev,sector.buckets=4194304,rwbs:size=4096'
if [ "$MODE" = start ]; then
  echo 2000 > /sys/module/zfs/parameters/zfs_txg_history && echo "txg-history 2000"
  for probe in 'p:lab/dbuf_dirty dbuf_dirty' 'p:lab/tx_assign dmu_tx_assign' \
    'p:lab/sync_task dsl_sync_task' 'p:lab/sync_task_nowait dsl_sync_task_nowait' \
    'p:lab/history_log spa_history_log_internal' 'p:lab/putpage zfs_putpage' \
    'p:lab/dirty_inode zfs_dirty_inode' 'p:lab/spa_sync spa_sync' \
    'r:lab/ub_update uberblock_update ret=$retval:u8' 'p:lab/mmp_write mmp_write_uberblock' \
    'p:lab/config_sync vdev_config_sync'; do
    if echo "$probe" >> "$T/kprobe_events"; then echo "probe-on $probe"; else echo "probe-refused $probe"; fi
  done
  echo "$SPECS" | while read -r event spec; do
    [ -e "$T/events/$event/trigger" ] || { echo "no-event $event"; continue; }
    if echo "$spec" >> "$T/events/$event/trigger"; then echo "hist-on $event $spec"; else echo "hist-refused $event $spec"; fi
  done
  grep -H . /sys/module/zfs/parameters/zfs_txg_timeout /sys/module/zfs/parameters/zfs_multihost_interval \
    /proc/sys/vm/dirty_writeback_centisecs /proc/sys/vm/dirty_expire_centisecs | sed 's/^/param /'
  zpool get -H -o property,value,source all "$POOL" | sed 's/^/pool-prop /'
  zfs get -H -r -s local,received -o name,property,value,source all "$POOL" | sed 's/^/ds-prop /'
  zfs get -H -r -o name,property,value all "$POOL" | awk '$2 ~ /:/' | sed 's/^/user-prop /'
  zfs list -H -t all -o name,used,written,mountpoint,mounted -r "$POOL" | sed 's/^/dataset /'
  zfs holds -H -r "$POOL" 2>&1 | sed 's/^/hold /'
  lsblk -b -o NAME,START,SIZE,TYPE,FSTYPE,PARTLABEL,MOUNTPOINTS 2>&1 | sed 's/^/lsblk /'
  for p in /sys/block/vda/vda*; do echo "part ${p##*/} start $(cat "$p/start") size $(cat "$p/size")"; done
  findmnt -rn -o TARGET,SOURCE,FSTYPE,OPTIONS | sed 's/^/mount /'
  systemctl list-units --no-pager --no-legend --plain --state=running,activating | sed 's/^/running /'
  systemctl list-timers --all --no-pager --no-legend | sed 's/^/timer /'
  exit 0
fi

reading() {
  echo "$1 uptime $(cut -d' ' -f1 /proc/uptime) epoch $(date +%s)"
  tr -s ' ' < /proc/diskstats | grep -E ' (vd[a-z][0-9]*|sd[a-z][0-9]*|nvme[0-9]n[0-9](p[0-9]+)?|zd[0-9]+|dm-[0-9]+) ' | sed "s/^/$1 disk /"
  for o in /proc/spl/kstat/zfs/$POOL/objset-*; do
    [ -e "$o" ] && echo "$1 objset $(awk '$1=="dataset_name"{n=$3} $1=="writes"{w=$3} $1=="nwritten"{b=$3} $1=="nunlinks"{u=$3} END{print n, "writes", w, "nwritten", b, "unlinks", u}' "$o")"
  done
  echo "$1 txg $(tail -1 /proc/spl/kstat/zfs/$POOL/txgs | awk '{print $1}')"
  echo "$1 history-lines $(zpool history -il "$POOL" | wc -l)"
}

sleep "${SETTLE:-45}"
reading begin > /run/lab-begin
cat /run/lab-begin | sed "s/^/$LABEL /"
began_txg=$(awk '$2=="txg"{print $3}' /run/lab-begin)
began_history=$(awk '$2=="history-lines"{print $3}' /run/lab-begin)
began_epoch=$(awk '$2=="uptime"{print $5}' /run/lab-begin)
echo "$SPECS" | while read -r event spec; do
  [ -e "$T/events/$event/trigger" ] && echo "$spec:clear" >> "$T/events/$event/trigger"
done
sleep "${SECONDS_AT_REST:-600}"
reading end | sed "s/^/$LABEL /"
for event in $(echo "$SPECS" | awk '{print $1}' | sort -u); do
  [ -e "$T/events/$event/hist" ] && grep -v -E '^#|^$' "$T/events/$event/hist" | sed "s|^|$LABEL hist ${event#*/} |"
done
awk -v from="$began_txg" 'NR==1 || $1 > from' /proc/spl/kstat/zfs/$POOL/txgs | tr -s ' ' | sed "s/^/$LABEL txgs /"
zpool history -il "$POOL" | tail -n +"$((began_history + 1))" | sed "s/^/$LABEL history /"
journalctl -q --no-pager --since=@"$began_epoch" -o short-monotonic | wc -l | sed "s/^/$LABEL journal-lines /"
journalctl -q --no-pager --since=@"$began_epoch" -o short-monotonic | tail -40 | cut -c1-200 | sed "s/^/$LABEL journal /"
```

The desktop's second lab (`clocked::rested::poolrest_desktop_lab`) runs
the same script with one probe more, whose histogram names each ZFS inode
dirtied and the program that dirtied it, and begins each window as the
test begins a rest (`systemctl --user is-system-running --wait;
journalctl --sync; sync; zpool sync data`, `SETTLE=5`, windows `w1` to
`w4` of 600 s):

```sh
echo 'p:lab/mark zpl_dirty_inode ino=+64(%di):u64' >> "$T/kprobe_events"
echo 'hist:keys=ino,common_pid.execname:size=2048' >> "$T/events/lab/mark/trigger"
```

The timers' lab (`pools::poolrest_timers_lab`, never committed) runs the
same script, with both probes above, on the pooled server under
`vm-qemu.sh`. First the runtime drop-in:

```sh
mkdir -p /run/systemd/system/atomos-update-brake-keep.timer.d
printf '[Timer]\nPersistent=yes\n' > /run/systemd/system/atomos-update-brake-keep.timer.d/lab.conf
systemctl daemon-reload
systemctl restart atomos-update-brake-keep.timer
```

Then one window across the next full hour, two minutes before it to six
after:

```sh
journalctl --sync; sync; zpool sync data
left=$(( 3600 - $(date +%s) % 3600 )); [ "$left" -gt 150 ] || left=$(( left + 3600 ))
MODE=window LABEL=hour POOL=data SECONDS_AT_REST=480 SETTLE=$(( left - 120 ))
ls -la --time-style=full-iso /var/lib/systemd/timers
```
