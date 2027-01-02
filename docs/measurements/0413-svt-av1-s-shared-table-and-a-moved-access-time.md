# 0413 -- the media harness's crash in SVT-AV1's shared table, and the sweep test's moved access time

**Date:** 2026-12-26
**Question:** Why did the media harness's test program `claims` end by
signal 11 in a round of the flakes stage (imageperformance's stage 2 on
atomos-build19, 2026-12-26 05:04 UTC), and can a person's media file reach
the fault in a program atomos ships? And why does the sweep's test
`arming_keeps_a_fingerprint_s_times_and_moves_its_change_time` fail now and
then in the flakes and coverage stages (block mediaclaimscrash, roadmap
M22.444 and M22.448)?
**Answer:** **The crash is a data race in SVT-AV1 2.3.0 (Debian 13's),
proven by its core and its source, reached because the test program opens
and closes encoders on several threads at once; mended by one lock of the
harness's over every change of a graph's state. No person's file reaches
it, and no shipped program changes two encoders' states at once.** The
sweep test's access time moved to the moment of a read, or a setting,
of its file that arming does not make, and no lab run caught who made it
(section 2); the test now names the process when it fails.

**Addendum 2026-12-27 (laid again on train Z, lostblocks):** of what this
measurement built, only section 2's instrument is in the tree: the sweep
test's fanotify watch and atomos-syscall's `ACCESS`, `OPEN` and
`Event::process`. The media harness and its mend (`graph::changed`,
roadmap M22.444) are not: atomos-media-harness left the trains for
atomos's own media engine (the owner's D-20261226-2224 and
D-20261226-2240), so section 1 and the mend below record what was found
and built on block mediaclaimscrash's base.

## Method

Every run on a build VM, from a checkout of the block's tree, under
`nice`; the test program built once by `cargo test --locked -p <crate>
--test <target> --no-run` (or `--lib`) and run as copies. A run counts by
its exit code and by its own "N passed" line. Core dumps were kept for the
test program alone: `ulimit -c unlimited` in the run's shell (the VMs'
`core_pattern` is `core`, their hard limit unlimited, `core_uses_pid` 1),
nothing of the machine changed. The core was read with `gdb` 16 on the
workstation, whose `libSvtAv1Enc.so.2.3.0`, `libgstsvtav1.so` and
`libx265.so.215` have the SHA-256 of atomos-build19's, symbols from
Debian's debuginfod (build ID `1ff77c8dbc1aa29e2464314ea0f905a407b74463`).
Sources read: Debian's `svt-av1_2.3.0+dfsg.orig.tar.xz` and
`svt-av1_4.3.0+dfsg.orig.tar.xz`, SVT-AV1's tags v3.0.0, v3.1.0, v3.1.2
and v4.0.0 (`enc_handle.c`), and GStreamer's `gstsvtav1enc.c` at 1.26.2,
1.26.9 and `main` (2026-12-26).

**Commands** (each `bash -c '...'` from the root of a checkout of the
block's tree on the VM; the body verbatim; the lock's removal was an edit
on the workstation before the run, by the `sed` below, undone by copying
the file back):

```
# the claims program, four copies a batch, cores kept, until one falls (build19)
bin=$PWD/$(ls target/debug/build/atomos-media-harness/*/out/claims-* | grep -v "\.d$" | head -1); ulimit -c unlimited; end=$(( $(date +%s) + 6600 )); b=0; while [ $(date +%s) -lt $end ]; do b=$((b+1)); for k in 1 2 3 4; do d=target/lab/loop/b$b-$k; mkdir -p $d; (cd $d && timeout 900 $bin > out.log 2>&1; echo $? > exit) & done; wait; line="$(date +%T) batch $b:"; bad=0; for k in 1 2 3 4; do e=$(cat target/lab/loop/b$b-$k/exit); line="$line $e"; [ "$e" = 0 ] || bad=1; done; echo "$line $(uptime | sed s/.*average://)"; if [ $bad = 1 ]; then ls -la target/lab/loop/b$b-*/core* 2>&1; break; fi; done; echo batches=$b

# the lock taken out, on the workstation, in crates/atomos-media-harness
cp src/graph.rs $TMPDIR/graph.rs.locked && sed -i 's/^    let _changing = CHANGING.lock().unwrap_or_else(PoisonError::into_inner);$/    \/\/ LAB: unlocked/' src/graph.rs

# the two-thread test, 20 runs; once without the lock, once with it
bin=$(nice -n 19 cargo test --locked -p atomos-media-harness --test claims --no-run --message-format=json 2>/dev/null | grep -o "\"executable\":\"[^\"]*claims-[^\"]*\"" | cut -d\" -f4); mkdir -p target/lab/locked; cd target/lab/locked; for i in $(seq 1 20); do s=$(date +%s.%N); timeout 300 $bin --exact encoders_open_and_close_on_two_threads_at_once > run$i.log 2>&1; e=$?; echo "run$i exit=$e $(grep -o "[0-9]* passed" run$i.log) $(echo "$(date +%s.%N) - $s" | bc) s"; done

# the whole claims program with the mend, ten batches of four
ulimit -c unlimited; for b in $(seq 1 10); do for k in 1 2 3 4; do d=target/lab/after/b$b-$k; mkdir -p $d; (cd $d && timeout 900 $bin > out.log 2>&1; echo $? > exit) & done; wait; line="$(date +%T) batch $b:"; for k in 1 2 3 4; do line="$line $(cat target/lab/after/b$b-$k/exit)/$(grep -o "[0-9]* passed" target/lab/after/b$b-$k/out.log)"; done; echo "$line $(cut -d" " -f1-3 /proc/loadavg)"; done

# the claims program 300 times under row 1, twelve at once (build18)
L=$PWD/target/lab/row1x300; mkdir -p $L; umask 022; export TZ=UTC RUST_TEST_THREADS=$(nproc); ulimit -c unlimited; end=$(( $(date +%s) + 6600 )); n=0; while [ $n -lt 300 ] && [ $(date +%s) -lt $end ]; do for k in $(seq 1 12); do n=$((n+1)); [ $n -le 300 ] || break; d=$L/r$n; mkdir -p $d; (cd $d && timeout 900 nice -n 19 $bin > out.log 2>&1; echo $? > exit) & done; wait; done; total=0; ok=0; for d in $L/r*; do total=$((total+1)); [ "$(cat $d/exit)" = 0 ] && grep -q "15 passed" $d/out.log && ok=$((ok+1)); done; echo "runs=$total passed=$ok"

# the atomos-ci library, rows 1 to 3 three at once, under a `yes` a processor (build7): the two reds
for i in $(seq $(nproc)); do timeout 5000 nice -n 19 yes > /dev/null & done; mkdir -p target/lab/whole; cd crates/atomos-ci; export CARGO_MANIFEST_DIR=$PWD CARGO_PKG_NAME=atomos-ci; end=$(( $(date +%s) + 4500 )); r=0; while [ $(date +%s) -lt $end ]; do for row in 1 2 3; do r=$((r+1)); case $row in 1) a=""; z=UTC; m=022;; 2) a="--test-threads=1"; z=Pacific/Kiritimati; m=002;; 3) a="--test-threads=256"; z=Etc/GMT+12; m=022;; esac; ( umask $m; TZ=$z timeout 1200 $bin $a > ../../target/lab/whole/r$r-row$row.log 2>&1; echo "r$r row$row exit=$? $(grep -o "[0-9]* passed; [0-9]* failed" ../../target/lab/whole/r$r-row$row.log)" ) & done; wait; done 2>&1 | grep -v "^$"; echo runs=$r; cd ../../target/lab/whole; grep -l "arming_keeps.*FAILED" *.log; grep -h -A3 "panicked at.*profile.rs" *.log | head -20

# the same with the instrument, until a red (build7; the `| grep` keeps the `yes` out of `wait`)
for i in $(seq $(nproc)); do timeout 5000 nice -n 19 yes > /dev/null & done; L=$PWD/target/lab/named3; mkdir -p $L; cd crates/atomos-ci; export CARGO_MANIFEST_DIR=$PWD CARGO_PKG_NAME=atomos-ci; end=$(( $(date +%s) + 4500 )); r=0; while [ $(date +%s) -lt $end ] && [ ! -e $L/found ]; do for row in 1 2 3; do r=$((r+1)); case $row in 1) a=""; z=UTC; m=022;; 2) a="--test-threads=1"; z=Pacific/Kiritimati; m=002;; 3) a="--test-threads=256"; z=Etc/GMT+12; m=022;; esac; ( umask $m; TZ=$z timeout 1200 $bin $a > $L/r$r-row$row.log 2>&1; e=$?; echo "r$r row$row exit=$e"; grep -q "arming_keeps.*FAILED" $L/r$r-row$row.log && touch $L/found ) & done; wait; done 2>&1 | grep -v "exit=0$"

# the atomos-ci library under strace, three loops at once, under a `yes` a processor (build20)
for i in $(seq $(nproc)); do timeout 3300 nice -n 19 yes > /dev/null & done; L=$PWD/target/lab/straceloop; mkdir -p $L; cd crates/atomos-ci; export CARGO_MANIFEST_DIR=$PWD CARGO_PKG_NAME=atomos-ci; end=$(( $(date +%s) + 2700 )); for k in 1 2 3; do ( n=0; while [ $(date +%s) -lt $end ] && [ ! -e $L/found ]; do n=$((n+1)); timeout 600 strace -f -qq -e trace=openat,execve,clone,clone3,vfork -o $L/t$k.txt $bin > $L/r$k.log 2>&1; if grep -q "arming_keeps.*FAILED" $L/r$k.log; then cp $L/t$k.txt $L/fail-t$k-$n.txt; cp $L/r$k.log $L/fail-r$k-$n.log; touch $L/found; fi; done; echo "loop$k runs=$n" ) & done; wait
```

In each, `bin` is the test program as `cargo test --locked -p <crate>
--no-run --message-format=json` names it, as in the second block.

The flakes rounds ran as the gate runs them, beside 300 planted files
whose access times a loop read every 0.2 s:
`ATOMOS_AFFECTED_BASE=4a9b599c3edfd189c98dde788ca0c78bfc9a7214
ATOMOS_FLAKES_ROWS=3 ATOMOS_FLAKES_ROUNDS=1 nice -n 19 cargo --locked
xtask ci flakes`, then `ATOMOS_FLAKES_ROWS=2,3 ATOMOS_FLAKES_ROUNDS=2`.

**Hardware:** Azure build VMs atomos-build7, -build8, -build18 and -build19,
each 64 virtual processors of an AMD EPYC 9V45, Debian 13, Linux
6.12.122+deb13-cloud-amd64, shared with other lanes' gates while these ran
(load averages 7 to 218, quoted where they matter); 252 GiB of memory
each, the work directory `/srv/work` on XFS over a RAID of three local
NVMe disks of 880 GB, `/tmp` a tmpfs mounted `strictatime`. Packages:
`libsvtav1enc2` 2.3.0+dfsg-1, `gstreamer1.0-plugins-bad` 1.26.2-3+deb13u4,
`libgstreamer1.0-0` 1.26.2-2, `libx265-215` 4.1-2.

## 1. The crash: SVT-AV1's table of processor groups

**Capture:** imageperformance-gate-stage2-20261226T052627-332078.log:45569
and the round's own log (a copy:
[mediaclaimscrash-round01.log](0413-svt-av1-s-shared-table-and-a-moved-access-time/mediaclaimscrash-round01.log)): seven
tests passed, an SVT-AV1 encoder configured 640 x 360 (the HDR test's),
then a second encoder printed its version lines, and the program ended.

**Reproduced:** the program `claims` of `atomos-media-harness` on
1fe225bebb, run whole (14 tests, libtest's threads), fell by `SIGSEGV`
in 2 of 35 runs on atomos-build19: the first run of all, and one of 20
run four at once (load 89 to 187); 33 passed. Both ended at the same
place in the log: after the second encoder's version lines.

**The core** (run 4 of batch 5, 6.2 GB; kept with the program on the
workstation, compressed by `zstd`, beside `gdb`'s output of every thread:
the core, 136,936,541 bytes, SHA-256
`e08f93bf4b2c99e0d387b64f6381367fc2ba454c8d85a969f67e7b8ff9b5f2b4`, the
program, 8,916,065 bytes, SHA-256
`3e14f7b056a140a0ff88e60f9f029bea33979b3712cc90dee30ee6975f3ca8f2`, and
`gdb`'s output, 19,153 bytes, SHA-256
`d7acfe7692c3673f3430fbbdb99ab544e0ae6ce360f24f385ae28529636f1df1`, are
not in the repository; the run's log is
[core-run.log](0413-svt-av1-s-shared-table-and-a-moved-access-time/core-run.log)):

```
Program terminated with signal SIGSEGV, Segmentation fault.
#0  init_thread_management_params.isra.0 () at Globals/./Source/Lib/Globals/enc_handle.c:234
#1  svt_enc_handle_ctor (...) at Globals/./Source/Lib/Globals/enc_handle.c:1458
#2  init_svt_av1_encoder_handle (...) at Globals/./Source/Lib/Globals/enc_handle.c:6037
#3  svt_av1_enc_init_handle (...) at Globals/./Source/Lib/Globals/enc_handle.c:2807
#4  gst_svtav1enc_open (encoder=[GstSvtAv1Enc|svtav1enc4]) at ../ext/svtav1/gstsvtav1enc.c:984
#5  gst_video_encoder_change_state (..., transition=GST_STATE_CHANGE_NULL_TO_READY)
...
#13 atomos_media_harness::graph::start () at crates/atomos-media-harness/src/graph.rs:763
#17 encoding_measures_each_encoder_and_holds_the_estimate_budgets_as_recorded () at tests/claims.rs:340
(gdb) print lp_group
$1 = (processorGroup *) 0x0
=> mov (%rdx),%eax      rdx 0x0
```

The faulting thread was reading `/proc/cpuinfo` (`processor_id = 50`)
into `lp_group`, and `lp_group` was null.

**The cause, in SVT-AV1 2.3.0's source** (`Source/Lib/Globals/enc_handle.c`):
`lp_group` is one `static` table of the process's. `svt_av1_enc_init_handle`
allocates it where it is null (line 2795), prints the version, and its
handle's constructor calls `init_thread_management_params` (line 1458),
which clears the table (line 196) and fills it from `/proc/cpuinfo`
(line 234). `svt_av1_enc_deinit_handle` frees it and sets it null
(`EB_FREE`, line 2851). Nothing holds a lock. GStreamer's `svtav1enc`
calls `svt_av1_enc_init_handle` as the element goes from NULL to READY
(`open`) and `svt_av1_enc_deinit_handle` on the way back (`close`); its
`init_mutex` ("required to avoid race conditions in SVT-AV1 memory
allocations, which aren't thread-safe") guards `svt_av1_enc_init` alone,
in 1.26.2, 1.26.9 and `main`. So an encoder closing on one thread while
another opens on a second writes through a freed or null table: a
`SIGSEGV`, or heap corruption that glibc's allocator aborts on.

The table is read nowhere else on the way to encoding:
`svt_av1_enc_init`, which `svtav1enc` calls on its streaming thread at
its first caps, reads it only to pin threads
(`svt_set_thread_management_parameters`, line 2643, where `pin_threads`
is set or `target_socket` is not -1); SVT-AV1's `pin_threads` is 0 by
default and `svtav1enc`'s `target-socket` -1, and atomos sets neither.
`svt_av1_enc_set_parameter` reads `num_groups` alone, a count that on
Linux only ever grows. So the race is in opening and closing alone.

**Where it is mended:** SVT-AV1 4.0.0 (2026-01-13): its `enc_handle.c`
has no `lp_group`, no table of processor groups at all (tags v3.0.0,
v3.1.0 and v3.1.2 have it as 2.3.0 has; 4.3.0, 2026-11-01, names
"multi-instance ... data races" fixed besides). Debian 13 ships 2.3.0;
atomos builds its own GStreamer elements with the exit from Debian
(roadmap M24.23), where a version of 4.0.0 or later ends it at the source.
GStreamer guarding `open` and `close` with its `init_mutex` would end it
for every SVT-AV1 before 4.0.0; atomos patches no C library (the brief),
so that is for upstream.

**Mend (the call of ours that avoids it):** every change of a graph's
state in `atomos-media-harness` is made by one function,
`graph::changed`, under one lock of the process's; the test program's own
clip-making graphs use it too. A graph that fails to start is stopped
under it as well, never left paused with its encoder open.

**Proof** (atomos-build19, the test
`encoders_open_and_close_on_two_threads_at_once`: two threads, each
opening and closing an `svtav1enc` a hundred times through
`graph::changed`):

| | runs | ended |
|---|---|---|
| the lock taken out of `changed` | 20 | 20 by a signal within 0.03 to 0.05 s: 9 `SIGSEGV`, 11 `SIGABRT` (glibc's "double free or corruption (out)" in 10 logs, "corrupted double-linked list" in 1) |
| with the lock | 20 | 20 passed, 0.52 to 0.60 s each |

The whole program with the mend (15 tests): 40 of 40 runs passed, four
at once, load 7 to 94; then 300 of 300 in a row under the condition it
failed under (row 1: as many test threads as processors, `TZ=UTC`,
umask 022; twelve at once, atomos-build18, load up to 70), decision
0259 section 9's count for a flaky test mended. In a full flakes round under row 3 (584 programs,
16 at once, load 135) it passed.

**Who can reach it.** Not a person's media file: the race is in the
encoder's start and end, not in what it encodes, and SVT-AV1 is an
encoder, fed raw frames. Of the programs atomos ships, the Camera alone
makes an `svtav1enc` (decision 0330, where the project consents); it
records one video at a time, and its recording's branch is readied and
finished on its main thread (`atomos-camera/src/pipeline.rs`, the
`Recording` in a `RefCell`; `finish` sets the branch to NULL and takes
it out of the graph), as is its probe of an encoder's orientation
(`kept_direction`). One path closes an encoder elsewhere: a `Pipeline`
dropped while it still records is stopped whole on GStreamer's thread
(`halt`), the floor its `Drop` names; the window never leaves one so, as
it retires its camera (`retire`), which finishes the recording on the
main thread first. So two encoders do not change state at once there. The media harness itself, a tool copied to a machine under test
and never in an image, asks its claims one after another on one thread.
What fell is the test program, whose tests run graphs side by side.

## 2. The sweep test's moved access time

**Capture:** imageperformance's stage 2 above, flakes round 3 (four
threads a processor, UTC-12, load 40), `profile.rs:584`: of the four times
the test compares, the access time alone had moved, from the planted
1 000 000 000.123456789 s to 1 798 262 496.230197301 s (05:21:36 UTC, the
moment of the run); the modification time was kept to the nanosecond.
The test plants both times before it arms the file, the access time
behind the change time, so any read of the file from then on moves it,
on `/tmp` (tmpfs, which the VMs mount `strictatime`) and on XFS
(`relatime`) alike. Arming itself opens the file and sets its times, and
reads nothing (`armed`: `symlink_metadata`, `open`, `futimens` with
the two times the status said: a read before it is undone, one after it
stays). So something read the file, or set its
access time to the moment, between the two `metadata` calls: about
20 ms.

**The same failure elsewhere:** lostkeys's flakes row 2 (one thread a
processor) on atomos-build19; actiontimes's coverage stage on
atomos-build18, whose `TMPDIR` is on XFS; foldtrainr's plain
`cargo test` on atomos-build8, where the atomos-ci test program ran alone.
A reader of the whole machine's `/tmp` would have to be root or of the
run's own user (`tempfile`'s directories are 0700).

**Runs** (every run on a build VM):

| look | runs | the time moved |
|---|---|---|
| 800 files in `/tmp` and `/var/tmp`, their access times read for 10 min (build7) | 800 files | 0 |
| 1000 files in 0700 directories, load about 100 (build19) | 1000 files | 0 |
| a full flakes round, row 3, imageperformance's scope (584 programs), 300 planted files `/tmp/canary.XXXXXX/.tmp<n>/lib-a` beside it; then two rounds of rows 2 and 3, 300 planted files shaped as `tempfile`'s, `/tmp/.tmpXXXXXX/lib-a` | 3 rounds | 0, and the test passed |
| the atomos-ci library's program alone, 256 threads | 30 | 0 |
| the test alone, under two `yes` a processor (load 160 to 218), `/tmp` and XFS | 3000 | 0 |
| the whole library's program, rows 1 to 3 alternated, three at once, under a `yes` a processor (build7) | 105 | **2**: rows 2 and 1, the access time alone, as in the gates |
| the same under `strace -f` (opens, execs, clones), three at once (build20) | 148 | 0; in the one run read whole, the only opens of the test's `lib-a` were its own thread's, 3 a run |
| the whole library's program as on build7, with the instrument below, two loops | 102 and 105 | 0 (one other test red, `bench`'s deadline: a foreign red) |

One of the two reds came under row 2, one test thread: the arming test
ran alone among the program's tests, so a reader inside that program
would be a thread or a child an earlier test left behind, and a reader
outside it another program of the same user (the copies beside it).
Two in 105 and none in 207 do not tell the instrument's runs apart from
the others' firmly: both reds would fall among the 105 by chance about
one time in nine. The reader stays unnamed.

**What the test does now:** no mend, because no cause is proven, and a
retry or a longer wait would hide it. The test is told by fanotify(7) of
every opening, reading and change of metadata of its file while it arms
it (`FAN_OPEN`, `FAN_ACCESS`, `FAN_ATTRIB`: a read and a `touch -a`
alike, but for a fanotify listener's own reads, below), through a group of its own process's made without privilege
(`atomos-syscall`'s fanotify gains the first two events, and each event
the process the kernel names: this process by its ID, any other by
none). Arming's own opening and setting of times are told too. Its failure
now prints those events beside the times, so the next red says whether
the read was the test program's own or another process's, and the cause
can be mended where it is. Measurement 0367's section 4 did the same with
an instrument of a flaky test before its mend.

**What the instrument cannot see.** A fanotify listener that reads a file
through the descriptor its own event handed it reads unnoticed: the kernel
opens that descriptor with `FMODE_NONOTIFY`, so the read moves the access
time and raises no event for any group. Such a reader runs as root -- an
on-access scanner, an agent's file monitor -- and would read on arming's
own `open`; its red would print arming's events alone, an empty list of
foreign ones that is no proof of no other reader. The listeners on
atomos-build7, -build8, -build18 and -build19 (2026-12-26 12:40 UTC, as
root: every `/proc/*/fd` linked to `anon_inode:[fanotify]`, its
`fdinfo`): one each, Microsoft Defender for Endpoint's `wdavdaemon`
101.26102.0001, its group's flags `0x23` (`FAN_CLOEXEC`, `FAN_NONBLOCK`,
`FAN_UNLIMITED_MARKS`) with **no mark**, and its real-time protection off
(`mdatp health --field real_time_protection_enabled`: `false`). A group
with no mark is told of nothing, so it read nothing so then; whether its
protection was on at the reds' times is not recorded.

**Who names the reader.** Not this test: its group is told another
process's read with no ID, and a listener's not at all. The coordinator's
own watcher on the gate machines -- fanotify with privilege, the process
and program of every reading of a `lib-a` while gates run -- names it,
outside this block (roadmap M22.448). The mend follows once it is named;
no quarantine entry is made here, which is the owner's to make (decision
0259 section 9).
