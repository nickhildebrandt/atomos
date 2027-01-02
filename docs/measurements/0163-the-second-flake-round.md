# 0163 -- The second flake round: five flakes of 2026-12-21

**Date:** 2026-12-21
**Question:** What made five tests fail once each, or reach a line only
sometimes, in the stage-2 runs of 2026-12-21 -- the Text Editor's
`one_document_fits_the_smallest_size_and_is_drawn_wide`,
atomos-confinement's processor-time limit test, the Sound Recorder's
`a_cancelled_recording_is_deleted_unless_undone` with
`the_application_opens_one_window_and_quits` after it, the coverage of
atomos-clocks' boot read in `alarm_service.rs`, and atomos-wake's
`an_answer_to_a_service_that_left_is_said_and_its_wake_ends_with_it` --
and do the fixes hold under the load they failed under?
**Answer:** **Six causes, each reproduced; five fixed here, the Text
Editor's by M0.100, with which this change lands in one batch.**
(1) The confinement probe measured its processor time on the scheduler's
exact clock, while the kernel checks `RLIMIT_CPU` against the profiling
clock, which the tick charges; a waker that runs across every second tick
leaves the probe charged half its time, and the test fails **5 of 5**
before and **0 of 25** after. (2) A listing of the Sound Recorder's folder
still under way listed a cancelled recording again after it was kept -- a
row of a file whose deletion was pending -- so the empty page came only
when the toast's five seconds deleted the file: a regression test that
sets that order up fails **3 of 3** on the product before and passes
after; under load the flake came **2 of 264** before and **0 of 216**
after, counts too small to prove it alone. (3) The window a failed test
left failed the next test that counts windows: shown failing before,
passing after. (4) The Text Editor golden is measurement 0154's view jump,
whose fix is M0.100's: **3 of 60** before, **0 of 60** with M0.100's fix.
(5) atomos-clocks' boot read told its listeners only for a client that
outlived the read, which no test held on purpose: a unit test now waits
for it, 30 of 30. (6) atomos-wake's answer was sent to a service the test
had dropped, as a child another test forked held a copy of its
descriptor: the service now leaves by `shutdown(2)`, and the test holds
such a copy every run -- failing 1 of 1 before, passing 100 of 100 after.

---

## Input and hardware

atomos-build3: Azure Standard_D64ads_v7 Spot, 64 vCPUs, 251 GiB, Debian 13, Linux
6.12.122+deb13-cloud-amd64 (`CONFIG_HZ=250`; `CONFIG_NO_HZ_FULL=y` and
`CONFIG_VIRT_CPU_ACCOUNTING_GEN=y` with no `nohz_full=` processor, so
processor time is charged by the tick; `CONFIG_IRQ_TIME_ACCOUNTING` and
`CONFIG_PARAVIRT_TIME_ACCOUNTING` unset; `/proc/stat` shows no steal time
on any build VM). Other gates ran on the VM meanwhile (load average 3 to 42).

Trees, exported from `git archive` of `develop` at `72f89a2e0`:
`base` (`develop`); `mine` (`develop` and this block's diff); `both`
(`develop`, M0.100's staged code without its two documentation rows, and
this block's diff). Each built with
`cargo test --offline -p atomos-confinement -p atomos-sound-recorder -p atomos-text-editor -p atomos-desktop-testkit --tests --no-run`,
the test binaries then run directly with `CARGO_MANIFEST_DIR` set, as
measurement 0154 ran them.

The kept logs of the three failures: k3s's stage 2 (g) on atomos-build2,
`one-document: the widget differs ... in 4211 pixel(s), by up to 177 in a
channel`; calc2's stage 2 run 1 on atomos-build3, `a helper beyond its
time: Some("ok"), None`; calc2's stage 2 run 2 on atomos-build5,
`kept until its toast goes`, then `windows left by earlier tests:
["AtomosSoundRecorderWindow Some(\"Sound Recorder\") true"]`, then
`without_a_sound_server_the_default_alone_is_offered` (measurement 0154's
item 10, M0.100).

## The tools

`stress.sh` runs copies of one test binary at once, again and again, on a
few processors beside waker processes (`noise.c`), and keeps the logs of
the runs that failed:

```sh
#!/bin/bash
# stress.sh <tree> <crate> <target> <copies> <rounds> <cpus> <wakers> <tag> [test args...]
# Runs <copies> copies of one test binary at once, <rounds> times, on the processors <cpus>
# beside <wakers> waker processes (sleep 0.2 ms, work 0.3 ms), all at nice 19. Prints the
# failure count; keeps the logs of failed runs in /srv/work/flakes2/runs/<tag>.
set -uo pipefail
tree=$1 crate=$2 target=$3 copies=$4 rounds=$5 cpus=$6 wakers=$7 tag=$8; shift 8
cd "$tree/crates/$crate" || exit 2
bin=$(ls -t "$tree"/target/debug/build/$crate/*/out/$target-* | grep -v '\.d$' | head -1)
out=/srv/work/flakes2/runs/$tag; rm -rf "$out"; mkdir -p "$out"; : > "$out/summary"
noise=()
trap 'kill "${noise[@]}" 2>/dev/null; wait 2>/dev/null' EXIT
for w in $(seq 1 "$wakers"); do taskset -c "$cpus" nice -n 19 /srv/work/flakes2/noise & noise+=($!); done
for r in $(seq 1 "$rounds"); do
  pids=()
  for c in $(seq 1 "$copies"); do
    CARGO_MANIFEST_DIR=$PWD CARGO_PKG_NAME=$crate timeout 900 taskset -c "$cpus" nice -n 19 "$bin" "$@" > "$out/run-$r-$c.log" 2>&1 &
    pids+=($!)
  done
  for c in $(seq 1 "$copies"); do
    wait "${pids[$((c-1))]}"; rc=$?; echo "$r $c $rc" >> "$out/summary"
    [ "$rc" -eq 0 ] && rm -f "$out/run-$r-$c.log"
  done
done
echo "$tag: failed $(awk '$3!=0' "$out/summary" | wc -l) of $((copies*rounds))"
```

```c
/* noise.c: a waker: sleeps 0.2 ms and works 0.3 ms, for ever -- the short
 * runs and wakeups a loaded gate is full of. */
#include <time.h>
int main(void) {
  struct timespec n = {0, 200000};
  for (;;) { nanosleep(&n, 0); struct timespec a, b; clock_gettime(CLOCK_MONOTONIC, &a);
    do clock_gettime(CLOCK_MONOTONIC, &b); while ((b.tv_sec - a.tv_sec) * 1000000000L + b.tv_nsec - a.tv_nsec < 300000); }
}
```

## 1. The processor-time limit and its two clocks

The test starts the probe with its limits laid -- `RLIMIT_CPU` of two
seconds, soft and hard -- and the probe works until three seconds of
processor time are used; the kernel's `SIGKILL` at two is the pass. The
probe read its time from `/proc/self/stat`. Linux reports a process's
`utime` and `stime` there scaled so that their sum is the scheduler's exact
runtime (`cputime_adjust()`, kernel/sched/cputime.c), the clock
`CLOCK_PROCESS_CPUTIME_ID` reads. `RLIMIT_CPU` is checked against another
one: the thread group's profiling clock (`CPUCLOCK_PROF`,
`check_process_timers()` in kernel/time/posix-cpu-timers.c), which
`account_process_tick()` advances by a whole tick for the thread a tick
finds running. Where the two part, the probe outran its limit.

`clocks.c` spins until the exact clock reads `N` seconds and prints both:

```c
/* clocks.c: spin until the process's precise CPU clock (the one /proc stat's
 * adjusted utime+stime follow) reads N seconds, then print it beside the
 * profiling clock (CPUCLOCK_PROF, the one RLIMIT_CPU and ITIMER_PROF count). */
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#define PROF ((clockid_t)((~0) << 3 | 0))
static double s(clockid_t c) { struct timespec t; clock_gettime(c, &t); return t.tv_sec + t.tv_nsec / 1e9; }
int main(int argc, char **argv) {
  double goal = argc > 1 ? atof(argv[1]) : 3.0;
  volatile unsigned long turns = 0;
  while (s(CLOCK_PROCESS_CPUTIME_ID) < goal) turns++;
  printf("sched %.3f prof %.3f\n", s(CLOCK_PROCESS_CPUTIME_ID), s(PROF));
  return 0;
}
```

`drift.c` spins for `N` seconds of wall time and prints the largest lead
the exact clock took over the profiling clock in any stretch:

```c
/* drift.c <seconds>: spins for <seconds> of wall time and reads, every
 * pass, the process's precise CPU clock (SCHED, the one /proc stat's
 * utime+stime follow) and its profiling clock (PROF, the tick-sampled one
 * RLIMIT_CPU is checked against). Prints the largest amount by which SCHED
 * ran ahead of PROF within any stretch, and the totals. */
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#define PROF ((clockid_t)((~0) << 3 | 0))
static double s(clockid_t c) { struct timespec t; clock_gettime(c, &t); return t.tv_sec + t.tv_nsec / 1e9; }
int main(int argc, char **argv) {
  double wall = argc > 1 ? atof(argv[1]) : 60, end = s(CLOCK_MONOTONIC) + wall;
  double worst = 0, lowest = 0; /* lowest of (sched - prof) seen so far */
  while (s(CLOCK_MONOTONIC) < end) {
    double gap = s(CLOCK_PROCESS_CPUTIME_ID) - s(PROF);
    if (gap < lowest) lowest = gap;
    if (gap - lowest > worst) worst = gap - lowest;
  }
  printf("sched %.3f prof %.3f worst-ahead %.3f\n", s(CLOCK_PROCESS_CPUTIME_ID), s(PROF), worst);
  return 0;
}
```

On the gate VMs as they ran, eight copies at once each --
`for i in $(seq 1 8); do nice -n 19 ./clocks 3 & done; wait` and the same
with `./drift 90`; on atomos-build3, six `taskset -c 2,3 ./clocks 3` beside
twelve `taskset -c 2,3 ./noise`:

| Where | Load before | Exact clock | Profiling clock | Largest lead |
|---|---:|---:|---:|---:|
| atomos-build5, `clocks 3` | 33.1 | 3.000 s | 2.980 to 3.024 s | -- |
| atomos-build7, `clocks 3` | 9.1 | 3.000 s | 2.996 to 3.000 s | -- |
| atomos-build3, `clocks 3`, 6 copies and 12 `noise` on 2 processors | -- | 3.000 s | 2.952 to 3.080 s | -- |
| atomos-build7, `drift 90` | 7.2 | 89.98 to 90.00 s | 89.99 to 90.00 s | 4 to 8 ms |
| atomos-build8, `drift 90` | 9.4 | 89.99 to 90.00 s | 89.99 to 90.00 s | 4 to 13 ms |
| atomos-build9, `drift 90` | 4.5 | 89.98 to 90.00 s | 89.98 to 90.00 s | 4 to 12 ms |

Random load keeps the clocks within a few ticks. A waker whose runs span
the tick does not: `ticker.c` wakes just before a tick of the 4 ms grid
(`CLOCK_MONOTONIC` multiples of `TICK_NSEC`, where this kernel aligns its
ticks) and works across it, so that it is the thread the tick charges.

```c
/* ticker.c <offset-us> <run-us> <seconds> [every]: wakes <offset-us> before
 * every <every>th 4 ms boundary of CLOCK_MONOTONIC (HZ=250's tick grid) and works <run-us>,
 * so that it, not the process it shares a processor with, is running when
 * the tick charges a tick of processor time: the tick-sampling skew of
 * Tsafrir, Etsion and Feitelson, "Secretly monopolizing the CPU without
 * superuser privileges" (USENIX Security 2007), turned around. */
#include <stdlib.h>
#include <time.h>
#define NS 1000000000L
static long now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec * NS + t.tv_nsec; }
int main(int argc, char **argv) {
  long off = atol(argv[1]) * 1000, run = atol(argv[2]) * 1000, end = now() + atol(argv[3]) * NS, tick = 4000000 * (argc > 4 ? atol(argv[4]) : 1);
  while (now() < end) {
    long next = (now() / tick + 1) * tick - off;
    struct timespec at = {next / NS, next % NS};
    clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &at, 0);
    while (now() < next + run) {}
  }
  return 0;
}
```

`taskset -c 40 ./ticker <offset> <run> 15 [every] &` and
`taskset -c 40 nice -n 19 ./clocks 3` together:

| Waker | Its share of the processor | Probe's exact clock | Probe's profiling clock |
|---|---:|---:|---:|
| 100 µs before every tick, 200 µs | 5 % | 3.000 s | 0.004 s |
| 200 µs before every tick, 400 µs | 10 % | 3.000 s | 0.004 s |
| 1 ms before every tick, 2 ms | 50 % | 3.000 s | 0.000 s |
| 100 µs before every second tick, 200 µs | 2.5 % | 3.000 s | 1.528 s |
| 100 µs before every third tick, 200 µs | 1.7 % | 3.000 s | 2.028 s |

So a probe that works until three seconds on the exact clock is charged
1.5 on the profiling clock beside a waker of every second tick, below its
limit of two: it says "ok" and lives -- calc2's failure, word for word.
Which waker of a loaded gate ran across the ticks of the probe's
processor in calc2's run is not known; that the two clocks part, and by
how much one such waker parts them, is.

The fix: the probe works until three seconds on the profiling clock
itself, `clock_gettime(2)` of the process's clock identifier
`MAKE_PROCESS_CPUCLOCK(0, CPUCLOCK_PROF)`, -8, which atomos-syscall now
offers as `ClockId::ProcessProfiling`. The kernel then kills it at two on
the clock it says three on: the tick that brings the clock to two queues
the expiry check, which runs before the probe returns to user space, and
the clock moves only by ticks.

`skewed.sh` runs the test beside `ticker 100 200 120 <every>` on one
processor:

```sh
#!/bin/bash
# skewed.sh <tree> <runs> <cpu> <every>: the confinement test of the processor-time limit,
# run <runs> times on processor <cpu> beside ticker.c taking every <every>th tick.
set -uo pipefail
tree=$1 runs=$2 cpu=$3 every=$4
cd "$tree/crates/atomos-confinement" || exit 2
bin=$(ls -t "$tree"/target/debug/build/atomos-confinement/*/out/confinement-* | grep -v '\.d$' | head -1)
failed=0
for r in $(seq 1 "$runs"); do
  taskset -c "$cpu" /srv/work/flakes2/ticker 100 200 120 "$every" & t=$!
  out=$(CARGO_MANIFEST_DIR=$PWD timeout 300 taskset -c "$cpu" nice -n 19 "$bin" --exact a_helper_that_computes_ends_at_its_processor_time_and_without_the_limit_goes_on 2>&1)
  rc=$?; kill $t; wait $t 2>/dev/null
  [ $rc -ne 0 ] && { failed=$((failed+1)); echo "$out" | grep -E "beyond|said|panicked" | head -2; }
done
echo "$(basename $tree) every=$every: failed $failed of $runs"
```

| Tree | Every second tick | Every third tick |
|---|---:|---:|
| `base` | **5 of 5 failed**, each `a helper beyond its time: Some("ok"), None` | 0 of 5 |
| `mine` | **0 of 25** (five processors, five runs each) | 0 of 5 |

The whole confinement binary, 12 copies at once on 4 processors beside 8
wakers, 6 rounds (`stress.sh <tree> atomos-confinement confinement 12 6 24-27 8`):
the limit test failed in none of 72 runs of either tree.
`the_layers_are_laid_within_the_start_budget` failed in 2 of 72 (`base`)
and 3 of 72 (`mine`), each with three of its forty wall-clock samples
preempted to 2 to 15 ms; that is a latency claim measured in wall time at
three times more runnable threads than processors, outside the gates'
conditions, and left as it is.

## 2. A cancelled recording listed again

`window()` of the Sound Recorder's window tests waits "until the list is
read" by the count of files in the folder -- for an empty folder, at once,
while the window's listing (`RecordingList::listed`, batches at
`G_PRIORITY_LOW`) is still under way. The cancelled-recording test then
records, cancels, and expects the empty page with the file kept until its
toast goes.

`stress.sh base atomos-sound-recorder window 8 6 16-19 8 ... --exact`:
**2 of 48 failed**, `kept until its toast goes`, each run 7.3 s against
6.2 s alone. A copy of the test that wrote down what it saw at each step
failed once in 120 (12 copies on 4 processors):

```
558 ms finished; the list shows a row "Recording 1", the toast "Recording 1" deleted
5.53 s the empty page; no row, no toast; the file gone, its cache never written
```

The listing read the folder after the recorder had made its file, and
placed the file after the recording was kept as cancelled
(`RecordingList::kept` takes off a listing's entry only if it is there
already). The row stood until the toast's five seconds carried out the
deletion, the monitor took the row away, and the empty page came with the
file gone. A person sees the same: a recording cancelled while a large
folder is still being read stays listed, and a row deleted then comes
back.

The fix: the window's pending deletions are its lists' too
(`RecordingList::new` takes them), and a file the directory names -- read
by a listing, or moved in, now one path, `arrived` -- is not listed while
its recording's deletion is pending. They live with the window, so a list
made for another folder knows them as well.

| | Count |
|---|---:|
| `a_recording_cancelled_before_its_folder_is_read_stays_unlisted` on `develop`'s product (the test alone added) | **3 of 3 failed**, `left: ["Recording 1", "Older"]` |
| The same with the fix | passes |
| `base`, the cancelled test, 8 copies on 4 processors beside 8 wakers, 6 and 12 rounds | 2 of 48, then 0 of 96 |
| `mine`, both cancelled tests, the same, 12 rounds | 0 of 96 |
| `base`, the cancelled test, 12 copies on 4 processors, 10 rounds | 0 of 120 |
| `mine`, both cancelled tests, the same | 0 of 120 |
| `mine`, the whole window binary, 6 copies on 8 processors, 4 rounds | 0 of 24 |
| `both`, the same | 0 of 24 |

The flake came only while other gates loaded the VM (the first 48 runs,
and the instrumented 120); on a quieter VM the same setup gave 0 of 96
before as well. The proof is therefore the regression test's: the order
the flake needed is the one it sets up, every run.

## 3. A failed test's window

The window tests of a target run one after another in one process
(decision 0104). The cancelled test failed with its window presented, and
`the_application_opens_one_window_and_quits` found it. The harness now
destroys the windows a test opened as it failed before the next one runs.
The display target's `a_failed_test_s_windows_go_with_it` runs a test that
fails with a window presented and then itself: before the fix
`windows left: ["GtkWindow"]`, after it passes.

## 4. The Text Editor's golden

k3s's failure is measurement 0154's item 7 to the pixel (4211 pixels, by up
to 177): the view's jump to the cursor ran again when the window's layout
moved the view at its breakpoint. Its fix is M0.100's, staged but not yet
on `develop`; this block adds nothing to it, and the flake stays on
`develop` until M0.100 lands. So does the Sound Recorder's
`without_a_sound_server_the_default_alone_is_offered` (0154's item 10).

| Tree | `one_document_fits_the_smallest_size_and_is_drawn_wide`, 6 copies on 4 processors beside 4 wakers, 10 rounds |
|---|---:|
| `base` | **3 of 60 failed**, each 4211 pixels, by up to 177 |
| `both` | **0 of 60** |

## 5. A coverage line reached by timing (the coordinator's fourth)

`atomos-clocks/src/alarm_service.rs`'s boot read tells the listeners once
the boot's identity is read -- for a client still alive then. No test kept
one alive on purpose; a window test's client outlived the read in 2 of 8
local runs, and kms2's coverage at about 09:56 found the line unreached. A
unit test, `the_boot_s_identity_is_read_and_told`, now turns a context of
its own until the boot is kept, within `Timeout::Answer`, and compares it
with `/proc/sys/kernel/random/boot_id`: 30 runs of the library's tests, 30
passed. It holds as well that the listeners were told the boot once it was
kept, the check of the gate-speed block's twin of it, which that block
dropped for this one: a read that told them before it kept the boot passed
the test without it.

## 6. An answer to a service that left (the coordinator's fifth)

`an_answer_to_a_service_that_left_is_said_and_its_wake_ends_with_it`
failed once in ime1's stage-2 coverage on atomos-build9. Its kept log
(`coverage-failed-20261221T083552.log`) has no error at all: the journal
holds only `asks to wake the machine`, so the broker's answer was sent --
to a service the test had dropped. A socket ends with its last
descriptor, and another test of the binary, through
`Place::connecting_child`, forks it: until the child executes its program
it holds a copy of every descriptor, `SOCK_CLOEXEC` or not.

The fix: the service leaves by `shutdown(SHUT_RDWR)`, which ends the
socket for its peer whatever descriptors remain (`left`, at the three
places a service leaves), and the answer test holds a copy of the
descriptor every run -- the race's worst case, made the test's. The
answer then fails with `EPIPE`, as for a closed peer with nothing unread.

| | Count |
|---|---:|
| The test, its service dropped with a copy held | **failed, 1 of 1**, the journal ime1's word for word |
| The test as fixed | passes |
| The serving binary, `develop`, 100 runs here | 0 of 100 |
| The serving binary, fixed, 100 runs here | 0 of 100 |

## Reproduce

The scripts and programs above, laid in `/srv/work/flakes2` on a build VM
(the path they name), with the trees `base`, `mine` and `both` exported
beside them; from there:

```sh
cd /srv/work/flakes2
gcc -O2 -o clocks clocks.c; gcc -O2 -o noise noise.c; gcc -O2 -o ticker ticker.c
bash skewed.sh /srv/work/flakes2/base 5 40 2
bash stress.sh /srv/work/flakes2/base atomos-text-editor window 6 10 28-31 4 te-base \
    one_document_fits_the_smallest_size_and_is_drawn_wide --exact
```
