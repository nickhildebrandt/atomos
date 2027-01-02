# 0630 -- The epoll wait through glibc or through the bare system call

**Date:** 2027-01-01
**Question:** `atomos-syscall` waits on an epoll instance by
`epoll_pwait2(2)`, which it calls through glibc's function of that name.
glibc makes that function a cancellation point
(`sysdeps/unix/sysv/linux/epoll_pwait2.c` of glibc 2.41, `SYSCALL_CANCEL`),
so every wait passes through the library's cancellation bookkeeping before
and after the system call. An earlier reading found a wait that returns at
once 3 to 15 % dearer through glibc than through rustix or a bare
`syscall(SYS_epoll_pwait2)`, and named the cancellation point as the cause
without proving it. Does the bare system call save time in a wait that
returns at once, and does that saving reach the event loop's own dispatch,
the place where the wait is paid? The call is changed only where both show
the gain.
**Answer:** **The bare call is about 8 % faster in a wait that returns at
once, and the event loop's dispatch does not show the gain: glibc's call
stays.** On one epoll instance with an empty pipe added, the median wait of
15 rounds of 200,000 calls took 436.7 and 530.8 ns through glibc's
`epoll_pwait2`, 402.3 and 495.2 ns through `syscall(2)`, and 393.9 and
463.7 ns as glibc's `epoll_wait(2)` with a timeout of nought, in two runs
of the probe. The event loop's dispatch of a descriptor that is always
ready, measurement 0137's `ready` workload, took 1,402.8 ns at the median
of 12 rounds when the loop was built on glibc's call and 1,447.6 ns when it
was built on `syscall(2)`; the bare call was the faster build in 6 of the
12 rounds. The difference of the probe, about 35 ns a wait, lies within
the spread of the dispatch's rounds (1,342 to 1,800 ns) under the
machine's load, so the dispatch shows no gain.
**Decision:** [0125](../decisions/0125-atomos-syscall.md),
[0149](../decisions/0149-the-event-loop-adopted-from-calloop.md).

## Setup

- **Hardware:** the Azure build VM `atomos-build5`, a `Standard_D64ads_v7`
  (64 virtual processors of an AMD EPYC 9V45, 251 GiB, Debian 13, Linux
  6.12), the one the automatic choice of
  `~/tcc/atomos-coordination/vm-run.sh` gave. Other work ran beside the
  measurement: the load average stood at 22.7 to 28.3 on the 64 processors
  during the rounds, and each round's load is recorded below.
- **Tree:** the block syscallbounds's staged tree on 2027-01-01, whose
  `raw::event::epoll_pwait2` then called `libc::syscall` with
  `libc::SYS_epoll_pwait2`. The other build applied a patch of 15 lines to
  `crates/atomos-syscall/src/raw/event.rs` that calls `libc::epoll_pwait2`
  with the same arguments, as the tree now does. Both builds are release
  builds of the same commit, made one after the other in one working copy.
- **The probe:** the test
  `raw::event::tests::a_wait_that_returns_at_once_is_timed_three_ways_on_one_epoll`
  of `atomos-syscall`, marked ignored because it measures and asserts
  nothing about the time. It creates one epoll instance, adds the reading
  end of an empty pipe for `EPOLLIN`, and in each of 15 rounds times 200,000
  calls of each of the three forms, one form after the other, with a
  timeout of nought and room for 16 events. Each call must answer 0
  events. It prints the median time a call of each form.
- **The dispatch:** the test
  `a_timer_s_lateness_and_a_ready_dispatch_s_time_are_measured` of
  `crates/atomos-event-loop/tests/cost.rs`, measurement 0137's workload. Its
  `ready` line times 200,000 dispatches of one descriptor that is always
  ready; its `timer` line, 2,000 firings of a timer of 1 ms, is recorded
  for completeness. The two builds ran in 12 rounds, the order within a
  round alternating (the bare build first in odd rounds, glibc's first in
  even rounds).

## Command

Run through `~/tcc/atomos-coordination/vm-run.sh <worktree> -- bash -c
'<script>' <patch>`, the patch handed in base64 as the script's `$0`:

```sh
set -euo pipefail
mkdir -p "$CARGO_TARGET_DIR"
out=$(mktemp -d "$CARGO_TARGET_DIR/ab.XXXXXX")
echo "$0" | base64 -d > "$out/glibc.patch"
exe() { cargo --locked test --release -p "$@" --no-run 2>&1 | tee -a "$out/build.log" | sed -n 's/.*Executable .*(\(.*\))$/\1/p' | tail -1; }
probe=$(exe atomos-syscall --lib); cp "$probe" "$out/probe"
built=$(exe atomos-event-loop --test cost); cp "$built" "$out/cost-syscall"
git apply "$out/glibc.patch"
trap 'git apply -R "$out/glibc.patch"' EXIT
built=$(exe atomos-event-loop --test cost); cp "$built" "$out/cost-glibc"
git apply -R "$out/glibc.patch"; trap - EXIT
echo "the copy's call again: $(grep -c 'libc::SYS_epoll_pwait2' crates/atomos-syscall/src/raw/event.rs) syscall(2) site(s)"
name=a_timer_s_lateness_and_a_ready_dispatch_s_time_are_measured
"$out/probe" --ignored --nocapture --exact raw::event::tests::a_wait_that_returns_at_once_is_timed_three_ways_on_one_epoll 2>&1 | grep -E "^an epoll wait|test result"
for r in $(seq 1 12); do
  if [ $((r % 2)) -eq 1 ]; then order="syscall glibc"; else order="glibc syscall"; fi
  for v in $order; do
    echo "round $r $v load $(cut -d' ' -f1 /proc/loadavg) cores $(nproc)"
    "$out/cost-$v" --ignored --nocapture --exact "$name" 2>&1 | grep -E "^(timer|ready):"
  done
done
"$out/probe" --ignored --nocapture --exact raw::event::tests::a_wait_that_returns_at_once_is_timed_three_ways_on_one_epoll 2>&1 | grep -E "^an epoll wait|test result"
rm -rf "$out"
```

The patch, as applied to the tree that called the bare system call:

```diff
-use super::{checked, checked_long, owned};
+use super::{checked, owned};
@@ epoll_pwait2
-    let told = checked_long(unsafe {
-        libc::syscall(
-            libc::SYS_epoll_pwait2,
+    let told = checked(unsafe {
+        libc::epoll_pwait2(
             epoll.as_raw_fd(),
             events.as_mut_ptr(),
             room,
             timeout,
-            std::ptr::null::<libc::sigset_t>(),
-            0_usize,
+            std::ptr::null(),
         )
     })?;
```

To repeat it on a tree that calls glibc, as the tree now does, the patch
is applied reversed to build the bare variant.

## Results

### The probe

Medians of 15 rounds of 200,000 calls, nanoseconds a call; the first run
before the dispatch's rounds, the second after them.

| Form | Run 1 | Run 2 |
|---|---:|---:|
| glibc's `epoll_pwait2` (a cancellation point) | 436.7 | 530.8 |
| `syscall(SYS_epoll_pwait2)` | 402.3 | 495.2 |
| glibc's `epoll_wait` with a timeout of nought | 393.9 | 463.7 |

glibc's `epoll_pwait2` cost 34.4 and 35.6 ns more than the bare call, 8.6
and 7.2 % of the bare call's time, in the two runs.

### The event loop's dispatch

Each `ready` line: 200,000 dispatches; the time a dispatch is the total
divided by 200,000. The load is the one-minute load average before the
build ran, on 64 processors.

| Round | Build | Load | Total (ms) | A dispatch (ns) |
|---:|---|---:|---:|---:|
| 1 | syscall | 25.56 | 283.35 | 1,416.8 |
| 1 | glibc | 24.31 | 281.70 | 1,408.5 |
| 2 | glibc | 24.31 | 304.25 | 1,521.3 |
| 2 | syscall | 28.29 | 302.53 | 1,512.6 |
| 3 | syscall | 28.29 | 295.69 | 1,478.4 |
| 3 | glibc | 28.03 | 272.84 | 1,364.2 |
| 4 | glibc | 28.03 | 272.78 | 1,363.9 |
| 4 | syscall | 26.50 | 313.68 | 1,568.4 |
| 5 | syscall | 26.50 | 268.62 | 1,343.1 |
| 5 | glibc | 25.50 | 273.53 | 1,367.7 |
| 6 | glibc | 25.50 | 290.93 | 1,454.6 |
| 6 | syscall | 25.22 | 306.68 | 1,533.4 |
| 7 | syscall | 25.22 | 268.40 | 1,342.0 |
| 7 | glibc | 25.22 | 286.37 | 1,431.9 |
| 8 | glibc | 23.76 | 279.43 | 1,397.2 |
| 8 | syscall | 23.76 | 271.34 | 1,356.7 |
| 9 | syscall | 22.74 | 338.20 | 1,691.0 |
| 9 | glibc | 22.74 | 360.05 | 1,800.3 |
| 10 | glibc | 24.12 | 284.49 | 1,422.5 |
| 10 | syscall | 24.12 | 297.41 | 1,487.1 |
| 11 | syscall | 26.27 | 272.93 | 1,364.6 |
| 11 | glibc | 26.27 | 274.41 | 1,372.1 |
| 12 | glibc | 24.65 | 272.16 | 1,360.8 |
| 12 | syscall | 24.65 | 279.29 | 1,396.4 |

The median dispatch took 1,447.6 ns on the bare build and 1,402.8 ns on
glibc's; the bare build was the faster of the pair in rounds 2, 5, 7, 8, 9
and 11, 6 of 12. Round 9's two dispatches, 1,691.0 ns bare and 1,800.3 ns
through glibc, were 123 and 232 ns slower than the slowest run of any other
round (1,568.4 ns, round 4's bare build). The same round's timers were late
by 520 and 430 µs at the 99th percentile, where no other run's exceeded
60.01 µs, which points to a disturbance of the machine during that round,
felt by both builds alike. The one-minute load average did not show it; at
22.74 it was the lowest of all 24 runs.

The timer lines of all 24 runs fired 2,000 timers in 2.019 to 2.081 s,
their median lateness 9.2 to 23.8 µs; the two builds do not differ in them
beyond the rounds' spread.

## Conclusion

The cancellation point of glibc's `epoll_pwait2` costs about 35 ns a wait
that returns at once on this machine, about 8 % of such a wait. A dispatch
of the event loop costs about 1.4 µs under this load, and the rounds'
spread, about 460 ns between the fastest and the slowest, is more than ten
times the probe's difference; half the rounds favour each build. The
event loop's wait therefore shows no gain from the bare call, and by the
rule that changes the call only where both measurements show the gain,
`atomos-syscall` keeps glibc's `epoll_pwait2`. The probe stays in the
crate's tests, to be run again when the call is reconsidered. A repetition
on a quiet machine, where the dispatch's spread is smaller than 35 ns,
could show a gain the loaded machine hides; it would change the verdict
only if the dispatch then favours the bare call in most rounds.
