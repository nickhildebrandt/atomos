# 0221 -- The compositor's refused-connection test: why it failed, and the test that waits for the program instead

**Date:** 2026-12-23
**Question:** Why did atomos-compositor's
`a_refused_connection_pauses_the_socket_and_is_served_once_descriptors_are_free`
(`tests/program.rs`) fail the stage 2 of eight lanes on 2026-12-22 and
2026-12-23? Does the rewritten test (roadmap M0.214) pass where the
former one failed?
**Answer:** **Three causes: two in the former test, and one false line
in the program. The rewritten test passed 300 of 300
runs alone and the former test failed 2 of 300 under the same load
(section 3); run as the coverage stage runs them, whole binary beside the
other 20 tests, both passed 300 of 300 (section 4).**

1. **A free descriptor number below the lowered limit (test).** The test
   set the limit to the number of descriptors the program held. A
   descriptor that closed after the count left a number free below it, and
   the program could accept a connection while the limit was still
   lowered. Mesa's disk shader cache opens and closes its files on a
   thread of its own (section 2). Four of the five captures can only be
   that; the fifth fits a gap in the numbering as well (section 1).
2. **The program's next `accept(2)` failed though nothing waited.** Linux
   takes the new descriptor before it looks at the backlog. So at the
   limit, the `accept(2)` after a successful one fails with `EMFILE`
   even with no connection waiting. The program said that failure as a
   refused connection ("1 time(s) in a row"). This is the program
   defect, mended in M0.214 (section 1).
3. **The loop did not turn within the test's fixed 200 ms (test).** Under load,
   the program's first frame took 225 to 229 ms to draw in software.
   The loop could not ask again after its first 10 ms pause, so the test
   restored the limit before the second refusal (section 3).

**Not reproducible:** the captures of section 1, kept by the coverage
stage in the lanes' gate evidence on the machine that drove the gates, are
not in the repository and were not found there again; the lines they show
are quoted in section 1.

## 1. The captures

Every capture of the stage-2 reds, as the coverage stage kept it
(`coverage-failed-*.log` in the lanes' gate evidence), shows one of two
forms. Neither shows the second refusal the test asserted
(`program.rs:261`/`262`, ", 2 time(s) in a row").

| Lane, run | Lines said after the serving line |
| --- | --- |
| imageprograms 20261223T001137, laptopcapture1 20261223T003738, recordsreconcile 20261223T011255, journalclockstep 20261223T021000 | `1 time(s) in a row` -- `accepting again, after 1 failure(s) in a row` -- `1 time(s) in a row` -- `stopping` |
| camerafeatures 20261223T045158 | `1 time(s) in a row` -- `stopping` |

**The first form** shows that a connection was accepted while the limit
was still lowered. After the limit is restored, no `EMFILE` is possible,
yet a third line says one. So a descriptor below the limit was freed
between the count and the accept: the program accepted the connection
with it. The same readiness's next `accept(2)` then failed with nothing
waiting: Linux's `__sys_accept4_file` calls `get_unused_fd_flags` before
the protocol's `accept` looks at the queue.

This form also rules out a gap that was there all along: a number free
below the limit at the count would have let the first `accept(2)`
through. The number was taken when the first `accept(2)` failed and free
when a later one succeeded, so a descriptor closed in between.

**The second form** has a free number before the first accept, which
therefore succeeded (no run, so no "accepting again"), and the accept
after it failed with nothing waiting. That fits either a descriptor that
closed after the count, as in the first form, or a gap in the numbering
at the count: where the program's descriptors are not numbered 0 to n-1,
their count leaves a free number below the limit with nothing closing.
The captures cannot tell the two apart. The one numbering read, in an
idle debug build (section 2), is 0 to 13 with no gap; the instrumented
build's was not read. The rewritten test sets the limit to nought, which
neither can undo.

That second failure is a false line of the program: it says "a
connection could not be accepted" when none waited. It also restarts the
run at one. A compositor at its limit would say two lines for every
client it accepts, which the doubling rule (`atomos_journal::accepting`)
exists to prevent.

## 2. The descriptor that closes

`strace -f` of the headless program on atomos-build15 shows its threads.
The command was `strace -f -tt -e
trace=clone,clone3,openat,close,accept4,socket,memfd_create,timerfd_create,epoll_create1,...
atomos-compositor --headless`, a client connected 0.5 s after the serving
line. The program's own descriptors are 14 stable ones, numbered 0 to 13
with no gap, as the watch below listed them (stdio, a
signalfd, `/dev/udmabuf`, memfds, the epoll sets, a timerfd, the socket
and its lock). Mesa's threads open and close
`$XDG_CACHE_HOME/mesa_shader_cache_db/partN/mesa_cache.{idx,db}` in pairs:
the main thread at start, and a thread of Mesa's own
(`05:03:35.547822`-`.549322`, 7 ms before the serving line in that run).
That thread runs asynchronously, so under load its pair can still be
open when the test reads `/proc/<pid>/fd`, and closes after.

A watch of `/proc/<pid>/fd` for about 3 s after the serving line (three
rounds, `ls` in a loop) saw no other change in an idle program.

## 3. The single test, alone, under load

On atomos-build13 (Standard_D64ads_v7, 64 vCPU AMD EPYC 9V45, Debian 13),
both the former and the rewritten test binaries were built as the
coverage stage builds them:

- `cargo llvm-cov show-env`'s environment, plus
  `-C llvm-args=-runtime-counter-relocation` in
  `__CARGO_LLVM_COV_RUSTC_WRAPPER_RUSTFLAGS`;
- `LLVM_PROFILE_FILE=<dir>/atomos-%p-%m%c.profraw`.

The former tree was this one with the change's patch reversed. Each run
was `timeout 120 nice -n 19 <program test binary> --exact <test>
--nocapture`, alternating former and rewritten, 300 runs each. Beside them
ran 128 busy loops (`nice -n 19 sh -c 'while :; do :; done'`), twice the
processors. The machine's load average went from 138 to 321 with the
other lanes' gates.

| Test | Passed | Failed |
| --- | --- | --- |
| former | 298 | 2 (runs 214 and 238) |
| rewritten | 300 | 0 |

Both former failures are cause 3: "1 time(s) in a row", then "accepting
again, after 1 failure(s) in a row". The frame statistics line says why:
"drawing p50 229.38 ms" and "225.28 ms". The one frame the program drew
held its loop past the 200 ms the test waited, so the second refusal
never came.

The rewritten test cannot meet any of the three causes:

- The limit is set to nought, so no descriptor the program closes can
  let an `accept(2)` through.
- The test restores the limit only once the program has said its second
  refusal, however long that takes (within `Timeout::Answer`).
- The program says a readiness's later failure as no refusal.

Its claims are exact and do not shrink:

- The lines about the socket are exactly the run's lines at its first,
  second, fourth ... failure, each with the pause the rule gives, then
  its end once.
- The pauses before the last refusal fit in the time the limit was
  lowered. A socket asked again at once would be refused thousands of
  times in that while.

The new boundary test of atomos-wayland,
`a_connection_taken_with_the_last_descriptor_is_handed_over_and_only_a_waiting_one_refused`,
failed against the former program on the same machine
(its `assert_eq!(seen.len(), 1, ...)`: a refusal followed the client; line
321 in the tree that run used, line 322 in the tree this measurement
comes with, where a comment line was added above it),
as it must.

## 4. The whole test binary, as the coverage stage runs it

On atomos-build14 (Standard_D64ads_v7, 64 vCPU, Debian 13), built as in
section 3, each run was the whole `program` test binary with no filter,
as the coverage stage runs it: all 21 tests at once, at the harness's
default parallelism (`timeout 300 nice -n 19 <program test binary>`).
The runs alternated former and rewritten, 300 each, with 64 busy loops
beside them. The load average ranged from 69 to 102.

| Test binary | The test passed | Any test of the binary failed |
| --- | --- | --- |
| former | 300 of 300 | 0 runs |
| rewritten | 300 of 300 | 0 runs |

At this load the former test did not fail. Its failures in the gates
came at the coverage stage's own load: every test binary of the
workspace, and other lanes' gates on the same machine. Section 3's load
reached that range, and the former test failed there. Together, the
rewritten test passed 600 of 600 runs and the former one 598 of 600.

## Not measured

- Whether a cold Mesa shader cache makes cause 1 more likely. The test
  programs use the user's own `$XDG_CACHE_HOME/mesa_shader_cache_db`, a
  state shared between all tests and runs. That is a test-isolation matter of
  its own, named in the report.
- The time the first software frame takes on an unloaded machine: about
  11 ms (strace run). Under load it went past 200 ms.
