# 0170 -- The third flake round: items 6 to 18 of 2026-12-21

**Date:** 2026-12-21
**Question:** What made the tests of the coordinator's items 6 to 18 fail
now and then on the shared build machines -- the Text Editor's empty
pictures, the Calculator's completion, the Console's terminal, atomos-testkit's
copy of a program, the keyring's test bus, testd's starvation oracle,
atomos-confinement's start budget and every other budget on the wall clock,
the fuzz stage's seed dry run, atomos-clocks' boot read in coverage -- and do
the fixes hold under the load and the instrumentation they failed under?
**Answer:** **Every cause read from a failing run or forced in one; each fixed
at it, none by a retry or a wider bound.** Each count below is "failed of
run" under the same conditions before and after. Two causes were not the
ones the brief named: the starvation oracle already ran in a network of its
own (its flood counted another client's answers), and the sealed journal's
failure needs no clock step (two product defects, for the owner). One item's
code is not in this tree (the virtual clock, item 13: a patch over its
branch).

All runs are on the Azure build VMs (64 processors, AMD EPYC 9V45), with the
test binaries and the noise pinned to a few processors with `taskset`, so
that other gates on the VM do not decide a count.

## 1. The empty picture: "the widget drew nothing of its own" (items 11, 17, 18)

The Text Editor's `the_window_speaks_german` and `large_text_is_drawn` failed
in QA's feature tier (1 of 209), portalfe1's and files1's coverage.

- **Cause, caught in a log** (12 of 12 failing runs alike). The desktop test
  kit's `picture::rendered` read the render node the widget's last frame
  left. GTK drops that node, the widget's and every ancestor's, as soon as
  anything below queues a draw. The Text Editor's overscroll idle
  (DEFAULT_IDLE, queued from `size_allocate`) was still pending when
  `presented` returned -- frames due at GDK's redraw priority outran it --
  ran in the test's `settled()` (the view's bottom margin 12 or 186, then
  415), and one turn of the main loop later the window had no node.
  Coverage instrumentation slows every line, so more such sources fall into
  that gap.
- **Fix:** `rendered` draws the widget again and takes the picture a frame
  drew, told by the widget's paintable (`invalidate-contents`);
  `rendered_within` and `Error::Unpainted` say a frame that never came. The
  flake hunt's drain in `presented` (measurement 0154) stays: it is what
  makes "settled" true, and its "why is not known" is now this.
- **Counts** (atomos-build3, 6 copies on 4 processors beside 2 wakers and 2
  busy loops, 360 runs each):

  | test | tree | before | after |
  | --- | --- | --- | --- |
  | `the_window_speaks_german` | without the hunt's drain (QA's 2e0ec4bd0) | 7 | 0 |
  | `large_text_is_drawn` | coverage-instrumented | 4 | 0 |
  | `the_window_speaks_german` | coverage-instrumented | 12 | 0 |
  | `the_window_speaks_german` | with the hunt's drain | 0 | 0 |

  `a_widget_changed_after_its_window_settled_is_drawn_as_it_is_now` fails 3
  of 3 on the old kit and passes since. The twelve crates whose tests take
  pictures passed with the fix.

## 2. The Calculator's completion (item 6)

The failure the brief cites (the website lane's run, `display.rs:731`) ran a
`display.rs` byte for byte the one before ad5426099, whose wait for the
frame that fills the rows mended it. The current code never failed: 0 of 600
on the four completion tests, 0 of 180 on the window binary, 0 of 600 and 0
of 120 under coverage instrumentation. What remained a weakness -- the wait
took the previous list's rows where they share the typed prefix ("sin" after
"sin") -- is closed: `completion_list` waits until the context has finished
and the rows shown are its first page (0 of 600, the suite's 130 pass).
There is no failing count to show for it.

**The gates' share of a VM** (the item's second question): the gate's tool
sizes `CARGO_BUILD_JOBS` to three quarters of the VM for every gate, and the
VM is chosen by its load at that moment, reserving nothing: two gates
started minutes apart run 2 x 48 jobs on 64 processors. This is the
coordinator's script; a reservation (a slot per VM, or jobs sized to the
share left) is named for it, not changed here.

## 3. The Console's terminal and a bus reset (item 18, M0.114)

- **Cause** (files1's stage 2 capture on build2): the test typed `stty size`
  as soon as a word appeared, before the shell's newline and prompt; the
  prompt then fell before stty's output (`$ 0 0`), and the reading took it
  for part of it.
- **Fix:** each command runs between two marks of the shell's own
  arithmetic (`begin-$((N))`, `end-$((N))`), which the terminal's echo of
  the typed line cannot show, and the test takes exactly what lies between;
  every assertion an equality. The Console's window tests no longer read a
  shell by a pause or by a word its own echo shows.
- **Counts** (atomos-build5, CPUs 40-47, 16 coverage-instrumented copies
  beside 24 wakers): 3 of 8,000 and 21 of 32,000 before, 0 of 32,000 twice
  after; the old reading with a line typed ahead fails 200 of 200, the new
  regression test passed 24,000.
- **A second flake, more frequent:** `a_command_runs_in_place_of_the_shell`
  failed 90 of 640 whole-binary runs. A bus ended while the service still
  wrote reports ECONNRESET or EPIPE, and atomos-dbus took only a read of
  nothing for the bus's end. Both are now `Error::Closed` (a product fix:
  a session bus that ends at that moment ended the service as a failure):
  0 of 640 after; three unit tests fail without the mapping.

## 4. A copy of a program, made while another is taken away (item 7)

`atomos_testkit::executable::alone` made a copy's directory with
`create_dir_all`, which, where mkdir answers EEXIST, looks at the name again
(`is_dir`) and fails with `AlreadyExists` where another process took the
directory away between the two. The directory is now made with `create_dir`,
and EEXIST is a directory found: one taken away a moment later is the lock's
to find, as before. The window is two system calls wide, so load alone did
not open it (0 of 20 at 6 busy loops on 2 processors, 19 runs of a minute
each); `strace -f`, which stops at every call, did:
`two_builds_asked_for_in_turn_take_each_other_away_and_each_is_made_again`
failed **20 of 20** so before (`executable.rs:197`, `AlreadyExists`), and
passes **20 of 20** since.

## 5. A server's readiness: its word, or the kernel's (item 8)

A server makes its socket's file at `bind(2)` and accepts only after
`listen(2)`; a client between the two is refused. atomos-keyring's test bus
took the file for readiness (`ECONNREFUSED`, shell1's stage 2), and so did
atomos-compositor's test logind, the desktop test kit's display (Weston and
its bus), the harness's `swtpm` and those of the update and delivery tests,
and the keyring's early-unit test.

- **One test bus for five crates:** `atomos_testkit::bus::Bus` starts
  `dbus-daemon` with a configuration that reads nothing of the machine's,
  a session bus's limits stated in it, and is ready when the daemon says
  its address (`--print-address`), which it does only once it listens. It
  replaces the five buses of their own in atomos-keyring,
  atomos-compositor, atomos-login, atomos-dbus (its fixture configuration
  goes) and atomos-console-host. The desktop test kit's display keeps its
  own bus beside Weston, with a configuration of its own.
- **Gone with its test:** each server a test keeps beside it -- the test
  bus, Weston and the display's bus, swtpm of the update and delivery
  tests, sshd, PipeWire -- is started under `setpriv --pdeathsig KILL`
  (`atomos_testkit::run::orphanless`, the bus as a `run::Kept`): 125 test
  buses left by killed tests had held an inotify instance each on a build
  machine until none was left. A test killed with `SIGKILL` leaves no
  daemon (`a_bus_ends_with_the_test_that_started_it_though_the_test_is_killed`).
  Not yet: the QEMU harness's machines and their swtpm, and the window
  between a server's fork and setpriv's `prctl` (M0.116).
- **The kernel's word, for a server that says nothing:**
  `atomos_testkit::accepting::accepts` asks whether a connection to the
  socket is accepted, through its directory's descriptor (rule 40). Weston
  and the display's bus, and the three `swtpm` waits, use it.
- **The product's own word, where it has one:** the keyring's early unit
  says `READY=1` after it listens; its test now waits for that on a notify
  socket of its own.
- **Counts,** with `listen(2)` held back 200 ms in the server by strace's
  fault injection (`-e inject=listen:delay_enter=200000`), atomos-build:

  | test | before | after |
  | --- | --- | --- |
  | atomos-keyring `networkmanager` (8 tests) | 10 of 10 runs, every test `Connection refused` | 0 of 10 |
  | atomos-keyring `the_early_unit_gives_the_key_and_the_passphrase_once_each_and_ends` | 10 of 10 (`Errno(111)`) | 0 of 10 |

  (`the_bus_going_while_network_manager_is_asked_ends_the_answering` is left
  out of the first row: strace's death detaches the daemon it traces, so the
  bus the test ends lives on under the injection.)

## 6. The starvation oracle's "50002 50003 50006" (item 10)

- **The brief's cause is ruled out:** the oracle runs its whole script under
  `unshare --user --map-root-user --mount --net --pid`; no other gate's frame
  reaches it.
- **Cause** (an instrumented flood, every answer frame logged): the flood
  took an answer for its own where the first byte of its transaction number
  was its mark, 0xa7. busybox's client on the same card draws its number
  over all 32 bits, so one run in 256 bears the mark; then the client's
  offer is counted, the flood requests it too, and the client's three
  acknowledgements and the flood's one are counted: offers + 1, leases + 4,
  the same three numbers in every capture. The server is right: each flood
  transaction had exactly 2 offers and 2 acknowledgements for its 2
  discoveries and 2 requests; the client's 3 requests had one
  acknowledgement each within 60 us.
- **Fix:** an answer counts only where its hardware address is the made-up
  client of its transaction in this run's salt (`flooded_by`). The script's
  `sleep 0.5` before the client waits instead until the flood's packet
  socket is listed in the namespace.
- **Counts** (atomos-build): quiet, 12 copies on 24 processors, 900 runs: 4
  before (each the three numbers), 0 after; a client forced to bear the mark
  (a scratch client with xid 0xa780804c): 30 of 30 before, 0 of 30 after.
  Under load the failure hides (answers are lost, 0 of 960 before): load does
  not cause it.

## 7. The virtual clock's reads (item 13)

The code is not in this tree: it is the vclock lane's commit ce5060bb8. The
fix is a patch over it (the coordinator holds it): the clock port's reader
keeps partial lines across questions and passes over whole lines only (a
late answer cut at each of its 21 bytes failed 21 of 21 on the old reader,
none on the new), and `reachable`'s single-port nmap on an emulated machine
waits as the full scan does, `--min-rtt-timeout 2s` (nmap's own `-d` report:
its first wait 1 s before, 2 s after).

## 8. Budgets on the wall clock (items 12, 16)

atomos-confinement's `the_layers_are_laid_within_the_start_budget` held SE-3's
3 ms at the 95th percentile of 40 starts on the wall clock. On atomos-build8,
four processors beside 8 busy loops and 16 wakers at nice 0, it failed **90 of
216** runs, each failure three or more starts of 3.4 ms to 983 ms beside 37 of
0.11 to 0.16 ms: the run queue, not the code. It is replaced by two gate tests
-- the start's system calls in their order with nothing that waits (a seccomp
trace of the real probe; a 1 ms sleep laid in fails it) and its processor time
(`CLOCK_PROCESS_CPUTIME_ID` of the probe, read by its parent through
atomos-syscall's new `ClockId::ProcessCpuTime`; twice the budget's work laid
in is counted) -- **0 of 216** each under the same load. The wall latency is
measurement 0128's, taken on a quiet VM (its addendum).

The parent reads the probe's clock only once the probe has left its
processor (its voluntary switch count moved past the one it said before the
span): a reading while it still ran came up short. Library mutants show the
two tests complementary: a 1 ms sleep laid into `layers::laid` fails only the
order test, 6 ms of work only the processor-time test.

Ten more tests whose verdict was the wall clock's were converted (A.1): to a
test's own time -- the clock less its thread's wait on a run queue, the new
`atomos_testkit::own_time` (§5d rule 45) -- or to the event they stood for.
Pinned to one processor beside 8 busy loops at nice 0: atomos-event-loop
`poll.rs` 10 of 20 before, 0 after; atomos-output `board.rs` (a pause as
synchronization) 20 of 20, 0; atomos-mdns `browse.rs` and `groups.rs` 20 of
20 each, 0; atomos-engine `upstream.rs` 20 of 20, 0; atomos-syscall
`epoll.rs` 2 of 80, 0 of 60. Four more (oci, config, vault, archive) failed
none in 20 before and are converted by the rule all the same.

Still open (A.3): atomos-event-loop's `tests/interrupted.rs` failed 20 of 20
under the same load -- its stop is sent by a shell that must be scheduled
before a 1 s or 1.5 s timer fires. A redesign in which the test stops its own
process failed 20 of 20 as well (its watcher thread does not see the wait
before the timer), so the file is unchanged; it needs timeouts of the
categories' length or a split of the test. Also open: atomos-https
`tcp.rs`'s attempt shares (a test redesign), and the acceptance tests' wall
bounds and `ci/judge-times.py`, proposals only.

Under nice-0 starvation two confinement tests fail before and after alike
("the probe said nothing within 30s"): a liveness wait outrun by a probe
given a 68th of a processor. The gates run every test at nice 19, which does
not make that load.

The audit of every wall-clock bound in the workspace's tests, and what became
of each, is the appendix below.

## 9. The fuzz stage's seed dry run (item 15)

- **Cause, from AFL++ 4.40c's source:** without `-t`, AFL's dry run times a
  seed out at 1.25 s of the clock (`max(t + 50, 1.25 t)` of EXEC_TIMEOUT,
  1000 ms), and a seed that times out ends the whole target's run
  (`afl-fuzz-init.c:1014`). The stage starts every target at once: 163 on 8
  processors alone aborted `read_json_schema` exactly as QA's run did.
- **The three seeds QA's run lost** (atomos-build2, ms of the processor /
  of the clock, instrumented program, five runs):

  | seed | quiet | one processor shared with 24 busy loops |
  | --- | --- | --- |
  | read_keyring/no-backsig | 2.8-3.3 / 2.9-3.6 | 3.6-4.3 / 3.8-106.6 |
  | read_project/reference.yaml | 2.0-2.2 / 2.1-2.5 | 2.5-3.1 / 6.7-61.5 |
  | write_btrfs/big.bin | 2.9-3.0 / 3.0-3.2 | 3.0-3.4 / 3.1-48.9 |

  The plain debug build differs by no fixed ratio (big.bin 55 ms), so the
  rule measures the instrumented program AFL runs.
- **Fix** (`ci/fuzz-seeds.py`): every seed is held to **250 ms of the
  processor** (user and system, as the kernel accounts the child), measured
  twice before it fails (two agreeing runs of three since the section
  "again" below), as is a seed that waits longer than that neither
  on a processor nor for one; AFL's `-t` per target is derived from it --
  five times the slowest seed (AFL's own spread), times the turns its
  processor will give: the targets the stage runs on each processor, and
  the contention the measurement itself saw -- in steps of 20 ms. A `-t`
  from the processor time alone, the first version, was ten times less
  tolerant than AFL's default and made AFL skip whole targets under a
  foreign load. The 0.5 s wall check of the plain build is gone.
- **Second cause, after ci1** (deps+fuzz gate of 2026-12-22, atomos-build2,
  beside other gates): the dry run still judged by the clock. With `-t`
  given, a seed past it is put aside (`afl-fuzz-init.c:971`), and a target
  whose every seed was put aside is not fuzzed: `read_kea_leases`' one
  seed, 1.9 ms of the processor, went past a `-t` of 40 ms while all 163
  runs started at once. The contention `measure` saw before AFL started
  cannot see that load.
- **Fix:** AFL runs with `AFL_NO_STARTUP_CALIBRATION`, without its dry run
  (`afl-fuzz.c:3250`). The dry run's only verdict on a seed -- crashing, or
  past the clock -- is `measure`'s, in the same instrumented program, by the
  processor. No seed is put aside, so no target goes unfuzzed for the
  machine's load. `-t` stays derived: uncalibrated, AFL's own timeout would
  be its least, 20 ms (`show_init_stats`, `afl-fuzz-stats.c:2502`), and `-t`
  only says when AFL counts one execution a hang. A target with a seed
  that fails is not fuzzed, since that seed is a finding already. The
  judge reads only how AFL ended and what it saved as a crash. Gone with
  the dry run: the reading of AFL's dry-run log, the second measurement of
  skipped seeds, and the SKIP of a target not fuzzed, with its breaker.
  `AFL_IGNORE_SEED_PROBLEMS` is not used: with `-t` given AFL never reads
  it, and it would only change what the dry run does.
- **The `waits` breaker under load** (stage 2 of 2026-12-22, beside the
  fuzz stage on atomos-build2): the 500 ms sleeper was not found waiting.
  `run` took a run's waits as the clock less the child's processor time,
  its wait for a processor, and all of the measurer's own wait for one.
  But a measurer at nice 19 waits for a processor while the child sleeps
  (after the fork, before `Popen` returns), so that wait counted twice.
  Fixed: the child's life is taken from the start the kernel keeps
  (`/proc/<pid>/stat`, rounded up a tick) to when its end woke the
  measurer, less only the measurer's wait since it began to wait for that
  end. Where the child had ended before the measurer began to wait for
  it -- a fast seed, while the measurer still waited for a processor
  inside `Popen` -- that wait is the measurer's after the child's end,
  and all of its waits since before the fork are taken away instead,
  which takes too much, never too little (the self-review's finding: a
  2 ms seed was measured as waiting 0.9 to 2.0 s beside 20 busy loops,
  a false finding every time, before this part).
  The waits breaker on one processor beside 6 busy loops, measurer at
  nice 19: missed 10 of 10 before, 0 of 10 after; beside 6 and beside 20
  busy loops, the sleeper found 5 of 5 each, and a fast seed measured as
  waiting 0.0 ms in 10 of 10 each.
- **The `waits` breaker under load, again** (foreignreds2, 2026-12-22):
  after the fix above, the breaker still failed ("said as []") in five
  stage-2 runs of five lanes on atomos-build2, -build5 and -build12, each
  beside the gate's coverage build, with no run times in the capture.
  - **Cause, measured** (atomos-build12, load 60 to 210 on 64 processors,
    all at nice 19): the kernel's account of a task's wait for a processor
    (`/proc/<pid>/schedstat`, field 2) at times holds a whole sleep. A
    child that only sleeps 300 ms was accounted 300.0 ms of waiting for a
    processor in 3 of 4,800 runs (301.4 ms of the clock; 0 to 8 ms in all
    others). `run` subtracts that account twice over a sleeper's life: the
    child's own, and the measurer's, which sleeps in `poll(2)` for the
    child's end. Of 8,000 measurements of the breaker's 500 ms sleeper,
    24 read it as waiting 0 ms: 11 with 499.9 ms "waiting for a processor"
    in the child's account, 13 with the whole sleep in the measurer's.
    The kernel's mechanism (Linux 6.12, the cloud kernel 6.12.122) is not
    traced here; EEVDF's delayed dequeue, which keeps a sleeping task on
    its run queue, is a candidate, not a finding.
  - **Fix:** the measurer waits for the end in slices of 50 ms and takes
    off its own wait since the last reading that found the child alive
    (`watched`): one slice at most, never the child's life. A seed is
    decided by two runs in a row that agree, three runs at most, so that
    one run a machine disturbed decides nothing: in the same series one
    run of the sleeper took 1,849.8 ms of the processor in a life of
    1,907.7 ms (once in 8,000, load 4.3 a processor), slow where every
    other run took about 30 ms. The breaker's sleeper sleeps its 500 ms in
    ten pieces, so that one sleep the kernel accounts as a wait does not
    hide it, and a new breaker, `disturbed` (slow in its first run, waiting
    in the next), fails the former rule and passes this one; `alternates`
    (slow and waiting by turns) holds the rule to three runs. A run the
    kernel ended past a second of the processor is run again like any slow
    one, since a disturbed run can pass that ceiling too; one the clock
    ended, past ten minutes, decides alone. Every
    breaker that is said otherwise than expected now prints what each run
    of it measured, with the life and the measurer's wait taken off it.
  - **Counts** (atomos-build12, 16 measurers at once, nice 19):

    | sleeper | before | after |
    | --- | --- | --- |
    | one sleep of 500 ms, the measurer's share | 13 of 8,000 read as not waiting | 0 of 12,000 |
    | one sleep of 500 ms, the child's share | 11 of 8,000 | 12 of 12,000 (the kernel's; stated below) |
    | ten sleeps of 50 ms (the breaker's) | -- | 0 of 12,000 read as not waiting; 1 run slow, which the agreement rule outvotes |
    | `ci/fuzz-seeds.py breakers`, 10 at once, 100 runs | 99 of 100 passed (1 "waits said as []") | 100 of 100 |

  - **Not seen, stated:** a seed that waits in one long sleep is missed
    when the kernel accounts that sleep as a wait for a processor, about
    once in 1,000 runs under load; never one made up. The fuzz targets are
    parsers that do not sleep, so the verdict holds what it is for.
- **Not seen without a dry run, stated:**
  - A target that hangs only from its second execution in AFL's
    persistent loop (state left by the first): the dry run's timeouts
    failed it before; now AFL counts hangs and ends well. `measure` runs
    a seed once, as the plain program does.
  - A seed that crashes only under AFL (input by shared memory, not
    standard input), with exact bytes no mutation reaches within the
    campaign.
  - `waits` counts the main thread's wait for a processor only
    (`/proc/<pid>/schedstat`): a target with threads is outside its
    reading. The fuzz targets are single-threaded parsers.
- **Counts** (atomos-build2, all at nice 19, the stage's own functions):

  | run | before | after |
  | --- | --- | --- |
  | 162 targets on 8 processors (the stage's own load) | 1 abort (read_json_schema) | 0 findings, no seed skipped |
  | the same beside 80 busy loops | 11 findings | 0 findings |
  | QA's three targets, 1 processor beside 400 busy loops | 2 dry-run aborts with QA's message, 1 AFL run cut by the clock's window | 0 seeds skipped; 2 AFL runs cut by the clock's window (AFL's own start and stop, `seconds + 150`, still the clock's) |
  | planted: a seed of 531 ms, a seed that aborts | -- | exactly those 2 |
  | read_kea_leases alone, `-t 40`, 1 processor beside 24 busy loops (dry run / none) | 4 of 10 runs fuzzed nothing: the seed put aside, AFL gave up | 0 of 10; 2329 to 2577 executions each |

## 10. atomos-clocks' boot read in coverage (item 14)

Closed by flakes2 (db6303266) before this round: findkinds2's miss (12:10)
and portalfe1's (19:28, base cb2a09f7e) ran trees without its unit test.
`cargo llvm-cov -p atomos-clocks --lib`, three runs on atomos-build: the
read's whole async block, its end included, hit 1, 1, 1 by
`the_boot_s_identity_is_read_and_told` alone.

## 11. Found beside the items

- **atomos-modules networks, the mended step** (waylandgen's stage 2,
  `mail-mended=192.168.10.100`): the script asked the name until it was
  answered, so the name the broken step left was read at once; the mended
  step now asks until the name is taken back, within an answer's bound.
- **atomos-config's resolver probe** read its answer by one read, so a
  resolver whose length came apart from its header was no resolver; it reads
  its six bytes whole (a stream that hands a byte at a time is read the
  same).
- **The documented transcript of `atomos validate examples/office/gw01...`**
  (docs/cli.md) prints `note: 149.112.112.112 did not answer from this
  machine` where the machine running the test cannot reach Quad9: the test
  depends on the internet. Not mended here (section "open" of the report).
- **The sealed journal** (QA's effect run, "Older entry after newer tag"):
  no clock step is needed. `journalctl --setup-keys` starts epoch 0 at the
  minute; the flush that follows copies the boot's entries from `/run`
  untagged, and a first kernel line from the minute before fails. Proven in
  QEMU on atomos-build5: started at second 52 of a minute, QA's message at
  QA's offset (0x09fb20); at seconds 0 and 40, none. A second defect, in
  systemd 257: every reboot ends a sealed file with a tag and reopens it
  with another of the same epoch ("Epoch sequence not continuous", 2 of 2).
  Both change what Q-439 promises: for the owner.
- **atomos-camera** `the_application_opens_one_window_and_quits` failed once
  beside the picture runs: `through_pipewire` leaves the test portal
  answering `Remote` at a socket its dropped daemon removed. Read from the
  code, not mended.
- **read_starred** crashes on `file:///a%2d\0\n` (a NUL survives `read`,
  not the round trip): the Files lane's.

## Appendix: every wall-clock bound in the tests (item 16)

Method: a read-only sweep (subagent) over 2,506 `.rs` files under crates/
(769 under tests/), 37 ci/*.py|*.sh and the fuzz targets, for `Instant::now`,
`.elapsed()`, `duration_since`, `SystemTime`, `as_millis|micros|nanos|secs`,
`Duration` comparisons, Python `time.*`, shell `date +%s`/`SECONDS`, and the
words deadline/budget/within/percentile/took/latency; each hit followed to
whether it decides a verdict. Every row marked (r) was read and confirmed;
the others are as the sweep found them (file:line from the current tree, which
other helpers are editing -- lines may shift by a few). Cross-checked with
ci/test-durations.tsv, whose rows "the claim: ... within it" are this list's
budgets.

Classes: **B** budget (a speed claim: fails if slower than a bound); **HB**
hidden budget (a bound written for something else -- a precondition, a pause
the test assumes long enough -- that load turns into a speed verdict);
**BA** bound applied by the code under test (a wall-clock timeout of the
product's, and the test holds that it ended the wait, with a margin; not a
performance claim; stays, see rule draft); **L** liveness (stays); **LB**
lower bound (stays); **M** measurement (ignored, stays).

### A.1 Converted in this round

| file:line (base) | test | claimed | class | what was done | stress before -> after |
| --- | --- | --- | --- | --- | --- |
| atomos-confinement/tests/confinement.rs:1269 (r) | the_layers_are_laid_within_the_start_budget | layers <= 3 ms wall at p95 of 40 | B | mechanism trace test + processor-time test, wall to the ignored measurement (section 8) | 90/216 -> 0/216 + 0/216 |
| atomos-event-loop/src/poll.rs:271 (r) | a_wait_ends_at_the_next_deadline_or_the_timeout_whichever_comes_first | `Instant::now() < deadline` 500 ms after a 1 ms wait: a precondition that load breaks (the timer fires during the 1 ms wait) | HB | the "timeout first" half waits against a deadline `Timeout::Answer` away, which no delay of a gate reaches; the "deadline first" half registers its own 500 ms deadline and keeps the lower bound `now >= deadline` | 1 CPU, 8 spinners nice 0, 4 copies x 5: 10/20 (`assertion failed: Instant::now() < deadline`) -> 0/20 |
| atomos-output/src/board.rs:473 (r) | the_indicator_and_the_time_move_on_their_own | the 100 ms ticker redrew within a 350 ms pause | HB (a pause as synchronization, rule 44) | waits for the redraw itself, a tick at a time, 600 ticks (a minute) at most | same load: 20/20 (`drawn again without anything said`) -> 0/20 |
| atomos-mdns/tests/browse.rs:120 (r) | a_browse_asks_again_for_what_the_first_answer_leaves_out_and_ends_once_all_is_heard | `took >= QUIET && took < WINDOW` (1.5 s) with a 6 s window: ended for quiet, "long before" the window | HB | window `Timeout::Answer` (30 s), asserted `took >= QUIET && took < window`: the end for quiet told from the end at the window by which came first | same load: 20/20 (`ended for quiet, long before its window: 3.551900429s`) -> 0/20 |
| atomos-mdns/tests/groups.rs:72 (r) | the_groups_are_asked_out_of_each_card_and_a_send_that_fails_is_passed_over | `took < WINDOW` (1.5 s) with a 6 s window | HB | the same | same load: 20/20 (`ended for quiet: 2.339905601s`) -> 0/20 |
| atomos-engine/tests/upstream.rs:747 (r) | a_build_that_cannot_install_says_so_before_it_downloads_anything | refusal < 5 s on the clock: "takes no registry's time" | B | `own_time` of `assemble` (a registry's answer waited for is own time, the run queue is not); `.err()` in the closure (clippy's large-Err lint) | 20/20 (`and it took no registry's time to say so`) -> 0/20 |
| atomos-syscall/src/event/epoll.rs:288 (r) | a_timeout_is_kept_below_a_millisecond | fastest of 20 waits of 300 us < 1 ms | B | each wait counted in the thread's own time, inline (`queued()`/`queued_since()` read `/proc/thread-self/schedstat`): atomos-syscall's tests cannot reach the testkit, which depends on it | 2/80 (`3.997759ms`) -> 0/60 |
| atomos-oci/src/fetch/mod.rs:2190 (r) | a_small_file_waits_for_a_connection_of_its_hosts_and_a_host_that_frees_none_is_stalled | `waits = false`: "at once" < 50 ms on the clock | HB | `own_time` of `slot` | 0/20 -> 0/20: not reproduced; converted anyway (the round's rule) |
| atomos-config/src/advisories.rs:279 (r) | silence_runs_out_rather_than_waiting_for_ever | < 3 s, patience 1.5 s | BA (tight) | `own_time` of `answers` (the wait for the silent resolver is its own) | 0/20 -> 0/20; converted anyway |
| atomos-vault/tests/vault.rs:135 (r) | a_derivation_no_machine_finishes_is_refused_before_it_is_started | < 5 s on the clock | B | `own_time` of `Vault::open` (a derivation would fill it) | 0/20 -> 0/20; converted anyway |
| atomos-archive/tests/tar.rs:1089 (r) | a_pax_1_0_map_is_read_once_however_long_and_its_count_is_held | < `Timeout::Answer` on the clock: linear, not quadratic | B (complexity) | `own_time` of the read | 0/20 -> 0/20; converted anyway |
| (new) atomos-testkit/src/own_time.rs | `own_time` and its tests | -- | helper | the shared helper of rule 45; its test first asserted own >= pause, which failed once on atomos-build (`49.909767ms`): a queue wait between the first reading and the clock's start is counted as queued, by design, so the own time of a sleep may fall short of it. Now asserts own <= the clock's span read around it, and own + the run queue's wait read around it >= the pause | 1 failure seen -> 0/200 (4 CPUs, 20 busy loops at nice 0, 4 copies x 50) |

Each converted test also passed its crate's whole test target on build8
(atomos-output lib 46, atomos-event-loop lib 23, atomos-mdns browse 8 + 1
ignored, groups 3 + 1 ignored oracle).

### A.2 The other rows, with their disposition

Rows converted in
A.1 since this table was first written are marked CONVERTED; the final list
of what stays open is A.3.

| file:line | test | claimed | class | proposal |
| --- | --- | --- | --- | --- |
| atomos-syscall/src/event/epoll.rs:288 (r) | a_timeout_is_kept_below_a_millisecond | fastest of 20 waits of 300 us < 1 ms (epoll_pwait2 keeps a sub-ms timeout, not rounded to 1 ms) | B | CONVERTED (A.1); Count instead: the wait's own time (`own_time`) of the fastest of 20 < 1 ms -- the run queue's delay after the timer's expiry is what load adds; or assert the mechanism, that the call is `epoll_pwait2` with the timespec given (its raw call is the crate's). Real risk: on a loaded 1-CPU slice all 20 wake late. |
| atomos-oci/src/fetch/mod.rs:2190 (r) | a_small_file_waits_for_a_connection_of_its_hosts_and_a_host_that_frees_none_is_stalled | `asked.elapsed() >= BUSY_PAUSE / 2 == waits`: for `waits = false`, "at once" means < 50 ms | HB (tight) | CONVERTED (A.1); `own_time` of the `slot` call: < BUSY_PAUSE/2 for at once, >= for waited (a condvar wait is own time, a run-queue delay is not). |
| atomos-https/src/tcp.rs:664, :667 (r) | the connect-attempt shares test | shares computed from `deadline - now`: three failed attempts must take < ~1 s | HB | hand the shares a clock of the test's (the function's `now` as a parameter) or assert the shares as fractions of what was left at each attempt (8/15 of the first, all of it for the last), not against absolute seconds. |
| atomos-config/src/advisories.rs:279 (r) | silence_runs_out_rather_than_waiting_for_ever | < 3 s with PATIENCE 1.5 s ("the claim: silence runs out within it", tsv row 26) | BA (tight) | CONVERTED (A.1); the claim is "runs out rather than waiting for ever": `own_time` < 3 s keeps the claim and drops the load; or `Timeout::Answer` as a liveness bound plus the outcome's cause. |
| atomos-engine/src/watchdog.rs:631 (r) | what_a_stage_is_allowed_besides_is_in_its_limit | no overrun for 1.5 s of sleep in a 1 s limit + 1 s allowance (0.5 s slack) | HB | an allowance of a minute (`allows(0, Duration::from_mins(1))`, a tsv row): 1.5 s still overruns the 1 s limit without it, so the claim stands, and no delay reaches a minute. The change was made and stressed (1 CPU, 8 busy loops at nice 0, 4 copies x 5): the base passed 0 failures of 20 too -- a sleeping thread's wake-up was not delayed 0.5 s under that load -- so the hazard is unproven, and it was reverted rather than land a widened bound without a failing run. |
| atomos-engine/src/watchdog.rs:603 | a_stage_past_its_limit_has_its_programs_ended_and_named | < 20 s with a 1 s limit | BA | stays (generous). |
| atomos-event-loop/tests/interrupted.rs:123, :136, :155, :163 | the three interrupted-wait tests | the shell's STOP must arrive before the 1.5 s / 1 s timer; the wait "not restarted" < STOPPED_PAST + timeout (1 s slack) | HB | the stop is a shell `sleep` and `kill -STOP`: make the stop the test's own event (stop the process from the test thread after the wait has begun -- the kernel lists it blocked in `epoll_pwait2`, `/proc/<pid>/syscall`), not a race against a shell's sleep. |
| atomos-event-loop/src/timer.rs:301 | (timer reinsert test) | `next > now + again/2`: needs < 30 s | HB (very generous) | stays; or compare with the deadline the timer was given instead of `now`. |
| atomos-mdns/tests/browse.rs:44 | `browsed()` (6 tests) | `took < window + Timeout::Answer` | L | stays. |
| atomos-mdns/tests/pace.rs:75 | (pace test) | queries <= rate x ceil(measured time) | OTHER (lenient under load) | stays (load only loosens it). |
| atomos-archive/tests/tar.rs:1089 | a_pax_1_0_map_is_read_once_however_long_and_its_count_is_held | < Timeout::Answer: linear, not quadratic | B (complexity, generous) | CONVERTED (A.1); count instead: the reader's processor time on n and on 4n entries (ratio < 8), or count the map's passes; wall time stays a liveness bound. |
| atomos-escl/tests/client.rs:304 | a_scanner_that_never_says_a_word_is_left_at_the_bound | `< bound * 10` (2 s bound) | BA | stays (10x); `own_time` would make it exact. |
| atomos-dyndns/tests/https.rs:216 | a_watch_returns_when_its_patience_is_spent | < 10 s, patience 200 ms | BA | stays. |
| atomos-dyndns/tests/announced.rs:186 | namespace_changes_within_a_minute_are_kept_once_when_it_is_over (oracle) | 59 s <= took < 65 s | LB + BA (6 s slack) | upper half: the update is the first after the minute (an event: no update before), drop the 65 s or make it a category. |
| atomos-engine/tests/sandbox.rs:2342 | ended_past_its_limit | < 60 s, 3 s limit | BA | stays. |
| atomos-engine/tests/upstream.rs:747 | a_build_that_cannot_install_says_so_before_it_downloads_anything | < 5 s: "takes no registry's time" | B | CONVERTED (A.1); count: no request reached the registry (the test's server counts requests), drop the clock. |
| atomos-engine/tests/variables.rs:329 | a_value_larger_than_any_a_configuration_holds_is_refused_where_it_came_from | < 60 s | BA | stays. |
| atomos-engine/src/variables.rs:732, :760 | command stopped and named | < 10 s | BA | stays. |
| atomos-engine/src/snapshot.rs:838, :1045, :1094 | no wait / refused at once | < Timeout::Start | L | stays. |
| atomos-oci/tests/fetch.rs:572 | a_file_asked_for_ahead_that_cannot_be_had_stops_every_transfer | < Timeout::Answer (slow file 100 s) | BA | stays. |
| atomos-scand/tests/service.rs:1244 | an_app_that_goes_while_the_scanner_is_not_ready_for_its_job_ends_the_waiting | < Answer/3 (10 s) | BA | stays. |
| atomos-vault/tests/vault.rs:135 | a_derivation_no_machine_finishes_is_refused_before_it_is_started | < 5 s ("refused within it", tsv) | B | CONVERTED (A.1); count: the refusal comes before any derivation (processor time of the call < one derivation's, or no Argon2 pass made); the 5 s is load-sensitive in a gate's coverage build. |
| atomos-event-loop/src/poll.rs (other tests) | -- | -- | -- | checked: the 200 ms and 1 s rows are timeouts handed to the code, not verdicts. |
| atomos-https/src/lib.rs:1228, :1877 | drip / bare line feed | < Answer/2 | BA | stays. |
| atomos-ingress/src/program.rs:1014, :1021 | a_network_on_a_bond_waits_for_the_cards_its_binding_names_to_be_the_bond_s | < settling (30 s) | BA | stays. |
| atomos-output/src/board.rs:489 (r) | a_question_has_the_terminal_to_itself | nothing drawn during a 250 ms pause | LB-like (negative window) | stays: load only draws less. |
| atomos-cli/tests/acceptance/reproducible.rs:189 | the_same_configuration_built_twice_is_the_same_image (QEMU/acceptance) | a fully cached rebuild < 1 min (measured 1.4 s) | B | count: the second build ran no step (every step's record says "kept"), fetched nothing; the minute goes to a measurement. |
| atomos-cli/tests/qemu.rs:390, acceptance/desktop.rs (tsv row 17) | a_desktop_machine_boots_into_its_person_s_session_where_every_app_draws | compositor serves within 30 s of kernel start (guest clock; measured 7.1 s) | B (boot latency) | the claim is a boot-time budget: a measurement on a quiet VM (desktop-bench), the gate keeps the event order (the compositor serves; the session starts after) with the Boot category as liveness. |
| atomos-cli/tests/common/guarding.rs:189 | fixture claim `the-ruleset-loads-the-floor-in-time` | guest `date +%s%N` delta < 90 s | BA (generous) | stays, or the event order (the floor loaded before the first interface is up -- the claim's real content). |
| atomos-cli/tests/acceptance/alarms.rs:438, :461, :467 | a_desktop_session_s_timer_wakes_the_suspended_machine_at_its_end | woke within [instant - 2 s, instant + 20 s]; `abs() < 10.0`; `slept < wall_of_instant` | LB + HB (host vs guest clocks, the test's ssh steps) | the upper bounds on the ssh steps: a category; the wake: the RTC alarm's own time (the guest's `/sys/class/rtc/rtc0/wakealarm` read back) against the wake's, both guest clocks. |
| atomos-cli/tests/acceptance/shipped.rs:300, :301, :324; qemu/shipping.rs:116 | (journal timestamps vs host SystemTime, 5 s margin) | HB (clock skew) | compare guest timestamps with guest timestamps. |
| atomos-cli/tests/acceptance/slots.rs:1521 | a_version_on_trial_below_the_minimum_is_never_marked_good_and_starts_again_at_once | two boots within 10 min ("at once" vs a 15-min window) | BA | stays (generous). |
| atomos-cli/src/testing/qemu.rs:1290 | a_machine_that_halted_is_given_up_at_once_saying_so | < Answer (patience Boot) | BA | stays. |
| atomos-modules/tests/zfs_built.rs:248 | (network feature) | `kept < cold / 2` (two measured builds) | OTHER (ratio) | load can hit either run: count the steps the kept build ran (none of the cold one's), or processor time of the build's own process tree; the ratio to a measurement. |
| atomos-modules/tests/kiosk.rs:541, networks.rs:1730 | oracles | `timeout 20 chromium`, 100 x 0.1 s for unbound | L (pause-based) | networks.rs: wait for unbound's socket (rule 37's `listening::started`), not 100 pauses. |
| atomos-sound-recorder/tests/recorder.rs:96 | -- | looked <= elapsed/POLL + 1 | OTHER (lenient under load) | stays. |
| atomos-desktop-kit/tests/operations.rs:276, :287 | shown_and_left | LB | stays. |
| atomos-cryptography/src/tls/uninterrupted.rs:393, :521; atomos-https/src/lib.rs:1145, :1163, :1188; atomos-mdns/src/browse.rs:1477; atomos-compositor/tests/session.rs:706 | "remaining only shrinks" / order checks | OTHER | stays (load-independent). |
| atomos-clocks-alarms/tests/service.rs:1161 | state after `elapsed > RETRY + GAP` | OTHER | stays (a lower bound). |
| atomos-testkit/src/qemu.rs:1409 | a_machine_whose_qemu_has_ended_is_not_waited_for | < Answer | BA | stays. |
| atomos-testkit/src/run.rs:1084 | a_program_past_its_bound_is_killed_with_its_group_and_what_it_started | < Answer | BA | stays. |
| atomos-testd/src/probe/timing.rs:92 | claims `latency` / `latency-not` | median of 5 TCP connects <= the operator's N ms | product feature | not a gate budget: an operator's claim about their own machine (a wall latency on purpose). Note for the docs: it is load-sensitive by nature; say so where the claim is documented. |
| atomos-testd/src/probe/timing.rs:161 | a_connection_is_timed_as_the_middle_of_five_and_none_is_said | loopback connect < 1 s | B (generous) | `own_time`, or a category. |
| atomos-testd/src/answer.rs:2079; probe/pages.rs:242, :258; tls.rs:744 | stopped / given up in time | < 10 s / < 30 s | BA | stay. |
| atomos-testd/src/probe/forged.rs:319/463/636/1890 | `synproxied`: honest `connect_timeout(3 s)` x 10 during a 10k SYN/s flood (QEMU) | L acting as B | keep the claim (an honest client gets through a flood) but bound by a category: 3 s is a latency claim under a flood. |
| atomos-testd/src/probe/dhcp.rs:452-467; settling.rs:35; way.rs:16; probe/timing.rs:106; probe/starvation.rs:262/314 | NAMED_WITHIN 15 s, SETTLING 60 s, PATIENCE 2 s, CONNECTED_WITHIN 2 s, KNOWN_WITHIN 12 s (a fixed pause) | L acting as B | categories; KNOWN_WITHIN is a pause as synchronization (rule 44): wait for the event it stands for. |
| ci/judge-times.py:138 | every acceptance test (run-all.sh ~12593-12603 fails on `slow`) | a test > 6 robust spreads above its own history and > 60 s | B (statistical, wall) | the only gate-wide wall verdict: make `slow` a warning with the processor time beside it, or judge the test's own time (wall less run-queue wait of its process tree, as rule 35's `run` counts) -- the stage-3 VM is shared too. |
| ci/run-all.sh:11968 | fuzz seeds | `timeout 0.5 <target> < seed` | B | item 15 (section 9). |
| ci/test-programs.py:684, :838 | self-check | > 30 / > 15 s | BA | stays. |
| ci/test-programs.py:439/858 | cores from ru_utime+ru_stime | `0.9 <= seconds*cores <= 1.5` (processor time of a 1 s spin) | already processor time | stays. |
| ci/flakes.py, run-all.sh:12351/9922, test-programs.py `deadline()` | 3x the slowest recent run | L | stays (liveness; a binary past it is said with the pressure). |

Lower bounds (stay; load only lengthens them): atomos-clocks-alarms
service.rs:735, :1107, :1167; atomos-console-host service.rs:461 [owned];
atomos-dbus refusals.rs:101, :530, :605; atomos-desktop-kit operations.rs:276,
:287; atomos-dhcp oracle.rs:511; atomos-event-loop interrupted.rs:126, :138,
:162, poll.rs:276; atomos-location program.rs:675; atomos-mdns browse.rs:271,
:284; atomos-oci fetch.rs:1470, :1496, fetch/mod.rs:1862, :2345;
atomos-sound-recorder recorder.rs:659; atomos-cli acceptance/alarms.rs:518;
atomos-testkit run.rs:892, :903, :1083 [owned]; atomos-testd
probe/audits.rs:302, probe/forged.rs:2369 [owned]; atomos-engine
snapshot.rs:802, :804, :1111, watchdog.rs:632, :653, :803; atomos-https
lib.rs:1227; atomos-ingress program.rs:992; atomos-syscall epoll.rs:282;
atomos-pools lib.rs:2909; atomos-update source.rs:322; atomos-config
expectations/updates/mod.rs:1279.

Measurements (ignored; stay): confinement `the_start_budget_measured`
(libtest-mimic `.with_ignored_flag(true)` -- note: run-all's
`measurements_of` recognises only `#[ignore = "a measurement`, so it does not
see this one; it is safe only because atomos-confinement is in no oracle
group; a later block may want `measurements_of` to read libtest-mimic trials, or a
comment there); atomos-crc measurement.rs:19; atomos-graph
measurement.rs:460; atomos-image-viewer-model measurements.rs:145;
atomos-config edit.rs:1192, :1280; atomos-dhcp oracle.rs:720; atomos-vault
journal.rs:652, vault.rs:411; atomos-mdns browse.rs:447;
atomos-network-pppoe end_to_end.rs:281 (asserts <= 500 ms at :297) and
interoperability.rs:208 (:268, :273) -- measurements that assert a wall
bound: fine while ignored, but say "a measurement" and should print rather
than assert; atomos-compositor session.rs:801; atomos-graphics gbm.rs:35;
atomos-testkit run.rs:1096 [owned]; atomos-modules flood.rs. Printing only:
atomos-cli acceptance/vm.rs:388, atomos-testd ingress/mod.rs:636,
atomos-modules zfs_built.rs:203.

Liveness (about 250, stay): the sweep's list by file, unchanged -- every
`while Instant::now() < deadline`, `recv_timeout(Timeout::..)`,
`wait_within(..)` in the tests of archive-manager, cache, calculator, camera,
cli acceptance, clocks, clocks-alarms, compositor, confinement (:1126,
:1168), console-host, console, desktop-kit, dhcp, dyndns, engine
(deliver.rs:1961), event-loop, files, https, keyring, login, modules, network
manager, pppoe, oci, pooler, scand, sound-recorder, system-monitor(-model),
system-settings, testkit, text-editor, update (floor.rs:41), varlink,
wayland; the testkit's and desktop-testkit's waits; testd's; ci's build-sweep,
test-programs, flakes, cloud-machine and the install scripts' `timeout`s.
The full per-line list is the sweep's output, kept with the round's notes.

Already counted in processor time or own time: confinement's `spin` attack
(`ProcessProfiling`), atomos-testkit run.rs (rule 35's own time),
ci/test-programs.py's cores.

Counts: 11 converted in this round (A.1: confinement, poll, board, mdns
browse and groups, engine upstream, syscall epoll, oci fetch, config
advisories, vault, archive tar) and the helper `own_time`; 3 B/HB with a
conversion proposed, not made (https tcp 664/667, watchdog 631, event-loop
interrupted x4); 5 in acceptance/QEMU or ci files proposed (reproducible,
desktop boot, judge-times, alarms and shipped, zfs_built); ~25 BA that
stay; ~40 LB that stay; 18 M; ~250 L.

### A.3 What stays open

Line numbers are the base's (6c081b26b).

| file:line | kind | disposition |
| --- | --- | --- |
| atomos-event-loop/tests/interrupted.rs:85, :122, :135, :162 | HB | **OPEN, high risk**: 20/20 failed under the one-CPU load (`waited 1.01 s` < 2 s at :162; the stopper shell's status at :85; the joins at :122/:135). Cause: the stop must land while the wait is pending -- before the 1.5 s timer, inside the 1 s timeout -- and both the stopper shell and the test's own watcher thread must be given a processor for that. **Tried** (reverted): the watcher thread stops its own process itself (`kill_process(getpid, STOP)`) the moment it sees the thread in `epoll_pwait2`, a shell waits (builtins) for state `T`, sleeps and continues it, and the stop's length is measured (to the continuer's end) for `waited < held_for + timeout`. Green unloaded (3/3), but still 20/20 under the same load: `never waited: 202 ...` -- the dispatching thread was already in `futex` (joining), i.e. the watcher itself did not see the wait before the timer fired. So the precondition is the watcher's scheduling, which no redesign of the stopper removes. What remains: deadlines and timeouts long enough that no scheduling delay reaches them (the categories: 30 s a case, slow), or a measurement-style split (the stop-and-continue mechanism held by `epoll_pwait2`'s `EINTR` handling in a unit test of `Poll::wait` with a signal of the test's -- SIGCONT is not needed to produce EINTR from a stop, but a handled signal is, which the module's claim excludes). Left as it was: open. |
| atomos-engine/src/watchdog.rs:631 | HB | kept with reason: 0/20 before twice (one-CPU load); the watchdog judges the wall clock by design; the conversion would widen an allowance (a minute instead of a second), tried and reverted unproven. |
| atomos-https/src/tcp.rs:664, :667 | HB | kept with reason: 0/20 before (one-CPU load). Its shares are computed by the product from `deadline - now`; a load-free test needs the shares' fractions asserted on the pure `share()` and only order and "the last gets all that is left" on `connected` -- a test redesign, proposed. |
| atomos-escl/tests/client.rs:304 | BA | kept: 10x margin; `own_time` would make it exact but its wait includes the test server thread's queue. |
| atomos-dyndns/tests/https.rs:216; announced.rs:186 (oracle) | BA | kept (generous; the oracle's 65 s upper bound: proposal in A.2). |
| atomos-engine/tests/sandbox.rs:2342, tests/variables.rs:329, src/variables.rs:732/:760, src/watchdog.rs:603, src/snapshot.rs:838/:1045/:1094 | BA / L | kept: bounds the product applies, generous margins or categories. |
| atomos-oci/tests/fetch.rs:572; atomos-scand/tests/service.rs:1244; atomos-https/src/lib.rs:1228/:1877; atomos-ingress/src/program.rs:1014/:1021; atomos-cli/src/testing/qemu.rs:1290 | BA | kept (category or 10x margins). |
| atomos-event-loop/src/timer.rs:301 | HB (30 s) | kept: needs a 30 s stall. |
| atomos-mdns/tests/browse.rs:44 | L | kept. |
| atomos-mdns/tests/pace.rs:75; atomos-sound-recorder/tests/recorder.rs:96 | OTHER | kept: load only loosens them. |
| atomos-cli/tests/acceptance/reproducible.rs:189 | B (QEMU/acceptance) | open: proposal -- count that the second build ran no step and fetched nothing; the minute to a measurement. A stage-3 test, not run in this round. |
| atomos-cli/tests/qemu.rs:390 / acceptance/desktop.rs (30 s from kernel start) | B (boot latency) | open: proposal -- the event order in the gate, the latency to desktop-bench's measurement. |
| atomos-cli/tests/common/guarding.rs:189 | BA (90 s) | kept. |
| atomos-cli/tests/acceptance/alarms.rs:438/:461/:467; shipped.rs:300/:301/:324; qemu/shipping.rs:116 | HB (host vs guest clocks) | open: proposals in A.2 (compare guest with guest). |
| atomos-cli/tests/acceptance/slots.rs:1521 | BA | kept. |
| atomos-modules/tests/zfs_built.rs:248 (network) | OTHER (ratio) | open: proposal -- count the kept build's steps. |
| atomos-modules/tests/kiosk.rs:541 | L | kept. atomos-modules/tests/networks.rs:1730 (unbound's 100 pauses): open; the same file's mended step is section 11's. |
| atomos-testd/** (timing.rs:92/:161/:106, answer.rs:2079, pages.rs:242/:258, tls.rs:744, forged.rs:319..., dhcp.rs:452, settling.rs:35, way.rs:16, starvation.rs:262/314) | various | listed only; proposals in A.2 (`own_time` for timing.rs:161; categories; starvation's KNOWN_WITHIN is a pause). |
| atomos-testkit qemu.rs:1409, run.rs:1084 | BA [qemu.rs excluded] | kept. |
| ci/judge-times.py:138 | B | open: the one gate-wide wall verdict; proposal in A.2. |
| ci/run-all.sh:11968 (fuzz seeds) | B | item 15, the fuzz helper's. |
| ci/test-programs.py:684/:838; flakes.py; run-all.sh deadlines | BA / L | kept. |
| Lower bounds (~40), measurements (18), liveness (~250) | LB / M / L | kept, listed in A.2. Note: two ignored measurements assert a wall bound (pppoe end_to_end.rs:297, interoperability.rs:268/:273): harmless while ignored. |

## Addendum (2026-12-22, M0.199): the desktop's boot latency

The appendix's open row for the desktop's 30 s from the kernel's start
(`atomos-cli/tests/qemu.rs` and `acceptance/desktop.rs`, class B) is
closed as it proposed: the desktop test waits for the compositor to serve
only within `Timeout::Boot`, a liveness bound, and says the time it saw,
judged by nothing (`atomos_testkit::timed::reached`); the time is a
measurement taken by hand on a quiet machine,
[measurement 0208](0208-the-desktop-s-time-to-serve.md), with its sample
count and spread. The event order the row also proposed -- the session's
apps after the compositor serves -- is the image's by construction and
needs no bound of its own: the apps' units are wanted by the session's
target, which a path unit starts once the compositor's socket is there,
and the compositor binds its socket when it serves
(`crates/atomos-modules/src/desktop.rs`, its module documentation and
`units()`); the test holds each app's window on the screen after it
served.
