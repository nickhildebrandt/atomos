# 0343 -- The fifth flake round: eight reds, each cause read before it was mended

**Date:** 2026-12-24
**Question:** Which causes stand behind eight tests that failed once in
several runs in the stage-2 logs of 2026-12-22 to 2026-12-24 -- the
Console's host service, the settings daemon's idle count, the compositor's
late frame, the vault's intermediate, the Clocks' timer fields, the test
kit's descendants and its busy executable, the archive reader's listing
breaker -- and do the mends hold where the reds came from?
**Answer:** **Two faults of code that ships or that every test leans on,
two of tests, two already taken by other lanes, one not reproduced and
now said by line, one cause not proven; each mend held 400 runs, 8 at
once, plain and instrumented.**

- The Console's host service read the bus's "nobody holds that name" as an
  answer of the wrong shape (section 1): a fault of the program.
- The test kit's `descendants` lost a living child while siblings ended
  (section 6): a fault of the helper every caller leans on, the kernel's
  own word for it in `fs/proc/array.c`.
- The vault's test verified a leaf at `time(2)`'s second, a tick behind
  the second it was issued at (section 4); no program of atomos issues
  that way.
- The test kit's own busy-file test held its file through a descriptor of
  the test process (section 7).
- The compositor's late frame is passageclock's, on the test's clock
  (section 3).
- The settings daemon's idle line was not reproduced in 60 instrumented
  runs; the coverage stage now names the lines it finds short (section 2).
- The Clocks' emptied field: the first suspect, the dialog's own focus at
  its second frame, was refuted; the test now says whether the field held
  the focus, so that the next red names its cause (section 5).
- The archive reader's listing breaker: processor time that load
  stretches unevenly across processors, judged by three runs; budgetpaired
  took the verdict, and the measurement here adds what removes the
  unevenness (section 8).

## Method

Every run on a build VM, from a checkout of the tree staged, under
`nice`; the 400-run loops ran each test program 400 times, 8 at once,
first plain and then built with the coverage stage's own flags
(`cargo llvm-cov show-env`, `-runtime-counter-relocation`, continuous
profiles). A mend counts only with a breaker: the old code put back,
staged, and the new test run against it.

## 1. The Console's host service: "no owner" is no misshapen answer

**Capture:** updatedeadlines' fifth stage 2, coverage run
(`coverage-failed-20261224T064521.log`): `it_serves_until_the_bus_ends`
exited 1 with "the service manager's answer to GetNameOwner is not of its
method's shape".

**Cause, read from the code:** the service takes its name first, then
subscribes to the manager and asks the bus who holds the manager's name
(`GetNameOwner`). `Connection::name_owner` answers `None` for the bus's
`NameHasNoOwner`, and `manager::subscribe` turned that `None` into
`Error::Unexpected`. The test ended the manager as soon as it saw the
service's name; where that fell after the manager had answered
`Subscribe` and before the service asked `GetNameOwner`, the bus said
nobody held the name.

**Mend:** the manager's unique name is the sender of the answer to
`Subscribe` itself, which the bus writes into every message it routes
(atomos-bus, `broker/mod.rs`, as `dbus-daemon` does): one call fewer, and
no second question that could name another connection or nobody. The test
asks the service a `Ping` before it ends the session: an answer comes only
from the service's loop, once it has subscribed and read the shells.
Every other caller of `name_owner` (the keyring, the network manager's
supplicant, the portal, the settings daemon, the notifications) reads
`None` as nobody; the compositor's callers read an error answer by its
kind first. No other place reads an error as a misshapen answer.

**Breaker:** `a_manager_that_leaves_once_it_answered_is_said_gone_by_the_bus_s_word`,
a manager that lets go of its name before it answers `Subscribe`. With the
old `subscribe` put back it fails: "...the service manager's answer to
GetNameOwner is not of its method's shape"; with the mend the service says
the bus's refusal, `ServiceUnknown`, of the next call it makes
(`ListUnitsByPatterns`): "the service manager could not be followed" --
subscribed to, its shells listed or watched -- where it said "could not be
subscribed to" of all three. An answer without a sender, which no bus
routes, is said as such (`Error::Unsent`), not as a misshapen answer.

## 2. The settings daemon's idle count: one line short, in no reproduction

**Captures:** `crates/atomos-settingsd/src/idling.rs has 1 uncovered lines`
in six lanes' stage 2 between 2026-12-22 19:37 and 2026-12-24 06:17
(laptoptests, movetool, kacknowledge, versioninimage, laptopharnessclaims,
updatedeadlines), always one line, never named: the coverage stage said a
count alone, and kept no export (`mktemp`, removed after the run). The
kept run directory of the one run that was its lane's last
(kacknowledge, atomos-build11) had been emptied by the time it was read.

**Reproduction:** 24 runs of the crate's tests under `cargo llvm-cov`
(atomos-build10), and 36 more with the stage's continuous profiles, three
loops at once on one VM: `idling.rs` was covered whole in all 60. The
lines reached fewest times -- 182 (`TimedOut`), 242 (a parked notification
let go at a restart), 303 (a registry event other than `global`), once a
run; 192 (a read that failed), three times -- are each reached by a test
whose order is fixed. What differs in the stage is the whole workspace's
run around them (decision 0139's continuous mode over every crate, and
the processes set apart by `atomos_ci::conservation`).

**Mend of the instrument, not of the cause:** `ci/coverage.py` now says
the lines a file is short by where the host's tests fall short of the
gaps or of a file on no list, as it said them for the machines' tests
already ("has 1 uncovered lines, and is on no list (lines 192): cover
them"), with two cases of its own self-check. The next red names its line.

## 3. The compositor's late frame: another lane's

`a_frame_shown_after_the_blank_it_was_aimed_at_is_counted_late` slept
200 ms on the wall clock. The frame clock aims a frame at a blank only
where the commit comes within half a refresh of the last presentation
(`should_update_now`, Mutter's rule); under instrumentation it came later,
the frame was drawn "now", with no target, and none could be late.
passageclock (ready 2026-12-24 09:21, tree 02313f99c8) puts every heads
and screen test on a clock the test holds and advances this one by twelve
refreshes; nothing of it is repeated here.

## 4. The vault's intermediate: `time(2)` a tick behind

**Captures:** pointergrab's stage 2 (`...085113-3765241.evidence`) and
oneidsandbox's (`...stage2-rest-20261224T035136-565991.log`):
"certificate is not yet valid (at depth 0 of the chain)".

**Cause, measured:** the test's leaf began at `SystemTime::now()`'s
second -- `clock_gettime(CLOCK_REALTIME)` -- and was verified at OpenSSL's
default moment, `time(2)`, which glibc serves on x86-64 from the vDSO's
coarse clock, updated at the timer tick. On atomos-build, 17.2 million
pairs of reads over 6 s (`clock_gettime` first, `time` after it): in
40,172 `time` was a whole second behind, up to 4.0 ms after the second
turned -- one tick of a 250 Hz kernel. A leaf issued and verified in that
window has not yet begun.

**The product:** every issuer of atomos backdates what it issues -- the
vault an hour (`authority.rs`, `SKEW`), the publish receiver 300 s, the
world of the test images its clock certificate by `BEFORE` -- so no
program verifies a certificate valid from the instant it issued it. The
Secure Boot db certificates begin at their making, and are judged by
firmware and the kernel's module loader, which read no validity dates.

**Mend:** the test names the moment: the leaf is issued from a second the
test takes once, and verified at it (`verify`'s `at`), and the `openssl`
oracle beside it is given the same second (`-attime`). **Breaker:** the
same leaf verified a second before it -- where `time(2)` could still be --
is refused, "certificate is not yet valid (at depth 0 of the chain)", the
captures' own words.

## 5. The Clocks' emptied field: a suspect refuted

**Capture:** pointergrab's coverage run (`coverage-failed-20261224T073642.log`):
`the_timer_fields_carry_and_start_needs_a_duration`, timers.rs:268, "an
emptied field leaves no duration" -- Start still sensitive after the
focused seconds field was emptied.

**The suspect:** `AdwDialog` (libadwaita 1.7.6, `adw-dialog.c:213`)
grabs the focus for itself at the second frame tick of its first map, a
tick no pending source of the main context says. **Refuted:** a test
that gave the seconds field the focus at the first frame the field was
mapped (frame 4), then let the window draw until it settled, found the
focus still there.

**What changed:** the test now asserts that the field took the focus and
still holds it before it empties it, so that a red names which of the two
it was -- the focus lost, or the duration said otherwise.

## 6. The test kit's descendants: a living child passed by

**Capture:** QA's rehearsal of 529f10fe10 on build16, coverage run: a
waiting `cat` the test had started was missing from a list of 22 of the
test process's descendants.

**Cause, read from the kernel:** each task's `children` list and the
tasks of `/proc/<pid>/task` resume, between two reads and between two
entries of one, by their position in a list that changes meanwhile:
`get_children_pid` ("We might miss some children here if children are
exited while we were not holding the lock, but it was never promised to
be accurate that much"), and `next_tid`, which ends the listing where the
thread just listed has ended, and `first_tid`, which then counts by
position. A test process of many threads that start and reap children
passes a living child by.

**Mend:** `descendants` reads every process `/proc` lists -- by number,
`next_tgid`, so that a process that lives while it is read is listed
whatever else ends -- with the parent its `stat` names, and follows them
down from the process. A test still finds only its own processes, by how
they came to be (CONTRIBUTING §5d rule 43, its wording amended); the
kernel's `CONFIG_PROC_CHILDREN` is no longer needed, and `listed()` went.

**Breaker:** `a_waiting_child_is_listed_while_siblings_started_before_it_are_reaped`,
a waiting child started after 160 siblings waiting on their input; once
the test has looked a first time, a thread closes and reaps them one by
one while the test looks again until the last is reaped. With the old
listing put back, 3 of 40 runs failed on atomos-build15 at a load of 176
to 195 ("look 114: [...] lacks ..."); a first form, the siblings short
and timed, failed 4 of 40 with 160 of them and 1 of 40 with 48.

**A second proof, of the other half of the cause** (testleftovers, the
same day, found apart; laid here by the coordinator's ruling of
2026-12-26): a process's list read through every thread of it lost a
child to a thread that ended meanwhile -- `next_tid` ends the walk where
the thread it stands on has ended -- in 102 of 60,000 looks on
atomos-build12, threads ending at moments spread over 0.4 ms while
another read the list of the process that had started the child (its
test's own words; the run's capture is not in its commit, so how the
looks were divided is not said here). That block mended it by
reading the starting thread's own list; the walk by parents mends it as
well, and stays the one way (CONTRIBUTING §5d rule 43).

**Cost:** a listing reads every process's `stat`: 200 listings on
atomos-build13, 10,149 processes, took 158 ms at the median, 200 ms at
the 95th percentile and 303 ms at most. Its callers ask once per
question -- the sandbox's watcher every 10 ms while it waits for its held
program, which a listing now outlasts -- and none in a tight loop; the
module says the cost for the next caller.

## 7. The test kit's busy executable: the test broke its own rule

**Capture:** foldh's `affected` on 4b7311f91c:
`a_file_another_process_holds_open_for_writing_cannot_be_started_under_any_name`,
"startable once nobody holds it: ETXTBSY".

**Cause:** the test wrote its program through the test process
(`written_in_process`) and opened it for appending in the test process to
hand it to its holder; a fork of another test thread in either window
carried a copy until its exec (rust-lang/rust#114554) -- the hazard
CONTRIBUTING §5d rule 36 names, in the module that keeps every other test
from it. **Mend:** the program is written by `executable::write`, and the
holder, `tee -a`, opens the file itself; the line it copies back says the
file is open. The test process never opens the file, so no fork of it
can hold it.

**Not the VMs' scanner:** Defender (mdatp) runs on the build VMs, passive,
its real-time protection off since 2026-12-23; and the kernel refuses an
`execve` as busy only for a file open for writing (`deny_write_access`),
which a scanner's read never is.

**No breaker:** the hazard is a fork of another test thread between its
`fork` and its `exec`, a window no test holds open without code run in
the child before `exec` (`pre_exec`, unsafe, which CONTRIBUTING §3 does
not admit here). The mend removes the descriptor the window carried; the
loops below are its evidence.

## 8. The archive reader's listing breaker: processor time is stretched unevenly

**Captures:** four lanes' `affected` and coverage runs
(securitygaps T092107, appmotion T082407, boundeddecoder T090912,
requirementshares T060900): `listing_keeps_nine_tenths_of_the_speed_in_process`,
`budgets.rs:168`, "a listing done twice through the reader was counted
within the budget" -- the breaker's three paired runs at medians of 92 %
to 113 %, where half the single listing's 127 % to 139 % was due.

**First suspect, refuted:** the test counts its readers by each thread's
`children` list, the lossy listing of section 6. Every count printed:
each reader the test started was counted in every run, alone and eight
instances at once -- no reader ends while the test lists them, so the
listing loses none here.

**Cause, measured** (atomos-build, the counts of each paired run printed;
their log, 52637 bytes, SHA-256
`69d45482f041fec530fe207b5f230bdba81f64c21f5c132252e4686fbd225d85`, is not
in the repository): a process's processor time under load is its floor or
1.6 to 1.85 times it (the listing in the engine's process: 38 ms, or 70),
in episodes that differ from processor to processor and change within a
run. A run's four counts -- the engine alone and through the reader, on
the whole archive and on its half -- meet different episodes, on different
processors, and the whole less the half magnifies the difference: single
runs read 16 %, 27 %, 166 %. Alone the breaker read 60 %, its three runs
59 % to 61 %.

**What removes the unevenness:** the test's threads, and with them the
helper launcher's thread and the readers it starts, which inherit its
mask, held to the one processor the test thread is on
(`sched_setaffinity`): alone, the shares read as unheld (126 % and 137 %
against 122 % and 138 %, the breaker 62 % against 60 %); eight instances
at once in three rounds, the plain listing's quartiles stayed within
122 % and 138 % in all 24 instances, where unheld they spread from 82 %
to 167 %; the Zstandard listing's within 128 % and 154 % in 22 of 24.
Single runs still meet an episode, and three runs do not outvote it: the
breaker's median of three read 41 % to 102 %, 80 % or more in 4 of 24,
and let the breaker through once (63 %, 102 %, 182 %). Held to one
processor the runs agree; how many decide is the sign test's below.

**Not built here:** budgetpaired (picturehang's 23ebe19793, not on
develop when this was read) judges a share and its breaker by a sign test
of fifteen to forty-five runs and lists the budgets as ignored in the
build measured for coverage; its appendix to measurement 0195 leaves "a
share of two processes that wake each other against one process alone"
as what no number of runs makes load-invariant -- the unevenness above.
Both findings went to that lane. The picture loader's first frame (169 of
140 ms in passwordlist's stage 2) has the same cause: its absolute budget
is judged where the one-minute load average reads quiet, which lags a
load that has just begun, and its overhead compares the helper with the
test's own decode on another processor.

## Loops

400 runs of each program, 8 at once, plain and instrumented, on the
mended tree -- the test kit, the Console's host service and the vault
again after the review's last changes (atomos-build15, -18 and -12):

| Program | Plain | Instrumented |
|---|---|---|
| atomos-console-host `program` (6 tests) | 0 of 400 failed | 0 of 400 failed |
| atomos-testkit lib, `processes::` and `executable::` | 0 of 400 failed | 0 of 400 failed |
| atomos-vault `authority` (17 tests) | 0 of 400 failed | 0 of 400 failed |
| atomos-clocks `window`, the timer fields | 0 of 400 failed | 0 of 400 failed |

The test kit ran besides with `run::` among it, whose tests start and
reap children on threads of their own beside `processes::`: 0 failed of
the 168 runs that ended before the loop was stopped at the run tool's
bound.
