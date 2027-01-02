# 0154 -- The flake hunt

**Date:** 2026-12-21
**Question:** Which of the workspace's tests pass only now and then, and on
what does each depend? And how often, under which conditions, must the
release tier's standing `flakes` stage run the tests to catch the next one
before it costs a block's gate?
**Answer:** **Eleven findings -- fifteen tests and the desktop test kit's
settling of a window -- depended on something a gate never varies: the
port the kernel hands a socket, the order tests run in, the caller's zone,
the umask, the scheduler. Each was mended at its cause and held to a count before and after** (table below); two of them
-- atomos-testd's zone and the Text Editor's scroll -- were the product's.
One test depended on the internet (its transcript now leaves the
machine's notes out); one meets a race inside GLib, one class needs a
short path, one stall under overload is accepts without a bound, and one
round's sandbox failures are unexplained: each is named, with a roadmap row
(below). The `flakes` stage runs 42 rounds, rotating six rows of thread
count, zone, umask and network, a quarter of the processors' binaries at
once, the oracles among them: about four and a half hours for the whole
workspace on 64 processors (the fix round, below).

---

## Why

In the night of 2026-12-20/21 three tests failed once each in three blocks'
stage-2 gates, none of them touching what the test read -- the Text
Editor's `recent_words` (its hour), atomos-syscall's broken pipe (a fork's
copy of a descriptor), and atomos-testd's starvation test ("index 284 of
60"). Each cost a gate round of about 45 minutes.

## Input and hardware

The tree of `d81f3e026` (develop), the hunt's fixes not yet in it. The
build VM atomos-build7: Azure Standard_D64ads_v7, AMD EPYC 9V45, 64 vCPU,
251 GiB, local NVMe RAID 0 (xfs), Debian 13, Linux 6.12.122, Rust 1.100.1.
Nothing else ran on it. The loops that reproduced single findings ran on
atomos-build5 and atomos-build2, which carried other lanes' gates
meanwhile (build2's load reached 146).

Two copies of the tree: `/srv/work/hunt/s` (a 16-byte root) and a root
84 bytes long, each made a Git repository of its own (a test of
`atomos-cli` reads the revision of the tree it runs in). Each built once:

```sh
cargo test --workspace --lib --bins --tests --no-run --message-format=json
```

460 test binaries, the mechanism stage's L1--L2 set; the oracles
(`--ignored`) were run by name where a finding pointed to them.

## The hunt's rounds

A round ran every binary once, as cargo runs it (in its crate's directory,
`CARGO_MANIFEST_DIR` set, `PROPTEST_CASES=256`), `par` binaries at a time in
a shuffled order, each under `timeout 2400` and `nice -n 19`, the round's
conditions set for all of them. The scripts lie beside this record, the
lab's as it ran, with cargo's environment file named from `$HOME`:
[build.sh](0154-the-flake-hunt/build.sh) built a tree and listed its
binaries, [round.sh](0154-the-flake-hunt/round.sh) ran one round, and
[campaign.sh](0154-the-flake-hunt/campaign.sh) the rounds of
[rounds.tsv](0154-the-flake-hunt/rounds.tsv) in turn. They were laid in
`/srv/work/hunt` beside the two trees, the paths they name, and started
there as a user unit: `bash build.sh /srv/work/hunt/s && bash build.sh
<the long root campaign.sh names> && bash campaign.sh
/srv/work/hunt/rounds.tsv <out>`. Each round's conditions, summary and
failed binaries are in [campaign/](0154-the-flake-hunt/campaign/). A
round's conditions verbatim:

| Round | Tree | Threads | `TZ` | umask | `TMPDIR` | par | Processors | Load | Clocks |
|---|---|---|---|---|---|---:|---|---|---|
| r01 | short | libtest's | UTC | 022 | short | 16 | all | -- | -- |
| r02 | short | 1 | UTC | 022 | short | 48 | all | -- | -- |
| r03 | short | libtest's | Pacific/Kiritimati | 002 | short | 16 | all | 64 busy loops | -- |
| r04 | short | libtest's | Etc/GMT+12 | 022 | long | 16 | all | -- | -- |
| r05 | short | libtest's | UTC | 022 | short | 16 | all | -- | 20 s after boot |
| r06 | short | libtest's | Asia/Kathmandu | 022 | short | 16 | all | -- | ten years on |
| r07 | short | libtest's | UTC | 022 | short | 16 | 0-7 | two writers, `O_DIRECT` | -- |
| r08 | long | libtest's | UTC | 022 | long | 16 | all | -- | -- |
| r09 | short | 1 | America/St_Johns | 002 | short | 48 | all | both | -- |
| r10 | long | 1 | Australia/Lord_Howe | 022 | short | 48 | all | -- | -- |
| r11 | short | libtest's | Europe/Berlin | 022 | short | 24 | all | both | -- |
| r12 | short | libtest's | UTC | 002 | long | 16 | 0-3 | -- | -- |
| r13 | long | libtest's | Pacific/Kiritimati | 022 | short | 16 | all | busy loops | 20 s after boot |
| r14 | short | libtest's | Etc/GMT+12 | 022 | short | 32 | all | writers | -- |
| r15 | short | 1 | UTC | 022 | long | 64 | all | busy loops | -- |
| r16 | short | libtest's | America/Los_Angeles | 002 | short | 16 | all | -- | ten years on |
| r17 | long | libtest's | UTC | 022 | short | 16 | 0-15 | both | -- |
| r18 | short | libtest's | Asia/Kathmandu | 022 | short | 16 | all | busy loops | -- |
| r19 | short | libtest's | UTC | 022 | short | 16 | all | -- | -- |
| r20 | long | 1 | Europe/Berlin | 002 | long | 48 | all | busy loops | -- |

A long `TMPDIR` is 86 bytes. "Clocks" is a time namespace (`unshare --time
--monotonic --boottime`, made as root and entered as the user): the
monotonic and boot clocks reading 20 s, as on a machine just booted, or ten
years more than they do.

Each round's time, and the binaries that failed in it (the long
temporary directory's and the long tree's failures, every run, are the
class below; the rest are the table's):

| Round | Took | Failed binaries, by cause |
|---|---:|---|
| r01 | 118 s | umask (1); the view's jump (1) |
| r02 | 328 s | errno (1); umask (1) |
| r03 | 165 s | zone (1) |
| r04 | 95 s | path length (24); umask (1); zone (1) |
| r05 | 125 s | umask (1) |
| r06 | 113 s | zone (1); umask (1) |
| r07 | 277 s | umask (1); kiosk (1); settled window (1) |
| r08 | 91 s | path length (26); umask (1) |
| r09 | 616 s | internet (1); errno (1); zone (1) |
| r10 | 328 s | path length (2); errno (1); zone (1); umask (1) |
| r11 | 202 s | zone (1); umask (1); settled window and a start's bound (1) |
| r12 | 443 s | path length (25) |
| r13 | 205 s | path length (2); zone (1); umask (1) |
| r14 | 2441 s | the overload's (11, below) |
| r15 | 780 s | path length (24); errno (1); umask (1); the sandbox (2, below) |
| r16 | 122 s | zone (1) |
| r17 | 231 s | path length (2); umask (1); settled window and a start's bound (1); settled window and the provider's refusal (1) |
| r18 | 166 s | zone (1); umask (1) |
| r19 | 118 s | umask (1) |
| r20 | 782 s | path length (26); errno (1); zone (1); umask (1) |

The causes, as the table below names them: umask, the Archive Manager's
modes; errno, std's `statx` probe; zone, `date` in the caller's zone;
kiosk, the program that ended before the claim came to it; the view's
jump, the Text Editor's scroll to the cursor; settled window, the test
kit's two equal frames before an idle that queues a layout; a start's
bound, the Text Editor's launched program; the provider's refusal, the
Sound Recorder's pause; internet, the transcript that asks
9.9.9.9; path length, the class below. Round r14 (Etc/GMT+12, I/O load)
ran while a reproduction of the kiosk finding loaded the same VM to a
load of 107, and is left out: atomos-https's library tests stalled past
a minute there and failed, and its `interrupted` test did not end -- see
below.

## What failed, and why

Each finding was reproduced in a loop of its own, its cause read from the
failing run's output, and the fix held to the same loop. "Base" is the
tree of `d81f3e026`; "fixed" the hunt's tree.

The loops' scripts lie in [0154-the-flake-hunt/](0154-the-flake-hunt/) as
well, as they ran: `ports.sh`, `kiosk.sh`, `synproxy.sh`, `synproxy2.sh`,
`texteditor.sh` to `texteditor3.sh`, `jump.sh` to `jump3.sh`, `empty.sh`,
`empty2.sh`, `emptyloop.sh`, `stats.sh`, `critical.sh`, `sandbox.sh`,
`sound.sh` and `sound2.sh`. Each runs copies of one test binary at once on
a few processors; some first instrument a copy of the tree under
`/srv/work/hunt-dev/`, the paths they name. `critical.c` is the library
preloaded for the GLib critical's stack.

**Not reproducible:** the hunt's outputs beyond the rounds' summaries --
the logs of the binaries that failed in a round, and each loop's counts and
logs -- lay in the build VMs' scratch directories, which were not kept, and
so did the copies of the tree the loops ran in, synced from the hunt's
worktree as it stood at the time. The instrumented runs' lines the Text
Editor's findings were read from (`evidence.txt`, 1,547 bytes, SHA-256
`0ad040be945d61c086306b1d96b12fd309b4e938676580a1ce4e4d47e82aabf3`) are not
in the repository either: they hold a letter outside ASCII, which the
repository's text refuses. The counts stand as the loops said them.

| Test | Failed in | Cause | Fix | Base | Fixed |
|---|---|---|---|---:|---:|
| atomos-testd `probe::starvation::tests::the_flood_said_is_its_counts_and_a_flood_that_failed_says_why` and `a_flood_is_sent_to_the_client_s_card_and_its_offers_taken` | a gate's coverage run, 2026-12-21 ("index 284 of 60") | `probe::forged`'s tests stand a datagram socket in for a raw one and sent their forged SYNs -- 60 bytes each, `segment::SYN_LENGTH` -- to the port number of a TCP listener, which no UDP socket held; the kernel had handed that number to the starvation test's client, which read a SYN as the flood's frame. The client also answered on for 400 ms after the flood's socket closed | the forged tests bind a datagram socket at the listener's number and hold it (`machine()`), and read that the SYNs reach it; the client is connected to the flood's socket and ended before that closes; a regression test sends the client a stray SYN | 9 of 200 | 0 of 400 |
| atomos-syscall `errno::tests::the_last_errno_is_the_one_the_failed_call_set`, `raw::tests::a_failed_result_is_the_errno_the_call_set` | r02, r09, r10 (one thread) | each set errno by a failed `std::fs::metadata`; after the first such failure of a process, std asks the kernel whether `statx` is there with null pointers, which leaves EFAULT in that thread's errno -- whichever test met it first, every run of one thread | the C library's own `statfs`, after which nothing runs | 5 of 5 | 0 of 3 |
| atomos-testd `answer::tests::the_zone_this_machine_is_in_is_asked_of_the_c_library` | every round whose zone was not UTC | the claim ran `date` with the caller's `TZ`, which then answered for the machine's zone | `date` for the machine's zone runs with `TZ` taken out (`dated`), held by a unit test | every such round | 0 of 2 zones |
| atomos-archive-manager `tests/window.rs` (the properties golden, then the window tests after it) | every round of umask 022 | the project the archive is made of was written under the test's umask, and a tar member keeps its mode: the archive was a byte longer than its golden | the files and folders are given 0664 and 0775 | every such round | 0 of 1 (umask 022) |
| atomos-config `tests/expectations` `kiosk::the_page_is_claimed_shown_by_a_browser_of_the_account_s_with_its_address`, `kiosk::an_application_is_found_by_its_program_behind_an_interpreter_and_with_a_space` | r07 (eight processors, I/O load) | the program the claim looks for slept 30 s; the claim looks through every process of the account in turn, and on a loaded machine had not come to it when it ended | the program reads its standard input, which the test holds, until the test ends it | 32 of 32 (32 at once on two processors) | 0 of 32 |
| atomos-modules `filtering::a_flood_of_forged_syns_fills_no_table_and_a_client_still_connects` (an oracle; the coordinator's report from a lane's gate) | -- | the SYN asked "under the flood" was sent by another process than the flood; the threshold is a token bucket of 68 a second, refilled by any pause of the flood's of 15 ms, so on a loaded machine the listener answered it as below the threshold | the flood sends that SYN itself, right after its thousandth, and hears its answer between its own | 29 of 80 (eight at once on four processors) | 0 of 80 |
| atomos-text-editor `one_document_fits_the_smallest_size_and_is_drawn_wide` | r01, r07, r11; a gate's coverage run | the view scrolls to its cursor in an idle source of low priority once it is in a window -- and again whenever it is put in one: the window's `AdwMultiLayoutView` moves the page at the 600sp breakpoint, so the jump ran again as the test narrowed the window, against the text laid out at the old width (1 px, the golden) or at the new one, where a line wraps (21 px, the failure) -- which, on a loaded machine, came first. Read from the failing run with the jump's place and the adjustment logged (one of 24) | the jump is the view's first window's alone, so that a layout's move leaves the reader where they were; the regression test `a_view_put_in_a_window_again_keeps_where_the_reader_is` (base 3 of 3 fail); the golden blessed again, unscrolled | 1 of 48 (six at once on four processors); 4 of 264 logged | 0 of 192 |
| atomos-text-editor `the_window_speaks_german` (the desktop test kit's `picture::presented`) | the same loops | `presented` took two equal frames for a settled window. The reading, not proven (the fix round, above): an idle source ranks below the frame clock, and the Text Editor sets its view's overscroll from each new size in one, which queues a new layout. On a loaded machine, its frames due back to back, such an idle was not reached between the two frames, and the window was drawn with its layout pending -- GTK draws no widget whose allocation is not current: "the widget drew nothing of its own", though the window was mapped at 800 by 600 (logged). The pending layout itself was not caught in a log (none of the logged runs failed); the count is what holds it | what the main loop has ready runs before each frame is compared | 6 of 240 | 0 of 408 |
| atomos-text-editor `a_standalone_process_keeps_no_session` | r11; the same loop | a program the test started was given an answer's 30 s to show its window | a start's minute, as §5d rule 35 categorises it (also the first launch's) | 2 of 48 | no time-out in 192 |
| atomos-sound-recorder `without_a_sound_server_the_default_alone_is_offered` (`tests/window`), `the_microphones_follow_the_sound_server_or_leave_the_default` (`tests/recorder`, the same form) | r17 | the test made the tests' microphone provider refuse to start, paused 250 ms (500 ms in the other), and let it start again; the start is made on a thread of the recorder's own, and on a loaded machine came after: the microphone was listed. A provider still started by the test before is not started again, and so never refuses | each waits until the provider has let go, then for its refusal as the microphones hold it (`unavailable()` is `NoSoundServer`, told on the test's context since the provider is asked again after a refusal), before it lets it start again | 1 in the campaign (r17, both loads); 0 of 48 in a loop of six at once on four processors, which does not bring it back -- the mend is read from the failing run's output, not counted | 0 of 48 |
| atomos-cli `testing::building::tests::a_second_test_waits_for_the_prober_the_first_is_building_and_says_so` | the `flakes` stage's first trial, four threads a processor | the first locker let go after a pause of 300 ms, by which the second had not yet asked | the second says it waits; the kernel's `/proc/locks` lists it blocked; only then does the first let go | 1 of 3 rounds | 0 of 20 |

## The stage's rounds

A gate runs each test once. A test that depends on a condition fails in
the first round that has it; one that fails by chance, with a probability p
a round, is caught by n rounds with 1 - (1 - p)^n. 42 rounds catch 88 % of
failures at one round in twenty, 57 % at one in fifty and 19 % at one in
two hundred; 90 % at one in two hundred would take 460 rounds. The
conditions make a rare failure common: atomos-testd's stray datagram failed
2 of 42 runs, then 9 of 200, once the namespace's ephemeral ports were 64,
where a gate met it once in hundreds; the synproxy oracle failed 29 of 80
with eight at once on four processors and none of 80 alone. So the rows
are the conditions the hunt found tests depending on, and every binary
runs beside others. A crate the release did not change gets no round, and
a second run of a commit draws other orders (its seed is the commit and
the run's moment) -- the rounds of one release do not add to another's
for a crate that did not change.

The rows (`ci/flakes.py`'s `CONDITIONS`), in turn:

| Row | Threads | `TZ` | umask | Network |
|---|---|---|---|---|
| 1 | the processors | UTC | 022 | the machine's |
| 2 | 1 | Pacific/Kiritimati (UTC+14) | 002 | the machine's |
| 3 | four a processor | Etc/GMT+12 (UTC-12) | 022 | the machine's |
| 4 | the processors | Asia/Kathmandu (UTC+5:45) | 002 | the machine's |
| 5 | 1 | America/St_Johns (UTC-3:30) | 022 | the machine's |
| 6 | the processors | Australia/Lord_Howe (UTC+10:30, summer +11) | 002 | its own, 1,024 ephemeral ports |

Which reach which tests: libtest's binaries take all of a row. The atomos
Desktop's harness runs its tests on one thread whatever it is given, and
before the fix round gave its tests no `TZ` -- the zone rows reached none
of them; it keeps `TZ` now. The harnesses of `harness = false` take no
thread count. Left out of the rows: a long temporary directory, which fails
a class of tests by design today (below); and a time namespace, which needs
a user namespace of the tests' own and found nothing (r05, r06, r13, r16).

## The fix round (an independent review, 2026-12-21)

A review of the stage found it would fail falsely, and missed what moved
it to be built. Each finding was mended and measured on atomos-build9
(64 processors), the whole workspace with its oracles: M1, the six rows
once each; M2, row 6 twice.

- **Bounds per row.** A binary's bound was three times its first passing
  time, whatever the row: atomos-cli's tests take about 330 s on one
  thread, far over three times their time with libtest's threads, so every
  one-thread round would have cut them off. A bound is learnt per row now.
  In M1 the one-thread rounds took 392 s and 679 s, and cut nothing off.
- **The oracles.** The stage ran no `#[ignore]`d oracle, so the synproxy
  oracle -- one of the three flakes of 2026-12-20/21 -- was outside it. It
  runs every oracle group of its scope now (resolved by one function with
  the affected stage's, `oracle_group_resolved`), but those that reach the
  internet, named as left out. A group that names its tests leaves out the
  targets of `harness = false`, which run whole whatever they are asked; a
  crate's general group keeps them, as `oracle_tests` does, for the
  Desktop's harness takes `--ignored` and its oracles are there. Such a
  target then runs in two sets -- two builds, two files: the crate's group
  is built alone, the tests with the workspace -- and the stage never runs
  one test target twice at once: two copies of atomos-engine's sandbox
  tests found each other's programs, which carried the same word, among all
  of the machine's processes. The check runs M3 to M5 met just that, from
  outside: another block's copy of those tests, running on the same build
  VM, was taken for the stage's own (its processes read back from the VM).
  The sandbox-scan block has since mended the test, which now looks among
  its own descendants alone (§5d rule 43); the stage keeps one copy of a
  target at a time against the next test of the kind. A round is about 4,590 runs of binaries: 252 to 332 s with libtest's or four times
  the processors' threads, 392 to 679 s with one, 218 to 293 s in row 6.
- **A network of its own.** Row 6 is new: a user and a network namespace a
  binary, the loopback up, the ephemeral ports narrowed, every capability
  dropped before the test runs (`setpriv`). M1, with 64 ports, failed 19
  tests in nine binaries, none of them now and then: the build sandbox's
  set-user-ID `newuidmap` does nothing in a user namespace (atomos-engine's
  sandbox, offline and system tests, atomos-modules' policy), root is
  nobody there (atomos-syscall's root-owned /proc entry, atomos-testd's
  access control list), the machine's interfaces are not there
  (atomos-config's receiver-sandbox oracle), and 64 ports were spent by
  tests that open and close hundreds of connections (atomos-oci's fetch at
  any concurrency, atomos-testkit's listening). The first three kinds are
  listed in `ci/flakes-machine-bound.tsv`; the ports are 1,024. M2, row 6
  twice: one failure, below.
- **The pressure.** Each failure is said with the most the processors'
  pressure stall information said while its binary ran, and the load; one
  at 90 % or more is marked "under overload". M1's failures were at 0 to
  79 %.
- **Still running, and killed.** libtest says nothing of a test before it
  ends when it runs threads, but "has been running for over 60 seconds":
  that names a binary's last test cut off now. The review read an exit of
  137 as an out-of-memory kill taken for a time-out; measured, `timeout`
  never says 137 here: a binary something else kills, and one killed past
  its bound and the grace, `timeout` with it, both end by SIGKILL (-9). The
  stage tells them apart by the time.
- **Breakers.** `ci/flakes.py --breakers` runs the stage over fixtures --
  one failing under each kind of row alone, one slower alone, one hanging,
  one deaf to SIGTERM, one killed, one failing two ways, one that holds a
  test has no capability, two bound to the machine -- and the contract
  stage runs them in every gate, with two breakers of the shell's reading.
  The tool asks itself how it reads a binary's output, a plan and a
  pressure before every run. Each mend of the tool in this round was shown
  to fail one of them without it; the shell's half of the plan -- which
  oracle groups go in, and how -- has none but the stage's own run.
- **The settled window** (`picture::presented`). Its mend, what the main
  loop has ready run before each frame is compared, stays held by the counts
  alone: a test that stopped the process 50 ms right after the frame that
  queued an idle source -- the frames back to back, as the reading has it
  -- passed without the mend, 6 runs of 6. The mechanism is not known.

What M1 and M2 found beyond the review:

- **atomos-archive's `gnu_tar_and_bsdtar_list_the_owners_the_writer_writes`**
  (an oracle) failed in rows 3 and 5: GNU tar lists a time in the zone it
  runs in, and 2^34 s is the 30th of May 2514 at 01:53:04 UTC, the 29th
  west of UTC-1:53. Mended: the listing asks `--utc`, and the test holds the
  whole time.
- **atomos-confinement's `the_layers_are_laid_within_the_start_budget`**
  failed in row 4: three of 40 starts took 4.7 to 10.8 ms of the clock, at
  a pressure of 67 %, where the rest took 0.13 to 0.23 ms. A budget of the
  wall clock, met by the scheduler (roadmap M0.109); the flakes2 block,
  which mends the same file's CPU-limit test, met it 2 times in 72.
- **atomos-modules' `networks` lease-name breaker** (M1) and **`pair`'s Kea
  standby** (M2), each once in row 6 and in no other run (roadmap M0.108).
- **The documentation's transcript** failed in row 6, as the hunt said it
  would offline: the transcript of `docs/cli.md` now leaves out what
  follows the warnings with `...`, the notes a machine prints of the
  resolvers that do not answer it, as the page explains.

## Not mended here

- **The Text Editor's standalone process says a GLib critical at times.**
  `a_standalone_process_keeps_no_session` failed 27 of 456 runs, six at
  once on four processors with other loops beside, on "GLib-GIO-CRITICAL: check_unclosed: assertion 'flags &
  FLAG_INITIALIZED' failed" in the launched program's errors. Its stack,
  read through a library preloaded into the program that prints one at
  any GLib precondition and resolved against Debian's debug symbols for
  GLib 2.84.4: the D-Bus worker thread received a method call
  (`on_worker_message_received`, gdbusconnection.c:7887) and replied to it
  (`g_dbus_connection_send_message_unlocked`) while the connection's
  initialization had not yet been marked done. The call is the test's: it
  asks the program at its unique name for its window (`org.gtk.Actions`
  `List`) as soon as that name is on the bus -- which the bus gives at the
  program's `Hello`, before the program's main thread has taken the answer
  and marked the connection ready, the worker answering first on a loaded
  machine. A race of GLib's that any early caller meets; the test's mend
  asks the program only once its connection is known up -- a sign the bus
  gives of it (its statistics were read and give none plainly), or a name
  the standalone process takes after it is up -- a decision for the Text
  Editor's own block (roadmap M0.105).
- **atomos-engine's sandbox tests, and atomos-modules' policy test that
  runs the sandbox, failed in r15 alone** -- 64 binaries at once, one
  thread, a long temporary directory, busy loops: nearly every one with
  "/usr/bin/busybox in the sandbox: could not be started: No such file or
  directory" (dpkg in the other). Not in the four other rounds of a long
  temporary directory, nor at 48 at once; 64 copies of the sandbox tests
  at once on the same machine afterwards did not bring it back (they met
  one another instead: two tests look for a fixed word among all of the
  machine's processes, which copies of one binary share -- no gate runs a
  binary twice at once). Unexplained; a limit the 64 binaries met
  together is the lead, the engine's own block (roadmap M0.107).
- **`gtk_adjustment_set_value: assertion 'isfinite (value)' failed`** is
  printed in the Text Editor's window-test process in most runs; it fails
  no test (only the launched programs' errors are held quiet), and its
  source is not read yet.
- **atomos-https's tests stalled in r14.** Its library's TLS tests ran
  past a minute and failed, and `tests/interrupted.rs` -- which stops its
  own process while a thread reads -- did not end within twenty minutes,
  on a VM a reproduction of the kiosk finding had loaded to 107. The
  library passes under `TZ=Etc/GMT+12` alone (66 of 66); the zone is not
  the cause. The failures are an answer's 30 s passing at a load of 107,
  the overload's. That the binaries did not end is a defect of their own,
  read from the stalled threads' kernel waits: each sat in
  `inet_csk_accept` -- a helper thread's `TcpListener::accept` without a
  bound (`src/lib.rs:1036` to `:1881`, `tests/interrupted.rs:371`), whose
  client had already given up -- or in a test thread joining one. A
  failure there costs its binary's bound rather than its answer's 30 s;
  the mend, an accept bounded by `Timeout::Answer` as §5d rule 35 asks of
  every wait, is a block of its own with the workspace's 64 other accepts
  of tests without a bound (roadmap M0.106).
- **A temporary directory longer than about 60 bytes** fails, every run,
  the tests that bind a socket under the system's temporary directory by
  its path (rule 31's exception) -- atomos-dbus's `bus` and `refusals`,
  atomos-journal's notify test, atomos-testkit's and `atomos test`'s swtpm,
  atomos-keyring, atomos-compositor, atomos-update -- and the table widths
  of two transcript tests (r04, r08, r12). **A worktree whose path is 84
  bytes long** fails atomos-update's `tests/program.rs` and
  `tests/pushed.rs` the same way: their machine's root is under
  `CARGO_TARGET_TMPDIR`, and the fetcher's socket is bound and asked by its
  path there (r10, r13). Neither is a flake: each fails always, on such a
  machine. Rule 40's way, a socket reached by its name in a directory's
  descriptor -- or rule 31's, the directory under the system's temporary
  one -- mends it test by test, a block of its own (roadmap M0.110).
