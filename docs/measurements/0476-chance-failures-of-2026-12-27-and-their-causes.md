# 0476 -- chance failures of 2026-12-27 read to their causes: windows of time, a selection lost, a shared rename lock, a stale lock list

**Date:** 2026-12-28
**Question:** Which causes stand behind the tests that failed now and then
in the gates of 2026-12-27 -- under coverage, under load or in a flakes
round -- and behind the shared prober's stale cache, and what makes each
hold by construction, without a wider bound, a pause or a second try
(roadmap M0.534)?
**Answer:** **Every red read to a proven cause or mechanism; five of them
faults of the programs, the rest of the tests; all but one mended, none by
a wider bound; the one left (section 23) needs a seam in the product, and
a brief of its own carries it.**

- Faults of the programs, each a person's or a build's: the Files window
  lost its selection whenever its folder was read again, so the earlier
  versions' action was disabled when the test chose it (section 4); a
  closed Files window left its thumbnailers running (section 5); the
  monitors' reduction of a remembered set matched twins by connector, so a
  desk moved to another dock's ports fell to the automatic row (section
  12); the build's sandbox moved every file across directories, which
  serialises every build on the file system's one rename lock (section
  15); the shared prober's lock list was kept although the modules it was
  resolved for had changed (section 16).
- Faults of the tests: counts and measures ended by a window of time
  (sections 2, 3, 9, 10, 17), a wait for the wrong event or none (sections
  6, 7, 8, 11, 13, 14), a drawn input the reader refuses (section 14), a
  descriptor limit with a hole below it (section 10), a stand-in that read
  one client by another's readiness (section 13).
- The DHCP/ARP/PADI test's red is of trees without a3fa3fa6d57, which is
  on develop; its failure now names the card (section 1).
- The permissions strategy was already mended on develop by 7f7c92898bd
  (section 18).

The rounds' logs are not in the repository: the build machines' own
lines in them name the measuring account's home folder. The scripts that
made them lie beside the record.

## Method

Every run on a build VM from a checkout of the block's tree, under `nice`,
as measurement 0367's method: the test program built once and run as
copies, many at once (`xargs -P`); "under load": three `yes` per processor
beside the runs at the same `nice`; the load averages quoted as
`/proc/loadavg` said them. A run counts by its exit code and by its own "N
passed" line. "Under coverage":
`eval "$(cargo llvm-cov show-env --export-prefix)"` with
`-C llvm-args=-runtime-counter-relocation` added, as `ci/legacy.sh`'s
`coverage_measure`, **in a target directory of its own**: in the plain
`target/` cargo's fingerprints do not see the wrapper's flags and reuse the
uninstrumented test program (seen: the same program, the same digest);
every coverage round counted its `.profraw` files. Where the capture named
a test that left a process, the runs went through
`cargo xtask programs enter`, the stage that ends such a run with 125.
"Before" is the base, develop 2f720c3710d, its files as they were
(`git show HEAD:`).

**Hardware:** Azure build VMs atomos-build2, -3, -5, -7, -8, -10 to -14,
-16, -18, -20 and -21, each 64 virtual processors of an AMD EPYC 9V45,
251 GiB of memory, the build on XFS over local NVMe at /srv/work, Debian 13
with Linux 6.12.122+deb13-cloud-amd64; shared with other lanes' gates while
these ran.

**Command lines** (each as `bash -c '...'` there; `$OUT` a directory under
the block's `target/`, `$BIN` the test program built by
`cargo test --locked -p <crate> --test <target> --no-run --message-format=json`,
or `--lib`, its `executable`; `$N` the run's own count of tests):

```
for _ in $(seq $(( $(nproc) * 3 ))); do timeout 3000 yes > /dev/null & done   # under load
export CARGO_TARGET_DIR=$PWD/target/<strand>-coverage                        # under coverage
eval "$(cargo llvm-cov show-env --export-prefix)"
export __CARGO_LLVM_COV_RUSTC_WRAPPER_RUSTFLAGS="$__CARGO_LLVM_COV_RUSTC_WRAPPER_RUSTFLAGS"$'\x1f'"-C"$'\x1f'"llvm-args=-runtime-counter-relocation"
seq 200 | xargs -P 16 -I{} env LLVM_PROFILE_FILE="$OUT/prof/{}-%p-%m%c.profraw" \
    sh -c '"$0" --exact "$1" >"$2.{}" 2>&1 || echo "FAIL {}"' "$BIN" <test> "$OUT/run" > "$OUT/fails"
grep -l "test result: ok. $N passed" "$OUT"/run.* | wc -l                    # each run's own word
seq 200 | xargs -P 16 -I{} env TZ=Pacific/Kiritimati \
    sh -c 'umask 002; exec "$0" --test-threads=1 >"$1.{}" 2>&1 || echo "FAIL {}"' "$BIN" "$OUT/row2"
target/release/atomos-xtask programs enter - machine - -- "$BIN"            # a process left: 125
```

-P 16 alone, 32 or 64 under load. The rounds' scripts lie beside this
record, the lab's as they ran with a licence line added and the block's
tree, where two of them looked, made the repository's root
([chancereds3-keep/](0476-chance-failures-of-2026-12-27-and-their-causes/chancereds3-keep/),
[chancereds3-E/](0476-chance-failures-of-2026-12-27-and-their-causes/chancereds3-E/));
their logs do not (above); §15's sampler read each build's control group's
`cpu.pressure`, `io.pressure`, `memory.pressure` and `cpu.stat`, and every
thread's `stat` and `wchan`, by shell builtins every 0.1-0.2 s.

| § | Test | Before | After |
|---|---|---|---|
| 1 | atomos-syscall `net::tests::a_dhcp_discovery_an_arp_probe_and_a_padi_leave_by_one_card_which_alone_is_heard` | mended on develop (a3fa3fa6d57: 9 of 300) | 0 of 200 alone, load, coverage, coverage and load each |
| 2 | atomos-testd `a_flood_is_sent_to_the_client_s_card_and_its_offers_taken` | 2 of 200 under load | 0 of 200 alone, load, coverage, coverage and load each |
| 3 | atomos-ci `bench::tests::a_run_past_its_deadline_fails_as_its_version_fails` | 6 of 20 whole libraries at 256 threads under load | 0 of 200 alone, load, coverage each; 0 of 10 whole `bench::` at 256 threads |
| 4 | atomos-files `window` `earlier_versions_are_listed_by_day_restored_beside_the_file_and_put_in_its_place` | 2 of 400 plain, 1 of 400 coverage, under load | 0 of 200 plain, 0 of 200 coverage, under load |
| 5 | atomos-files `window`, thumbnailers left | 0 of 48 (not reproduced) | 0 of 48 plain, 0 of 48 coverage |
| 6 | atomos-xtask `hook` leaves `git maintenance` | one gate capture | 0 of 200 alone, 0 of 200 coverage |
| 7 | atomos-journal `ended_sender` leaves `cat` | 83 of 200 under load | 0 of 200 alone, load, coverage each |
| 8 | atomos-xtask `flakes` `the_job_ends_its_programs_when_the_run_ends_it` | 8 of 8 at four processors | 0 of 200 alone, load, coverage; 0 of 50 at four processors |
| 9 | atomos-console-host `the_service_ends_when_idle_and_refuses_a_name_another_holds` | 1 of 300 whole targets, coverage and load | 0 of 300 whole targets; 0 of 1,000 alone each way |
| 10 | atomos-compositor `prompt_exhausted` `a_question_whose_end_cannot_be_received_is_refused_alone` | 10 of 10 with a descriptor inherited at 50 | 0 of 2,000 plain and coverage under load; 0 of 200 with the descriptor at 50 |
| 11 | atomos-desktop-testkit `conformance` `a_context_menu_a_list_holds_is_said_cut_and_an_empty_one_as_empty` | 18 of 300 plain, 18 of 300 coverage, under load | 0 of 300 each; 0 of 200 alone each |
| 12 | atomos-monitor `dock` `whatever_the_dock_does_the_desk_settles_whole_and_every_window_comes_back` | the kept case red every run | 0 of 200 alone, 0 of 200 coverage |
| 13 | atomos-settingsd `sound` `a_socket_full_closed_or_reset_ends_the_session` | 22 of 1,600; 31 of 1,600 | 0 of 1,600 |
| 14 | atomos-config `roles` `the_unbuilt_finding_answers_any_catalogue_by_one_digest` | drawn by chance (about 1 in 1.1e7 names) | 0 of 200 each: alone, the round's row, coverage, both |
| 15 | desktop QEMU tests, "Build the image's caches" past 30 s | 15 of 26 builds at once under load | 0 of 23; 10.6-26.7 s |
| 16 | the shared prober's lock list kept across modules | refused "not as locked" | built anew; a test changes the modules between two asks |
| 17 | atomos-login `an_idle_connection_is_kept_and_one_silent_under_way_is_closed` | 1 of 300 plain, 3 of 200 coverage, under load | 0 of 300 load, 0 of 3,200 coverage and load, 0 of 200 alone each |
| 18 | atomos-permissions `properties` | mended on develop (7f7c92898bd) | -- |
| 19 | atomos-compositor `gtk` `a_gtk_menu_opened_by_its_key_again_and_again_leaves_its_window_taking_clicks_and_drags` | 63 of 300 and 10 of 300 under load | 0 of 300 alone, load, coverage, coverage and load each |
| 20 | atomos-ci seeds test, the `waits` input judged `Passes` | 0 of 200 (a chance of the kernel's accounting) | 0 of 200 alone, load, coverage each |
| 21 | atomos-clocks `stopwatch_face/mod.rs:532` covered by chance | -- | covered by a test of its own; 0 of 200 plain, 0 of 200 coverage |
| 22 | atomos-wayland `clients` `a_client_may_hold_its_bound_of_objects_and_not_one_more` | not reproduced (0 of 400 whole programs under load); one turn of its fill up to 351 ms of the thread's clock against a 250 ms budget | 0 of 200 plain, 0 of 200 coverage alone; 0 of 200 each whole under load |

## 1. The DHCP discovery, ARP probe and PADI: a frame before the link transmits

**Captures:** guestsfit's stage 2 (`coverage-failed-20261227T044255.log`
:36114-36117) and calcfractions' (`coverage-failed-20261227T043714.log`
:31327-31330): `left: 256 right: 0`, the forked child's words lost. Both
trees lack a3fa3fa6d57 "fix(testd): wait for a test card's carrier, and say
a child's panic", whose `wire::made` waits by
`atomos_testkit::card::transmitting` (REQ-NETLINK-9) where theirs waited for
`IFF_RUNNING` alone, so a first frame was dropped; its own message records
9 of 300 red before. No capture of this red exists on a tree that holds it.
**Mend here:** the failure names the frame and the card, `heard(socket,
card, what)`: "nothing heard of {what} on {card}".

## 2. The prober's flood: answers counted by a window of time

**Capture:** `foldtraino-flake-starvation-round03.log:795-796`,
`Starved { sent: 202, offers: 165, leases: 0, lived: 12s }, 367`. The
stand-in client answers every datagram: 367 = 202 offers + 165
acknowledgements, one for each request the listener made. Nothing was lost;
the listener had stopped reading. It counts until `start + lasting +
answered_within`, 200 ms of the wall clock in the test, and the client
answers its queue in order, so under load the acknowledgements came after
the window. Reproduced on the base: 2 of 200 under load, `194/165/0, 359`
and `198/0/0, 167`. **Mend:** `forged::handed_until`, the one reader of the
prober's packet sockets, ends when its socket is shut for reading and its
queue is read (before, such a socket spun until the deadline); a flood
ends at a number of addresses or at its time, whichever comes first
(`Starvation::addresses`; the shipped flood's 25,000 are its 2,500 a second
for 10 s, so it runs as before); the tests' flood has 10 addresses and
bounds of an answer's length, so its count alone ends it, and the client
shuts the flood's socket only once it has acknowledged every frame of it.
The tests assert exact counts: 20 sent, 20 offers, 20 leases, 40 answered.
Rounds of the module's 20 tests: 0 of 200 alone, under load, under
coverage, and 0 of 3,000 sustained under load plain and under coverage.
The prober's own window is unchanged.

## 3. The bench's deadline: a healthy run under the same 300 ms

The healthy version ran beside the hung one under the same 300 ms wall
clock, and a slow processor made it overrun: 6 of 20 whole libraries at 256
threads under load, "a: left 2, right 1" (the healthy version failed).
**Mend:** the deadline is proven by the hung run alone (`ran()` with an
`atomos` that waits for good: `Failed`, "ran past its deadline", after at
least 300 ms); that a failed run fails its version stays proven by
`a_timeline_that_does_not_read_fails_its_run_and_none_at_all_is_timed_whole`.

## 4. Files' earlier versions: the selection lost on a read again

**Captures:** every stage-2 capture of the named lanes (appsondemand twice,
ecosystemcargogo, frameaim, homedataset twice, screencast2, three of trains
K and U) fails at the same place, `tests/window/versions.rs:221`, the wait
for the dialog. **Cause:** after Restore the folder changes; its monitor
reads it again 250 ms after the change settles, and the read replaces every
item. `gtk::MultiSelection` keeps selected only items that stay, so the
selection empties, `win.versions` is disabled, and the test's activation,
where the read lands inside its `select()`, does nothing. A person meets the
same: any file saved beside a selection takes it away. **Proof:** a new
step in `browsing_reads_a_folder_again_once_it_changed` (select, write a
file beside it, wait until listed, assert the selection) fails on the base's
window code, `left: [] right: ["two.txt"]`, and passes after. The red on the
base: 2 of 400 plain (load 185 to 337), 1 of 400 under coverage.
**Mend:** each tab holds its selection by path and chooses it again, in
one `set_selection`, whenever the same place is read again; the files an
operation placed are selected once listed. The test waits for the restore's
end before it chooses.

## 5. Files' thumbnailers: a window's end ended none

**Capture:** `foldtrainy6-s2-affected.log:23116-23124`: 82 passed, then four
`atomos-files-thumbnailer` named by the stage, 125. The stage names a
process only where it is neither ending nor ended; a confined thumbnailer
has `PR_SET_PDEATHSIG(SIGKILL)` and reads as ending. So the four were
started and not yet confined when the program ended: a window's end ended
none of its helpers (each ran on a pool thread until its answer or its five
seconds). Not reproduced (0 of 48 whole programs, as foldtrainy's 0 of 10);
the cause is read from the code and the stage's rule. **Mend:**
`atomos_files_model::thumbnail::Stop`: a start and its note under one lock;
a stop sends `SIGKILL` to every running helper through its pidfd and starts
none after (`Error::Stopped`); the window's `dispose` stops its queue.

## 6. The hook test: git's housekeeping outlives it

**Capture:** `coverage-failed-20261227T063039.log:44060`, "left a process
running ... git maintenance run --auto --quiet --detach". The test commits
the workspace (29,180 files), and git 2.47's commit starts its housekeeping
as it ends. **Mend:** `atomos_testkit::repository::made`, the one way a test
makes a repository: `git init`, then `maintenance.auto false` and `gc.auto 0`
in the repository's own configuration. Every test `git init` moved onto it:
71 places in 38 files. Git's own trace shows a commit in a plain repository
starts `git maintenance run --auto`, and none in one made so.

## 7. The journal's ended sender: `cat` let go and not waited for

**Capture:** the same log :44477, `cat` left, 125. The test let the
orphaned `cat` go and returned before it had read its end. Reproduced: 83 of
200 under load. **Mend:** the reader says `cat`'s ID; the test takes it by
its pidfd while it lives (`atomos_testkit::processes::Followed`), lets it go
and waits for its end.

## 8. The flakes job's test: one program at a time when starved

**Capture:** `timecompared-gate-stage2-20261227T211911-179660.log:5420`, the
deaf program's `Timeout` in round 7, the starved row. The job runs
`available_parallelism / 4` programs at once, which honours the control
group's quota: starved, one; the parked program held the deaf one from
starting. Reproduced pinned to four processors: 8 of 8 hung. **Mend:** each
program runs by a job of its own; the job's behaviour is right.

## 9. The Console's host: a name the bus has not yet released

**Capture:** `coverage-failed-20261227T095638.log:17389-17393`, `left: 3
right: 1`. 3 (exists) comes only while another connection holds the name,
and the only other holder is the ended service, whose name goes when the
bus reads its connection's close -- after the thread's join, at the bus's
pace. Reproduced: 1 of 300 whole targets under coverage and load.
**Mend:** the test waits for the bus's `NameOwnerChanged` (`World::let_go`)
before it asks.

## 10. The compositor's exhausted descriptors: a hole below the limit

**Capture:** `criticalkept-gate-stage2-20261227T205221-3149158.log`
:19871-19876, `left: []`. The test set the descriptor limit to the count of
open descriptors less one; the kernel refuses a descriptor only where the
lowest free number is at or above the limit, so any hole below lets the
receive succeed. A descriptor inherited at 50 made it fail 10 of 10;
`strace -f -k` showed Mesa's threads closing descriptors of their own after
the session is made. 4,000 untraced runs did not repeat the capture: the
cause rests on the mechanism shown. **Mend:** the limit is zero, so every
new descriptor is refused, whatever the table holds.

## 11. The conformance check's context menu: measured before laid out

"the menu is 0 pixels high and its content 92": the menu was measured once
mapped, before its first layout. Reproduced: 18 of 300 plain and 18 of 300
under coverage, under load. **Mend:** the test waits for the menu's next
frame after the map (`atomos_desktop_testkit::wait::next_frame`), as layout
precedes paint in a frame.

## 12. The dock: a reduced set matched by connector

The case proberlink kept (`cc 3d9538f3...`) fails every run: with the lid
closed and a scale and primary set by hand on four monitors, the lid-closed
desk was shown reduced from them; moved to the dock's other ports, it fell to
the automatic row, and the other twin became primary.
`Remembered::reduced_to` matched the larger set's monitors by exact key,
while decision 0341 point 2 and REQ-DISPLAY-2 make twins one desk in their
connectors' natural order, as `correspondence` already matched them.
**Mend:** the reduction pairs twins by rank in natural order. A second case
the property then found showed the model too strict: one lone twin, either
connector, is shown alike and listed in another order; the model now
compares what is shown. Both cases are named tests.

## 13. The settings daemon's sound session: one client read by another's readiness

**Captures:** five logs of three runs, "waited in vain for the server gone".
Reproduced: 22 of 1,600; marked, 31 of 1,600, each red with exactly one read
of a client accepted in the same turn, none of the 1,569 passes with one.
The stand-in sound server polled the old client, accepted the new one, then
read the new one by the old one's readiness, and blocked for ever.
**Mend:** the stand-in accepts at the end of its turn.

## 14. The roles property: a role drawn as `null`

**Capture:** the flakes round's "expected a value here, and found ...". The
message is atomos-yaml's alone for a scalar that resolves as null; the
property wrote each drawn name plain, and `[a-z][a-z0-9]{0,8}` draws `null`.
The project is read from memory, so neither zone, umask nor a write entered.
**Mend:** both properties write names as text, quoted; a named case holds
that plain `null` is refused at its line and quoted `null` is a role.

## 15. "Build the image's caches": a rename lock every build shares

The failing runs had 26 desktop builds at once, not three
(`foldtrainu-r-qemu10.log:89-114`; the same in qemu8, train Y's qemu1 and
train K's with 28), and single builds on loaded VMs failed too (30.4 s,
30.0 s). Measured on atomos-build21, each build in a control group of its
own, pressure and every thread's `wchan` sampled:

| Builds at once | Load | The stage |
|---|---|---|
| 1 | none | 3.2 s |
| 3 | none | 3.2-3.4 s |
| 9 | none | 3.9-5.7 s |
| 3 | 192 `yes` | 6.4-8.4 s |
| 9 | 192 `yes` | 6.7-25.8 s |
| 26 | 192 `yes` | 6.9-39.5 s, 15 of 26 at the 30 s limit |
| 26, mended | 192 `yes` | 10.6-26.7 s, none at the limit (23 builds) |

The stage's own processor time is 1.8-2.2 s in every run, and `fc-cache`
sleeps about 2 s after writing; neither I/O nor memory stalled. In the
failed builds the sandbox sat in D state in `do_renameat2`: `kept.rs` moved
every staged file into the kept tree by a rename across directories, which
takes the file system's one `s_vfs_rename_mutex`, shared by every build on
the VM. 26 processes moving 3,000 files each under 192 `yes`, the median
process of two rounds (the slowest in brackets): 7.12 s and 6.98 s across
directories (9.08 s, 9.15 s), 0.59 s and 1.09 s within one directory, 0.80 s
and 0.56 s by a link and an unlink. **Mend:** the move across directories
has one way, `atomos_syscall_process::replacement::moved_across`: the file
is linked into the target's directory under a `.moving-` name, renamed
over its place within that directory, and its old name unlinked; a
`.moving-` name a stopped move left is swept. The kept tree moves by it:
1.53 s and 0.80 s (3.13 s, 3.20 s). With it, 26 builds at once (load 171 at
the start): the stage took 10.6-26.7 s, none past 30 s and none in
`do_renameat2`, in 23 builds; the other 3 stopped earlier at man-db's own
limit of 2 min 5 s. **No bound raised:** the stage's 30 s stands.

## 16. The shared prober: a lock list outliving its modules

The prober's lock list was taken away only when the prober's configuration
text changed, while its archive state is held to the release files the
modules ask for: a pin whose modules ask another release file met "the
modules are not those it was built with". **Mend:** the lock list is kept
under what it was built from, `prober/prober.inputs`, a digest of the
configuration and of `atomos_engine::upstream::asked_of` (every module's
outside); where it differs, the lock list goes and is resolved anew. A test
changes the modules between two builds.

## 17. The login daemon: a silence that was PAM's step bound

**Capture:** `s2aff-ec980b6bef.kept.log:29603-29606`, `Begin` answered
`Unavailable`: the test gave PAM's first step 100 ms, under load it came
late, and the daemon gave up without a word. Reproduced: 1 of 300 plain and
3 of 200 under coverage, under load. The daemon closed a silent connection
after the answer's and the step's bounds together, so the test could not
make the silence short without making PAM's step short. **Mend:** the
silence is a bound of its own (REQ-LOGIN-49, 150 s), PAM's step keeps its
own; the test gives the silence 100 ms and PAM the liveness bound. The
daemon gives a connection's place back before it closes it, so the test's
50 ms poll and its `ci/pauses.tsv` row go; a `Begin` given up on a late or
gone step -- a `Begin` or an `Answer` -- now says so in the journal, as
the catalogue message `authentication-step-missing`, which a test of its
own process asserts. That test's first form failed this change's own stage
2: its program, one test long, ended while the PAM module it outlasted,
`/bin/sleep 3`, still ran (status 125). The tests that give a module up
now hold it on two named pipes of their bed and let it go at their end,
reading the module's pipe to its end, which comes as the module's process
is gone; the daemon's own tests had met the same only by being longer than
three seconds.

## 18. The permissions strategy

Already done on develop by 7f7c92898bd: the strategy draws only the units
`Subject::unit` takes, and `app-mc3.service` is the named case of its
refusal.

## 19. The compositor's GTK drag: GTK's pace judged

**Captures:** seven since 2026-12-24, "dragged after the menu" or "before
the menu". In every red run the compositor granted GTK's move with the
button held; under load GTK asked only after five of the test's ten
motions, and the window followed the rest exactly, 30 of 60 pixels, where
the test asked for more than 30. **Mend:** the compositor says when it has granted a client's move
(`Desktop::is_window_moving`, a state its tests read as they read
`is_switcher_shown`); the drag goes past GTK's threshold, turns the session
with no input until the move is granted, then draws 60 pixels and asserts
the window moved exactly 60.

## 20. The seeds test's `waits` input

Two captures judged a single `sleep 1` `Passes`; the kernel's schedstat
account at times counts a whole sleep as a wait for a processor (measurement
0170). `ci/fuzz-seeds.py`'s own breakers prove the waiting rule as that
measurement made them (ten pieces, and an input ended at its deadline); the
Rust test keeps `busy`, which no load can make faster.

## 21. The Clocks' flush covered by chance

`stopwatch_face/mod.rs:532`, `flush`'s early return, was reached only where
the shutdown flush found nothing dirty. The restart test flushes a third
time with nothing changed and asserts the file is the one the last flush
wrote.

## 22. The Wayland client's bound of objects

**Capture:** train U's coverage on 83a9dff408
(`coverage-failed-20261228T000913.log:47731-47744`): `clients.rs:1695`,
`read: BrokenPipe`, the first fill of the client to three objects short of
its bound; the compositor had shut the client's socket. Below the bound, with
no failing handler and no protocol error, only the two ends by time can shut
a client -- the dispatch's deadline and its window -- and both read the
dispatching thread's processor clock. **Measured:** each turn of the test's
fill, 240 turns alone on atomos-build20: median 123.8 ms, at most 337.0 ms of
the thread's clock in a plain build, median 124.5 ms, at most 351.0 ms
instrumented, against `quota::DISPATCH_TIME`, 250 ms; the test's own doc had
called a turn "far from the deadline". On a loaded VM such a turn passes the
budget, and time, not the bound of objects, ends the client. Not
reproduced: 0 of 200 plain and 0 of 200 instrumented whole programs, 16 at
once under 192 `yes`. **Mend:** the test judges its client on a processor
clock of its own (`Served::charged`), which none of its requests moves, so
the bound of objects alone can end it; its pacing goes. The product's
budget is unchanged.

## 23. The Wayland client that never stops writing: read, not mended

`a_client_that_never_stops_writing_is_ended_once_a_dispatch_uses_its_budget`
failed beside §22's runs: 3 of 200 plain and 1 of 200 instrumented whole
programs, 16 at once under 192 `yes` ("the dispatch used 346.7 ms, bound
298.3 ms"; in one run `Overran { judged: used 270.8 ms }` with `covered`
65.5 ms, under half the budget). The deadline's thread looks in wall time
(`Instant::now()`, `Condvar::wait_timeout`, deadline.rs:383 and :653-660)
while the dispatching thread runs on, and under load it wakes late: the
account's mark due at 60 ms came at about 205 ms of dispatch time. The
bound deadline.rs:60-68 states holds on a machine that takes nothing. A
test cannot step that thread: on a processor clock of its own alone, 20 of
20 runs dispatched the whole backlog before the thread's first look. The
mend needs a seam in the product -- the deadline reading "now" from the
clients' injectable `Clock`, a wait a step of that clock ends, and a count
of the thread's looks a test can wait for -- carried by the brief
02-dispatchclock (the coordinator, 2026-12-28).

## Mended outside this measurement's change

Six reds of the same days were mended in commits of their own, made on
develop 8e9f68344f1 and routed to the trains whose pins met them, so that
each lands with the pin it turned red:

- testd's `threads.rs`, a line covered by chance: a test of its own;
- the zram test (`held.rs`, QEMU): the setup held as long as the swap;
- the text editor's drain: a strong reference dropped, not shadowed; and
  its large-files test and its failure text at `:853`;
- the compositor's retained test: its bound of the class `Timeout::Boot`;
- the compositor's `logind.rs:773`, covered by chance: a test of its own.

## What this does not settle

- Files' thumbnailers (section 5) and the compositor's exhausted
  descriptors (section 10) were not reproduced as captured; their mends
  rest on the mechanisms shown.
- §23's test stays red under load until 02-dispatchclock lands.
- Seen beside, not mended: Files' `browsing_searches_in_batches_and_says_when_cut_short`
  fails when 16 whole window programs run at once under 192 `yes`, on the
  base as after (17 and 18 of 48), a load far above a gate's.
