# 0123 — A close is not the moment, and a timeout is the program's

**Date:** 2026-12-20
**Question:** Three tests failed once and passed when run again, in four
lanes on 2026-12-20: `atomos-cli`'s
`publish::store::tests::one_command_uses_a_store_at_a_time…` under coverage
("not let go within 0 seconds"), `atomos-testkit`'s
`a_client_s_end_is_closed_the_moment_its_close_returns_…` (`Some(7668622)`
where `None` was asserted), and `atomos-cli`'s
`every_variant_is_read_as_atomos_test_reads_it`, which saw `atomos admin
init` end with no output at a load of 80 to 106 on 16 processors; and a
fourth under coverage in the netman lane's stage 2: `atomos-sound-recorder`'s
`a_cancelled_recording_asks_and_resumes_or_is_deleted` (`window.page()`
`"recordings"` where `"empty"` was asserted, and the window it left failing
`the_application_opens_one_window_and_quits` after it); and two more the
same day: `atomos-syscall`'s `the_boolean_options_and_linger_are_taken`,
whose IPv4 bind was refused (`EADDRINUSE`) in the netman2 lane's coverage,
and the Sound Recorder's `a_sink_that_refuses_is_said`, its toast not come.
What made each fail, and what holds?
**Answer:** **Two of them assumed that a close lets a file go; the third
bounded a program's work by the clock, and fails so at a machine's load --
reproduced, though what its own machine waited for then is not known.** A `close(2)` takes the descriptor out of the
process's table; the open file goes with its last reference, and on the
build machines two kinds of process hold references a moment longer: a
program another test thread starts, which carries a copy of every
descriptor until its exec, and Microsoft Defender's agent, whose
`ebpf_poll` thread reads `/proc/<pid>/fd/<n>` of the tests' processes as
they connect -- in 88 of 500 runs of the socket test it read that test's
descriptors, its client's socket among them. A lock held by such a copy is
still held, so the store's lock was not free again at once; a socket held
by one is still open, so the kernel said the client's end was open after
its close. With every copy of the lock's descriptor held 5 ms by another
process, the store test failed 50 times in 50; let go by `LOCK_UN` on
drop, it passed 200 in 200 under the same. With `/proc/<pid>/fd` read
without pause by eight threads, the socket test failed 18 times in 2,000;
asked of the process's descriptors instead, 0 in 2,000. And `atomos admin
init` is an Argon2id derivation, 1.5 s of a processor: reproduced beside
forty busy programs on its processor, it took the whole 60 s of `Timeout::Start` by the
clock and was killed with nothing said, while its own time -- the clock
less its wait on the run queue -- stayed at its work's: 1.29 to 1.37 s of a
1.25 s loop at one to twenty-one programs a processor. The Sound
Recorder's list watched a directory that was not there yet -- a person's
first recording makes it -- and GLib, which then watches its parent, sees
it made but not what is put in it until it looks for it again, seconds
later: the cancelled recording's file, which the list's first reading had
caught, was deleted unheard, and stayed listed. On a processor beside four
busy loops the test failed 161 times in 200; waiting for the empty page
instead of asserting it, still 171 in 200, each after the whole 30 s. With
the directory made before it is watched, and a file the monitor saw leave
during the listing not listed by it after, 4 in 400 failed still, a step
earlier: the recorder is idle as it asks GIO to delete the file, and the
test looked at the directory before GIO's thread had. Waiting for that too,
0 in 400. And with the directory there from the start, the first listing
now often reads a first recording while it is written -- as it always
could where the directory was there before -- and two tests took that
entry for the kept one, which replaces it a moment later: the whole window
binary beside four busy loops failed 15 runs in 32
(`the_menu_s_format_is_the_next_recording_s`, its profile `None`; once
`a_recording_is_paused_resumed_kept_and_named`, the row it waited on gone).
They now wait for the kept recording: 0 in 200 each, and the whole binary
38 runs in 40. The two that failed were `a_sink_that_refuses_is_said`, its
toast not come within 30 s -- a flake of its own, 1 in 200 run alone
beside the same loops. **Its cause is GStreamer's:** `uridecodebin3`
1.26.2 starts its source on its way to PAUSED before it brings its
`decodebin3` there, and a stream that reaches the decoder while it is still
READY is pushed into an element that refuses it as flushing; the source's
queue stops for good, the recording never prerolls, and nothing is said --
not the sink's failure either, which comes only once data reaches it. 6
plays in 1,280 stalled so under load, each the same; with the decoder
brought to PAUSED as the source is set up, 0 in 2,560. And the IPv6-only
socket's port was given with no look at IPv4: beside 8,000 sockets bound to
port 0 on 127.0.0.1 the test failed 115 times in 200, the share of the
ports of their parity they held; binding no port it was given, 0 in 400.

The variants test's own failure is not explained by this: the mechanism
that fails a program at a machine's load is fixed and reproduced, but the
gate's load predicts some ten seconds, not sixty, and a run that overruns
now says its delay accounting, so that the next one is read.

---

## Input

The tree of branch `fix/flaky-tests` at `766f46fe`, and the same with this
block's changes, built on the build machine as `cargo test --no-run` builds
it (debug, the workspace's `x86-64-v3`). The test binaries:

- before: `held-ed03d13b3526faae` (`atomos-testkit`'s `tests/held.rs`),
  `atomos-9ef8fd13d43d23b5` (`atomos-cli`'s unit tests),
  `variants-18fa4f30c13e136f`;
- after: `atomos_testkit-9003a546321531fc`, `atomos-b9fded087b83ce55`,
  `variants-0eb108bf6e3134f8`. Built before review added the clock's
  ceiling, the kill of a process group and the bounded read of what is
  said, and before the rebase onto develop at `6a89bd54` merged the
  block's runner into develop's `atomos_testkit::run`; how it counts a
  program's own time, which these runs measure, is the same.

## Hardware

atomos-build5: an Azure `Standard_D64ads_v7`, AMD EPYC 9V45, 64 vCPU,
251 GiB, Debian 13, kernel `6.12.122+deb13-cloud-amd64`
(`CONFIG_PROBE_EVENTS_BTF_ARGS=y`, `CONFIG_SCHEDSTATS=y`), Microsoft
Defender for Endpoint running as its policy deployed it (`wdavdaemon edr …
--edr_startup_mode slim`), other lanes' gates running beside, load 7 to 54
before the runs below added their own.

## Method

**Who reads a process's descriptors.** A kprobe on `proc_fd_link`, the
kernel's reading of a `/proc/<pid>/fd/<n>` link, which holds the file from
its `fget_task` to its `fput`, in a tracing instance of its own:

```sh
T=/sys/kernel/tracing
echo 'p:flakes/fdlink proc_fd_link pid=dentry->d_parent->d_parent->d_name.name:string fd=dentry->d_name.name:string' >> $T/kprobe_events
mkdir $T/instances/flakes
echo 1 > $T/instances/flakes/events/flakes/fdlink/enable
# ... the runs ...
echo 0 > $T/instances/flakes/events/flakes/fdlink/enable
cat $T/instances/flakes/trace
```

and the same with `proc_readfd_common`, a listing of `/proc/<pid>/fd`.
`pid` is the process whose descriptor is read, `comm` in each line the
reader. The socket test's process ids were kept as each of 500 runs started,
and the trace's lines for them counted.

**Who closes a socket.** A kprobe on `tcp_close` with the local port, the
remote address and the state (`sk->__sk_common.skc_num`, `skc_daddr`,
`skc_state`), filtered to `127.0.0.1`, over 3,000 runs of the socket test:
11,996 closes by the test's own thread, 4 by a task gone before the trace
was read.

**A copy held, as a fork or an agent holds one.** `fdholder.py` starts the
test and, while it runs, takes a copy of each of its descriptors whose link
names the lock (or `socket:`) through `pidfd_getfd(2)`, holds it 5 ms and
closes it -- the parent may, under Yama's `ptrace_scope` 0 or 1:

```python
import ctypes, os, subprocess, sys, time
match, hold = sys.argv[1], float(sys.argv[2]) / 1000
command = sys.argv[sys.argv.index("--") + 1:]
libc = ctypes.CDLL(None, use_errno=True)
child = subprocess.Popen(command, stderr=subprocess.PIPE)
pidfd = os.pidfd_open(child.pid)
taken = 0
while child.poll() is None:
    try:
        fds = os.listdir(f"/proc/{child.pid}/fd")
    except OSError:
        break
    for fd in fds:
        try:
            if match not in os.readlink(f"/proc/{child.pid}/fd/{fd}"):
                continue
        except OSError:
            continue
        copy = libc.syscall(438, pidfd, int(fd), 0)  # pidfd_getfd
        if copy >= 0:
            taken += 1
            time.sleep(hold)
            os.close(copy)
sys.stderr.write(child.stderr.read().decode(errors="replace"))
sys.stderr.write(f"copies taken: {taken}\n")
sys.exit(child.returncode)
```

**An agent's reads, without pause.** `fdhammer` starts the test and reads
the links of its descriptors 3 to 31 on eight threads until it ends:

```c
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/wait.h>
#include <unistd.h>
static pid_t child; static volatile int done;
static void *hammer(void *arg) {
    (void)arg; char path[64], link[256]; unsigned long reads = 0;
    while (!done) for (int fd = 3; fd < 32 && !done; fd++) {
        snprintf(path, sizeof path, "/proc/%d/fd/%d", child, fd);
        if (readlink(path, link, sizeof link) > 0) reads++;
    }
    return (void *)reads;
}
int main(int argc, char **argv) {
    int threads = atoi(argv[1]); char **command = argv + 3;
    child = fork();
    if (child == 0) { execv(command[0], command); _exit(127); }
    pthread_t t[64];
    for (int i = 0; i < threads; i++) pthread_create(&t[i], 0, hammer, 0);
    int status; waitpid(child, &status, 0); done = 1;
    for (int i = 0; i < threads; i++) pthread_join(t[i], 0);
    return WIFEXITED(status) ? WEXITSTATUS(status) : 128 + WTERMSIG(status);
}
```

(`gcc -O2 -pthread`; run as `fdhammer 8 -- <test binary> --exact <test>`.)

**A program beside busy ones.** `taskset -c <cpu>` on the test and on `n`
loops `sh -c 'while :; do :; done'` at `nice -n 19`, so that the program and
the loops share one processor (or four). The time each `atomos` call took
was read through a script put in place of `target/debug/atomos` that timed
the real one; where the variants test spends its processor, by `perf record
-e cpu-clock:u -F 199` over a run.

**Own time.** A loop of 30 million additions in Python, pinned beside `n`
loops on processor 63, its `/proc/<pid>/schedstat` read every 50 ms until it
ended: the first field its time on a processor, the second its time on the
run queue.

## Raw numbers

`proc_fd_link` over 30 s, all readers, by reader: `atomos` 598, `ebpf_poll`
482, `rustc` 210, `worker` 2; `proc_readfd_common`: `wdavdaemon` 4.
`ebpf_poll` is a thread of `wdavdaemon` (pid 143446). Over another 20 s,
the processes whose descriptors it read most: a QEMU of another lane's
(184 reads) and another lane's test run (169), then system services (22,
17, 12, 12 -- `init` among them).

The socket test, 500 runs, its descriptors read by others: in 88 runs;
`ebpf_poll` 264 reads, `wdavdaemon` 157; by descriptor, 5 -- the client's
socket -- 176, 3 88, 2 55, 1 52, 0 50.

| Test | Stress | Before | After |
| --- | --- | ---: | ---: |
| store's lock, let go and taken again at once | `fdholder` on `/published/lock`, 79 copies a run | 50 of 50 failed, `store.rs:1038` "not let go within 0 seconds" | 0 of 200 |
| vault's lock, the same | `fdholder` on `vault.lock` | -- | 0 of 200 |
| a lock let go while a child carries its descriptor | none (the child is the stress) | -- | 0 of 200 |
| socket test, client's end after its close | 4 Python readers of `/proc/<pid>/fd` | 1 of 1,000, then 0 of 3,000 | 0 of 3,000 |
| the same | `fdhammer`, 8 threads | 18 of 2,000, `held.rs:53` `Some(7311630)` | 0 of 2,000 |
| the same | `fdholder` on `socket:` | 0 of 100 | 0 of 300 |
| `Hosted`: a closed connection counted beside the next | `fdhammer`, 8 threads | 0 of 2,000 | 0 of 2,000 |
| `Hosted`: the same, the first's descriptor carried by `cat` | none (the child is the stress) | `most_open` 2 where 1 | 0 of 200 failed |
| Sound Recorder, a cancelled recording's empty page | one processor and 4 busy loops, 8 lanes of 25 | 161 of 200, `recording.rs:171` `"recordings"` | 0 of 400 |
| Sound Recorder, a failed recording's empty page | the same | 0 of 200 | 0 of 200 |
| Sound Recorder, a window closed while it records | the same | -- | 0 of 200 |
| Sound Recorder, the list's other tests of its monitor (moved in and out, deleted, caught while written) | the same | -- | 0 of 200 each |
| `atomos-syscall`, `IPV6_V6ONLY` and the IPv4 bind of its port | none | 0 of 200 | -- |
| the same | 8,000 TCP sockets in `TIME_WAIT` on 127.0.0.1 | 0 of 200 | -- |
| the same | 8,000 TCP sockets bound to port 0 on 127.0.0.1, all of odd ports | 115 of 200, `sockopt.rs:325` `Err(Errno(98))` | 0 of 200 |
| the same | the same, and 128 busy loops on 64 processors | -- | 0 of 400 |
| Sound Recorder, a sink that refuses (play and seek) | one processor and 4 busy loops, 16 lanes of 25, the player's bus logged | 1 of 400, `window.rs:222` toast not come | -- |
| the same | the same, 32 lanes of 40, GStreamer's debug log on | 0 of 1,280 (the log's writes change the timing) | -- |
| the same | the same, the pipeline's graph dumped at a panic | 6 of 1,280, each stalled the same | 0 of 2,560 |

The Sound Recorder's list, built with a line to standard error for each
monitor event and each file its listing adds, its cancel test beside four
busy loops on one processor: 4 runs of 4 failed, each the same -- the
listing added `Recording 1`, which was there as it did, and the monitor's
only events were `Created` and `ChangesDoneHint` of the recordings
directory itself; no `Deleted`. With the directory made before the monitor,
the close-while-recording test's assertion that the window was still open
once the main context had idled failed 17 times in 20 unloaded: the
recording's end was heard within that idling, and the test now asserts the
refusal of the close as it is asked. A review of the list's change found
two more of its kind, fixed with it: a file made again after it left
during a listing (`Created`) is listed, and a recording listed meanwhile --
the recorder's kept one -- is not listed a second time by a later batch.

The refusing sink's plays, logged: `set_state(Playing)` returned
`Ok(Async)` in all 400 -- a synchronous failure, which a review suspected,
never came. The failing run's bus, beside a passing one's: the same until
`uridecodebin3`'s stream collection; then `identity0` PAUSED before
`multiqueue1`, `decodebin3-0` and `uridecodebin3` were, and nothing more --
no decoder made, no `StreamsSelected`, no error. In the passing run beside it
`decodebin3-0` was PAUSED before the parse began.

The variants test, unloaded: 49.89 s by the clock, 49.24 s of a processor,
98.90 % of it in `libcrypto.so.3` (Argon2id, and `OPENSSL_cleanse` wiping
its 128 MiB); `atomos admin init` 19 calls, 29.0 s in all, at most 2.34 s;
`atomos vault set` 16 calls, 23.0 s, at most 1.86 s; `atomos validate` 20
calls, at most 0.06 s.

| Processors | Busy loops beside | Test | By the clock | Slowest `admin init` | Slowest `vault set` | Result |
| ---: | ---: | --- | ---: | ---: | ---: | --- |
| 64 | 0 | before | 50 s | 2.34 s | 1.86 s | passed |
| 4 | 25 | before | 323 s | 16.29 s | 20.53 s | passed |
| 1 | 40 | before | 61 s | -- | -- | failed: `atomos admin init … failed:` and nothing said, killed at `Timeout::Start` |
| 1 | 40 | after | 2,150 s | -- | -- | passed |
| 1 | 40 | after, again after the first review | 2,092 s | -- | -- | passed |

Own time of a 1.25 s loop, by its `schedstat`:

| Loops beside | By the clock | On a processor | On the run queue | Own time |
| ---: | ---: | ---: | ---: | ---: |
| 0 | 1.30 s | 1.25 s | 0.00 s | 1.30 s |
| 5 | 7.37 s | 1.22 s | 6.08 s | 1.29 s |
| 20 | 26.47 s | 1.26 s | 25.10 s | 1.37 s |

The runner's measurement test, `atomos_testkit::run`'s now
(`a_program_beside_forty_others_on_its_processor_takes_its_own_time_not_the_clock_s`,
a `sh` loop of 1.2 million additions beside forty loops, bounded by
`Timeout::Answer`, 30 s) on eight processors at once, 25 runs each:
200 of 200 passed, 48.0 to 51.0 s by the clock each: past the bound by
the clock, within it by their own time. Built again from the tree after
the first review, 200 of 200, 47.6 to 52.5 s; and every test this block
changed or added in `atomos-cli`, `atomos-cache` and `atomos-testkit`, 200
times each under the stress its row above names (the lock tests under
`fdholder`, the socket and `Hosted` tests and `program`'s beside eight
Python readers): 0 failed of 2,200.

After the rebase onto develop at `6a89bd54`, the tree as gated, on the
same machine: the store's and the vault's lock tests and `Locked`'s, now
atomos-syscall's, under `fdholder`, the IPv6 test alone, and the socket and
`Hosted` tests and the runner's kill past its bound beside eight readers,
200 times each: 0 failed of 2,200 (the runner's test of a program that never
ends, 30 s a run, was stopped after some 30 runs, none failed); the own-time
lanes, 8 of 25, 200 of 200, 47.5 to 53.3 s by the clock each. Develop had
brought a sibling of the cancel test meanwhile,
`space_and_delete_pause_resume_and_cancel_a_recording`, which asserted the
empty page as the recorder finished: 11 of 120 whole-binary runs beside
four busy loops failed there. Waiting for the file's deletion and the
page, as the cancel test does: 0 of 200 alone, and the whole binary 0 of
120. The Sound Recorder's two play tests and the refusing sink's, 200 each
with the decoder brought to PAUSED first: 0 failed.

## What it means

- **A lock is let go by name.** `flock(2)`'s lock belongs to the open file,
  and every copy of its descriptor holds it until the last is closed --
  `LOCK_UN` on any of them lets it go for all.
  `atomos_syscall::fs::Locked`, every lock of the workspace -- the
  material's, the vault's, the store's, the cache's, the build sandbox's,
  the configuration journal's, the pools' record's -- unlocks on drop, and
  clippy refuses `File::lock` and its kin outside it; a publication or a
  build that takes the lock next never waits on a copy a program started
  meanwhile carries. The store test holds again what it
  held: taken at once, with no wait.
- **What a client holds is its descriptors.** The kernel's word on a socket
  is the open file's, and a copy another process holds keeps it open, truly
  -- no `FIN` sent -- for as long as it holds it. The table a close takes the
  descriptor out of is the client's, and it alone says what the client
  closed. `Hosted` asks it when a look could raise its count, and counts no
  connection a copy elsewhere keeps open: the fetch tests' lock against
  forking, which held this off for one kind of copy, is taken out.
- **A timeout is the program's.** A program that works waits for a
  processor as long as the machine makes it: forty programs a processor,
  and a second and a half of work is a minute by the clock. A hang -- a
  wait for what never comes, a circle run -- grows its own time as the
  clock does. Counted on its own time, a bound fails the second and passes
  the first, on an idle machine as on a busy one. A run past its bound
  says its major faults, the time it waited for block I/O and what it had
  in swap (`/proc/<pid>/stat` fields 12 and 42, `VmSwap`): a wait for
  memory or a disk is the program's own, and is read, not guessed.
- **A port given to one family is not free for the other.** The kernel
  gives an IPv6-only socket bound to port 0 a port of its own choosing,
  looking only at the sockets the IPv6 one would conflict with; an IPv4
  socket bound to port 0 elsewhere -- a test's server -- may hold the same
  port, and gets the same parity of ports (connections get the other, so
  `TIME_WAIT` entries never met the test: 0 of 200 beside 8,000). A test
  of `IPV6_V6ONLY` binds a mapped IPv4 address, refused (`EINVAL`) with the
  option and taken without, on port 0 both times.
- **A decoder is ready before its source starts.** `uridecodebin3`'s
  state change activates its source before it chains up to its children,
  `decodebin3` among them; an input that arrives in that window is given an
  `identity` that stays READY, its push refused, and `urisourcebin`'s
  `multiqueue` pauses its task with the stream queued. The pipeline graph
  of each stalled play, dumped at the test's panic, shows it: `identity0`'s
  source pad blocked by `decodebin3`'s buffer probe, no buffer past it, the
  queue's source pad's task paused, 0.27 s queued. The Sound Recorder brings
  `decodebin3` to PAUSED in `source-setup`, which is emitted before the
  source is set to start: in every play logged, `decodebin3` was PAUSED
  before `filesrc` was READY (64 of 64).
- **A directory is watched once it is there.** A monitor of a directory
  that is not there yet watches its parent, and reports the directory
  made, but not the files put in it until GLib looks again; a list that
  makes its directory first hears of everything in it. And a listing is
  what the directory held as it was read: a file the monitor saw leave
  meanwhile is not listed after. A test waits for what the monitor's event
  changes -- the harness's `until` -- and never takes an idle main context
  for one that has heard everything, nor for GIO's thread done with what
  it was asked; nor asserts that a pipeline's end is still to come when
  the main context next idles.

## What is not measured here

- The rate at which Defender's reads meet a test's close in a gate: one
  failure each in the rug, nocompat and dayhalf lanes on 2026-12-20, a run
  in hundreds of the tests concerned, is all that is known.
- What `atomos admin init` waited for when the variants test failed on the
  development machine: its lane reported a load of 80 to 106 on 16
  processors, five to seven programs a processor, which by the run queue
  alone would have slowed it to some 10 s, not past 60 s. `sar` was not
  collecting, and the machine's 30 GiB of swap was full when looked at
  afterwards. Memory that must be found by reclaim or read back from swap
  is a wait of the program's own -- its main thread asleep, not on the run
  queue -- and counts against its bound: the failure was reproduced on the
  build machine by the run queue, and whether swap made it there is not
  known. A run that overruns now says so (`Overrun`'s accounting); none has
  since.
- Whether GStreamer fixed the race after 1.26.2: Debian's 1.26.2 is what
  the images ship, and its source is what was read.
- Found on the way, not fixed here: each run of a window test leaves its
  headless display's directory (`atomos-display-*`, some 220 entries) in
  `/tmp`; 10,000 runs of this block's stress used every inode of
  atomos-build5's `/tmp`, and the runs after failed to start their display
  (`ENOSPC`) until the block's own were removed.
