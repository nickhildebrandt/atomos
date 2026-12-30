# SPDX-License-Identifier: Apache-2.0
"""The `fuzz` stage's seeds and its verdict on AFL's runs (§7, §10).

AFL's timeout is a time of the clock: `afl-fuzz -t` bounds how long it waits
for one execution of the target, and the time a machine's other work takes
from the target counts against it. AFL++ 4.40c runs every seed before it
fuzzes (`perform_dry_run`, src/afl-fuzz-init.c), seven times each, each
run under the larger of the timeout and 50 ms more and the timeout and a
quarter more (`calibrate_case`, src/afl-fuzz-run.c). With no `-t` a seed
past it ends the whole run ("Test case ... results in a timeout"); with
`-t` it is skipped and the run goes on, unless every seed was ("All test
cases time out or crash, giving up!"). QA's gate of 2026-12-21 lost three
targets to the first: seeds of 2 to 4 ms of the processor took more than
1.25 s of the clock on a loaded machine. A gate of 2026-12-22 lost one to
the second: the one seed of read_kea_leases, 1.9 ms of the processor, past
a `-t` of 40 ms while the stage's AFL runs all started at once. Whether the
stage passed was the machine's load, not the code's, either way. (Since
2026-12-29 the runs are admitted as many at once as the processors hold,
each on one of its own: atomos_ci::fuzzing.)

So the verdict is counted in what the code controls, the processor time a
seed's run takes, and AFL's clock only decides what AFL itself does. The
stage runs AFL with AFL_NO_STARTUP_CALIBRATION, without its dry run
(src/afl-fuzz.c): the dry run's only verdict on a seed -- crashing, or
past the clock -- is `measure`'s, in the same program, by the processor.
No seed is put aside, and every target with a seed that passed is fuzzed:

- `measure`: each seed of each target, run by the instrumented program AFL
  runs -- not the plain build: optimised and instrumented, the two take
  times with no fixed ratio between them (1 to 19 on one seed, 1.2 to 1 on
  another) -- and its processor time, user and system, read from the
  kernel's account of the child (`wait4`). A seed that fails the program
  fails the stage. A seed past BUDGET_MS is run again, MEASURES runs in
  all at most, and one past it in two runs in a row fails the stage; one
  the clock ended is not run again. So does one that waits
  -- neither on a processor nor for one, its share of its life (from the
  start the kernel keeps, /proc/<pid>/stat, to its end) the kernel's
  account of its waits for a processor (/proc/<pid>/schedstat) leaves --
  for the budget or more, in two runs in a row. That account at times
  holds a whole sleep, so a seed that waits in one sleep can be missed,
  never one made up. AFL's `-t` for a target is SPREAD times its slowest
  seed, times the turns its processor will give it -- the stage runs one
  target on each processor (atomos_ci::fuzzing), and the other work the
  seeds' runs waited for adds its turns (the contention: how much longer
  than their processor time the CONTENDED quantile of them took to get
  it) -- rounded up as AFL rounds its own (ROUND_MS): how long AFL lets one of
  its executions run before it counts it a hang, which without a dry run
  to calibrate by would be AFL's least, 20 ms. The table `--table` holds a
  row `timeout\\t<target>\\t<ms>` for each target and a row
  `failed\\t<target>\\t<seed>` for each seed it found failing; the stage
  fuzzes no target with a failing seed, which is a finding already.
- `judge`: what AFL's runs left in `--out`, a target at a time, each target
  with no failing seed: an input AFL saved as a crash, and a run that ended
  otherwise than by its time -- its status the first word of
  `<target>.done`, as the driver's run of the tests writes how each came
  out (atomos_ci::admission), 124 where the stage cut it --, fail. Each
  crash is replayed first, outside AFL's fork server, by the instrumented
  program AFL ran (`--programs`), then by the plain build (`--plain`): one
  the instrumented program reproduces is the input's, and its line names
  the build that reproduces it; one it passes is the fork server's alone,
  which no reproduction by hand shows, and fails as the harness's, not the
  input's (archreview-r124 R124-6).

BUDGET_MS is a quarter of the most AFL ever chooses for an execution by
itself (EXEC_TIMEOUT, 1000 ms, include/config.h), and holds a seed's run as
this stage measures it, which is more than AFL's execution of it: a process
is started, and the target does once what AFL's persistent loop does once
for many executions -- a five-byte seed of read_places_table takes 31 ms.
And processor time is the code's work at the speed the processor gives it,
which a loaded machine's shared caches and clocks lower: the slowest seed
of 2026-12-21, 55 ms on a quiet build machine, took 88 to 101 ms on the
same machine at load 90 to 185, a sibling thread busy or not. The budget is
two and a half times that, so that the slowest seed of today's kind keeps
its margin in the worst of it; what is past it is slow by an order of
magnitude, as the seed that exhausted a ten-million-step budget was (about
a second). A run is ended by the kernel past CEILING_S of the processor
(RLIMIT_CPU), and by the clock past `--deadline` seconds, a program that
waits for good.

Said on standard output: `FAIL\\t<what>\\t<what to do>` a line for each
failure, every other line a note. Exit 1 where anything failed. Before it
measures anything it asks itself the cases in LAST_WORDS, TIMEOUTS and
CONTENTIONS -- what a failing program said, how a timeout is derived --
and answers with FAIL lines instead where one is wrong. `breakers` runs
both commands over fixtures instead (PROGRAMS, MEASURED, JUDGED): programs
that are fast, slow, slow once, without end, waiting, slow once and then
waiting, waiting for good, failing with words of a clock in their panic,
failing, killed or missing,
and AFL's runs that ended by their time, with a crash and without, that
ended otherwise, that were cut short, and of a target with a failing seed,
and the crashes' replays: one both builds reproduce, one AFL's program
alone reproduces, one it passes -- AFL's fork server's alone --, one it
cannot run, and one the plain build cannot run; each must be said as it
expects, and nothing else.
"""

import argparse
import collections
import math
import os
import resource
import select
import signal
import subprocess
import sys
import tempfile
import time

BUDGET_MS = 250.0
SPREAD = 5
ROUND_MS = 20
CEILING_S = 1
DEADLINE_S = 600
# How long the judge lets the replay of a crash AFL saved run on the clock:
# the crash ran within AFL's -t, the target's, which the table holds and
# which bounds the replay's processor time too (at least CEILING_S); a
# minute leaves a loaded machine's clock its margin past the longest -t
# measured (12.3 s, TIMEOUTS), and a program that waits past it is said so.
REPLAY_S = 60
# How many of a target's crashes the judge replays, in the order AFL saved
# them: each replay may take REPLAY_S of the clock twice, and AFL may save
# dozens of one fault; the rest are counted, in a FAIL of their own.
REPLAYED = 8
# How long the measurer sleeps at once while it waits for a run's end.
SLICE_MS = 50
# How often a seed is run at most, until two runs in a row agree.
MEASURES = 3
KILLED_S = 60
# The start time's place among /proc/<pid>/stat's fields after the name
# (proc(5): field 22, the fields after the name counted from 3).
STARTTIME = 19
CONTENDED = 0.9

# A run: its processor time, its wait for a processor, its waits otherwise
# and its clock time, in ms; how it ended -- None where it exited 0, or
# "exit", "signal", "ceiling" (the kernel's, past CEILING_S), "deadline"
# (the clock's), "start" (never started) -- and the words of it; and what
# its waits were read from, in ms: its life, from the start the kernel
# keeps to when its end woke the measurer (the clock's, where the kernel
# does not say), and the measurer's own wait for a processor taken off it.
Run = collections.namedtuple("Run", "processor delayed waited clock end why lived measurer_delayed")

def derived_timeout(slowest_ms, contention):
    """AFL's `-t` for a target whose slowest seed takes `slowest_ms` of the
    processor, on a machine whose runs took `contention` times their
    processor time to get it: SPREAD times the seed, for what AFL's
    mutations of it take beyond it (AFL's own choice is five times the
    average); times the turns its processor gives it -- its own, as the
    stage runs one target on each processor, and the other work the
    contention says -- rounded up to ROUND_MS, as AFL rounds its own. `-t`
    decides what AFL does, never the verdict."""
    turns = max(1.0, contention)
    return max(ROUND_MS, math.ceil(SPREAD * slowest_ms * turns / ROUND_MS) * ROUND_MS)


def contention_of(runs):
    """How much longer than their processor time the runs took to get it:
    the CONTENDED quantile of (processor + wait for one) / processor, at
    least 1, a run of under a tenth of a millisecond counted as that."""
    ratios = sorted((run.processor + run.delayed) / max(run.processor, 0.1) for run in runs)
    if not ratios:
        return 1.0
    return max(1.0, ratios[min(len(ratios) - 1, math.ceil(CONTENDED * len(ratios)) - 1)])


# What a program said, and the words kept of why it failed.
LAST_WORDS = [
    ("thread 'main' (211247) panicked at targets/write_btrfs.rs:12:5:\na planted crash\n"
     "note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace\n",
     "panicked at targets/write_btrfs.rs:12:5: a planted crash"),
    ("thread 'main' panicked at src/lib.rs:1:1:\n", "panicked at src/lib.rs:1:1"),
    ("write_btrfs: could not read the input from stdin\n", "write_btrfs: could not read the input from stdin"),
    ("", ""),
]

# (slowest seed in ms, contention): the timeout.
TIMEOUTS = [
    ((4.6, 1.0), 40),
    ((0.2, 1.0), 20),
    ((54.7, 1.0), 280),
    ((100.0, 1.0), 500),
    # A 4.6 ms seed whose runs waited 24 times their processor time for it:
    # 25 turns.
    ((4.6, 25.0), 580),
    ((89.7, 7.5), 3380),
    ((4.6, 0.5), 40),
]

# (processor ms, wait for a processor ms) of runs: their contention.
CONTENTIONS = [
    ([(3.0, 0.0)] * 10, 1.0),
    ([(3.0, 0.0)] * 9 + [(3.0, 300.0)], 1.0),
    ([(3.0, 0.0)] * 8 + [(3.0, 30.0), (3.0, 300.0)], 11.0),
    ([(0.0, 0.5)], 5.0),
    ([], 1.0),
]


def asked_itself():
    """LAST_WORDS', TIMEOUTS' and CONTENTIONS' wrong answers, a FAIL line
    each."""
    wrong = []
    for text, words in LAST_WORDS:
        if last_words(text) != words:
            wrong.append("FAIL\tci/fuzz-seeds.py keeps %r of %r, not %r\tmend last_words"
                         % (last_words(text), text, words))
    for given, timeout in TIMEOUTS:
        if derived_timeout(*given) != timeout:
            wrong.append("FAIL\tci/fuzz-seeds.py derives %r as %d ms, not %d\tmend derived_timeout"
                         % (given, derived_timeout(*given), timeout))
    for runs, contention in CONTENTIONS:
        measured = [Run(processor, delayed, 0.0, 0.0, None, "", 0.0, 0.0) for processor, delayed in runs]
        if contention_of(measured) != contention:
            wrong.append("FAIL\tci/fuzz-seeds.py finds a contention of %r in %r, not %r\tmend contention_of"
                         % (contention_of(measured), runs, contention))
    return wrong


def limited(ceiling=CEILING_S):
    """In the measured child, before it executes the program: no core file,
    and the kernel's end past `ceiling` seconds of the processor."""
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_CPU, (ceiling, ceiling + 1))


def schedstat(path):
    """A task's processor time and its wait for a processor, in ms, as the
    kernel accounts them (/proc/.../schedstat), or None where it does not
    say."""
    try:
        with open(path, encoding="ascii") as given:
            fields = given.read().split()
        return int(fields[0]) / 1e6, int(fields[1]) / 1e6
    except (OSError, ValueError, IndexError):
        return None


def started(pid):
    """When the task `pid` started, in s of the boot clock, a tick late at
    most and never early: /proc/<pid>/stat's start time, which the kernel
    counts in ticks since boot, rounded up; or None where it does not say."""
    try:
        with open("/proc/%d/stat" % pid, encoding="ascii") as given:
            fields = given.read().rsplit(")", 1)[1].split()
        return (int(fields[STARTTIME]) + 1) / os.sysconf("SC_CLK_TCK")
    except (OSError, ValueError, IndexError):
        return None


def watched(waiting, since, deadline):
    """The end of the child `waiting` polls for, waited for in slices of
    SLICE_MS, `deadline` s of the clock at most: whether it ended, and this process's
    account (`schedstat`) as read last before a look that found the child
    alive -- `since` where none did. The end lies after that reading, so
    this process's waits for a processor before it were in the child's
    life, and are none of the child's to take away; those after it were
    after the end, or in the one slice that held it, which takes too much,
    never too little."""
    until = time.monotonic() + deadline
    while True:
        reading = schedstat("/proc/thread-self/schedstat")
        if waiting.poll(0):
            return True, since
        since = reading
        left = until - time.monotonic()
        if left <= 0:
            return False, since
        if waiting.poll(math.ceil(min(SLICE_MS, 1000 * left))):
            return True, since


def run(program, seed, deadline, ceiling=CEILING_S):
    """One run of `program` on `seed` as its standard input, a Run. Its
    wait for a processor and when it started are read off the ended child
    before it is reaped; what it waited otherwise is its life -- from its
    start to when its end woke this process -- less its processor time,
    its wait for one, and this process's wait for one since it last found
    the child alive (`watched`): since before it started the child, where
    the child had ended already. A measurer at nice 19 beside busy
    processors waits for one after the fork: while a child sleeps, which
    is no wait of the child's to take away, or after a fast child ended,
    which is. And the kernel's account of a wait for a processor at times
    holds a whole sleep (measurement 0170: 3 of 4,800 sleeps of 300 ms on
    a loaded build machine, each counted whole): a measurer that slept for
    the child's whole life in one wait could take all of it away, so it
    waits in slices, and takes off its account of the last slice only.
    Where the kernel does not say, all of it is taken as the wait for a
    processor: never a finding the reading cannot prove."""
    with open(seed, "rb") as given, tempfile.TemporaryFile() as said:
        initial = schedstat("/proc/thread-self/schedstat")
        start = time.monotonic()
        try:
            child = subprocess.Popen([program], stdin=given, stdout=subprocess.DEVNULL, stderr=said,
                                     preexec_fn=lambda: limited(ceiling))
        except OSError as error:
            return Run(0.0, 0.0, 0.0, 0.0, "start", "could not be started: %s" % error.strerror, 0.0, 0.0)
        handle = os.pidfd_open(child.pid)
        try:
            waiting = select.poll()
            waiting.register(handle, select.POLLIN)
            ended = None
            done, before = watched(waiting, initial, deadline)
            if not done:
                signal.pidfd_send_signal(handle, signal.SIGKILL)
                ended = "deadline"
                # Killed, it ends at once, unless the kernel holds it in an
                # uninterruptible wait: a minute, and then it is left.
                if not waiting.poll(KILLED_S * 1000):
                    clock = 1000 * (time.monotonic() - start)
                    return Run(0.0, 0.0, 0.0, clock, ended,
                               "did not end within %d s of the clock, nor %d s after it was killed"
                               % (deadline, KILLED_S), clock, 0.0)
            woke = time.clock_gettime(time.CLOCK_BOOTTIME)
            after = schedstat("/proc/thread-self/schedstat")
            own = schedstat("/proc/%d/schedstat" % child.pid)
            began = started(child.pid)
        finally:
            os.close(handle)
        _, status, usage = os.wait4(child.pid, 0)
        child.returncode = status
        clock = 1000 * (time.monotonic() - start)
        said.seek(0)
        text = said.read().decode("utf-8", "replace")
    processor = 1000 * (usage.ru_utime + usage.ru_stime)
    if own is None or before is None or after is None or began is None:
        delayed, waited, lived, measurer_delayed = max(0.0, clock - processor), 0.0, clock, 0.0
    else:
        delayed = own[1]
        lived, measurer_delayed = 1000 * (woke - began), after[1] - before[1]
        waited = max(0.0, lived - measurer_delayed - processor - delayed)
    why = ""
    if ended == "deadline":
        why = "did not end within %d s of the clock" % deadline
    elif os.WIFSIGNALED(status) and os.WTERMSIG(status) == signal.SIGXCPU:
        ended, why = "ceiling", "was ended by the kernel past %d s of the processor" % ceiling
    elif os.WIFSIGNALED(status):
        ended = "signal"
        why = "was ended by signal %d (%s)" % (os.WTERMSIG(status), signal.Signals(os.WTERMSIG(status)).name)
    elif os.WEXITSTATUS(status) != 0:
        ended, why = "exit", "exited %d" % os.WEXITSTATUS(status)
    if ended in ("signal", "exit"):
        words = last_words(text)
        why += ": " + words if words else ""
    return Run(processor, delayed, waited, clock, ended, why, lived, measurer_delayed)


def last_words(text):
    """What a program said last of why it failed: a panic's place and
    message, or its last line that is no hint of Rust's."""
    lines = [line.strip() for line in text.splitlines() if line.strip() and not line.startswith("note: ")]
    for index, line in enumerate(lines):
        if " panicked at " in line:
            place = line.split(" panicked at ", 1)[1].rstrip(":")
            return ("panicked at %s: %s" % (place, lines[index + 1]) if index + 1 < len(lines)
                    else "panicked at " + place)[:200]
    return lines[-1][:200] if lines else ""


def failed(measured):
    """Whether a run failed: an exit status, a signal, or no start."""
    return measured.end in ("exit", "signal", "start")


def slow(measured):
    """Whether a run took the budget or more of the processor."""
    return measured.processor >= BUDGET_MS or measured.end == "ceiling"


def waits(measured):
    """Whether a run waited the budget or more, neither on a processor nor
    for one, or for good."""
    return measured.waited >= BUDGET_MS or measured.end == "deadline"


def agree(first, second):
    """Whether two runs say the same of a seed: both slow, or both waiting."""
    return (slow(first) and slow(second)) or (waits(first) and waits(second))


def timed(program, seed, deadline):
    """`seed` run once, and again while its last run was slow -- the
    kernel's ceiling too -- or waited and ended by itself, until two runs
    in a row agree on which, MEASURES runs in all at most: a run a
    machine's hiccup disturbed decides nothing alone (measurement 0170: a
    sleeper of 30 ms of the processor measured once at 1.85 s of it, on a
    build machine at a load of 4.3 a processor). A run the clock ended is
    not run again: it took `deadline` already, and decides alone."""
    runs = [run(program, seed, deadline)]
    while (len(runs) < MEASURES and runs[-1].end in (None, "ceiling")
           and (slow(runs[-1]) or waits(runs[-1])) and not (len(runs) > 1 and agree(runs[-2], runs[-1]))):
        runs.append(run(program, seed, deadline))
    return runs


def said_of(runs):
    """A seed's runs in words, each with what its waits were read from."""
    return ", ".join("%.1f ms of the processor, %.1f ms waiting for one and %.1f ms waiting otherwise "
                     "(%.1f ms of the clock; a life of %.1f ms, %.1f ms of the measurer's own wait for a "
                     "processor taken off it)"
                     % (each.processor, each.delayed, each.waited, each.clock, each.lived, each.measurer_delayed)
                     for each in runs)


def finding(target, seed, runs):
    """The FAIL line of a seed whose runs fail, or whose last two are slow
    or wait, both the same -- its last alone, where the clock ended it; or
    None."""
    reproduce = "reproduce it: cargo run --manifest-path fuzz/Cargo.toml --bin %s < fuzz/corpus/%s/%s" % (
        target, target, seed)
    bad = [each for each in runs if failed(each)]
    if bad:
        return "FAIL\tfuzz target \"%s\" fails on its own seed %s: it %s (§7)\t%s" % (
            target, seed, bad[0].why, reproduce)
    decisive = runs[-1:] if runs[-1].end == "deadline" else runs[-2:]
    both = " in two runs in a row" if len(decisive) == 2 else ""
    if all(slow(each) for each in decisive):
        ended = [each.why for each in runs if each.end == "ceiling"]
        return ("FAIL\tfuzz target \"%s\" takes %s on its seed %s%s, past the budget of %d ms of the processor a "
                "seed is given%s (§7)\tkeep the seed small; what is slow by design belongs in a unit test that "
                "asserts its bound" % (target, said_of(runs), seed, " -- it " + ended[0] if ended else "",
                                       BUDGET_MS, both))
    if all(waits(each) for each in decisive):
        ended = [each.why for each in runs if each.end == "deadline"]
        return ("FAIL\tfuzz target \"%s\" waits on its seed %s: %s%s, past the budget of %d ms a seed is given"
                "%s, where a target computes (§7)\t%s" % (target, seed, said_of(runs),
                                                         " -- it " + ended[0] if ended else "", BUDGET_MS, both,
                                                         reproduce))
    return None


def seeds_of(corpus, target):
    """The seeds of a target: every file of its corpus, by its path there."""
    root = os.path.join(corpus, target)
    found = []
    for directory, _, files in os.walk(root):
        found.extend(os.path.relpath(os.path.join(directory, name), root) for name in files)
    return sorted(found)


def measure(arguments, measured=None):
    """The `measure` command: FAIL lines and notes, and the table written;
    each seed's runs appended to `measured`, where given, as (target, seed,
    runs)."""
    lines, slowest, timeouts, broken, first = [], (0.0, None), {}, [], []
    targets = [target for target in arguments.targets if seeds_of(arguments.corpus, target)]
    most = {}
    for target in targets:
        program = os.path.join(arguments.programs, target)
        most[target] = 0.0
        for seed in seeds_of(arguments.corpus, target):
            runs = timed(program, os.path.join(arguments.corpus, target, seed), arguments.deadline)
            if measured is not None:
                measured.append((target, seed, runs))
            first.append(runs[0])
            found = finding(target, seed, runs)
            if found:
                lines.append(found)
                if any(failed(each) for each in runs):
                    broken.append((target, seed))
            elif len(runs) > 1:
                lines.append("fuzz target \"%s\" took %s on its seed %s: past the budget, and not in two runs in a "
                             "row" % (target, said_of(runs), seed))
            least = min(each.processor for each in runs)
            most[target] = max(most[target], least)
            if least > slowest[0]:
                slowest = (least, "%s/%s" % (target, seed))
    contention = contention_of(first)
    for target in targets:
        timeouts[target] = derived_timeout(most[target], contention)
    with open(arguments.table, "w", encoding="utf-8") as table:
        table.writelines("timeout\t%s\t%d\n" % pair for pair in sorted(timeouts.items()))
        table.writelines("failed\t%s\t%s\n" % pair for pair in broken)
    if timeouts:
        lines.append("%d seeds of %d targets measured, each held to %d ms of the processor; the slowest, %s, "
                     "takes %.1f ms. AFL's -t: %d to %d ms of the clock -- %d times a target's slowest seed, times "
                     "the turns of its processor: its own, one target on each, and %.1f less one, how much longer "
                     "than their processor time %d %% of the seeds' runs took to get it"
                     % (len(first), len(targets), BUDGET_MS, slowest[1], slowest[0], min(timeouts.values()),
                        max(timeouts.values()), SPREAD, contention, round(100 * CONTENDED)))
    return lines


def read_table(path):
    """The table `measure` wrote: target to its timeout in ms, and the
    (target, seed) it found failing."""
    timeouts, broken = {}, set()
    with open(path, encoding="utf-8") as given:
        for line in given:
            kind, target, value = line.rstrip("\n").split("\t", 2)
            if kind == "timeout":
                timeouts[target] = int(value)
            else:
                broken.add((target, value))
    return timeouts, broken


def crashes_saved(out):
    """The inputs AFL saved as crashes under its output directory `out`."""
    found = []
    for directory, _, files in os.walk(out):
        if os.path.basename(directory) == "crashes":
            found.extend(os.path.join(directory, name) for name in files if name != "README.txt")
    return sorted(found)


def read_status(out):
    """AFL's status of a target's run: the first word of how the driver
    wrote it came out (`<target>.done`: its status, its seconds, the most
    it held, its wait, its processor time), or "none" where it wrote none."""
    try:
        with open(out + ".done", encoding="ascii") as given:
            words = given.read().split()
    except FileNotFoundError:
        return "none"
    return words[0] if words else "none"


def replayed(program, crash, ceiling):
    """How `program` ends on `crash` as its standard input, run by itself --
    outside AFL's fork server, as a person reproduces it --, within
    `ceiling` seconds of the processor and REPLAY_S of the clock: "passed",
    "crashed" -- an exit status or a signal -- or "unjudged" -- past a
    bound, or never started --, with the words of it."""
    measured = run(program, crash, REPLAY_S, ceiling)
    if measured.end is None:
        return "passed", "passes"
    return ("crashed" if measured.end in ("exit", "signal") else "unjudged"), measured.why


def crashes_judged(target, found, ceiling, arguments):
    """FAIL lines on the crashes `found` of `target`, each replayed first by
    the instrumented program AFL ran (`--programs`), outside its fork
    server, then by the plain build (`--plain`), each within `ceiling`
    seconds of the processor. A crash the instrumented program reproduces
    is the input's, and the line names the build that reproduces it: the
    plain one where it does, AFL's own where only it does -- their frames
    differ (measurement 0249), so a crash at the margin of C-FUZZ-1's
    stack may be reproduced by one build alone. One the instrumented
    program passes is AFL's fork server's alone, which a reproduction by
    hand never shows: the harness's, not the input's -- state the target
    carries across AFL's fork or from one input to the next in its
    persistent loop, or a run that differs from process to process
    (archreview-r124 R124-6: a key made before the fork server, in secret
    memory no child is given). One it neither passes nor crashes on is
    said with why. The first REPLAYED are replayed, and the rest counted."""
    instrumented = os.path.join(arguments.programs, target)
    plain = os.path.join(arguments.plain, target)
    shown_program = os.path.relpath(instrumented, arguments.root)
    inputs, harness, unjudged = [], [], []
    for crash in found[:REPLAYED]:
        shown = os.path.relpath(crash, arguments.root)
        ended, why = replayed(instrumented, crash, ceiling)
        if ended == "passed":
            harness.append(shown)
        elif ended == "unjudged":
            unjudged.append((shown, why))
        else:
            inputs.append((shown, why, replayed(plain, crash, ceiling)))
    lines = []
    if inputs:
        # The first the plain build reproduces, where it reproduces any.
        shown, why, (again, words) = next((each for each in inputs if each[2][0] == "crashed"), inputs[0])
        if again == "crashed":
            reproduce = "reproduce: cargo run --manifest-path fuzz/Cargo.toml --bin %s < %s" % (target, shown)
        elif again == "passed":
            reproduce = ("reproduce it with AFL's own build, whose frames differ from the plain build's, which "
                         "passes on it: %s < %s" % (shown_program, shown))
        else:
            reproduce = ("reproduce it with AFL's own build: %s < %s -- the plain build could not judge it: it %s"
                         % (shown_program, shown, words))
        lines.append("FAIL\tfuzz target \"%s\" crashed on %d input(s), outside AFL's fork server as well: %s %s "
                     "(§7)\t%s" % (target, len(inputs), shown, why, reproduce))
    if harness:
        lines.append("FAIL\tfuzz target \"%s\" crashed under AFL's fork server on %d input(s) that its program "
                     "passes outside it, %s the first: the harness, not the input (§7, C-FUZZ-1)\twhat the "
                     "target carries across AFL's fork -- state made before the fork server, a secret among it "
                     "(fuzz/src/lib.rs, run_with) -- or from one input to the next in its persistent loop, or "
                     "what differs from process to process" % (target, len(harness), harness[0]))
    for shown, why in unjudged:
        lines.append("FAIL\tfuzz target \"%s\": AFL saved %s as a crash, which its program, outside AFL's fork "
                     "server, could not judge: it %s (§7)\treplay it by hand: %s < %s"
                     % (target, shown, why, shown_program, shown))
    if len(found) > REPLAYED:
        lines.append("FAIL\tfuzz target \"%s\": AFL saved %d crash(es) past the first %d, which the stage "
                     "replays, judged by none (§7)\treplay them by hand: %s < <crash>"
                     % (target, len(found) - REPLAYED, REPLAYED, shown_program))
    return lines


def judge(arguments):
    """The `judge` command: a target at a time, FAIL lines and notes."""
    lines = []
    timeouts, broken = read_table(arguments.table)
    failing = {target for target, _ in broken}
    for target in arguments.targets:
        if target not in timeouts or target in failing:
            continue
        out = os.path.join(arguments.out, target)
        shown = os.path.relpath(out, arguments.root)
        status = read_status(out)
        # AFL reports a finding by saving it, not by failing: what it saved
        # is a failure however its run ended, and whose it is the replay
        # says.
        found = crashes_saved(out)
        # AFL's -t bounds the replay's processor time as it bounded the
        # execution that crashed.
        ceiling = max(CEILING_S, math.ceil(timeouts[target] / 1000))
        lines.extend(crashes_judged(target, found, ceiling, arguments))
        if status != "0":
            cut = ", cut by the stage's clock" if status == "124" else ""
            lines.append("FAIL\tfuzz target \"%s\" did not complete its smoke run: AFL ended with status %s%s "
                         "(§7)\tsee %s.log; if it names core_pattern or shared memory, run: cargo afl "
                         "system-config" % (target, status, cut, shown))
        elif not found:
            lines.append("%s survived its share of a %d s campaign with no crashes" % (target, arguments.seconds))
    return lines


# How many sleeps the breaker program "waits" takes its two budgets in:
# with any one of them counted by the kernel as a wait for a processor, it
# still waits past the budget.
PIECES = 10

# The breakers' programs, each a shell's or Python's: what it does with
# its seed, by name. "slow" takes a fifth more than the budget of the processor;
# "once" a fifth more than the budget in its first run, nothing in the
# next; "waits" sleeps two budgets, in PIECES sleeps, so that the kernel's
# account of one sleep as a wait for a processor (`run`) cannot hide it;
# "disturbed" a fifth more than the budget of the processor in its first
# run, as a machine's hiccup makes a run, and waits as "waits" does in the
# next; "alternates" is slow in its odd runs and waits in its even ones,
# so that no two runs in a row agree; "hangs" for good; "clock" fails with
# words of a clock and a processor in its panic; "missing" is no program.
PROGRAMS = {
    "fast": "#!/bin/sh\nexec cat >/dev/null\n",
    "slow": "#!%(python)s -I\nimport time\nwhile time.process_time() < %(slow)f:\n    pass\n",
    "once": "#!%(python)s -I\nimport os, time\nmark = os.path.join(os.path.dirname(os.path.abspath(__file__)), "
            "'once.ran')\nif not os.path.exists(mark):\n    open(mark, 'w').close()\n    "
            "while time.process_time() < %(once_over)f:\n        pass\n",
    "endless": "#!/bin/sh\nwhile :; do :; done\n",
    "waits": "#!%(python)s -I\nimport time\nfor _ in range(%(pieces)d):\n    time.sleep(%(piece)f)\n",
    "disturbed": "#!%(python)s -I\nimport os, time\nmark = os.path.join(os.path.dirname(os.path.abspath("
                 "__file__)), 'disturbed.ran')\nif not os.path.exists(mark):\n    open(mark, 'w').close()\n    "
                 "while time.process_time() < %(once_over)f:\n        pass\nelse:\n    for _ in range(%(pieces)d):\n"
                 "        time.sleep(%(piece)f)\n",
    "alternates": "#!%(python)s -I\nimport os, time\nmark = os.path.join(os.path.dirname(os.path.abspath("
                  "__file__)), 'alternates.runs')\nwith open(mark, 'a+') as runs:\n    runs.seek(0)\n    ran = "
                  "len(runs.read())\n    runs.write('x')\nif ran %% 2 == 0:\n    while time.process_time() < "
                  "%(once_over)f:\n        pass\nelse:\n    for _ in range(%(pieces)d):\n        time.sleep(%(piece)f)\n",
    "hangs": "#!/bin/sh\nexec sleep 30\n",
    "clock": "#!/bin/sh\nprintf \"thread 'main' (7) panicked at targets/read_clocks.rs:3:5:\\nthe processor's "
             "clock\\n\" >&2\nexit 101\n",
    "fails": "#!/bin/sh\nprintf \"thread 'main' (7) panicked at targets/x.rs:3:5:\\nthe seed\\n\" >&2\nexit 101\n",
    "aborts": "#!/bin/sh\nkill -ABRT $$\n",
    "missing": None,
}

# The measure command over PROGRAMS, a target each with the seed "s": the
# words each FAIL line must hold, or nothing.
MEASURED = {
    "fast": None,
    "once": None,
    "slow": "past the budget of %d ms of the processor a seed is given in two runs in a row" % BUDGET_MS,
    "endless": "ended by the kernel past",
    "waits": "fuzz target \"waits\" waits on its seed s",
    "disturbed": "fuzz target \"disturbed\" waits on its seed s",
    "alternates": None,
    "hangs": "did not end within 1 s of the clock",
    "clock": "fails on its own seed s: it exited 101: panicked at targets/read_clocks.rs:3:5: the processor's clock",
    "fails": "exited 101: panicked at targets/x.rs:3:5: the seed",
    "aborts": "ended by signal 6 (SIGABRT)",
    "missing": "could not be started: No such file or directory",
}

# The judge over AFL's runs: (target, its instrumented program, its plain
# build's, AFL's status, how many crashes AFL saved), and the words a line
# on it must hold -- a FAIL's, or a note's, then no FAIL; each of a list --
# or None, where nothing may be said of it.
JUDGED = [
    ("quiet", "fast", "fast", "0", 0, "quiet survived its share of a 1 s campaign"),
    ("found", "fails", "fails", "0", 1, "FAIL\tfuzz target \"found\" crashed on 1 input(s), outside AFL's "
     "fork server as well: out/found/default/crashes/id:000000,sig:06 exited 101: panicked at targets/x.rs:3:5: "
     "the seed (§7)\treproduce: cargo run --manifest-path fuzz/Cargo.toml --bin found < "
     "out/found/default/crashes/id:000000,sig:06"),
    # A crash at the margin of the fixed stack: the two builds' frames
    # differ (measurement 0249), and only AFL's own build reproduces it.
    ("deep", "aborts", "fast", "0", 1, "FAIL\tfuzz target \"deep\" crashed on 1 input(s), outside AFL's fork "
     "server as well: out/deep/default/crashes/id:000000,sig:06 was ended by signal 6 (SIGABRT) (§7)\treproduce "
     "it with AFL's own build, whose frames differ from the plain build's, which passes on it: programs/deep < "
     "out/deep/default/crashes/id:000000,sig:06"),
    # A crash the plain build cannot run, its build failed: AFL's own
    # program named, and why the plain one judged nothing.
    ("unbuilt", "aborts", "missing", "0", 1, "FAIL\tfuzz target \"unbuilt\" crashed on 1 input(s), outside "
     "AFL's fork server as well: out/unbuilt/default/crashes/id:000000,sig:06 was ended by signal 6 (SIGABRT) "
     "(§7)\treproduce it with AFL's own build: programs/unbuilt < out/unbuilt/default/crashes/id:000000,sig:06 -- "
     "the plain build could not judge it: it could not be started"),
    # A crash of AFL's fork server alone: the harness's (archreview-r124
    # R124-6), never the input's, though the plain build passes too.
    ("forked", "fast", "fast", "0", 1, "FAIL\tfuzz target \"forked\" crashed under AFL's fork server on 1 "
     "input(s) that its program passes outside it, out/forked/default/crashes/id:000000,sig:06 the first: the "
     "harness, not the input (§7, C-FUZZ-1)"),
    ("unreplayed", "missing", "fast", "0", 1, "FAIL\tfuzz target \"unreplayed\": AFL saved "
     "out/unreplayed/default/crashes/id:000000,sig:06 as a crash, which its program, outside AFL's fork server, "
     "could not judge: it could not be started"),
    ("ended", "fast", "fast", "1", 0, "FAIL\tfuzz target \"ended\" did not complete its smoke run: AFL ended "
     "with status 1 (§7)"),
    ("never_ran", "fast", "fast", "none", 0, "FAIL\tfuzz target \"never_ran\" did not complete its smoke run: "
     "AFL ended with status none"),
    ("cut_short", "fast", "fast", "124", 0, "FAIL\tfuzz target \"cut_short\" did not complete its smoke run: "
     "AFL ended with status 124, cut by the stage's clock"),
    ("cut_found", "aborts", "aborts", "124", 1, "FAIL\tfuzz target \"cut_found\" crashed on 1 input(s), "
     "outside AFL's fork server as well"),
    # More crashes than the judge replays: the first REPLAYED judged, the
    # rest counted.
    ("many", "fails", "fails", "0", REPLAYED + 1, [
        "FAIL\tfuzz target \"many\" crashed on %d input(s), outside AFL's fork server as well" % REPLAYED,
        "FAIL\tfuzz target \"many\": AFL saved 1 crash(es) past the first %d, which the stage replays, judged "
        "by none (§7)\treplay them by hand: programs/many < <crash>" % REPLAYED]),
    # A seed `measure` found failing: said there, once, and not fuzzed.
    ("crashes_alone", "fails", "fails", "1", 1, None),
]


def lay(scratch, targets):
    """The breakers' programs and corpora under `scratch`, each target the
    program its name or JUDGED says -- under `programs`, and under `plain`
    the plain build's JUDGED says --, and the seed "s"."""
    programs, plain, corpus = (os.path.join(scratch, name) for name in ("programs", "plain", "corpus"))
    filled = {"python": sys.executable, "slow": 1.2 * BUDGET_MS / 1000, "once_over": 1.2 * BUDGET_MS / 1000,
              "pieces": PIECES, "piece": 2 * BUDGET_MS / 1000 / PIECES}
    for target in targets:
        judged = next((kinds for name, *kinds in JUDGED if name == target), None)
        kinds = [(programs, target)] if judged is None else [(programs, judged[0]), (plain, judged[1])]
        for directory, kind in kinds:
            if PROGRAMS[kind] is not None:
                path = os.path.join(directory, target)
                with open(path, "w", encoding="ascii") as program:
                    program.write(PROGRAMS[kind] % filled if "%(" in PROGRAMS[kind] else PROGRAMS[kind])
                os.chmod(path, 0o755)
        os.makedirs(os.path.join(corpus, target))
        with open(os.path.join(corpus, target, "s"), "wb") as seed:
            seed.write(b"seed\n")
    return programs, plain, corpus


def breakers():
    """Both commands over PROGRAMS and JUDGED: a FAIL line for each line
    said otherwise than expected."""
    wrong = []
    with tempfile.TemporaryDirectory(prefix="atomos-fuzz-seeds-") as scratch:
        out = os.path.join(scratch, "out")
        os.makedirs(os.path.join(scratch, "programs"))
        os.makedirs(os.path.join(scratch, "plain"))
        os.mkdir(out)
        programs, plain, corpus = lay(scratch, list(MEASURED) + [target for target, *_ in JUDGED])
        # The clock's whole deadline for each, so that no load ends a
        # program before the kernel does; a second for the one that waits
        # for good, which no load ends sooner.
        table = os.path.join(out, "seeds.tsv")
        said, measured = [], []
        for deadline, chosen in ((DEADLINE_S, [name for name in MEASURED if name != "hangs"]), (1, ["hangs"])):
            said += measure(argparse.Namespace(corpus=corpus, programs=programs, table=table + str(deadline),
                                               deadline=deadline, targets=chosen), measured)
        for target, words in MEASURED.items():
            failing = [line for line in said if line.startswith("FAIL\t") and '"%s"' % target in line]
            if (words is None) != (not failing) or (words is not None and words not in failing[0]):
                # What was measured, so that a breaker said otherwise names
                # its cause in the stage's own output.
                took = [said_of(runs) for name, _, runs in measured if name == target]
                wrong.append("FAIL\tthe breaker %s: measured, it was said as %r, where %r was expected; it took "
                             "%s" % (target, failing, words, "; ".join(took) or "no run"))
        # A seed whose runs never agree is run three times, the rule's
        # (CONTRIBUTING §7), and no more.
        alternated = [len(runs) for name, _, runs in measured if name == "alternates"]
        if alternated != [3]:
            wrong.append("FAIL\tthe breaker alternates: it was run %r times, where 3 were expected" % alternated)
        written, broken = read_table(table + str(DEADLINE_S))
        written.update(read_table(table + "1")[0])
        if sorted(written) != sorted(MEASURED) or broken != {(name, "s") for name in
                                                              ("clock", "fails", "aborts", "missing")}:
            wrong.append("FAIL\tthe breakers: measure wrote timeouts for %r and failing seeds %r"
                         % (sorted(written), sorted(broken)))
        with open(table, "w", encoding="utf-8") as given:
            given.writelines("timeout\t%s\t40\n" % target for target, *_ in JUDGED)
            given.write("failed\tcrashes_alone\ts\n")
        for target, _, _, status, crashes, _ in JUDGED:
            # A run the stage never started left no end.
            if status != "none":
                with open(os.path.join(out, target + ".done"), "w", encoding="ascii") as given:
                    given.write(status + " 1.000 180 0.000\n")
            os.makedirs(os.path.join(out, target, "default", "crashes"))
            for number in range(crashes):
                with open(os.path.join(out, target, "default", "crashes", "id:%06d,sig:06" % number), "wb") as given:
                    given.write(b"x")
        said = judge(argparse.Namespace(corpus=corpus, programs=programs, plain=plain, table=table, out=out,
                                        root=scratch, seconds=1, targets=[target for target, *_ in JUDGED]))
        for target, *_, words in JUDGED:
            about = [line for line in said if '"%s"' % target in line or line.startswith(target + " ")]
            failing = [line for line in about if line.startswith("FAIL\t")]
            expected = [] if words is None else words if isinstance(words, list) else [words]
            if (words is None and about) or any(
                    not any(each in line for line in about) or (not each.startswith("FAIL") and failing)
                    for each in expected):
                wrong.append("FAIL\tthe breaker %s: judged, it was said as %r, where %r was expected"
                             % (target, about, words))
    return wrong


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("command", choices=("measure", "judge", "breakers"))
    parser.add_argument("--corpus")
    parser.add_argument("--programs")
    parser.add_argument("--plain")
    parser.add_argument("--table")
    parser.add_argument("--out")
    parser.add_argument("--root")
    parser.add_argument("--seconds", type=int)
    parser.add_argument("--deadline", type=int, default=DEADLINE_S)
    parser.add_argument("targets", nargs="*")
    arguments = parser.parse_args()
    wrong = asked_itself()
    if wrong:
        print("\n".join(wrong))
        return 1
    if arguments.command == "breakers":
        wrong = breakers()
        print("\n".join(wrong) if wrong else
              "%d breakers, each said as it fails, and nothing else" % (len(MEASURED) + len(JUDGED)))
        return 1 if wrong else 0
    needed = ("table", "programs") + (("out", "root", "seconds", "plain") if arguments.command == "judge"
                                      else ("corpus",))
    missing = [name for name in needed if getattr(arguments, name) is None]
    if missing:
        parser.error("missing: " + ", ".join("--" + name for name in missing))
    lines = measure(arguments) if arguments.command == "measure" else judge(arguments)
    print("\n".join(lines))
    return 1 if any(line.startswith("FAIL\t") for line in lines) else 0


if __name__ == "__main__":
    sys.exit(main())
