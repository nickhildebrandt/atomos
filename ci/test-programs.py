# SPDX-License-Identifier: Apache-2.0
"""A test step's programs, run side by side (Q-334, measurement 0133).

`cargo test` starts a step's test programs one after another, each when the
one before it has ended: a program whose last test waits on a server, or
whose tests are fewer than the cores, leaves the machine idle until it ends,
and the next waits for it. Every step of ci/run-all.sh that runs cargo's
tests therefore asks cargo only how it starts each program and runs the
programs itself, several at a time, the slowest first.

Four parts:

  record <file> <program> [<argument>...]
      cargo's runner for a step's recording pass (`target.<host>.runner`):
      appends how cargo starts <program> -- its arguments, the directory it
      starts it in and its whole environment -- to <file> as one JSON line,
      with which file each binary of its crate its tests start is
      (CARGO_BIN_EXE_<name>), and runs nothing. What cargo hands a test
      program is so taken from cargo itself, never rebuilt beside it.

  stale <recorded>...
      names each of the files a step's recording pass wrote that has a
      program whose binaries another build has replaced since: cargo links
      every build of a crate's binary, whatever its features, to one path.

  again <recorded> <handed> <to> <handing>
      the programs <recorded> holds, which cargo started with the arguments
      the file <handed> holds -- each ended by a zero byte, as those after
      `--` of the step's command -- written to <to> as cargo starts them with
      those of <handing> instead, any arguments before them kept, the rest of
      how each is started the same. Fails, writing nothing, where a
      program's arguments do not end with those of <handed> -- cargo hands
      them as given, and adds `--quiet` after them for `cargo test -q` --
      or a binary it starts was built again since.

  run <jobs> <floor> <ceiling> <history> <times> <tier> <commit> <results>
      reads the steps from its standard input, a line each -- the step's
      number, its deadline in seconds, the file its recording pass wrote and,
      for a step on the machine's network, the word `machine` (below) --
      and runs every program of every step, the slowest first by <history>,
      the machine's -- the median of the last MEDIAN_OF times each passed in
      the tier there, in any tree, one not timed yet before all of them --
      and as many at once as the machine has cores for, <jobs> at most: each
      program needs the most cores it kept busy in those runs (its
      processes' CPU time over its wall time, as wait4 counts it), and where
      it never passed the share of the machine each of <jobs> programs at
      once is given -- its cores divided by <jobs>, whole, one at the least
      (shared_out), started once the one never measured before it has
      settled (settled) -- and the next that fits starts where the next in
      order does not, while the cores the running programs need, or else the
      threads the whole machine ran or waited for in the last half second,
      leave room for it; one always runs. So the programs never ask
      more of the machine than it has, as `make -l` keeps a build, and no
      test -- a window's least of all -- waits long for a core. A program
      runs in a process group of its own, its standard input closed, killed
      where this program dies first (PR_SET_PDEATHSIG), to its deadline from
      its own start, which the CI's driver draws for every program at once
      (deadlines_of: `$ATOMOS_CI_DRIVER deadlines --programs`, decision
      0144's point 4): ci/run-all.sh's rule for a step's over its own runs
      in <times>, the tree's own, <floor> at the least and <ceiling> the
      most a hang raises it to; where it never ran there, <ceiling>, or
      three times the most its passing runs took in <history>, in the
      tree's other tiers or in the tree's histories of other machines beside
      <times> where that is more, never more than its step's deadline
      (roadmap M0.465). The machine's history orders and admits, and
      lengthens the bound of a program the tree never ran; only the tree's
      shortens one, which another tree's runs of a program of the same name
      -- a test split, or hung, on another branch -- never move. Without
      ATOMOS_CI_DRIVER, or where the driver answers otherwise, the run ends
      saying so before any program starts. Past its deadline, the program's
      record is kept first (keep_stacks): what each process and thread of
      its group does -- name, state, wait channel, system call and kernel
      stack where /proc lets this user read them, `$ATOMOS_CI_DRIVER stacks
      <group>` within its own two seconds, read STACKS_GRACE seconds at
      most -- and the last OUTPUT_LINES lines it said, put after its output
      in its step's .ran. Then the group is ended (SIGTERM, SIGKILL GRACE
      seconds after the signal) and the program counts as hung. For each step it writes
      <results>/<step>.ran -- what each program said, in the order cargo
      started them, after the line cargo writes before each, `Running
      <program>`, and after one that failed the line cargo writes, `error:
      test failed`, naming it -- and <results>/<step>.done: how the step came
      out (`ok`, `failed`, `hung`, or `ended` where a signal to the run cut
      it short), the seconds its programs took together, the seconds of the
      slowest, how many programs it has, the deadline it passed (its step's
      where none did), the seconds the program named in the last field had
      run (`-` where none is), how many of its programs a signal left
      unstarted, and what the first program that ran past its deadline said,
      or else the one a signal cut short after it had run longest (`-` where
      none is): the program a hang is to be looked for in, never one the
      order of the programs reached just before the signal
      (cut_short_longest); and where a program ran past its deadline, on a
      second line, what that deadline was drawn from, as the driver said it
      (atomos_ci::deadline::Basis). A program
      whose binaries another build replaced since it was recorded is not
      started, and fails its step, saying so. Then each program's time and
      cores are kept in <history> and in <times>, a line a run: when, the
      tier, the commit, the seconds, how it came out, the cores, the program
      -- never of one cut short or not started. Each is written under an
      exclusive lock of <file>.lock (flock): runs in other trees write the
      machine's at the same time, and no line may be split by another's, nor
      a compaction drop another's runs. A history that cannot be written is
      said on standard error and fails nothing: times are kept for the order
      and the deadlines, and are no test. A signal ends every program's
      group first -- SIGKILL to every one left after ENDED_GRACE seconds,
      none waited for without a bound -- and the steps' files are written
      with what was said; it exits 0 where every step's programs ran, 128 and
      the signal's number where one ended the run.

Every program runs in a network of its own (CONTRIBUTING §5d rule 33): a
user and a network namespace made for it as it starts (own_network), the
loopback up and nothing else -- no card, no route -- its user and group
mapped to themselves, so that it runs as the user it is, with no
capability. A test that reaches past the machine fails there, at once and
every time, where on the machine's network it would ask the world and pass
or fail by its answer. Two kinds run on the machine's network instead. A
step whose line says `machine` -- the tests behind the `network` feature,
which reach past the machine by design and which ci/legacy.sh records so
-- runs every program there. And a test that needs the machine itself --
its other users, its set-user-ID programs, its own cards -- is listed in
MACHINE_BOUND with why: a binary listed whole runs on the machine's
network, and one listed by some of its tests runs without them in a
network of its own and with those of them its arguments ask for alone on
the machine's (machine_bound, programs_of, asked).

A program is known to a history by its package, the build directory it was
built in, its file's name without cargo's hash and a digest of its arguments
but the tests it skips (key_of): the same tests of the same target, in
whichever tree.
"""

import contextlib
import ctypes
import fcntl
import hashlib
import io
import json
import os
import selectors
import signal
import socket
import statistics
import struct
import subprocess
import sys
import tempfile
import threading
import time

MEDIAN_OF = 5
# The history kept: past KEPT_LINES lines, each program's last KEPT_RUNS in
# each tier, more than MEDIAN_OF so that runs that failed leave passing ones.
# A stage-2 run that tests every crate keeps some 3,500 programs (0133); a
# compaction leaves at most KEPT_RUNS of each in each tier it ran in, and
# KEPT_LINES is far above that, so that the history is rewritten once in many
# runs, not after every one.
KEPT_LINES = 250_000
KEPT_RUNS = 10
# The most programs a run is taken to keep, and the tiers it keeps them in,
# for the bound above (breakers).
KEPT_PROGRAMS = 4_000
KEPT_TIERS = 2
GRACE = 60
# How often the programs are looked at, in seconds, and how many of the
# looks at the machine's runnable threads the room is the least of: the last
# half second's.
TICK = 0.05
ROOM_SAMPLES = 10
# The least a program is taken to need, in cores: one that waits all its
# time still runs now and then.
LEAST_NEED = 0.05
# How long the programs a signal ended are waited for before they are
# killed: well within the minute ci/run-all.sh's timeout gives this program
# after it signalled it, so that the steps' files are written before.
ENDED_GRACE = 10
# What a program a bound cuts leaves of itself before its first signal
# (keep_stacks): what each process and thread of its group does, as the
# CI's driver reads it under /proc within its own bound of two seconds
# (atomos_ci::stacks), waited for STACKS_GRACE seconds at most, and the last
# OUTPUT_LINES lines it had said.
DRIVER = "ATOMOS_CI_DRIVER"
STACKS_GRACE = 10
# How long the CI's driver is given to draw every program's deadline
# (deadlines_of): a few seconds over the largest history a machine keeps.
DEADLINES_GRACE = 120
OUTPUT_LINES = 20
# The record's last line (atomos_ci::stacks::END), and how much of the end
# of a program's output its last lines are looked for in: a program that
# hangs while it writes may have written gigabytes.
STACKS_END = b"the record ends here\n"
OUTPUT_TAIL = 64 * 1024
# What a program that ran past its deadline, or was ended by a signal, and a
# step with one past its deadline, come out as; a failed test's program ends
# with a status of its own.
HUNG = "hung"
# The status of a program that could not be started, as a shell says it of
# a command it cannot run.
NOT_STARTED = 126
# What a step comes out as whose programs a signal to the whole run ended,
# or did not let start, before any ran past its deadline.
ENDED = "ended"
# prctl(2)'s option that has the kernel send a signal to a process when the
# thread that started it ends (linux/prctl.h).
PR_SET_PDEATHSIG = 1
LIBC = ctypes.CDLL(None, use_errno=True)
# The tests a network of their own cannot hold, beside this program:
# `<crate>\t<target>\t<test, or * for the whole binary>\t<why>`
# (CONTRIBUTING §10).
MACHINE_BOUND = os.path.join(os.path.dirname(os.path.abspath(__file__)), "machine-bound.tsv")
# A step's network, the fourth word of its line: each program's own, as a
# step is unless its line says otherwise, or the machine's.
OWN = "own"
MACHINE = "machine"
# SIOCGIFFLAGS, SIOCSIFFLAGS and IFF_UP, from <linux/sockios.h> and
# <net/if.h>: the loopback's flags read, and written with it up.
SIOCGIFFLAGS = 0x8913
SIOCSIFFLAGS = 0x8914
IFF_UP = 0x1
# libtest's options that take a value, as its own parser knows them: the
# word after one is no test's name.
VALUED_OPTIONS = {"--skip", "--test-threads", "--logfile", "--format", "--color", "-Z",
                  "--shuffle-seed"}


def bound_to(runner):
    """What a program runs before it is executed: the kernel kills it where
    `runner`, this program, dies first -- killed itself, by the OOM killer or
    a timeout's KILL, it can end no program's group -- and it ends at once
    where `runner` died before the bond was made."""

    def bind():
        LIBC.prctl(PR_SET_PDEATHSIG, signal.SIGKILL)
        if os.getppid() != runner:
            os._exit(NOT_STARTED)

    return bind


def own_network(ports=None):
    """What a program runs before it is executed, in its child, which has
    one thread: a user and a network namespace of its own, its user and
    group mapped to themselves, the loopback up and nothing else, and --
    where `ports` names them, `(low, high)` -- the ephemeral ports those
    alone. The program it then executes, run by a user that is not root,
    is given none of the namespace's capabilities. Where the network cannot
    be made, the child says why on its standard output -- the program's log
    -- and ends with NOT_STARTED, the program never executed."""
    user, group = os.getuid(), os.getgid()

    def enter():
        try:
            entered()
        except OSError as error:
            os.write(1, f"the program could not be started in a network of its own: {error}\n".encode("utf-8"))
            os._exit(NOT_STARTED)

    def entered():
        os.unshare(os.CLONE_NEWUSER | os.CLONE_NEWNET)
        for path, written in (("/proc/self/setgroups", "deny"),
                              ("/proc/self/uid_map", f"{user} {user} 1"),
                              ("/proc/self/gid_map", f"{group} {group} 1")):
            with open(path, "w", encoding="ascii") as mapped:
                mapped.write(written)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as asking:
            flags = struct.unpack("16sH22x", fcntl.ioctl(asking, SIOCGIFFLAGS, struct.pack("16sH22x", b"lo", 0)))[1]
            fcntl.ioctl(asking, SIOCSIFFLAGS, struct.pack("16sH22x", b"lo", flags | IFF_UP))
        if ports is not None:
            with open("/proc/sys/net/ipv4/ip_local_port_range", "w", encoding="ascii") as kept:
                kept.write("%d %d\n" % ports)

    return enter


def machine_bound(path):
    """MACHINE_BOUND's list at `path`: (crate, target) to the tests named,
    None for the whole binary; `target` as cargo names it, `<kind>/<name>`."""
    bound = {}
    with open(path, encoding="utf-8") as rows:
        for row in rows:
            if row.startswith("#") or not row.strip():
                continue
            crate, target, test, why = (row.rstrip("\n").split("\t") + ["", "", "", ""])[:4]
            if not why:
                raise ValueError(f"{path}: a row says no why: {row!r}")
            if test == "*":
                bound[(crate, target)] = None
            elif bound.get((crate, target), []) is not None:
                bound.setdefault((crate, target), []).append(test)
    return bound


def program_name(program):
    """The name of the target a test program was built from, as its file
    says it: the file's name without cargo's hash, `-` read as `_`, as
    cargo writes a target's name into a file's."""
    name = os.path.basename(program)
    stem, _, tail = name.rpartition("-")
    if not stem or not all(c in "0123456789abcdef" for c in tail):
        stem = name
    return stem.replace("-", "_")


def asked(arguments, tests):
    """Those of `tests`, full names, that libtest runs when handed
    `arguments`: every test where they name none, else each a name matches
    -- a part of it, or the whole with `--exact` -- and none that a `--skip`
    matches the same way."""
    names, skips, exact = [], [], "--exact" in arguments
    words = iter(arguments)
    for word in words:
        if word == "--skip":
            skips.append(next(words, ""))
        elif word.startswith("--skip="):
            skips.append(word[len("--skip="):])
        elif word in VALUED_OPTIONS:
            next(words, None)
        elif not word.startswith("-"):
            names.append(word)

    def matches(name, test):
        return name == test if exact else name in test

    return [test for test in tests
            if (not names or any(matches(name, test) for name in names))
            and not any(matches(skip, test) for skip in skips)]


def programs_of(recorded, bound):
    """How a recorded program is run, as `bound` (machine_bound) says:
    (its arguments, whether in a network of its own) for each run. A binary
    listed whole runs on the machine's network; one listed by some of its
    tests runs without them in a network of its own, and with those of them
    its arguments ask for (asked), where any, alone on the machine's; any
    other in a network of its own. A program is known by its crate and its
    file's name (program_name), not by its kind: a crate's library and a
    binary of one name are one program here."""
    arguments = recorded["arguments"]
    crate = recorded["environment"].get("CARGO_PKG_NAME", "-")
    name = program_name(recorded["program"])
    tests = []
    for (listed, target), named in bound.items():
        if listed == crate and target.split("/", 1)[-1].replace("-", "_") == name:
            if named is None:
                return [(arguments, False)]
            tests += named
    if not tests:
        return [(arguments, True)]
    runs = [(arguments + [word for test in tests for word in ("--skip", test)], True)]
    chosen = asked(arguments, tests)
    if chosen:
        # The rest of the arguments -- `--ignored` and the like -- kept;
        # the tests named whole in place of the names and skips that chose
        # them.
        kept, words = [], iter(arguments)
        for word in words:
            if word == "--skip":
                next(words, None)
            elif word.startswith("--skip="):
                pass
            elif word in VALUED_OPTIONS:
                kept += [word, next(words, "")]
            elif word != "--exact" and word.startswith("-"):
                kept.append(word)
        runs.append((kept + chosen + ["--exact"], False))
    return runs


def prepared(*steps):
    """What a program runs before it is executed: `steps` in turn, each
    that is not None."""

    def run_each():
        for step in steps:
            if step is not None:
                step()

    return run_each


def started_with():
    """The environment this process was started with, as the kernel holds
    it: Python's own `os.environ` has a locale of its choosing added where
    the one it was given is C or none (PEP 538), which cargo never handed."""
    with open("/proc/self/environ", "rb") as environ:
        pairs = environ.read().split(b"\0")
    return dict(os.fsdecode(pair).split("=", 1) for pair in pairs if b"=" in pair)


def built(path):
    """Which file `path` is now: its device and inode, `-` where there is
    none."""
    try:
        status = os.stat(path)
    except OSError:
        return "-"
    return f"{status.st_dev}:{status.st_ino}"


def binaries(environment):
    """The binaries of its crate a program's tests start: cargo names each in
    CARGO_BIN_EXE_<name>, a path every build of the crate links its binary
    to, whatever the features it was built with."""
    return sorted(value for name, value in environment.items() if name.startswith("CARGO_BIN_EXE_"))


def record(path, program, arguments):
    """Append how cargo starts `program` to `path`, as one line, and which
    build of each binary its tests start it was built beside (built)."""
    environment = started_with()
    line = json.dumps(
        {
            "program": program,
            "arguments": arguments,
            "directory": os.getcwd(),
            "environment": environment,
            "built": {binary: built(binary) for binary in binaries(environment)},
        }
    )
    with open(path, "a", encoding="utf-8") as recorded:
        recorded.write(line + "\n")


def handed(path):
    """The arguments a step's command handed its programs, from `path`."""
    with open(path, "rb") as said:
        words = said.read().split(b"\0")
    return [word.decode("utf-8") for word in words[:-1]]


def replaced(program):
    """The binaries a recorded program's tests start that another build has
    replaced since it was recorded."""
    return [binary for binary, then in program.get("built", {}).items() if built(binary) != then]


def stale(paths):
    """Of the recorded steps `paths`, those with a program whose binaries
    another build has replaced since (replaced)."""
    found = []
    for path in paths:
        with open(path, encoding="utf-8") as recorded:
            if any(replaced(json.loads(line)) for line in recorded):
                found.append(path)
    return found


def again(recorded_path, handed_path, to_path, handing_path):
    """The programs of `recorded_path`, as cargo starts them handed other
    arguments; False, with nothing written, where one was not handed the
    arguments `handed_path` says, or a binary it starts was built again
    since."""
    before, after = handed(handed_path), handed(handing_path)
    lines = []
    with open(recorded_path, encoding="utf-8") as recorded:
        for line in recorded:
            program = json.loads(line)
            if replaced(program):
                return False
            arguments = program["arguments"]
            kept = len(arguments) - len(before)
            if kept < 0 or arguments[kept:] != before:
                return False
            program["arguments"] = arguments[:kept] + after
            lines.append(json.dumps(program) + "\n")
    with open(to_path, "w", encoding="utf-8") as to:
        to.writelines(lines)
    return True


def key_of(program, arguments, environment):
    """How `history` knows a program: its package, the build directory it
    was built in (the coverage build's apart from the plain one), its file's
    name without cargo's hash, and a digest of its arguments but the tests
    it skips -- the property tests coverage leaves out, a list that grows
    with every one written and changes nothing of what the program costs."""
    name = os.path.basename(program)
    stem, _, tail = name.rpartition("-")
    if not stem or not all(c in "0123456789abcdef" for c in tail):
        stem = name
    parts = program.split(os.sep)
    # The build directory is the one cargo laid the program out in: the last
    # `debug` of its path, whatever the directories above the tree are named.
    last = len(parts) - 1 - parts[::-1].index("debug") if "debug" in parts[1:] else 0
    built = parts[last - 1] if last > 0 else "-"
    kept = []
    skipping = False
    for argument in arguments:
        if skipping:
            skipping = False
        elif argument == "--skip":
            skipping = True
        else:
            kept.append(argument)
    digest = hashlib.sha256("\0".join(kept).encode("utf-8")).hexdigest()[:12]
    return f"{environment.get('CARGO_PKG_NAME', '-')} {built} {stem} {digest}"


def compacted(history):
    """`history` without what no order reads any more, once it is longer
    than KEPT_LINES: of each program in each tier, its last KEPT_RUNS lines.
    Written beside it and renamed over it, so that a reader finds the one
    or the other whole."""
    with open(history, encoding="utf-8") as lines:
        every = lines.readlines()
    if len(every) <= KEPT_LINES:
        return
    seen = {}
    kept = []
    for line in reversed(every):
        fields = line.rstrip("\n").split("\t")
        known = (fields[1], fields[-1]) if len(fields) == 7 else None
        if known is None:
            continue
        seen[known] = seen.get(known, 0) + 1
        if seen[known] <= KEPT_RUNS:
            kept.append(line)
    written = f"{history}.{os.getpid()}"
    with open(written, "w", encoding="utf-8") as out:
        out.writelines(reversed(kept))
    os.replace(written, history)


def kept_in(history, lines):
    """`lines` appended to `history`, the machine's, and it compacted, under
    an exclusive lock of `history`.lock: runs in other trees write it at the
    same time, and a line written in parts, or a compaction that read it
    before another's lines came, would split or drop them."""
    os.makedirs(os.path.dirname(os.path.abspath(history)), exist_ok=True)
    with open(f"{history}.lock", "a", encoding="utf-8") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        with open(history, "a", encoding="utf-8") as kept:
            kept.writelines(lines)
        compacted(history)


def shared_out(cores, jobs):
    """The cores each of `jobs` programs at once is given of `cores`, whole,
    one at the least: what a program the machine never measured needs. It
    needed the whole machine before, and a machine that had measured none of
    a step's programs -- a new build VM, a lane's own user on one, a history
    lost -- ran them one at a time in cargo's order: coverage's 841
    programs, whose median times add up to 2,443 s, past the half hour of a
    step never measured, and the step's bound named the program the order
    had come to as though it hung (measurement 0133, addendum of
    2026-12-23). Given its share, and started once the one before it
    settled (settled), the first run is side by side, the machine's
    runnable threads holding the room, and it measures what it needs."""
    return max(1, cores // jobs)


class Measured:
    """What the machine's history says of one program in a tier: the order
    and the room. Its deadline is the CI's driver's (deadlines_of)."""

    def __init__(self):
        self.passed = []

    def median(self):
        """The median of its last MEDIAN_OF passing times: its place in
        the order, the slowest first."""
        return statistics.median(seconds for seconds, _ in self.passed[-MEDIAN_OF:])

    def need(self, share):
        """The most cores one of its last MEDIAN_OF passing runs kept busy;
        `share` where it never passed: the cores each of the most programs
        at once is given (shared_out)."""
        if not self.passed:
            return float(share)
        return max(LEAST_NEED, max(busy for _, busy in self.passed[-MEDIAN_OF:]))


def measured(history, tier):
    """Of each program, what its passing runs in the tier say (Measured)."""
    known = {}
    try:
        with open(history, encoding="utf-8") as lines:
            for line in lines:
                fields = line.rstrip("\n").split("\t")
                if len(fields) != 7 or fields[1] != tier or fields[4] != "ok":
                    continue
                try:
                    seconds, cores = float(fields[3]), float(fields[5])
                except ValueError:
                    continue
                known.setdefault(fields[6], Measured()).passed.append((seconds, cores))
    except FileNotFoundError:
        pass
    except OSError as error:
        print(f"test-programs: the programs' times could not be read from {history}: {error}", file=sys.stderr)
    return known


def deadlines_of(programs, tier, floor, ceiling, history, times):
    """Each of `programs`' deadline and what it was drawn from, in their
    order, as the CI's driver draws them all in one batch (`deadlines
    --programs`, atomos_ci::deadline::of_programs, decision 0144's point
    4): by its runs in `times`, the tree's on this machine, in the tier, and
    where it has none there, half an hour -- `ceiling` -- or three times the
    most its passing runs took in every other history the runner reaches:
    `history`, the machine's, the tree's in other tiers, and the tree's of
    other machines beside `times` -- never past its step's deadline,
    `floor` at the least. A history it cannot read it says, and counts as
    none. The run ends, saying why, where the driver gives none: a
    deadline is no guess."""
    if not programs:
        return []
    driver = os.environ.get(DRIVER)
    if not driver:
        sys.exit(f"test-programs: the programs' deadlines are the CI's driver's, and {DRIVER} is not set")
    own = os.path.abspath(times)
    machines = os.path.dirname(os.path.dirname(own))
    names = sorted(os.listdir(machines)) if os.path.isdir(machines) else []
    others = [path for path in (os.path.join(machines, name, "programs.tsv") for name in names)
              if path != own and os.path.isfile(path)]
    asked = "".join(f"{int(program.step.deadline)}\t{program.key}\n" for program in programs)
    command = [driver, "deadlines", "--programs", tier, str(floor), str(ceiling), times, history, *others]
    try:
        done = subprocess.run(command, input=asked.encode("utf-8"), capture_output=True,
                              timeout=DEADLINES_GRACE, check=False)
    except (OSError, subprocess.SubprocessError) as error:
        sys.exit(f"test-programs: the programs' deadlines could not be had from {driver}: {error}")
    lines = done.stdout.decode("utf-8", "replace").splitlines()
    answered = [line.split("\t", 2) for line in lines]
    if done.returncode != 0 or len(answered) != len(programs) or any(
            len(fields) != 3 or not fields[0].isdigit() or fields[2] != program.key
            for fields, program in zip(answered, programs)):
        sys.exit(f"test-programs: {driver} deadlines --programs ended with status {done.returncode} and did not "
                 f"answer the {len(programs)} program(s) asked: {done.stderr.decode('utf-8', 'replace').strip()}")
    # What it said beside its answer -- a history it could not read, and
    # counted as none -- is said on.
    for line in done.stderr.decode("utf-8", "replace").splitlines():
        print(f"test-programs: {driver} deadlines --programs: {line}", file=sys.stderr)
    return [(int(fields[0]), fields[1]) for fields in answered]


def stacks_of(group):
    """What the CI's driver says each process and thread of the process
    group `group` does now (`stacks <group>`, atomos_ci::stacks), read up to
    its last line, STACKS_END, for STACKS_GRACE seconds at most -- never to
    the end of its output, which a thread of it the kernel holds in a read
    keeps open past its end -- or why it was not had. A reader not done by
    then is killed and never waited for: one the kernel holds ends when it
    lets go."""
    driver = os.environ.get(DRIVER)
    if not driver:
        return f"not read: {DRIVER}, the CI's driver, is not set\n"
    try:
        reader = subprocess.Popen([driver, "stacks", str(group)], stdin=subprocess.DEVNULL,
                                  stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    except OSError as error:
        return f"not read: {driver} could not be started: {error}\n"
    said = b""
    until = time.monotonic() + STACKS_GRACE
    with reader.stdout, selectors.DefaultSelector() as selector:
        selector.register(reader.stdout, selectors.EVENT_READ)
        while not said.endswith(STACKS_END) and selector.select(max(0.0, until - time.monotonic())):
            chunk = os.read(reader.stdout.fileno(), 65536)
            if not chunk:
                break
            said += chunk
    record = said.decode("utf-8", "replace")
    if not said.endswith(STACKS_END):
        reader.kill()
        record += f"not read to its end: {driver} stacks said no more within {STACKS_GRACE} s, or ended\n"
    elif reader.poll() not in (None, 0):
        record += f"{driver} stacks ended with status {reader.returncode}\n"
    return record


class Program:
    """One recorded program of a step, and how its run went."""

    def __init__(self, step, index, recorded, results, arguments=None, own=True):
        self.step = step
        self.index = index
        self.program = recorded["program"]
        self.arguments = recorded["arguments"] if arguments is None else arguments
        # Whether it runs in a network of its own (own_network).
        self.own = own
        self.directory = recorded["directory"]
        self.environment = recorded["environment"]
        self.built = recorded.get("built", {})
        self.key = key_of(self.program, self.arguments, self.environment)
        self.log = os.path.join(results, f"{step.number}.{index}.program")
        # What it was doing when its deadline cut it (keep_stacks).
        self.stacks = os.path.join(results, f"{step.number}.{index}.stacks")
        self.process = None
        self.began = 0.0
        self.took = 0.0
        self.cores = 0.0
        self.need = 0.0
        # Whether the machine's history has a passing run of it.
        self.measured = False
        self.deadline = 0.0
        # What its deadline was drawn from, as the driver said it
        # (deadlines_of).
        self.basis = ""
        self.ended_at = None
        self.status = None
        self.signalled = False
        # Ended by a signal to the whole run, not by its own deadline, and
        # how long it had run when the signal came.
        self.cut_short = False
        self.ran = 0.0
        self.started = False

    def start(self):
        """Start the program; False, its status a failure's and why in its
        log, where it could not be started."""
        self.began = time.monotonic()
        self.started = True
        with open(self.log, "wb") as said:
            said.write(f"     Running {self.program}\n".encode("utf-8"))
            said.flush()
            gone = replaced({"built": self.built})
            if gone:
                said.write(f"not started: {', '.join(gone)} was built again since cargo recorded it, by "
                           f"another step's build\n".encode("utf-8"))
                self.status = NOT_STARTED
                return False
            try:
                self.process = subprocess.Popen(
                    [self.program, *self.arguments],
                    cwd=self.directory,
                    env=self.environment,
                    stdin=subprocess.DEVNULL,
                    stdout=said,
                    stderr=subprocess.STDOUT,
                    process_group=0,
                    preexec_fn=prepared(own_network() if self.own else None, bound_to(os.getpid())),
                )
            except (OSError, subprocess.SubprocessError) as error:
                where = "in a network of its own" if self.own else "on the machine's network"
                said.write(f"the program could not be started {where}: {error}\n".encode("utf-8"))
                self.status = NOT_STARTED
                return False
        return True

    def reaped(self, now, block=False):
        """Whether the program has ended, reaped with what its processes
        took (wait4); its time, cores and status kept where it has."""
        pid, status, usage = os.wait4(self.process.pid, 0 if block else os.WNOHANG)
        if pid == 0:
            return False
        self.process.returncode = os.waitstatus_to_exitcode(status)
        self.took = now - self.began
        self.cores = (usage.ru_utime + usage.ru_stime) / max(self.took, TICK)
        self.status = HUNG if self.signalled else self.process.returncode
        return True

    def keep_stacks(self):
        """Keep, in its file of stacks, what each process and thread of its
        group does now -- the CI's driver reads it (atomos_ci::stacks) --
        and the last OUTPUT_LINES lines it said: what a hang is looked for
        in, before the first signal changes it. Whatever cannot be had is
        said there, or on standard error where the file cannot be written,
        and fails nothing beyond the program's own hang."""
        record = [f"== what it was doing when its deadline of {self.deadline:.0f} s ({self.basis}) cut it, "
                  f"each process and thread of its group (atomos_ci::stacks):\n", stacks_of(self.process.pid)]
        try:
            with open(self.log, "rb") as said:
                said.seek(max(0, os.fstat(said.fileno()).st_size - OUTPUT_TAIL))
                last = said.read().decode("utf-8", "replace").splitlines()[-OUTPUT_LINES:]
            record.append(f"== the last {len(last)} line(s) it had said then:\n")
            record.extend(f"  > {line}\n" for line in last)
        except OSError as error:
            record.append(f"== the last lines it had said could not be read: {error}\n")
        try:
            with open(self.stacks, "w", encoding="utf-8", errors="replace") as kept:
                kept.writelines(record)
        except OSError as error:
            print(f"test-programs: what {self.program} was doing could not be kept: {error}", file=sys.stderr)

    def end(self, how):
        """Send `how` to the program's group, if it still runs."""
        if self.process is not None and self.status is None:
            try:
                os.killpg(self.process.pid, how)
            except ProcessLookupError:
                pass


class Step:
    """One step: its deadline, its programs, and its results' files."""

    def __init__(self, number, deadline, recorded_path, results, bound):
        """`bound`: MACHINE_BOUND's list for a step in networks of its
        programs' own, None for one on the machine's."""
        self.number = number
        self.deadline = deadline
        self.programs = []
        with open(recorded_path, encoding="utf-8") as recorded:
            for line in recorded:
                program = json.loads(line)
                runs = programs_of(program, bound) if bound is not None else [(program["arguments"], False)]
                for arguments, own in runs:
                    self.programs.append(Program(self, len(self.programs), program, results, arguments, own))
        self.results = results

    def write(self):
        """The step's log and its outcome, from what its programs said."""
        took = sum(program.took for program in self.programs)
        slowest = max((program.took for program in self.programs), default=0.0)
        late = sorted(
            (program for program in self.programs if program.status == HUNG and not program.cut_short),
            key=lambda program: program.ended_at,
        )
        cut_short = [program for program in self.programs if not program.started or program.cut_short]
        failed = [program for program in self.programs if program.status not in (0, HUNG, None)]
        with open(os.path.join(self.results, f"{self.number}.ran"), "wb") as log:
            for program in self.programs:
                if not program.started:
                    log.write(f"     Running {program.program}\n".encode("utf-8"))
                    log.write(b"(not started: the run was ended first)\n")
                    continue
                with open(program.log, "rb") as said:
                    log.write(said.read())
                if os.path.exists(program.stacks):
                    with open(program.stacks, "rb") as kept:
                        log.write(b"\n" + kept.read())
                if program.status not in (0, HUNG):
                    package = program.environment.get("CARGO_PKG_NAME", "its package")
                    log.write(
                        f"error: test failed: {program.program} of {package} ended with status "
                        f"{program.status}\n".encode("utf-8")
                    )
        outcome = HUNG if late else ENDED if cut_short else "failed" if failed else "ok"
        longest = cut_short_longest(cut_short)
        if late:
            named, ran = late[0].log, f"{late[0].ended_at - late[0].began:.1f}"
        elif longest:
            named, ran = longest.log, f"{longest.ran:.1f}"
        else:
            named, ran = "-", "-"
        unstarted = sum(1 for program in self.programs if not program.started)
        deadline = late[0].deadline if late else self.deadline
        with open(os.path.join(self.results, f"{self.number}.done"), "w", encoding="utf-8") as done:
            done.write(f"{outcome} {took:.1f} {slowest:.1f} {len(self.programs)} {deadline:.0f} {ran} {unstarted} "
                       f"{named}\n")
            if late:
                done.write(f"{late[0].basis}\n")


def cut_short_longest(cut_short):
    """Of the programs a signal to the run cut short, the one that had run
    longest when it came, none where none had started: where a program
    hangs, it is that one -- a program that had run a few seconds was where
    the order of the programs had come to, as the first of them in cargo's
    order was, which a step's bound named as though it hung (the wake
    program's in the coverage of 2026-12-22)."""
    return max((program for program in cut_short if program.started), key=lambda program: program.ran, default=None)


def settled(program, now):
    """Whether the program never measured that was started last, `program`,
    has settled: ended, or run for as long as the machine's runnable
    threads are looked at (ROOM_SAMPLES looks, TICK apart), so that its own
    threads are among them -- none started yet is settled. Such a program's
    need is a share, not a measure: started in one moment, sixteen of them
    would ask the machine for what their threads, come a moment later, need
    whole, as a fixed number of programs at once did (decision 0144, "Why
    not"); one at a time, the room the machine has left decides the next."""
    return program is None or program.status is not None or now - program.began >= ROOM_SAMPLES * TICK


def runnable_now():
    """How many threads of the whole machine run or wait for a core now:
    the kernel's `procs_running`, this program's own among them."""
    with open("/proc/stat", encoding="ascii") as stat:
        for line in stat:
            if line.startswith("procs_running "):
                return int(line.split()[1]) - 1
    return 0


def run(jobs, floor, ceiling, history, times, tier, commit, results, lines, runnable_now=runnable_now,
        bound=None):
    """Every program of the steps `lines` name, `jobs` at a time, while the
    machine has room by `runnable_now`, in the order and by the needs of
    `history`, the machine's; each to its deadline by `times`, the tree's
    (Measured); each in a network of its own but as `bound`, MACHINE_BOUND's
    list (machine_bound), says."""
    steps = []
    for line in lines:
        if not line.strip():
            continue
        number, deadline, recorded_path, network = (line.rstrip("\n").split("\t") + [OWN])[:4]
        if network not in (OWN, MACHINE):
            raise ValueError(f"step {number}: its network is {network!r}, not {OWN} or {MACHINE}")
        steps.append(Step(number, float(deadline), recorded_path, results, bound or {} if network == OWN else None))
    known = measured(history, tier)
    cores = len(os.sched_getaffinity(0))
    share = shared_out(cores, jobs)
    pending = [program for step in steps for program in step.programs]
    for program, (deadline, basis) in zip(pending, deadlines_of(pending, tier, floor, ceiling, history, times)):
        machine = known.get(program.key, Measured())
        program.measured = bool(machine.passed)
        program.need = machine.need(share)
        program.deadline, program.basis = deadline, basis
    # The slowest first, one never timed before all of them; the order cargo
    # started them in among equals.
    pending.sort(key=lambda p: (bool(known.get(p.key, Measured()).passed),
                                -(known[p.key].median() if p.key in known and known[p.key].passed else 0.0)))
    running = []
    ended = {"by": None}

    def stop(number, _frame):
        ended["by"] = number

    kept_handlers = {number: signal.signal(number, stop) for number in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)}

    try:
        admitted(jobs, cores, pending, running, ended, runnable_now)
    finally:
        # However the loop ended -- a signal, or an error of this program's
        # own -- no program it started outlives it: each group sent TERM,
        # then every one left KILL at once, and none waited for without a
        # bound -- a process the kernel holds (state D) ends when it lets go.
        signalled_at = time.monotonic()
        for program in running:
            program.signalled = True
            program.cut_short = program.ended_at is None
            program.ran = signalled_at - program.began
            program.end(signal.SIGTERM)
        for how, grace in ((None, ENDED_GRACE), (signal.SIGKILL, ENDED_GRACE)):
            if how is not None:
                for program in running:
                    program.end(how)
            deadline = time.monotonic() + grace
            while running and time.monotonic() < deadline:
                for program in list(running):
                    if program.reaped(time.monotonic()):
                        running.remove(program)
                time.sleep(TICK)
        for program in running:
            program.status = HUNG
            program.took = time.monotonic() - program.began
        for number, handler in kept_handlers.items():
            signal.signal(number, handler)

    when = int(time.time())
    lines = []
    for step in steps:
        for program in step.programs:
            if program.process is None or program.cut_short:
                continue
            result = "ok" if program.status == 0 else HUNG if program.status == HUNG else "failed"
            lines.append(
                f"{when}\t{tier}\t{commit}\t{program.took:.1f}\t{result}\t{program.cores:.2f}\t{program.key}\n"
            )
    for step in steps:
        step.write()
    for path in (history, times):
        try:
            kept_in(path, lines)
        except OSError as error:
            print(f"test-programs: the programs' times could not be kept in {path}: {error}", file=sys.stderr)
    if ended["by"] is not None:
        return 128 + ended["by"]
    return 0


def admitted(jobs, cores, pending, running, ended, runnable_now):
    """Start `pending`'s programs as the machine has room, end each past its
    deadline, and return once all have ended or a signal came. A program
    never measured starts once the one started before it has settled
    (settled): its threads are then in the machine's runnable threads, which
    no share of a guess stands in for."""
    runnable = []
    unmeasured = None
    while (pending or running) and ended["by"] is None:
        # The cores in use: what the running programs need, or what the
        # machine's threads asked of it in the last half second -- another
        # lane's among them -- where that was more.
        runnable = (runnable + [runnable_now()])[-ROOM_SAMPLES:]
        free = cores - max(sum(program.need for program in running), max(runnable))
        while pending and len(running) < jobs and ended["by"] is None:
            ready = settled(unmeasured, time.monotonic())
            fits = next((p for p in pending if p.need <= free and (p.measured or ready)), None)
            if fits is None and not running:
                fits = pending[0]
            if fits is None:
                break
            pending.remove(fits)
            if fits.start():
                running.append(fits)
                free -= fits.need
                if not fits.measured:
                    unmeasured = fits
        time.sleep(TICK)
        now = time.monotonic()
        for program in list(running):
            if program.reaped(now):
                running.remove(program)
                continue
            if program.ended_at is None and now - program.began > program.deadline:
                program.keep_stacks()
                program.signalled = True
                # Its grace counted from its signal, not from before its
                # record was read.
                program.ended_at = time.monotonic()
                program.end(signal.SIGTERM)
            elif program.ended_at is not None and now - program.ended_at > GRACE:
                program.end(signal.SIGKILL)


# The probe of the breakers' networks: what it was handed, the network
# namespace it runs in, whether a datagram to an address of the
# documentation's (RFC 5737) finds a route, its effective capabilities, and
# whether its loopback answers a connection.
PROBE = r"""import os, socket, sys
try:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as out:
        out.connect(("192.0.2.1", 9))
    route = "found"
except OSError as error:
    route = "unreachable" if error.errno == 101 else str(error)
try:
    with socket.create_server(("127.0.0.1", 0)) as listening, \
            socket.create_connection(listening.getsockname(), timeout=5):
        loopback = "answers"
except OSError as error:
    loopback = str(error)
with open("/proc/self/status", encoding="ascii") as status:
    capabilities = [line.split()[1] for line in status if line.startswith("CapEff:")][0]
print("probe network=%s\targuments=%s\troute=%s\tcapabilities=%s\tloopback=%s" % (
    os.readlink("/proc/self/ns/net"), " ".join(sys.argv[1:]), route, capabilities, loopback))
print("test result: ok. 1 passed; 0 failed")
"""


def planted(directory, name, script):
    """A recorded program of the breakers: `sh -c script` in `directory`."""
    return json.dumps(
        {
            "program": "/bin/sh",
            "arguments": ["-c", script, name],
            "directory": directory,
            "environment": {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "PLANTED": name},
        }
    )


def has_ended(pid, within=5):
    """Whether the process `pid` has ended, waited for `within` seconds at
    the most: gone, or a zombie its reaper has yet to take. A process its
    group's SIGKILL reached runs on until the kernel ends it, and one whose
    parent went first is a zombie until whoever adopts it reaps it; a
    signal of nought reaches it all that time. Looked at at once after such
    a kill, 226 of 300 orphans still took one -- 96 of them running, 119
    zombies, and 11 gone by the time /proc was read -- and an ended process
    was taken for one left running (the
    program deaf to TERM, 2026-12-22 and 23, in 13 stage-2 runs of 11
    lanes)."""
    deadline = time.monotonic() + within
    while True:
        try:
            with open(f"/proc/{pid}/stat", encoding="utf-8", errors="replace") as stat:
                state = stat.read().rsplit(") ", 1)[-1][:1]
        except (FileNotFoundError, ProcessLookupError):
            return True
        if state == "Z":
            return True
        if time.monotonic() >= deadline:
            return False
        time.sleep(0.05)


def most_at_once(spans):
    """The most programs of a planted step that ran at once, by the `start`
    and `end` each wrote to the file `spans`."""
    at_once = highest = 0
    with open(spans, encoding="ascii") as went:
        for word in went.read().split():
            at_once += 1 if word == "start" else -1
            highest = max(highest, at_once)
    return highest


def breakers():
    """What of the rules the planted steps find broken, a FAIL line each."""
    # Shortened for a case each, and given back.
    global GRACE, KEPT_LINES, KEPT_RUNS, STACKS_GRACE, stacks_of
    if DRIVER not in os.environ:
        # Every deadline is the driver's (deadlines_of): no planted run can
        # start without it, and a check that runs none passes nothing.
        return [f"FAIL\ttest-programs.py's planted steps cannot run: {DRIVER}, the CI's driver, is not set; run the "
                f"check as the contract stage does"]
    handling = signal.getsignal(signal.SIGTERM)
    wrong = []
    with tempfile.TemporaryDirectory(prefix="atomos-test-programs-") as root:
        order = os.path.join(root, "order")

        def plant(name, scripts):
            path = os.path.join(root, f"{name}.recorded")
            with open(path, "w", encoding="utf-8") as recorded:
                for index, script in enumerate(scripts):
                    recorded.write(planted(root, f"{name}{index}", script) + "\n")
            return path

        def ran(jobs, history, steps, runnable=lambda: 0, times=None, bound=None, ceiling=1800):
            results = tempfile.mkdtemp(dir=root)
            lines = ["\t".join([str(number), *map(str, step)]) + "\n" for number, step in enumerate(steps)]
            times = times or os.path.join(results, "times")
            status = run(jobs, 1, ceiling, history, times, "feature", "planted", results, lines, runnable, bound)
            said = []
            for number in range(len(steps)):
                with open(os.path.join(results, f"{number}.done"), encoding="utf-8") as done:
                    # Its fields, and what the deadline of a program past it
                    # was drawn from, the second line, or nothing.
                    first, _, basis = done.read().partition("\n")
                    outcome = first.split(maxsplit=7) + [basis.rstrip("\n")]
                with open(os.path.join(results, f"{number}.ran"), encoding="utf-8") as log:
                    said.append((outcome, log.read()))
            return status, said

        # Each program as recorded, its output in the order recorded, its
        # directory and environment its own; a failure the step's.
        passing = plant("passing", [
            'echo "test result: ok. 2 passed; $PLANTED in $(pwd)"; sleep 0.3',
            'echo "test result: ok. 1 passed; $PLANTED"',
        ])
        failing = plant("failing", ['echo "test result: FAILED. 0 passed; 1 failed"; exit 101'])
        status, said = ran(4, os.path.join(root, "history"), [(60, passing), (60, failing)])
        if status != 0 or said[0][0][0] != "ok" or said[0][0][3] != "2":
            wrong.append(f"FAIL\ttest-programs.py ran two passing programs as {said[0][0]}, status {status}")
        expected = f"test result: ok. 2 passed; passing0 in {root}"
        lines = said[0][1].splitlines()
        if len(lines) != 4 or not lines[0].endswith("Running /bin/sh") or lines[1] != expected \
                or lines[3] != "test result: ok. 1 passed; passing1":
            wrong.append(f"FAIL\ttest-programs.py said the programs otherwise than cargo's order: {lines}")
        if said[1][0][0] != "failed" \
                or not said[1][1].endswith("error: test failed: /bin/sh of its package ended with status 101\n"):
            wrong.append(f"FAIL\ttest-programs.py said a program that ended 101 as {said[1]}")

        # A program past its deadline is ended, its group with it, and named.
        orphan = os.path.join(root, "orphan")
        # Its record, after its output in its step's log, ends with the last
        # lines it had said, each marked so that none reads as a result.
        hanging = plant("hanging", [f'sleep 60 & echo $! > {orphan}; echo "test hangs ... "; wait'])
        began = time.monotonic()
        status, said = ran(4, os.path.join(root, "history"), [(1, hanging)])
        took = time.monotonic() - began
        if said[0][0][0] != HUNG or said[0][0][7] == "-" or said[0][0][5] == "-" or took > 30:
            wrong.append(f"FAIL\ttest-programs.py ended a program past its deadline as {said[0][0]} after {took:.0f} s")
        if "== the last 2 line(s) it had said then:\n  >      Running /bin/sh\n  > test hangs ... \n" \
                not in said[0][1]:
            wrong.append(f"FAIL\ttest-programs.py kept no last lines of a cut program after its output: {said[0][1]}")
        with open(orphan, encoding="ascii") as left:
            pid = int(left.read())
        if not has_ended(pid):
            wrong.append("FAIL\ttest-programs.py left a process of an ended program's group running")
            with contextlib.suppress(ProcessLookupError):
                os.kill(pid, signal.SIGKILL)

        # The slowest first by the history, one never timed before it.
        history = os.path.join(root, "timed")
        with open(history, "w", encoding="utf-8") as kept:
            for index, seconds in enumerate((1.0, 9.0, 5.0)):
                key = key_of("/bin/sh", ["-c", f"echo ordered{index} >> {order}", f"ordered{index}"], {})
                kept.write(f"1\tfeature\tplanted\t{seconds}\tok\t0.10\t{key}\n")
        ordered = plant("ordered", [f"echo ordered{index} >> {order}" for index in range(3)])
        unknown = plant("unknown", [f"echo unknown >> {order}"])
        ran(1, history, [(60, ordered), (60, unknown)])
        with open(order, encoding="ascii") as went:
            started = went.read().split()
        if started != ["unknown", "ordered1", "ordered2", "ordered0"]:
            wrong.append(f"FAIL\ttest-programs.py started {started}, not the untimed and then the slowest first")

        # No room: one program at a time, whatever the jobs; room: several,
        # where each needs little, started at once.
        spans = os.path.join(root, "spans")
        span = f"echo start >> {spans}; sleep 1; echo end >> {spans}"
        timing = plant("timing", [span] * 3)
        history = os.path.join(root, "little")
        with open(history, "w", encoding="utf-8") as kept:
            for index in range(3):
                key = key_of("/bin/sh", ["-c", span, f"timing{index}"], {})
                kept.write(f"1\tfeature\tplanted\t1.0\tok\t0.01\t{key}\n")
        for runs, runnable, most in ((history, lambda: 10_000, 1), (history, lambda: 0, 3)):
            if os.path.exists(spans):
                os.unlink(spans)
            ran(3, runs, [(60, timing)], runnable)
            highest = most_at_once(spans)
            if highest != most:
                wrong.append(f"FAIL\ttest-programs.py ran {highest} at once where the room allowed {most}")

        # Never measured: each needs its share of the machine, a third of
        # its cores here, so three fit wherever there are three cores, and
        # one at a time where the room left is less than a share; each
        # started once the one before it has run for the half second the
        # machine's runnable threads are looked at over, or has ended.
        cores = len(os.sched_getaffinity(0))
        share = max(1, cores // 3)
        stamps = os.path.join(root, "stamps")
        fresh = plant("fresh", [f"date +%s.%N >> {stamps}; echo start >> {spans}; sleep 2; echo end >> {spans}"] * 3)
        settling = ROOM_SAMPLES * TICK
        for name, runnable, most in (("none", lambda: 0, min(3, cores)),
                                     ("none-short", lambda: cores - share + 1, 1),
                                     ("none-busy", lambda: 10_000, 1)):
            for path in (spans, stamps):
                if os.path.exists(path):
                    os.unlink(path)
            ran(3, os.path.join(root, name), [(60, fresh)], runnable)
            highest = most_at_once(spans)
            with open(stamps, encoding="ascii") as went:
                began = sorted(float(word) for word in went.read().split())
            apart = min((later - earlier for earlier, later in zip(began, began[1:])), default=settling)
            if highest != most or apart < settling - TICK:
                wrong.append(f"FAIL\ttest-programs.py ran {highest} never measured at once, {apart:.2f} s apart at "
                             f"the least, where the room allowed {most}, each {settling} s after the one before")
        os.unlink(stamps)
        # One that has ended has settled: beside a measured program that
        # runs on, three never measured that end at once start one after
        # another as each ends, not each half a second after the last.
        scripts = ["sleep 3"] + [f"date +%s.%N >> {stamps}"] * 3
        quick = plant("settling", scripts)
        history = os.path.join(root, "settling")
        with open(history, "w", encoding="utf-8") as kept:
            key = key_of("/bin/sh", ["-c", scripts[0], "settling0"], {})
            kept.write(f"1\tfeature\tplanted\t3.0\tok\t0.01\t{key}\n")
        ran(4, history, [(60, quick)])
        with open(stamps, encoding="ascii") as went:
            began = sorted(float(word) for word in went.read().split())
        if len(began) != 3 or began[-1] - began[0] >= 2 * settling - TICK:
            wrong.append(f"FAIL\ttest-programs.py started never measured programs that had ended "
                         f"{began[-1] - began[0]:.2f} s apart, as though each had run for {settling} s")

        # A program that needs the whole machine runs alone; those that need
        # little run beside each other once it has ended.
        whole = plant("whole", [span] * 3)
        history = os.path.join(root, "needs")
        with open(history, "w", encoding="utf-8") as kept:
            for index, (seconds, need) in enumerate(((9.0, cores), (1.0, 0.1), (1.0, 0.1))):
                key = key_of("/bin/sh", ["-c", span, f"whole{index}"], {})
                kept.write(f"1\tfeature\tplanted\t{seconds}\tok\t{need}\t{key}\n")
        os.unlink(spans)
        ran(3, history, [(60, whole)])
        with open(spans, encoding="ascii") as went:
            words = went.read().split()
        if words != ["start", "end", "start", "start", "end", "end"]:
            wrong.append(f"FAIL\ttest-programs.py ran a program that needs every core beside others: {words}")

        # The same programs with other arguments; refused where they were
        # not handed the step's.
        handed, handing, other = (os.path.join(root, name) for name in ("handed", "handing", "other"))
        for path, words in ((handed, [order, "passing0"]), (handing, ["named_test"]), (other, ["x"])):
            with open(path, "wb") as said_file:
                said_file.write(b"".join(word.encode("utf-8") + b"\0" for word in words))
        with open(passing, encoding="utf-8") as recorded:
            first = json.loads(recorded.readline())
        shaped = os.path.join(root, "shaped.recorded")
        with open(shaped, "w", encoding="utf-8") as recorded:
            # An argument cargo puts before those the step hands, kept.
            recorded.write(json.dumps(dict(first, arguments=["--planted-before", order, "passing0"])) + "\n")
        again_path = os.path.join(root, "again.recorded")
        if not again(shaped, handed, again_path, handing):
            wrong.append("FAIL\ttest-programs.py again refused a program handed the step's arguments")
        else:
            with open(again_path, encoding="utf-8") as recorded:
                taken = json.loads(recorded.readline())
            if taken["arguments"] != ["--planted-before", "named_test"] or taken["environment"] != first["environment"]:
                wrong.append(f"FAIL\ttest-programs.py again made {taken['arguments']} of the step's programs")
        refused = os.path.join(root, "refused.recorded")
        if again(shaped, other, refused, handing) or os.path.exists(refused):
            wrong.append("FAIL\ttest-programs.py again took a program not handed the step's arguments")
        # `cargo test -q` adds `--quiet` after the arguments handed: refused,
        # and cargo is asked.
        quiet = os.path.join(root, "quiet.recorded")
        with open(quiet, "w", encoding="utf-8") as recorded:
            recorded.write(json.dumps(dict(first, arguments=[order, "passing0", "--quiet"])) + "\n")
        if again(quiet, handed, os.path.join(root, "quiet-again.recorded"), handing):
            wrong.append("FAIL\ttest-programs.py again took a program cargo handed --quiet after the step's arguments")

        # What cargo hands its runner, noted whole.
        noted = os.path.join(root, "noted")
        subprocess.run([sys.executable, "-I", __file__, "record", noted, "/bin/true", "--exact", "a"],
                       cwd=root, env={"PLANTED": "noted"}, check=True)
        with open(noted, encoding="utf-8") as recorded:
            seen = json.loads(recorded.readline())
        if (seen["program"], seen["arguments"], seen["directory"], seen["environment"].get("PLANTED")) \
                != ("/bin/true", ["--exact", "a"], root, "noted"):
            wrong.append(f"FAIL\ttest-programs.py record noted {seen}")

        # A crate's binary its tests start, built again by another step's
        # build: the step is found stale, not taken again, and its program
        # not started.
        binary = os.path.join(root, "binary")
        with open(binary, "w", encoding="ascii") as first:
            first.write("the first build\n")
        linked = os.path.join(root, "linked")
        subprocess.run([sys.executable, "-I", __file__, "record", linked, "/bin/true"],
                       cwd=root, env={"CARGO_BIN_EXE_binary": binary}, check=True)
        if stale([linked]):
            wrong.append("FAIL\ttest-programs.py found a step stale whose binary nothing built again")
        with open(f"{binary}.next", "w", encoding="ascii") as second:
            second.write("another build\n")
        os.replace(f"{binary}.next", binary)
        nothing = os.path.join(root, "nothing-handed")
        with open(nothing, "wb"):
            pass
        refused = os.path.join(root, "refused-stale.recorded")
        if stale([linked]) != [linked] or again(linked, nothing, refused, nothing):
            wrong.append("FAIL\ttest-programs.py took a step whose binary was built again since for one as recorded")
        status, said = ran(1, os.path.join(root, "history"), [(60, linked)])
        if said[0][0][0] != "failed" or f"not started: {binary} was built again" not in said[0][1]:
            wrong.append(f"FAIL\ttest-programs.py started a program whose binary was built again: {said[0]}")

        # Its own handling of signals given back once a run has ended.
        if signal.getsignal(signal.SIGTERM) != handling:
            wrong.append("FAIL\ttest-programs.py kept its handling of SIGTERM after a run")

        # The deadlines are the CI's driver's alone (deadlines_of): without
        # it, or where it answers otherwise -- nonsense, or the first of
        # two programs alone -- the run ends, saying so, before any program
        # starts.
        refused = [plant(f"refused{index}", [f"echo started >> {order}.refused"]) for index in range(2)]
        nonsense = os.path.join(root, "nonsense-driver")
        short = os.path.join(root, "short-driver")
        with open(nonsense, "w", encoding="ascii") as written:
            written.write("#!/bin/sh\necho nonsense\n")
        with open(short, "w", encoding="ascii") as written:
            written.write("#!/bin/sh\nIFS= read -r line\nprintf '60\\tplanted\\t%s\\n' \"${line#*\t}\"\n")
        os.chmod(nonsense, 0o755)
        os.chmod(short, 0o755)
        kept_driver = os.environ[DRIVER]
        for driver, expected in ((None, f"{DRIVER} is not set"),
                                 (nonsense, "did not answer the 2 program(s) asked"),
                                 (short, "did not answer the 2 program(s) asked")):
            if driver is None:
                del os.environ[DRIVER]
            else:
                os.environ[DRIVER] = driver
            try:
                ran(1, os.path.join(root, "history"), [(60, refused[0]), (60, refused[1])])
                ended_by = None
            except SystemExit as ended:
                ended_by = str(ended.code)
            finally:
                os.environ[DRIVER] = kept_driver
            if ended_by is None or expected not in ended_by or os.path.exists(f"{order}.refused"):
                wrong.append(f"FAIL\ttest-programs.py ran programs without its driver's deadlines ({driver}): "
                             f"{ended_by}")

        # Each program ended at its own bound, and the bound said with what
        # it was drawn from: one never run anywhere at the ceiling, one the
        # machine ran fast, or hung in, at the ceiling too, one the machine
        # ran slowly at three times its most, one past whose step that
        # would be at its step's -- each well before its step's deadline --
        # while one the tree ran fast is held to its tree's runs, whatever
        # the machine ran, and one the machine ran slowly runs to its end
        # past the ceiling.
        # The first turns into another program at its first signal: its
        # record, kept before that signal, names the shell and its sleep, and
        # never what the signal made of it.
        hang = 'sleep 60 & wait'
        turning = "trap 'exec timeout 1 sleep 9' TERM; sleep 60 & wait"
        slow = "sleep 3.5; echo 'test result: ok. 1 passed;'"
        bounded = [plant(f"bounded{index}", [script])
                   for index, script in enumerate((turning, hang, hang, hang, slow, slow))]
        history = os.path.join(root, "bounded-machine")
        times = os.path.join(root, "bounded-tree")
        with open(history, "w", encoding="utf-8") as kept:
            for index, seconds in ((1, 0.5), (2, 1.0), (3, 10.0), (4, 10.0), (5, 10.0)):
                script = hang if index < 4 else slow
                key = key_of("/bin/sh", ["-c", script, f"bounded{index}0"], {})
                kept.write(f"1\trelease\tplanted\t{seconds}\tok\t0.10\t{key}\n" * MEDIAN_OF)
                # A run that hung on the machine says nothing of how long
                # it takes, and lengthens nothing.
                kept.write(f"1\tfeature\tplanted\t60.0\thung\t0.10\t{key}\n")
        with open(times, "w", encoding="utf-8") as kept:
            key = key_of("/bin/sh", ["-c", slow, "bounded50"], {})
            kept.write(f"1\tfeature\tplanted\t0.4\tok\t0.10\t{key}\n")
        began = time.monotonic()
        status, said = ran(8, history, [(60, bounded[0]), (60, bounded[1]), (60, bounded[2]), (4, bounded[3]),
                                        (60, bounded[4]), (60, bounded[5])], times=times, ceiling=2)
        took = time.monotonic() - began
        never = "never measured here"
        expected = [
            (HUNG, "2", never),
            (HUNG, "2", never),
            (HUNG, "3", f"{never}; three times the most its 5 runs kept elsewhere took"),
            (HUNG, "4", f"{never}; its step's deadline, the most it is given"),
            ("ok", "60", ""),
            (HUNG, "1", "three times what its one run here took"),
        ]
        # The first one's record: its two processes, the shell and its
        # sleep, each a thread in the state S, read by the CI's driver.
        record = said[0][1]
        if "== what it was doing when its deadline of 2 s (never measured here) cut it" not in record \
                or record.count("\nprocess ") != 2 or " (sh): state S, " not in record \
                or " (sleep): state S, " not in record or " (timeout)" in record or "== the last " not in record:
            wrong.append(f"FAIL\ttest-programs.py kept no record of the processes of a program its deadline cut: "
                         f"{record}")
        came = [(outcome[0], outcome[4], outcome[8]) for outcome, _ in said]
        if came != expected or took > 30:
            wrong.append(f"FAIL\ttest-programs.py bounded programs by their tree's and the machine's runs as {came}, "
                         f"not {expected}, after {took:.0f} s")

        # A program's record waited for STACKS_GRACE at most, a driver that
        # says nothing said so; without a driver, that too.
        silent = os.path.join(root, "silent-driver")
        with open(silent, "w", encoding="ascii") as written:
            written.write("#!/bin/sh\nexec sleep 60\n")
        os.chmod(silent, 0o755)
        kept_stacks, STACKS_GRACE = STACKS_GRACE, 1
        kept_driver, os.environ[DRIVER] = os.environ[DRIVER], silent
        began = time.monotonic()
        try:
            record = stacks_of(os.getpid())
            del os.environ[DRIVER]
            unset = stacks_of(os.getpid())
        finally:
            STACKS_GRACE = kept_stacks
            os.environ[DRIVER] = kept_driver
        took = time.monotonic() - began
        if record != f"not read to its end: {silent} stacks said no more within 1 s, or ended\n" or took > 10 \
                or unset != f"not read: {DRIVER}, the CI's driver, is not set\n":
            wrong.append(f"FAIL\ttest-programs.py took a record of a silent driver as {record!r} after {took:.0f} s, "
                         f"and without one as {unset!r}")

        # A program that keeps running past its deadline's TERM is killed,
        # its group with it, GRACE after that signal: a record that took
        # longer than GRACE to read leaves the program its whole grace.
        termed = os.path.join(root, "termed")
        kept_grace, kept_stacks_of, GRACE = GRACE, stacks_of, 1

        def stacks_of(_group):
            time.sleep(1.5)
            return "a record read slowly\n"

        os.unlink(orphan)
        stubborn = plant("stubborn", [f'trap "date +%s.%N > {termed}" TERM; (trap "" TERM; exec sleep 60) & '
                                      f'echo $! > {orphan}; while :; do wait; done'])
        began = time.monotonic()
        try:
            _, said = ran(1, os.path.join(root, "history"), [(1, stubborn)])
        finally:
            GRACE, stacks_of = kept_grace, kept_stacks_of
        killed = time.time()
        try:
            with open(termed, encoding="ascii") as told:
                grace = killed - float(told.read())
        except (OSError, ValueError):
            grace = 0.0
        # Its TERM's own moment is a moment late, by the program's `date`.
        if grace < 0.8 or "a record read slowly" not in said[0][1]:
            wrong.append(f"FAIL\ttest-programs.py killed a program deaf to TERM {grace:.2f} s after its TERM, not its "
                         f"grace of 1 s after it, its record read first: {said[0][1]}")
        took = time.monotonic() - began
        if said[0][0][0] != HUNG or took > 15:
            wrong.append(f"FAIL\ttest-programs.py ended a program deaf to TERM as {said[0][0]} after {took:.0f} s")
        with open(orphan, encoding="ascii") as left:
            pid = int(left.read())
        if not has_ended(pid):
            wrong.append("FAIL\ttest-programs.py left a process of a program deaf to TERM running")
            with contextlib.suppress(ProcessLookupError):
                os.kill(pid, signal.SIGKILL)

        # The cores a program kept busy, kept with its time: a second of
        # CPU, however long the machine took to give it.
        busy = plant("busy", [f"{sys.executable} -I -c 'import time\nend = time.process_time() + 1\n"
                              f"while time.process_time() < end: pass'"])
        history = os.path.join(root, "busy")
        ran(1, history, [(60, busy)])
        with open(history, encoding="utf-8") as kept:
            fields = kept.readline().split("\t")
        if len(fields) != 7 or not 0.9 <= float(fields[3]) * float(fields[5]) <= 1.5:
            wrong.append(f"FAIL\ttest-programs.py kept a run of a second of CPU as {fields}")

        # A program that cannot be started fails its step, said, and is kept
        # out of the history.
        missing = os.path.join(root, "missing.recorded")
        with open(missing, "w", encoding="utf-8") as recorded:
            recorded.write(json.dumps(dict(json.loads(planted(root, "missing", "")),
                                           program=os.path.join(root, "no-such-program"))) + "\n")
        history = os.path.join(root, "missing")
        status, said = ran(1, history, [(60, missing)])
        if status != 0 or said[0][0][0] != "failed" or "could not be started" not in said[0][1] \
                or f"ended with status {NOT_STARTED}" not in said[0][1] or os.path.getsize(history) != 0:
            wrong.append(f"FAIL\ttest-programs.py said a program it could not start as {said[0]}")

        # Past KEPT_LINES, each program's last KEPT_RUNS lines are kept, in order.
        kept_lines, kept_runs, KEPT_LINES, KEPT_RUNS = KEPT_LINES, KEPT_RUNS, 10, 2
        try:
            history = os.path.join(root, "long")
            with open(history, "w", encoding="utf-8") as kept:
                for index in range(12):
                    kept.write(f"{index}\tfeature\tplanted\t1.0\tok\t0.10\tkey{index % 3}\n")
                kept.write("a line of no run\n")
            compacted(history)
            with open(history, encoding="utf-8") as kept:
                left = [line.split("\t")[0] for line in kept]
        finally:
            KEPT_LINES, KEPT_RUNS = kept_lines, kept_runs
        if left != ["6", "7", "8", "9", "10", "11"]:
            wrong.append(f"FAIL\ttest-programs.py kept {left} of a long history")

        # The machine's history is written under its lock: a run that ends
        # while another holds it waits, and writes its line after.
        history = os.path.join(root, "locked")
        marker = os.path.join(root, "quick-ran")
        quick = plant("quick", [f"touch {marker}"])
        results = tempfile.mkdtemp(dir=root)
        with open(f"{history}.lock", "a", encoding="utf-8") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            writer = subprocess.Popen(
                [sys.executable, "-I", __file__, "run", "1", "1", "1800", history, os.path.join(results, "times"),
                 "feature", "planted", results],
                stdin=subprocess.PIPE, text=True,
            )
            writer.stdin.write(f"0\t60\t{quick}\n")
            writer.stdin.close()
            waited = time.monotonic() + 30
            while not os.path.exists(marker) and time.monotonic() < waited:
                time.sleep(0.05)
            time.sleep(0.5)
            early = os.path.exists(history) and os.path.getsize(history) > 0
            waiting = writer.poll() is None
            fcntl.flock(lock, fcntl.LOCK_UN)
        status = writer.wait(timeout=30)
        with open(history, encoding="utf-8") as kept:
            written = len(kept.readlines())
        if early or not waiting or status != 0 or written != 1:
            wrong.append(f"FAIL\ttest-programs.py wrote the machine's history past another's lock: written before "
                         f"it was let go {early}, waited {waiting}, ended {status}, {written} line(s)")

        # A count that is none ends the run saying so.
        try:
            main(["run", "many", "1", "1800", os.path.join(root, "history"), os.path.join(root, "times"), "feature",
                  "planted", root])
            wrong.append("FAIL\ttest-programs.py ran with 'many' programs at once")
        except SystemExit as ended:
            if "the programs at once is 'many', not a count of at least 1" not in str(ended.code):
                wrong.append(f"FAIL\ttest-programs.py refused 'many' programs at once as {ended.code!r}")
        except ValueError as error:
            wrong.append(f"FAIL\ttest-programs.py read 'many' programs at once as {error}")

        # A machine whose history is empty -- a new one, or one that lost
        # it -- cuts no program the tree has measured longer anywhere it
        # keeps runs: in another tier, or in its history of another machine.
        # Each would be cut at the ceiling otherwise.
        longer = plant("longer", [slow, slow])
        tree = os.path.join(root, "tree")
        os.makedirs(os.path.join(tree, "this-machine"))
        os.makedirs(os.path.join(tree, "another-machine"))
        with open(os.path.join(tree, "this-machine", "programs.tsv"), "w", encoding="utf-8") as kept:
            kept.write(f"1\trelease\tplanted\t2.0\tok\t0.10\t{key_of('/bin/sh', ['-c', slow, 'longer0'], {})}\n")
        with open(os.path.join(tree, "another-machine", "programs.tsv"), "w", encoding="utf-8") as kept:
            kept.write(f"1\tfeature\tplanted\t2.0\tok\t0.10\t{key_of('/bin/sh', ['-c', slow, 'longer1'], {})}\n")
        status, said = ran(2, os.path.join(root, "a-new-machine"), [(60, longer)],
                           times=os.path.join(tree, "this-machine", "programs.tsv"), ceiling=2)
        if said[0][0][0] != "ok":
            wrong.append(f"FAIL\ttest-programs.py cut programs its tree measured longer elsewhere, on a machine with "
                         f"no history: {said[0]}")

        # The deadline is the tree's: a program another tree ran fast on the
        # machine, which orders and admits it, still has the deadline its own
        # tree's runs give it -- the ceiling, where it has none there: the
        # machine's runs only ever lengthen it.
        slow = plant("slow", ["sleep 3.5; echo 'test result: ok. 1 passed;'"])
        history = os.path.join(root, "elsewhere")
        with open(history, "w", encoding="utf-8") as kept:
            key = key_of("/bin/sh", ["-c", "sleep 3.5; echo 'test result: ok. 1 passed;'", "slow0"], {})
            for _ in range(MEDIAN_OF):
                kept.write(f"1\tfeature\tplanted\t0.5\tok\t0.10\t{key}\n")
        status, said = ran(1, history, [(60, slow)], ceiling=10)
        if said[0][0][0] != "ok":
            wrong.append(f"FAIL\ttest-programs.py gave a program the deadline of another tree's runs: {said[0][0]}")

        # A history that cannot be written fails no step: the steps' files
        # are written first, and the failure is said; nor one that cannot
        # be read, which the driver says and counts as none.
        blocked = os.path.join(root, "a-file")
        with open(blocked, "w", encoding="utf-8"):
            pass
        told = io.StringIO()
        try:
            with contextlib.redirect_stderr(told):
                status, said = ran(1, os.path.join(blocked, "history"), [(60, passing)])
            if status != 0 or said[0][0][0] != "ok":
                wrong.append(f"FAIL\ttest-programs.py failed a step whose times could not be kept: {said[0][0]}")
            if "the programs' times could not be kept in" not in told.getvalue() \
                    or "; it counts as none" not in told.getvalue():
                wrong.append(f"FAIL\ttest-programs.py did not say the times could not be kept: {told.getvalue()!r}")
        except OSError as error:
            wrong.append(f"FAIL\ttest-programs.py ended where the times could not be kept: {error}")

        # A program outlives no runner killed outright: the kernel kills it.
        alive = os.path.join(root, "alive")
        lone = plant("lone", [f"echo $$ > {alive}; exec sleep 60"])
        results = tempfile.mkdtemp(dir=root)
        killed = subprocess.Popen(
            [sys.executable, "-I", __file__, "run", "1", "1", "1800", os.path.join(root, "killed"),
             os.path.join(results, "times"), "feature", "planted", results],
            stdin=subprocess.PIPE, text=True,
        )
        killed.stdin.write(f"0\t60\t{lone}\n")
        killed.stdin.close()
        waited = time.monotonic() + 30
        while (not os.path.exists(alive) or os.path.getsize(alive) == 0) and time.monotonic() < waited:
            time.sleep(0.05)
        killed.kill()
        killed.wait(timeout=30)
        with open(alive, encoding="ascii") as left:
            pid = int(left.read())
        if not has_ended(pid):
            wrong.append("FAIL\ttest-programs.py, killed outright, left a program running")
            with contextlib.suppress(ProcessLookupError):
                os.kill(pid, signal.SIGKILL)

        # Each program in a network of its own: another namespace than the
        # runner's, the loopback up and answering, no route past it, and no
        # capability. A step on the machine's network, and a binary bound to
        # the machine whole, run in the runner's; a binary some of whose
        # tests are bound runs twice, without them in its own and with them
        # alone in the machine's -- those of them its arguments ask for,
        # by libtest's rules, and only where any.
        probe = os.path.join(root, "probe-0123abcd")
        with open(probe, "w", encoding="ascii") as written:
            written.write(f"#!{sys.executable} -I\n" + PROBE)
        os.chmod(probe, 0o755)

        def probed(name, arguments):
            path = os.path.join(root, f"{name}.recorded")
            with open(path, "w", encoding="utf-8") as recorded:
                recorded.write(json.dumps({"program": probe, "arguments": arguments, "directory": root,
                                           "environment": {"CARGO_PKG_NAME": "planted"}}) + "\n")
            return path

        machine = os.readlink("/proc/self/ns/net")
        whole = {("planted", "test/probe"): None}
        one = {("planted", "test/probe"): ["first"]}
        cases = [
            ("own", [(60, probed("own", []))], {},
             [("own", "", "unreachable", "0000000000000000")]),
            ("machine step", [(60, probed("machine", []), MACHINE)], {}, [("machine", "", None, None)]),
            ("bound whole", [(60, probed("whole", []))], whole, [("machine", "", None, None)]),
            ("bound by a test", [(60, probed("one", []))], one,
             [("own", "--skip first", "unreachable", None), ("machine", "first --exact", None, None)]),
            ("bound, asked by name", [(60, probed("named", ["second"]))], one,
             [("own", "second --skip first", "unreachable", None)]),
            ("bound, asked for it by a part of its name", [(60, probed("part", ["--ignored", "fir"]))], one,
             [("own", "--ignored fir --skip first", "unreachable", None),
              ("machine", "--ignored first --exact", None, None)]),
            ("bound, asked for another by its whole name",
             [(60, probed("whole-name", ["fir", "--exact"]))], one,
             [("own", "fir --exact --skip first", "unreachable", None)]),
            ("bound, skipped by its arguments", [(60, probed("skipped", ["--skip", "fir"]))], one,
             [("own", "--skip fir --skip first", "unreachable", None)]),
        ]
        for case, steps, bound, wanted in cases:
            status, said = ran(2, os.path.join(root, "history"), steps, bound=bound)
            seen = []
            for line in said[0][1].splitlines():
                if line.startswith("probe "):
                    fields = dict(field.split("=", 1) for field in line[len("probe "):].split("\t"))
                    seen.append(("machine" if fields["network"] == machine else "own", fields["arguments"],
                                 fields["route"], fields["capabilities"], fields["loopback"]))
            matched = len(seen) == len(wanted) and all(
                network == got[0] and arguments == got[1] and (route is None or route == got[2])
                and (capabilities is None or capabilities == got[3]) and got[4] == "answers"
                for (network, arguments, route, capabilities), got in zip(wanted, seen))
            if status != 0 or said[0][0][0] != "ok" or not matched:
                wrong.append(f"FAIL\ttest-programs.py ran the {case} probe as {seen}, not {wanted}: "
                             f"{said[0][1]!r}")

        # A program is known by the build directory cargo laid it out in,
        # whatever the directories above the tree are named.
        known_as = key_of("/srv/debug/tree/target/debug/deps/planted-0123abcd", [], {}).split()[1]
        if known_as != "target":
            wrong.append(f"FAIL\ttest-programs.py knew a program in target/debug by the build directory {known_as}")

        # Compacted, the history leaves room for many runs before the next.
        if KEPT_LINES < (KEPT_TIERS * KEPT_RUNS + 10) * KEPT_PROGRAMS:
            wrong.append(f"FAIL\ttest-programs.py keeps {KEPT_LINES} lines, which a compaction of {KEPT_PROGRAMS} "
                         f"programs in {KEPT_TIERS} tiers fills within ten runs")

        # The machine's load, read as a count.
        load = runnable_now()
        if not isinstance(load, int) or load < 0:
            wrong.append(f"FAIL\ttest-programs.py read the machine's load as {load!r}")

        # A signal ends every program's group, the steps are said, and those
        # it cut short are named so.
        os.unlink(orphan)
        results = tempfile.mkdtemp(dir=root)
        sleeping = plant("sleeping", [f'sleep 60 & echo $! > {orphan}; wait'])
        scheduler = subprocess.Popen(
            [sys.executable, "-I", __file__, "run", "2", "1", "1800", os.path.join(root, "history"),
             os.path.join(results, "times"), "feature", "planted", results],
            stdin=subprocess.PIPE, text=True,
        )
        scheduler.stdin.write(f"0\t60\t{sleeping}\n")
        scheduler.stdin.close()
        waited = time.monotonic() + 30
        while (not os.path.exists(orphan) or os.path.getsize(orphan) == 0) and time.monotonic() < waited:
            time.sleep(0.05)
        time.sleep(0.2)
        scheduler.send_signal(signal.SIGTERM)
        status = scheduler.wait(timeout=30)
        with open(os.path.join(results, "0.done"), encoding="utf-8") as done:
            outcome = done.read().split()[0]
        if status != 128 + signal.SIGTERM or outcome != ENDED:
            wrong.append(f"FAIL\ttest-programs.py, signalled, ended {status} with the step {outcome}")
        with open(orphan, encoding="ascii") as left:
            pid = int(left.read())
        if not has_ended(pid):
            wrong.append("FAIL\ttest-programs.py, signalled, left a program's group running")
            with contextlib.suppress(ProcessLookupError):
                os.kill(pid, signal.SIGKILL)

        # A step a signal ended is named by the program cut short that had
        # run longest, with how long it had run -- not by the first of them
        # in cargo's order, which here the order reached a moment before.
        # In cargo's order: the one started last (measured, the quickest),
        # the one that runs longest (never measured, so first), and one that
        # ends after a second (measured, the slowest) to make room for the
        # last. The signal is this process's own, once the last has started.
        results = tempfile.mkdtemp(dir=root)
        reached = os.path.join(root, "reached")
        scripts = [f"echo $$ > {reached}; exec sleep 60", "exec sleep 60", "sleep 1"]
        ordered = plant("named", scripts)
        history = os.path.join(root, "named")
        with open(history, "w", encoding="utf-8") as kept:
            for index, seconds in ((0, 1.0), (2, 9.0)):
                key = key_of("/bin/sh", ["-c", scripts[index], f"named{index}"], {})
                kept.write(f"1\tfeature\tplanted\t{seconds}\tok\t0.10\t{key}\n")

        def signalled_once_reached():
            waited = time.monotonic() + 30
            while (not os.path.exists(reached) or os.path.getsize(reached) == 0) and time.monotonic() < waited:
                time.sleep(0.05)
            time.sleep(0.2)
            os.kill(os.getpid(), signal.SIGTERM)

        threading.Thread(target=signalled_once_reached, daemon=True).start()
        status = run(2, 1, 1800, history, os.path.join(results, "times"), "feature", "planted", results,
                     [f"0\t60\t{ordered}\n"], lambda: 0)
        with open(os.path.join(results, "0.done"), encoding="utf-8") as done:
            fields = done.read().rstrip("\n").split(maxsplit=7)
        if status != 128 + signal.SIGTERM or fields[0] != ENDED or fields[7] != os.path.join(results, "0.1.program") \
                or not 1.0 <= float(fields[5]) < 30 or fields[6] != "0":
            wrong.append(f"FAIL\ttest-programs.py named a step a signal ended as {fields}, status {status}, not by "
                         f"{os.path.join(results, '0.1.program')}, the program that had run longest")
    return wrong


def counted(what, word, least):
    """`word`, a count of `what` of at least `least`; the run ends saying so
    where it is none, rather than in a traceback."""
    if not (word.isascii() and word.isdigit()) or int(word) < least:
        sys.exit(f"test-programs: {what} is {word!r}, not a count of at least {least}")
    return int(word)


def main(arguments):
    if arguments == ["check"]:
        wrong = breakers()
        print("\n".join(wrong) if wrong else "NOTE\tthe planted steps ran as they must")
        return 1 if wrong else 0
    if len(arguments) >= 3 and arguments[0] == "record":
        record(arguments[1], arguments[2], arguments[3:])
        return 0
    if len(arguments) >= 1 and arguments[0] == "stale":
        print("\n".join(stale(arguments[1:])))
        return 0
    if len(arguments) == 5 and arguments[0] == "again":
        if again(*arguments[1:]):
            return 0
        sys.exit("test-programs: a program was not handed the arguments the step it was recorded for handed it")
    if len(arguments) == 9 and arguments[0] == "run":
        jobs = counted("the programs at once", arguments[1], 1)
        floor = counted("the least deadline", arguments[2], 0)
        ceiling = counted("the most a hang raises a deadline to", arguments[3], 0)
        return run(jobs, floor, ceiling, *arguments[4:], sys.stdin, bound=machine_bound(MACHINE_BOUND))
    sys.exit(
        "usage: test-programs.py check\n"
        "       test-programs.py record <file> <program> [<argument>...]\n"
        "       test-programs.py again <recorded> <handed> <to> <handing>\n"
        "       test-programs.py stale <recorded>...\n"
        "       test-programs.py run <jobs> <floor> <ceiling> <history> <times> <tier> <commit> <results> < steps"
    )


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
