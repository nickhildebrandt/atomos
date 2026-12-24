# SPDX-License-Identifier: Apache-2.0
"""The `flakes` stage's rounds (§10, roadmap M0.100, measurement 0154): the
L1-L2 test binaries of a scope, and its oracle tests, run again and again,
each round under other conditions, so that a test that passes only now and
then fails here, in the release tier, before it costs a block's gate.

A test that depends on the threads it runs beside, the zone the clock is
read in, the umask its files are made under, a port another test's socket
let go, or a moment another test's process ends is no test of the code
alone. The flake hunt of 2026-12-21 (measurement 0154) found each kind, by
conditions a gate never varies; a round here varies them as it did, one row
of CONDITIONS a round, in turn:

- the thread count: the processor count, libtest's own; one, which runs
  the tests one after another in their order, nothing of another test's
  before each but what the process did first (std's `statx` probe left
  EFAULT behind in errno there); four a processor, which overcommits;
- the zone: UTC, and zones fourteen hours ahead and twelve behind, at a
  quarter- and a half-hour, and one whose summer time moves by half an hour
  (a test read `date` in the caller's zone);
- the umask: 022 and 002 (an archive kept the modes it made its files with);
- the network: the machine's, or one of the binary's own -- a user and a
  network namespace, its loopback up, its ephemeral ports 1,024 -- in which
  a port a socket let go is soon another's (a stray datagram of another
  test's was read as the test's own: 9 runs in 200 at 64 ports, once in
  hundreds on the machine's 28,232). Nothing beyond the loopback answers
  there, so a test that reaches past the machine fails in that row too,
  as §5d rule 33 asks it never to need. A user namespace is what lets a
  user make a network namespace, and in it the machine's other users are
  nobody and its set-user-ID programs are no one's: a test that needs
  either -- the sandbox's `newuidmap`, a /proc entry root's, an access
  control list of another user's -- or the machine's own interfaces is
  named in MACHINE_BOUND's list, and runs that row on the machine's
  network (a whole binary, `*`) or not at all (a test of libtest's, or of
  a `harness = false` binary that takes libtest's `--list` and `--skip`,
  as libtest-mimic's do).

Every binary of a round runs beside others, `--jobs` at a time, in an order
drawn from `--seed` and the round's number: the load of the others is part
of the conditions. A binary's run is bounded by three times what it took
the first time it passed under the same row, never less than `--floor`
seconds; before it passed under that row, by `--deadline`. A row's own
threads or network make it slower or faster -- one thread is the sum of
what libtest's threads did side by side -- so a bound learnt under one row
holds no other.

Read: `--plan <file>`, the sets to run, a line each: a label, a tab, what
`cargo test --no-run --message-format=json` said for the set's binaries, a
tab, the environment the set adds (`NAME=value`, a space between, or `-`),
a tab, the arguments its binaries are given (a space between, or nothing),
a tab, and `named` where the set is an oracle group that names its tests,
`-` otherwise -- each binary run in its crate's directory, as cargo runs
it. A named set leaves out the targets of `harness = false`, which run
whole whatever they are asked: such a target runs in its crate's general
group, as `oracle_tests` runs it, and the Desktop's harness, which takes
`--ignored`, keeps its oracles there. And `--rounds <n>`; `--rows <list>`,
the rows a round may take, by number, all of them unless named; `--jobs
<n>`; `--deadline <seconds>`; `--floor <seconds>`; `--grace <seconds>` a
binary deaf to SIGTERM at its bound is given before it is killed, 30 unless
named; `--seed <text>`; and `--out <directory>` for the logs of what
failed.

Said on standard output: a line a round, then a line `FAIL\t<set> <crate>
<target> <test>\tin <n> of <rounds> rounds: <round> (<conditions>;
<pressure>); ...\tits log: <path>` for each test that failed, and one
naming the binary instead of a test, with why, for each kind of failure of
a binary that ran past its bound, ended by a signal, or failed and named no
test. The pressure is the most the processors' pressure stall information
said while the binary ran, with the load: a failure at OVERLOAD or more is
marked "under overload" -- a bound of the wall clock met a machine the
stage itself overcommitted, which §10 says how to read. Exit 1 where
anything failed, 0 otherwise. Interrupted, it ends every binary it started.

Before it runs anything it asks itself the cases in FIXED and PRESSURES --
how a binary's output is read for the tests that failed and the one still
running, and how a pressure is said -- and how a plan is read, and answers
with lines starting FAIL instead where one is wrong. Before it runs a plan,
it holds MACHINE_BOUND's list to the binaries of the plan's crates.
`--breakers` runs the stage over fixtures instead (BREAKER_FIXTURES):
small programs that each fail under one condition alone, run slower alone,
run past their bound, deaf to SIGTERM or not, are killed, fail two ways,
need a capability, or are bound to the machine; each must be named as it
fails, and nothing else.

`--inside <low> <high> -- <command>` is this program's own part of a round
in a network of its own: run by `unshare` in the new namespaces, with the
capabilities a user namespace gives its creator, it brings the loopback up,
narrows the ephemeral ports to `low`-`high`, and becomes `setpriv`, which
drops every capability before it becomes the command -- the test runs as
the user it is, with no capability.
"""

import argparse
import fcntl
import json
import os
import random
import re
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import time
import tomllib

# A round's conditions: what it is called, libtest's thread count (None:
# its own, the processor count; a number: that many, a processor's where
# `per_processor`), the zone, the umask, and whether the binary has a
# network of its own.
CONDITIONS = [
    ("threads as processors, UTC, umask 022", None, False, "UTC", 0o022, False),
    ("one thread, Pacific/Kiritimati (UTC+14), umask 002", 1, False, "Pacific/Kiritimati", 0o002, False),
    ("four threads a processor, Etc/GMT+12 (UTC-12), umask 022", 4, True, "Etc/GMT+12", 0o022, False),
    ("threads as processors, Asia/Kathmandu (UTC+5:45), umask 002", None, False, "Asia/Kathmandu", 0o002, False),
    ("one thread, America/St_Johns (UTC-3:30), umask 022", 1, False, "America/St_Johns", 0o022, False),
    ("threads as processors, Australia/Lord_Howe (UTC+10:30, summer +11), umask 002, "
     "a network of its own with 1,024 ephemeral ports", None, False, "Australia/Lord_Howe", 0o002, True),
]

# The ephemeral ports of a network of a binary's own: 1,024, a 28th of the
# machine's -- 64, as the hunt's for one binary, were spent by the tests
# that open and close hundreds of connections (measurement 0154).
OWN_PORTS = (40000, 41023)

# The tests that cannot run in a network of their own, listed with why --
# `<crate>\t<target>\t<test, or * for the whole binary>\t<why>` -- beside
# this program.
MACHINE_BOUND = os.path.join(os.path.dirname(os.path.abspath(__file__)), "flakes-machine-bound.tsv")

# The processors' pressure stall information (some, over 10 s) from which a
# failure is marked as under overload: nine tenths of the time at least one
# task that could run waited for a processor.
OVERLOAD = 90.0

# libtest's line for a test that failed, and the heading of what a failed
# test printed; the line the harnesses of atomos-engine's and
# atomos-modules' `harness = false` targets print for one; a test's line,
# which libtest's own and the atomos Desktop's harness both begin with, and
# end with the result where it came at once; and libtest's word for a test
# still running a minute on, which is all it says of a test before its
# result when it runs more than one thread.
FAILED_LINE = re.compile(r"^test (\S+)(?: - should panic)? +\.\.\. FAILED$", re.M)
HEADING = re.compile(r"^---- (\S+) stdout ----$", re.M)
FAILED_NAMED = re.compile(r"^FAILED: (.+)$", re.M)
TEST_LINE = re.compile(r"^test (\S+)(?: - should panic)? +\.\.\. ?(ok|FAILED|ignored)?.*$", re.M)
RUNNING_LONG = re.compile(r"^test (\S+) has been running for over \d+ seconds$", re.M)


def failed_tests(output):
    """The tests a binary's `output` says failed, in order, each once."""
    names = [found.group(1) for found in FAILED_LINE.finditer(output)]
    names += [found.group(1) for found in HEADING.finditer(output)]
    names += [found.group(1) for found in FAILED_NAMED.finditer(output)]
    # A test of the atomos Desktop's harness whose result is said on a
    # line of its own after what it printed: the test whose line was the
    # last before it.
    for line_start in re.finditer(r"^FAILED$", output, re.M):
        last = None
        for test in TEST_LINE.finditer(output[: line_start.start()]):
            last = test.group(1) if test.group(2) is None else None
        if last is not None:
            names.append(last)
    seen = []
    for name in names:
        if name not in seen:
            seen.append(name)
    return seen


def still_running(output):
    """The test a binary cut off was running: the last whose line has no
    result after it -- or, where libtest ran threads and says a test only
    once it ended, the last it said was running a minute on -- or None."""
    results = {}
    order = []
    for test in TEST_LINE.finditer(output):
        name = test.group(1)
        if name not in results:
            order.append(name)
        results[name] = results.get(name) or test.group(2)
    for line_start in re.finditer(r"^(ok|FAILED|ignored)$", output, re.M):
        before = [found.group(1) for found in TEST_LINE.finditer(output[: line_start.start()])]
        if before:
            results[before[-1]] = line_start.group(1)
    for long_running in RUNNING_LONG.finditer(output):
        name = long_running.group(1)
        if name in order:
            order.remove(name)
        order.append(name)
        results.setdefault(name, None)
    running = [name for name in order if results.get(name) is None]
    return running[-1] if running else None


FIXED = [
    ("test a::b ... ok\ntest a::c ... FAILED\n", ["a::c"], None),
    ("---- a::c stdout ----\nthread panicked\n", ["a::c"], None),
    ("test x ... FAILED\n---- x stdout ----\n", ["x"], None),
    # The Desktop's harness: the result on a line after the test's own.
    ("test one_window            ... \nthread 'main' panicked\nFAILED\ntest two ... ok\n",
     ["one_window"], None),
    # And one that passed, a FAILED of a program's own after it.
    ("test one ... ok\nFAILED\n", [], None),
    ("test one ... ok\ntest two ... ok\n", [], None),
    # A test whose name says "FAILED" and passed is no failure.
    ("test says_FAILED ... ok\n", [], None),
    # The sandbox's and the policy's harnesses, which name a test in words.
    ("FAILED: a_build_is_sandboxed\n", ["a_build_is_sandboxed"], None),
    ("FAILED: what goes in is what the program sees\n", ["what goes in is what the program sees"], None),
    # Cut off: the test still running, in either harness.
    ("test a ... ok\ntest b ... \n", [], "b"),
    ("test a           ... \nok\ntest b           ... \n", [], "b"),
    # A test that should panic, as libtest says one.
    ("test a - should panic ... FAILED\n", ["a"], None),
    ("test a ... ok\ntest b - should panic ... \n", [], "b"),
    # libtest with threads: nothing of a test until it ends, but a minute on.
    ("test a ... ok\ntest b has been running for over 60 seconds\n"
     "test c has been running for over 60 seconds\ntest c ... ok\n", [], "b"),
]


# What a failure's pressure says: (stall share, load), and the words.
PRESSURES = [
    ((92.4, 210.3), "under overload: cpu pressure up to 92 %, load 210"),
    ((89.9, 40.0), "cpu pressure up to 90 %, load 40"),
    ((None, 3.0), "pressure unknown, load 3"),
    ((None, None), "pressure unknown, load unknown"),
]


def asked_itself():
    """FIXED's and PRESSURES' wrong answers, a line each."""
    wrong = []
    for output, failed, running in FIXED:
        answered = (failed_tests(output), still_running(output))
        if answered != (failed, running):
            wrong.append("FAIL\tflakes.py reads %r as %r, not %r" % (output, answered, (failed, running)))
    for seen, words in PRESSURES:
        if said_of(seen) != words:
            wrong.append("FAIL\tflakes.py says %r as %r, not %r" % (seen, said_of(seen), words))
    if most((10.0, None), (5.0, 2.0)) != (10.0, 2.0):
        wrong.append("FAIL\tflakes.py keeps %r of (10.0, None) and (5.0, 2.0)" % (most((10.0, None), (5.0, 2.0)),))
    return wrong


def unharnessed(manifest_path):
    """The names of the test targets the manifest at `manifest_path` builds
    with `harness = false`."""
    with open(manifest_path, "rb") as manifest:
        targets = tomllib.load(manifest).get("test", [])
    return {target.get("name") for target in targets if target.get("harness") is False}


def binaries(path, whole):
    """The test binaries cargo's messages at `path` (`--message-format=json`
    of a `cargo test --no-run`) say it built: (executable, its crate's
    directory, the crate -- named by its directory, as every crate of the
    workspace is -- and the target, `<kind>/<name>`), in a fixed order; the
    targets of `harness = false` only where the set takes binaries `whole`
    -- every set but an oracle group that names its tests."""
    rows = set()
    left_out = {}
    with open(path, encoding="utf-8") as messages:
        for line in messages:
            try:
                message = json.loads(line)
            except ValueError:
                continue
            if message.get("reason") != "compiler-artifact" or not message.get("executable") \
                    or not message.get("profile", {}).get("test"):
                continue
            manifest = message["manifest_path"]
            directory = os.path.dirname(manifest)
            target = message["target"]
            if not whole and target["kind"][0] == "test":
                if manifest not in left_out:
                    left_out[manifest] = unharnessed(manifest)
                if target["name"] in left_out[manifest]:
                    continue
            rows.add((message["executable"], directory, os.path.basename(directory),
                      "%s/%s" % (target["kind"][0], target["name"])))
    return sorted(rows)


def machine_bound(path):
    """MACHINE_BOUND's list at `path`: (crate, target) to the tests named,
    None for the whole binary."""
    bound = {}
    with open(path, encoding="utf-8") as rows:
        for row in rows:
            if row.startswith("#") or not row.strip():
                continue
            crate, target, test, why = (row.rstrip("\n").split("\t") + ["", "", "", ""])[:4]
            if not why:
                raise ValueError("%s: a row says no why: %r" % (path, row))
            if test == "*":
                bound[(crate, target)] = None
            elif bound.get((crate, target), []) is not None:
                bound.setdefault((crate, target), []).append(test)
    return bound


def stale(units, bound):
    """A FAIL line for each test the list names that a binary of `units`
    it names does not list, and for each binary it names whole of a crate
    of `units` that has no such binary. A crate outside `units` is not
    asked."""
    wrong, asked = [], set()
    present = {(crate, target) for _, (_, _, crate, target), _, _ in units}
    crates = {crate for crate, _ in present}
    for (crate, target), tests in sorted(bound.items()):
        if tests is None and crate in crates and (crate, target) not in present:
            wrong.append("FAIL\t%s names %s %s, which the crate does not build: take it off"
                         % (os.path.basename(MACHINE_BOUND), crate, target))
    for _, (executable, cwd, crate, target), _, _ in units:
        tests = bound.get((crate, target))
        if not tests or executable in asked:
            continue
        asked.add(executable)
        listed = subprocess.run([executable, "--list", "--include-ignored"], cwd=cwd, capture_output=True,
                                text=True, check=False).stdout
        names = {line.rsplit(": ", 1)[0] for line in listed.splitlines() if line.endswith(": test")}
        for test in tests:
            if test not in names:
                wrong.append("FAIL\t%s names %s %s %s, which the binary does not list: take it off"
                             % (os.path.basename(MACHINE_BOUND), crate, target, test))
    return wrong


def plan(path):
    """The sets of the plan at `path`: (label, binaries, environment,
    arguments) each. A line: the label, what cargo said, the environment
    (`-` for none), the arguments, and `named` where the set is an oracle
    group that names its tests, `-` otherwise -- a tab between each."""
    sets = []
    with open(path, encoding="utf-8") as lines:
        for line in lines:
            line = line.rstrip("\n")
            if not line:
                continue
            label, messages, environment, arguments, named = (line.split("\t") + ["", "", "", ""])[:5]
            added = {} if environment in ("", "-") else dict(
                assignment.split("=", 1) for assignment in environment.split(" "))
            given = arguments.split(" ") if arguments else []
            sets.append((label, binaries(messages, named != "named"), added, given))
    return sets


def planned_itself():
    """A FAIL line where a plan is read wrong: a set that names its tests
    leaves a target of `harness = false` out, and a set that does not
    keeps it, its environment and arguments as written."""
    with tempfile.TemporaryDirectory(prefix="atomos-flakes-plan-") as scratch:
        crate = os.path.join(scratch, "crate")
        os.mkdir(crate)
        manifest = os.path.join(crate, "Cargo.toml")
        with open(manifest, "w", encoding="ascii") as written:
            written.write('[package]\nname = "crate"\n\n[[test]]\nname = "whole"\nharness = false\n')
        messages = os.path.join(scratch, "built.json")
        with open(messages, "w", encoding="ascii") as written:
            for name in ("whole", "plain"):
                written.write(json.dumps({
                    "reason": "compiler-artifact", "executable": os.path.join(scratch, name),
                    "manifest_path": manifest, "profile": {"test": True},
                    "target": {"kind": ["test"], "name": name}}) + "\n")
        lines = os.path.join(scratch, "plan.tsv")
        with open(lines, "w", encoding="ascii") as written:
            written.write("named\t%s\tA=1 B=2\t--ignored x --skip y\tnamed\n" % messages)
            written.write("general\t%s\t-\t--ignored\t-\n" % messages)
        read = [(label, [row[3] for row in rows], added, given) for label, rows, added, given in plan(lines)]
    wanted = [("named", ["test/plain"], {"A": "1", "B": "2"}, ["--ignored", "x", "--skip", "y"]),
              ("general", ["test/plain", "test/whole"], {}, ["--ignored"])]
    return [] if read == wanted else ["FAIL\tflakes.py reads a plan as %r, not %r" % (read, wanted)]


def environment(crate, directory, zone, added):
    """A binary's environment under a round's `zone`: the caller's, what its
    set adds, and what cargo tells a test binary it runs that a test reads
    -- its crate's name and directory."""
    env = dict(os.environ)
    env.update(added)
    env["TZ"] = zone
    env["CARGO_MANIFEST_DIR"] = directory
    env["CARGO_PKG_NAME"] = crate
    return env


def in_a_network_of_its_own(command):
    """`command` run in a user and a network namespace of its own, by this
    program's `--inside`."""
    return ["unshare", "--user", "--map-current-user", "--net", "--keep-caps", "--",
            sys.executable, "-I", os.path.abspath(__file__), "--inside",
            str(OWN_PORTS[0]), str(OWN_PORTS[1]), "--"] + command


# SIOCGIFFLAGS, SIOCSIFFLAGS and IFF_UP, from <linux/sockios.h> and <net/if.h>.
SIOCGIFFLAGS = 0x8913
SIOCSIFFLAGS = 0x8914
IFF_UP = 0x1


def inside(low, high, command):
    """In the new namespaces: the loopback up, the ephemeral ports `low` to
    `high`, then `command`, by `setpriv`, without a capability."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as asking:
        request = struct.pack("16sH22x", b"lo", 0)
        flags = struct.unpack("16sH22x", fcntl.ioctl(asking, SIOCGIFFLAGS, request))[1]
        fcntl.ioctl(asking, SIOCSIFFLAGS, struct.pack("16sH22x", b"lo", flags | IFF_UP))
    with open("/proc/sys/net/ipv4/ip_local_port_range", "w", encoding="ascii") as ports:
        ports.write("%d %d\n" % (low, high))
    os.execvp("setpriv", ["setpriv", "--inh-caps=-all", "--ambient-caps=-all", "--"] + command)


def pressure():
    """The processors' pressure stall information now -- the share of the
    last ten seconds some runnable task waited -- and the load average of a
    minute; None for either where the kernel says none."""
    stalled = load = None
    try:
        with open("/proc/pressure/cpu", encoding="ascii") as said:
            found = re.search(r"^some avg10=([0-9.]+)", said.read(), re.M)
            stalled = float(found.group(1)) if found else None
    except OSError:
        pass
    try:
        with open("/proc/loadavg", encoding="ascii") as said:
            load = float(said.read().split()[0])
    except (OSError, ValueError, IndexError):
        pass
    return stalled, load


def said_of(seen):
    """What `seen`, the most pressure and load a binary ran under, says."""
    stalled, load = seen
    if stalled is None:
        return "pressure unknown, load %s" % ("unknown" if load is None else "%.0f" % load)
    return "%scpu pressure up to %.0f %%, load %.0f" % (
        "under overload: " if stalled >= OVERLOAD else "", stalled, load or 0)


def most(seen, now):
    """The more of each of `seen` and `now`."""
    return tuple(now[at] if seen[at] is None or (now[at] is not None and now[at] > seen[at])
                 else seen[at] for at in range(2))


# The binaries running, which an interrupt ends with this program.
RUNNING = []


def ended(*_):
    """Every binary started ended, each with what it started, and this
    program with them."""
    for process in list(RUNNING):
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
    sys.exit(130)


def run_round(number, units, arguments, took):
    """Round `number`: every unit of `units` once, under its row of
    CONDITIONS, `jobs` at a time, each bounded by what `took` says it took
    before under the same row. Its failures: (set, crate, target, test or
    None, log, why, pressure)."""
    row = arguments.rows[(number - 1) % len(arguments.rows)]
    said, threads, per_processor, zone, umask, own_network = CONDITIONS[row - 1]
    processors = os.cpu_count() or 1
    count = None if threads is None else (threads * processors if per_processor else threads)
    order = list(units)
    random.Random("%s/%d" % (arguments.seed, number)).shuffle(order)
    directory = os.path.join(arguments.out, "round-%02d" % number)
    os.makedirs(directory, exist_ok=True)
    previous = os.umask(umask)
    running, failures, waiting = [], [], list(order)
    try:
        while waiting or running:
            # Never one test target twice at once, as no gate runs one: a
            # target of `harness = false` runs whole in the tests' set and in
            # its crate's oracle group -- each its own build, its own file
            # -- and two copies of the sandbox's tests take each other's
            # programs for their own by the word both carry (measurement
            # 0154).
            busy = {entry[2][1][2:] for entry in running}
            free = [at for at, unit in enumerate(waiting) if unit[1][2:] not in busy]
            while free and len(running) < arguments.jobs:
                unit = waiting.pop(free[0])
                busy.add(unit[1][2:])
                free = [at for at, unit in enumerate(waiting) if unit[1][2:] not in busy]
                label, (executable, cwd, crate, target), added, given = unit
                key = (executable, tuple(given), row)
                log_path = os.path.join(directory, "%s__%s__%s.log" % (label, crate, target.replace("/", "_")))
                bound = max(arguments.floor, 3 * took[key]) if key in took else arguments.deadline
                command = [executable] + given
                if count is not None:
                    command.append("--test-threads=%d" % count)
                kept_out = arguments.bound.get((crate, target), [])
                if own_network and kept_out is not None:
                    for test in kept_out:
                        command += ["--skip", test]
                    command = in_a_network_of_its_own(command)
                with open(log_path, "wb") as log:
                    process = subprocess.Popen(
                        ["timeout", "-k", str(arguments.grace), str(bound)] + command, cwd=cwd, stdout=log,
                        stderr=subprocess.STDOUT, env=environment(crate, cwd, zone, added),
                        start_new_session=True)
                RUNNING.append(process)
                running.append([process, log_path, unit, key, bound, time.monotonic(), pressure()])
            time.sleep(0.2)
            now = pressure()
            for entry in list(running):
                process, log_path, unit, key, bound, began, seen = entry
                entry[6] = seen = most(seen, now)
                if process.poll() is None:
                    continue
                elapsed = time.monotonic() - began
                running.remove(entry)
                RUNNING.remove(process)
                label, (_, _, crate, target), _, _ = unit
                status = process.returncode
                if status == 0:
                    took.setdefault(key, int(elapsed) + 1)
                    os.remove(log_path)
                    continue
                with open(log_path, encoding="utf-8", errors="replace") as log:
                    output = log.read()
                names = failed_tests(output)
                where = (label, crate, target)
                for name in names:
                    failures.append(where + (name, log_path, None, seen))
                # `timeout` says 124 where it ended the binary at its bound
                # with SIGTERM. A binary that outlived that signal is killed
                # `--grace` seconds on, `timeout` with it, which then ends
                # by SIGKILL as a binary something else killed does -- the
                # kernel's out-of-memory killer among them, before its bound
                # (`timeout` ends by the signal its binary ended by): only
                # the time tells the two apart.
                if status == 124 or (status == -signal.SIGKILL and elapsed >= bound):
                    cut = still_running(output)
                    failures.append(where + (None, log_path, "ran past its bound of %d s%s"
                                             % (bound, ", still running " + cut if cut else ""), seen))
                elif status < 0 or status > 128:
                    failures.append(where + (None, log_path, "ended by signal %d"
                                             % (status - 128 if status > 0 else -status), seen))
                elif not names:
                    failures.append(where + (None, log_path, "exited %d and named no test" % status, seen))
    finally:
        os.umask(previous)
    return said, failures


def rounds(units, arguments):
    """Every round of `arguments` over `units`, and what failed: a dict of
    (set, crate, target, test or "") to the rounds, logs and why."""
    found, took = {}, {}
    for number in range(1, arguments.rounds + 1):
        began = time.monotonic()
        said, failures = run_round(number, units, arguments, took)
        print("round %d of %d (%s): %d failure(s), %.0f s"
              % (number, arguments.rounds, said, len(failures), time.monotonic() - began), flush=True)
        for label, crate, target, name, log_path, why, seen in failures:
            # A binary's failures of different kinds apart -- cut off at its
            # bound, killed, failed naming nothing -- whatever their numbers.
            kind = re.sub(r"[0-9]+", "N", re.sub(r", still running .*", "", why)) if why else ""
            entry = found.setdefault((label, crate, target, name or "", kind),
                                     {"rounds": [], "logs": [], "why": why})
            entry["rounds"].append("%d (%s; %s)" % (number, said, said_of(seen)))
            entry["logs"].append(log_path)
    return found


def failure_lines(found, count):
    """A FAIL line for each of `found`, of `count` rounds."""
    lines = []
    for (label, crate, target, name, _), entry in sorted(found.items()):
        what = "%s %s %s %s" % (label, crate, target, name) if name \
            else "%s %s %s: %s" % (label, crate, target, entry["why"])
        lines.append("FAIL\t%s\tin %d of %d rounds: %s\tits log: %s"
                     % (what, len(entry["rounds"]), count, "; ".join(entry["rounds"]), entry["logs"][0]))
    return lines


# The breakers' fixtures: each a program that answers as a libtest binary
# would -- its name, what it does, and which failures the stage must name
# of it (the test, or the binary's why, and in which rounds), over the
# rounds BREAKER_ROWS give. A fixture keeps how often it ran in a file
# beside it.
FIXTURE = """import os, sys, time
if "--list" in sys.argv:
    print("%(name)s: test")
    sys.exit(0)
ran = os.path.join(os.path.dirname(os.path.abspath(__file__)), %(name)r + ".ran")
with open(ran, "a") as count:
    count.write(".")
with open(ran) as count:
    times = len(count.read())
threads = [argument for argument in sys.argv[1:] if argument.startswith("--test-threads=")]
one = threads == ["--test-threads=1"]
with open("/proc/sys/net/ipv4/ip_local_port_range") as ports:
    low, high = map(int, ports.read().split())
umask = os.umask(0)
failed = %(failed)s
if failed:
    print("test %(name)s ... FAILED", flush=True)
    sys.exit(101)
%(more)s
print("test %(name)s ... ok", flush=True)
"""

BREAKER_FIXTURES = [
    ("one_thread", "one", "", [("one_thread", None, [2, 5])]),
    ("zone", "os.environ.get('TZ') != 'UTC'", "", [("zone", None, [2, 3, 4, 5, 6])]),
    ("umask", "umask == 0o002", "", [("umask", None, [2, 4, 6])]),
    ("ports", "high - low < 2000", "", [("ports", None, [6])]),
    # Slower on one thread than three times its first run under libtest's
    # threads, as atomos-cli's administrator tests are: no failure.
    ("slower_alone", "False", "time.sleep(3.5 if one else 0.1)", []),
    # Passes, then hangs in the seventh round, a row it passed under before.
    ("hangs", "False",
     "print('test hangs ... ', flush=True)\nif times == 7:\n    time.sleep(120)", [
         (None, "ran past its bound of N s, still running hangs", [7])]),
    # The same, deaf to SIGTERM: killed past its bound and the grace.
    ("stubborn", "False",
     "import signal\nsignal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
     "print('test stubborn ... ', flush=True)\nif times == 7:\n    time.sleep(120)", [
         (None, "ran past its bound of N s, still running stubborn", [7])]),
    # Bound to the machine, whole or by a test, as MACHINE_BOUND lists:
    # its network's row runs on the machine's network, or without the test.
    ("bound_whole", "high - low < 2000", "", []),
    ("bound_one", "high - low < 2000 and '--skip' not in sys.argv", "", []),
    # A test runs with no capability, in a network of its own too.
    ("powerless", "[line for line in open('/proc/self/status') if line.startswith('CapEff:')]"
     " != ['CapEff:\\t0000000000000000\\n']", "", []),
    # In two sets, two builds of one target, as a target of harness =
    # false is: never two copies at once.
    ("alone", "False",
     "import fcntl\nheld = open(ran + '.lock', 'w')\n"
     "try:\n    fcntl.flock(held, fcntl.LOCK_EX | fcntl.LOCK_NB)\nexcept OSError:\n"
     "    print('test alone ... FAILED', flush=True)\n    sys.exit(101)\ntime.sleep(1)", []),
    # Killed in the second round, failed naming no test in the fourth: two
    # failures of the binary, each said apart.
    ("two_ways", "False", "if times == 2:\n    os.kill(os.getpid(), 9)\nif times == 4:\n    sys.exit(3)", [
        (None, "ended by signal 9", [2]), (None, "exited 3 and named no test", [4])]),
    # Killed in the third round, long before its bound: no time-out.
    ("killed", "False", "if times == 3:\n    os.kill(os.getpid(), 9)", [
        (None, "ended by signal 9", [3])]),
]


def breakers():
    """The stage over BREAKER_FIXTURES: a FAIL line for each failure it did
    not name as the fixture expects, or named and none was expected."""
    with tempfile.TemporaryDirectory(prefix="atomos-flakes-") as scratch:
        units = []
        for name, failed, more, _ in BREAKER_FIXTURES:
            path = os.path.join(scratch, name)
            with open(path, "w", encoding="ascii") as fixture:
                fixture.write("#!%s -I\n" % sys.executable)
                fixture.write(FIXTURE % {"name": name, "failed": failed, "more": more})
            os.chmod(path, 0o755)
            units.append(("breakers", (path, scratch, "fixtures", "test/" + name), {}, []))
            if name == "alone":
                # The same target built twice, two files: as an oracle
                # group's build of a crate is another than the workspace's.
                again = path + "-again"
                with open(path, encoding="ascii") as first, open(again, "w", encoding="ascii") as second:
                    second.write(first.read())
                os.chmod(again, 0o755)
                units.append(("again", (again, scratch, "fixtures", "test/" + name), {}, []))
        bound = {("fixtures", "test/bound_whole"): None, ("fixtures", "test/bound_one"): ["bound_one"]}
        arguments = argparse.Namespace(rows=list(range(1, len(CONDITIONS) + 1)), rounds=7, bound=bound,
                                       jobs=len(units), floor=1, deadline=30, grace=1,
                                       seed="breakers", out=os.path.join(scratch, "out"))
        found = rounds(units, arguments)
        # A test the list names that its binary does not list is said.
        listed = [unit for unit in units if unit[1][3] == "test/bound_one"]
        unlisted = stale(listed, {("fixtures", "test/bound_one"): ["gone"]})
        unlisted += stale(listed, {("fixtures", "test/gone"): None})
        kept = stale(units, {("fixtures", "test/bound_one"): ["bound_one"],
                             ("fixtures", "test/bound_whole"): None})
    wanted = {}
    for name, _, _, expected in BREAKER_FIXTURES:
        for test, why, numbers in expected:
            wanted[(name, test or "", why or "")] = numbers
    seen = {}
    for (_, _, target, test, _), entry in found.items():
        numbers = [int(said.split(" ", 1)[0]) for said in entry["rounds"]]
        # The bound a fixture ran past is three times its first run, which
        # a loaded machine lengthens: its number is not the breaker's.
        why = re.sub(r"bound of [0-9]+ s", "bound of N s", entry["why"] or "")
        seen[(target.split("/", 1)[1], test, why)] = numbers
    wrong = []
    if len(unlisted) != 2 or kept:
        wrong.append("FAIL\tthe breaker of the list: a test it names and its binary does not list "
                     "was said as %r, one listed as %r" % (unlisted, kept))
    for key in sorted(set(wanted) | set(seen)):
        if wanted.get(key) != seen.get(key):
            wrong.append("FAIL\tthe breaker %s%s: the stage said it in rounds %r, not %r"
                         % (key[0], " " + (key[1] or key[2]), seen.get(key), wanted.get(key)))
    return wrong


def main():
    if sys.argv[1:2] == ["--inside"]:
        inside(int(sys.argv[2]), int(sys.argv[3]), sys.argv[5:])
    parser = argparse.ArgumentParser()
    parser.add_argument("--breakers", action="store_true")
    parser.add_argument("--plan")
    parser.add_argument("--rounds", type=int)
    parser.add_argument("--rows")
    parser.add_argument("--jobs", type=int)
    parser.add_argument("--deadline", type=int)
    parser.add_argument("--floor", type=int)
    parser.add_argument("--grace", type=int, default=30)
    parser.add_argument("--seed")
    parser.add_argument("--out")
    arguments = parser.parse_args()
    wrong = asked_itself() + planned_itself()
    if wrong:
        print("\n".join(wrong))
        return 1
    for name in ("SIGINT", "SIGTERM", "SIGHUP"):
        signal.signal(getattr(signal, name), ended)
    if arguments.breakers:
        wrong = breakers()
        print("\n".join(wrong) if wrong else
              "%d breakers, each named as it fails, and nothing else" % len(BREAKER_FIXTURES))
        return 1 if wrong else 0
    missing = [name for name in ("plan", "rounds", "jobs", "deadline", "floor", "seed", "out")
               if getattr(arguments, name) is None]
    if missing:
        parser.error("missing: " + ", ".join("--" + name for name in missing))
    arguments.rows = [int(row) for row in arguments.rows.split(",")] if arguments.rows \
        else list(range(1, len(CONDITIONS) + 1))
    if any(row < 1 or row > len(CONDITIONS) for row in arguments.rows):
        parser.error("--rows: rows are 1 to %d" % len(CONDITIONS))
    units = [(label, row, added, given) for label, rows, added, given in plan(arguments.plan)
             for row in rows]
    if not units:
        print("FAIL\tcargo named no test binary in %s" % arguments.plan)
        return 1
    arguments.bound = machine_bound(MACHINE_BOUND)
    wrong = stale(units, arguments.bound)
    if wrong:
        print("\n".join(wrong))
        return 1
    print("%d binaries, %d at a time, their orders drawn from %r" % (len(units), arguments.jobs, arguments.seed),
          flush=True)
    found = rounds(units, arguments)
    lines = failure_lines(found, arguments.rounds)
    if lines:
        print("\n".join(lines))
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
