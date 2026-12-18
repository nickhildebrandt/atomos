#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""The sweep of cargo's build directories (CONTRIBUTING.md 10; measurements
0035 and 0096).

Cargo removes nothing it built. A unit -- a target of a package, compiled
for one profile, feature set and dependency graph -- is a directory of its
own in the layout cargo 1.100 writes, `build/<package>/<hash>/`, with its
outputs under `out/` and its fingerprints under `fingerprint/`: one for each
target it holds, `<kind>-<target>` and `<kind>-<target>.json` (rustdoc's unit
of a package with a library and a program holds two). A changed dependency,
feature or flag gives a unit a new hash and leaves the old directory beside
it. Stable cargo has no collector for build directories (`cargo clean gc`
reaches the global caches alone), so this is the collector.

**Used is what cargo read.** Every build reads the fingerprints of every
unit its plan names, fresh or not, and reads nothing of a unit it does not
name. The kernel notes a read in the file's access time; on `relatime` only
the first read after the file's change time, or a day after the last one
noted. So each sweep *arms* every fingerprint it keeps -- it sets the access
and modification times to the values they have, which moves the change time
on -- so that the next read is noted. Hence two bounds on a unit's last use,
`r` being the time its fingerprints say: the first sweep after `r`, since
that sweep armed it and no read has been noted since; and `r` plus a day,
since relatime notes a read a day after the last one noted. Before believing
any of it the file system is asked: a file in exactly the state arming
leaves -- read an hour ago, written before that, changed now -- must note a
read, or no read is noted there (`noatime`) and nothing is removed for being
unread.

**What goes**, in each profile directory (`debug/`, `release/`, ...), with
cargo's own lock on it held (`<profile>/.cargo-lock`, which cargo holds while
it builds), so that no build runs while a unit goes:

- *superseded*: a unit of a workspace member (of either workspace, as `cargo
  metadata` names them) whose last use was more than an hour ago, and before
  which -- before the first sweep after its last noted read -- no unit of its
  slot had been compiled, but after which one was: package, targets, kinds,
  features, profile, compile kind, flags. Such a unit is either dead, its
  hash no longer computed, or out of date, and its next use compiles it anew
  either way. Two units of one slot that builds use alternately, the graph
  unified differently by `-p` than by `--workspace`, are both read between
  two sweeps and both kept.
- *unused*: any unit whose last use is more than the days given ago (three:
  a dependency's units are never judged superseded, since several of one
  slot stay valid at once).
- *incomplete*: a unit with no fingerprint -- a build stopped in it -- left
  for an hour.
- a unit's incremental state (`incremental/<crate>-<id>/`), with the unit it
  belongs to. Rustc keys it by the unit's own `-C metadata`, so a state has
  exactly one unit; the sweep finds it by time, the state's newest session
  begun (its name, in microseconds) when cargo invoked the unit
  (`invoked.timestamp`) and finished when cargo wrote its fingerprint. A
  state that matches no unit, or more than one, or a crate one of whose
  units' last build failed (its fingerprint emptied), is judged by age
  alone: not compiled into for the days given.
- what cargo 1.99 laid out (`deps/`, `.fingerprint/`, `build/<crate>-<hash>`)
  once nothing in it has been read for the days given.

Past the limit in gigabytes after a sweep, the days are two.

**What a sweep keeps away from.** Programs that run after cargo let go of
its lock: `cargo test`'s and `cargo run`'s run phase, and every stage of
`ci/run-all.sh` that runs or reads the programs cargo named. A run of
`ci/run-all.sh` holds `target/.atomos-run-lock` shared from its start to its
end (`hold`), and a sweep takes it exclusively or sweeps nothing; a sweep
also sweeps nothing while a cargo process works in the repository or a
program of the build directories runs. It removes nothing either when the
clock went back -- a sweep recorded after now -- or moved against the time
since boot, and stops removing at a hard bound on its runtime. It follows
no symbolic link: a link where a unit, a package, a state or a fingerprint
should be is left as it is, and what it points to is never touched.

    python3 -I ci/build-sweep.py sweep <repository> <days> <limit-gb> <root>...
    python3 -I ci/build-sweep.py hold <repository> <pid>
    python3 -I ci/build-sweep.py check

Each line `sweep` and `check` print is `NOTE\\t...` or `FAIL\\t...`; `hold`
prints `HELD` once it holds the lock, and returns when the process <pid>
ends. `sweep` asks itself its fixed cases and breakers first, and exits 1
when one fails, without sweeping; each exits 2 on a usage error.
"""

import fcntl
import json
import os
import re
import select
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path

# A unit last used within this long may belong to a build still going.
GRACE = 3600

# Relatime notes a read once the noted one is a day old.
DAY = 86400

# How long one sweep waits, in all, for builds holding profile directories.
LOCK_WAIT = 60

# The hard bound on a sweep's runtime, monotonic: past it nothing more goes.
BOUND = 600

# How long a run waits for a sweep that holds the run lock.
HOLD_WAIT = BOUND + LOCK_WAIT + 60

# The sweeps' records, kept in each profile directory; the probe file there.
STATE = ".atomos-sweeps"
PROBE = ".atomos-sweeps-probe"

# The lock every run of ci/run-all.sh holds shared, under <repository>/target.
RUN_LOCK = ".atomos-run-lock"

# The clock may drift from the time since boot by this, and this share of it.
CLOCK_TOLERANCE = 60
CLOCK_DRIFT = 0.001

# How far a state's session may lie from its unit's invocation (start) and
# from its fingerprint's writing (end), in seconds.
START_WINDOW = 10
END_WINDOW = (-2, 120)

# What of a fingerprint's record names a unit's slot. Not `deps` (a changed
# graph is what supersedes), not `rustc` (nor does a new toolchain), not
# `local` and `declared_features`.
SLOT_FIELDS = ("features", "target", "profile", "path", "compile_kind", "rustflags", "config")

HASH = re.compile(r"[0-9a-f]{16}")
FORMER_BUILD = re.compile(r".+-[0-9a-f]{16}")
SESSION = re.compile(r"s-([0-9a-z]+)-([0-9a-z]+)-([0-9a-z]+)")

SUPERSEDED, UNUSED, INCOMPLETE = "superseded", "unused", "incomplete"


@dataclass
class Unit:
    """A unit of a profile directory."""

    path: Path
    # Its slot; None where a record could not be read, which no unit
    # supersedes.
    slot: tuple | None
    # When a build last read it, by the file system's account: its
    # fingerprints' newest access or modification.
    read: float
    # When it was last compiled: its fingerprints' newest modification.
    compiled: float
    # Its fingerprints, armed when it is kept.
    signals: list = field(default_factory=list)
    complete: bool = True
    # A workspace member's, whose units alone may be superseded.
    member: bool = False
    # When cargo last invoked the compiler for it; None for a build script's
    # run, which invokes none.
    invoked: float | None = None
    # The crate names its targets may have.
    crates: frozenset = frozenset()
    # Its last build failed: a fingerprint cargo emptied before compiling.
    failed: bool = False


@dataclass
class State:
    """A unit's incremental state."""

    path: Path
    crate: str
    # When it was last compiled into: its newest modification.
    end: float
    # Its newest finished session's start and end; None where a session is
    # unfinished or none is there.
    session: tuple | None


@dataclass
class Record:
    """A sweep, as recorded: the clock's time, the boot and the time since it."""

    wall: float
    boot: str
    since_boot: float


def lstat(path):
    """The status of a path itself; None when it is not there."""
    try:
        return os.lstat(path)
    except OSError:
        return None


def file_times(_path, status):
    """A path's access and modification times, as its status records them.
    Every time the rules read comes through such a function, `times`: this
    one for a sweep, the planted times for the breakers (`Planting`)."""
    return status.st_atime, status.st_mtime


def is_directory(path):
    """Whether a path is a directory, and not a link to one."""
    status = lstat(path)
    return status is not None and stat.S_ISDIR(status.st_mode)


def is_file(path):
    """Whether a path is a regular file, and not a link to one."""
    status = lstat(path)
    return status is not None and stat.S_ISREG(status.st_mode)


def listing(path):
    """The names in a directory that is not a link; none otherwise."""
    if not is_directory(path):
        return []
    try:
        return sorted(os.listdir(path))
    except OSError:
        return []


def read_text(path):
    """A regular file's text, never through a link."""
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    with os.fdopen(descriptor, encoding="utf-8") as handle:
        return handle.read()


def write_text(path, text):
    """A file written, never through a link."""
    descriptor = os.open(
        path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW | os.O_CLOEXEC, 0o644
    )
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        handle.write(text)


def newest(path, times):
    """The newest modification time in a tree, its root included; no link
    followed."""
    modified = [times(path, os.lstat(path))[1]]
    for directory, directories, files in os.walk(path):
        for name in directories + files:
            entry = os.path.join(directory, name)
            status = lstat(entry)
            if status is not None:
                modified.append(times(entry, status)[1])
    return max(modified)


def crates_of(stem):
    """Every crate name a fingerprint's stem, `<kind>-<target>`, may name:
    what follows any of its hyphens, hyphens as underscores. The kinds have
    hyphens of their own (`test-integration-test-`), so the split is not
    certain; a name too many only adds doubt."""
    parts = stem.split("-")
    return frozenset("_".join(parts[index:]) for index in range(1, len(parts)))


def unit(path, package, members, times):
    """The unit at build/<package>/<hash>/, by its fingerprints."""
    fingerprint = path / "fingerprint"
    names = set(listing(fingerprint))
    stems = sorted(name[: -len(".json")] for name in names if name.endswith(".json"))
    stems = [stem for stem in stems if stem in names]
    if not stems:
        when = newest(path, times)
        return Unit(path, None, when, when, complete=False)
    signals, keys, reads, compiled, crates, failed = [], [], [], [], set(), False
    certain = True
    for stem in stems:
        status = lstat(fingerprint / stem)
        if status is None or not stat.S_ISREG(status.st_mode):
            certain = False
            continue
        signals.append(fingerprint / stem)
        read, modified = times(fingerprint / stem, status)
        reads.append(max(read, modified))
        compiled.append(modified)
        failed |= status.st_size == 0
        crates |= crates_of(stem)
        try:
            record = json.loads(read_text(fingerprint / f"{stem}.json"))
        except (OSError, ValueError, UnicodeDecodeError):
            record = None
        if isinstance(record, dict):
            keys.append(
                (stem,) + tuple(json.dumps(record.get(name), sort_keys=True) for name in SLOT_FIELDS)
            )
        else:
            certain = False
    if not signals:
        # Fingerprints that are not files: a unit kept, judged by age.
        when = newest(path, times)
        return Unit(path, None, when, when, member=package in members)
    stamp = fingerprint / "invoked.timestamp"
    invoked = lstat(stamp)
    return Unit(
        path,
        ("unit", package, tuple(sorted(keys))) if certain else None,
        max(reads),
        max(compiled),
        signals,
        member=package in members,
        invoked=(
            times(stamp, invoked)[1]
            if invoked is not None and stat.S_ISREG(invoked.st_mode)
            else None
        ),
        crates=frozenset(crates),
        failed=failed,
    )


def units(profile, members, times):
    """Every unit of a profile directory; no link followed."""
    found = []
    build = profile / "build"
    for package in listing(build):
        directory = build / package
        if FORMER_BUILD.fullmatch(package) or not is_directory(directory):
            continue
        for name in listing(directory):
            if HASH.fullmatch(name) and is_directory(directory / name):
                found.append(unit(directory / name, package, members, times))
    return found


def incremental_states(profile, times):
    """Each unit's incremental state, with its newest finished session."""
    found = []
    directory = profile / "incremental"
    for name in listing(directory):
        path = directory / name
        if "-" not in name or not is_directory(path):
            continue
        modified = [times(path, os.lstat(path))[1]]
        finished, unfinished = [], []
        for entry in os.scandir(path):
            status = entry.stat(follow_symlinks=False)
            when = times(entry.path, status)[1]
            modified.append(when)
            match = SESSION.fullmatch(entry.name)
            if not stat.S_ISDIR(status.st_mode) or not entry.name.startswith("s-"):
                continue
            if match is None or match.group(3) == "working":
                unfinished.append(entry.name)
            else:
                finished.append((int(match.group(1), 36), when))
        session = None
        if finished and not unfinished:
            began, ended = max(finished)
            session = (began / 1e6, ended)
        found.append(State(path, name.rsplit("-", 1)[0], max(modified), session))
    return found


def owner(state, found):
    """The unit a state belongs to, when exactly one matches it; else None."""
    if state.session is None:
        return None
    began, ended = state.session
    candidates = [each for each in found if each.complete and state.crate in each.crates]
    if any(each.failed for each in candidates):
        return None
    matching = [
        each
        for each in candidates
        if each.invoked is not None
        and abs(each.invoked - began) <= START_WINDOW
        and END_WINDOW[0] <= each.compiled - ended <= END_WINDOW[1]
    ]
    return matching[0] if len(matching) == 1 else None


def first_sweep_after(when, sweeps):
    """The first recorded sweep after a time; None if none is."""
    return min((swept for swept in sweeps if swept > when), default=None)


def verdicts(found, states, sweeps, now, days):
    """What goes, each with why (the module's rules)."""
    horizon = now - days * DAY
    slots = defaultdict(list)
    for each in found:
        if each.complete and each.slot is not None:
            slots[each.slot].append(each)
    going = {}
    for each in found:
        if not each.complete:
            if each.read < now - GRACE:
                going[id(each)] = (each, INCOMPLETE)
            continue
        since = first_sweep_after(each.read, sweeps)
        used = each.read + DAY if since is None else min(each.read + DAY, since)
        if used < horizon:
            going[id(each)] = (each, UNUSED)
        elif (
            each.member
            and each.slot is not None
            and since is not None
            and used < now - GRACE
            and any(other.compiled > since for other in slots[each.slot] if other is not each)
        ):
            going[id(each)] = (each, SUPERSEDED)
    result = list(going.values())
    for state in states:
        belongs = owner(state, found)
        if belongs is not None:
            if id(belongs) in going:
                result.append((state, going[id(belongs)][1]))
        elif state.end < horizon:
            result.append((state, UNUSED))
    return result


def former_layout(profile, horizon, times):
    """What cargo 1.99 laid out in the profile directory, if nothing of it
    has been read since the horizon; else nothing."""
    parts = [profile / name for name in (".fingerprint", "deps") if is_directory(profile / name)]
    if not parts:
        return []
    last = 0.0
    for part in parts:
        for directory, _, files in os.walk(part):
            for name in files:
                entry = os.path.join(directory, name)
                status = lstat(entry)
                if status is not None:
                    last = max(last, *times(entry, status))
    if last >= horizon:
        return []
    build = profile / "build"
    former = [build / name for name in listing(build) if FORMER_BUILD.fullmatch(name)]
    return parts + [path for path in former if is_directory(path)]


def remove(path):
    """A tree removed, its fingerprints first -- so that a removal cut short
    leaves a unit cargo builds anew -- and a directory a test made read-only
    included. A link is never followed."""

    def writable(function, name, _):
        os.chmod(os.path.dirname(name), 0o700)
        function(name)

    if is_directory(path / "fingerprint"):
        shutil.rmtree(path / "fingerprint", onexc=writable)
    shutil.rmtree(path, onexc=writable)


def plain_read(path):
    """A read of a byte at most, as cargo reads a fingerprint."""
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        os.read(descriptor, 1)
    finally:
        os.close(descriptor)


def reads_noted(probe, read=plain_read):
    """Whether the file system notes the read a sweep relies on. The probe
    is left as arming leaves a fingerprint: read an hour ago, written two
    hours ago, its change time now. Relatime's other two rules do not apply
    -- the access is newer than the modification and not a day old -- so a
    read is noted only by the change-time rule that arming relies on. The
    probe is made empty, never opened for writing, so that no program that
    reads each file written once it is closed reads it in between (a read
    of an empty file is noted as any other)."""
    if not is_file(probe):
        os.mknod(probe, 0o644 | stat.S_IFREG)
    now = time.time_ns()
    os.utime(probe, ns=(now - 3600 * 10**9, now - 7200 * 10**9), follow_symlinks=False)
    before = os.lstat(probe).st_atime_ns
    read(probe)
    return os.lstat(probe).st_atime_ns > before


def wall_clock():
    """The clock's time, the boot's identity and the time since boot."""
    try:
        boot = read_text("/proc/sys/kernel/random/boot_id").strip()
    except OSError:
        boot = ""
    return time.time(), boot, time.clock_gettime(time.CLOCK_BOOTTIME)


def records_of(state):
    """The recorded sweeps; a line that cannot be read is no sweep."""
    try:
        text = read_text(state)
    except (OSError, UnicodeDecodeError):
        return []
    found = []
    for line in text.splitlines():
        fields = line.split()
        try:
            if len(fields) == 3:
                found.append(Record(float(fields[0]), fields[1], float(fields[2])))
        except ValueError:
            continue
    return found


def clock_jump(records, now, boot, since_boot):
    """Why the clock cannot be trusted against the recorded sweeps; None
    when it can."""
    later = [record.wall for record in records if record.wall > now]
    if later:
        return f"the clock stands {max(later) - now:.0f} s before a sweep it recorded"
    same = [record for record in records if boot and record.boot == boot]
    if same:
        last = max(same, key=lambda record: record.since_boot)
        elapsed = since_boot - last.since_boot
        moved = (now - last.wall) - elapsed
        if abs(moved) > CLOCK_TOLERANCE + CLOCK_DRIFT * abs(elapsed):
            return f"the clock moved {moved:+.0f} s against the time since boot"
    return None


def held(profile, wait):
    """Cargo's own lock on the profile directory, taken; None when a build
    holds it past the wait, or it cannot be opened as a file."""
    try:
        descriptor = os.open(profile / ".cargo-lock", os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC)
    except OSError:
        return None
    deadline = time.monotonic() + max(wait, 0)
    while True:
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return descriptor
        except BlockingIOError:
            if time.monotonic() >= deadline:
                os.close(descriptor)
                return None
            time.sleep(0.5)


@dataclass
class Budget:
    """A sweep's bounds, monotonic: its end, and what is left to wait for
    locks."""

    deadline: float
    lock_wait: float

    @classmethod
    def fresh(cls):
        """The bounds of a sweep starting now."""
        return cls(time.monotonic() + BOUND, LOCK_WAIT)

    def wait(self):
        """What a lock may still be waited for."""
        return max(0.0, min(self.lock_wait, self.deadline - time.monotonic()))

    def spent(self, began):
        """The lock wait since `began` taken from what is left."""
        self.lock_wait -= time.monotonic() - began

    def over(self):
        """Whether the sweep is past its bound."""
        return time.monotonic() >= self.deadline


def sweep_profile(profile, days, members, budget, noted, clock, times):
    """One profile directory swept under its lock: a count per reason, or
    None when a build held it. The rules read every time through `times`."""
    began = time.monotonic()
    descriptor = held(profile, budget.wait())
    budget.spent(began)
    if descriptor is None:
        return None
    try:
        now, boot, since_boot = clock()
        state = profile / STATE
        records = records_of(state)
        sweeps = [record.wall for record in records]
        counts = defaultdict(int)
        found = units(profile, members, times)
        jump = clock_jump(records, now, boot, since_boot)
        # A sweep is recorded only where reads are noted: a record says that
        # every read after it was.
        reads = noted(profile / PROBE)
        if jump is not None:
            counts["clock: " + jump] += 1
            going = []
        elif reads:
            for path in former_layout(profile, now - days * DAY, times):
                if budget.over():
                    counts["bound"] += 1
                    break
                remove(path)
                counts["former"] += 1
            going = verdicts(found, incremental_states(profile, times), sweeps, now, days)
        else:
            counts["unnoted"] += 1
            going = verdicts([each for each in found if not each.complete], [], sweeps, now, days)
        gone = set()
        for each, reason in going:
            if budget.over():
                counts["bound"] += 1
                break
            try:
                remove(each.path)
            except OSError:
                counts["unremovable"] += 1
                continue
            gone.add(id(each))
            counts[reason + (" incremental" if isinstance(each, State) else "")] += 1
        # Arming sets the times the file has, not those `times` answers: it
        # changes nothing but the change time.
        armed = True
        for each in found:
            if id(each) in gone:
                continue
            for signal in each.signals:
                try:
                    status = os.lstat(signal)
                    if stat.S_ISREG(status.st_mode):
                        os.utime(
                            signal,
                            ns=(status.st_atime_ns, status.st_mtime_ns),
                            follow_symlinks=False,
                        )
                except OSError:
                    armed = False
        kept = [record for record in records if now - max(days, 3) * DAY <= record.wall <= now]
        if armed and reads:
            kept.append(Record(now, boot or "-", since_boot))
        written = profile / (STATE + ".new")
        write_text(
            written,
            "".join(f"{each.wall:.3f} {each.boot} {each.since_boot:.3f}\n" for each in kept),
        )
        written.replace(state)
        return counts
    finally:
        os.close(descriptor)


def profiles(root):
    """The profile directories under a build directory: each holds cargo's
    lock, three levels down at most (`llvm-cov-target/<target>/debug`). Not
    searched: what is inside one, and what is deeper -- a run's scratch,
    whatever it holds. No link followed."""
    found = []
    for directory, directories, files in os.walk(root):
        here = Path(directory)
        if ".cargo-lock" in files and is_file(here / ".cargo-lock"):
            found.append(here)
            directories.clear()
        elif len(here.relative_to(root).parts) >= 3:
            directories.clear()
    return sorted(found)


def on_disk(root):
    """The bytes a tree takes on disk, each file once however many links."""
    seen, total = set(), 0
    for directory, directories, files in os.walk(root):
        for name in directories + files:
            status = lstat(os.path.join(directory, name))
            if status is not None and (status.st_dev, status.st_ino) not in seen:
                seen.add((status.st_dev, status.st_ino))
                total += status.st_blocks * 512
    return total


# The variables that point cargo at a build directory.
DIRECTORY_VARIABLES = (b"CARGO_TARGET_DIR=", b"CARGO_BUILD_TARGET_DIR=", b"CARGO_BUILD_BUILD_DIR=")


def processes():
    """Each process that can be asked: its id, program, working directory,
    and what it names -- its arguments, and the build directories its
    environment points cargo at."""
    table = []
    for name in os.listdir("/proc"):
        if not name.isdigit():
            continue
        try:
            program = os.readlink(f"/proc/{name}/exe")
            directory = os.readlink(f"/proc/{name}/cwd")
            arguments = Path(f"/proc/{name}/cmdline").read_bytes().split(b"\0")
            environment = Path(f"/proc/{name}/environ").read_bytes().split(b"\0")
        except OSError:
            continue
        named = arguments[1:] + [
            each.split(b"=", 1)[1] for each in environment if each.startswith(DIRECTORY_VARIABLES)
        ]
        table.append(
            (int(name), program, directory, [each.decode(errors="replace") for each in named if each])
        )
    return table


def within(path, top):
    """Whether a path is a directory or inside it."""
    return path == top or path.startswith(top.rstrip("/") + "/")


def users(repository, roots, table):
    """The processes a sweep must keep away from: a cargo command that works
    in the repository, whose programs may run after it let go of its lock,
    and a program of the build directories that runs."""
    top = os.path.realpath(repository)
    places = [os.path.realpath(root) for root in roots]
    found = []
    for pid, program, directory, named in table:
        if pid == os.getpid():
            continue
        program = program.removesuffix(" (deleted)")
        name = os.path.basename(program)
        if any(within(program, place) for place in places):
            found.append(f"{pid} runs {program}")
            continue
        if name != "cargo" and not name.startswith("cargo-"):
            continue
        paths = [directory] + [
            os.path.normpath(os.path.join(directory, each.split("=", 1)[-1]))
            for each in named
            if "/" in each
        ]
        if any(within(path, top) for path in paths):
            found.append(f"{pid} ({name}) works in {directory}")
    return found


def run_lock(repository):
    """The run lock's file, opened; its directory made if need be."""
    directory = repository / "target"
    directory.mkdir(exist_ok=True)
    return os.open(
        directory / RUN_LOCK, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_CLOEXEC, 0o644
    )


WORDS = {
    SUPERSEDED: "superseded unit(s) of the workspace's crates",
    UNUSED: "unit(s) no build read for {days} days",
    INCOMPLETE: "unit(s) a stopped build left",
    SUPERSEDED + " incremental": "incremental state(s) of superseded units",
    UNUSED + " incremental": "incremental state(s) of units unused, or not compiled into, for {days} days",
    INCOMPLETE + " incremental": "incremental state(s) of units a stopped build left",
    "former": "part(s) of cargo 1.99's layout",
    "unremovable": "unit(s) that could not be removed",
}


def members(repository):
    """The packages of the repository's workspaces, as cargo names them."""
    names = set()
    for manifest in (repository / "Cargo.toml", repository / "fuzz" / "Cargo.toml"):
        if not manifest.is_file():
            continue
        said = subprocess.run(
            ["cargo", "metadata", "--no-deps", "--offline", "--format-version", "1",
             "--manifest-path", str(manifest)],
            capture_output=True,
            check=True,
            timeout=120,
        )
        names |= {package["name"] for package in json.loads(said.stdout)["packages"]}
    return names


def sweep_root(repository, root, days, limit, own, budget, noted, clock, times):
    """One build directory swept: what it said, as lines."""
    name = os.path.relpath(root, repository)
    if not is_directory(root):
        return [f"NOTE\t{name}: a symbolic link, not a directory; not swept"]
    before = on_disk(root)
    totals, busy, notes = defaultdict(int), [], []
    used_days = days
    for passes in (days, 2) if days > 2 else (days,):
        used_days = passes
        for profile in profiles(root):
            here = os.path.relpath(profile, repository)
            if here in busy:
                continue
            counts = sweep_profile(profile, passes, own, budget, noted, clock, times)
            if counts is None:
                busy.append(here)
                continue
            for reason in list(counts):
                if reason == "unnoted":
                    notes.append(
                        f"NOTE\t{here}: the file system notes no read (noatime), so no unit "
                        "is known unused; only what stopped builds left was removed"
                    )
                elif reason.startswith("clock: "):
                    notes.append(f"NOTE\t{here}: {reason[7:]}; nothing removed")
                elif reason == "bound":
                    notes.append(f"NOTE\t{here}: the sweep reached its bound of {BOUND} s")
                else:
                    totals[reason] += counts[reason]
        if on_disk(root) <= limit * 1e9:
            break
    after = on_disk(root)
    said = ", ".join(
        f"{count} {WORDS[reason].format(days=used_days)}" for reason, count in sorted(totals.items())
    )
    lines = [
        f"NOTE\t{name}: {after / 1e9:.1f} GB, after removing "
        f"{max(before - after, 0) / 1e9:.1f} GB" + (f": {said}" if said else "")
    ]
    lines += [f"NOTE\t{each}: a build held it past the sweep's wait; not swept" for each in busy]
    return lines + sorted(set(notes))


def sweep(repository, days, limit, roots, own, table=None, noted=reads_noted, clock=wall_clock,
          times=file_times):
    """Each root swept, and what it said, as lines; `own` are the workspace
    members' package names, `table` the processes (all, when None)."""
    lock = run_lock(repository)
    try:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return [
                f"NOTE\tnot swept: a run of ci/run-all.sh in this worktree holds target/{RUN_LOCK}"
            ]
        found = users(repository, roots, processes() if table is None else table)
        if found:
            return [
                "NOTE\tnot swept: programs may use units after cargo let go of its lock: "
                + "; ".join(found[:5])
                + (f"; and {len(found) - 5} more" if len(found) > 5 else "")
            ]
        budget = Budget.fresh()
        lines = []
        for root in roots:
            lines += sweep_root(repository, root, days, limit, own, budget, noted, clock, times)
        return lines
    finally:
        os.close(lock)


def hold(repository, pid):
    """The run lock held shared while the process `pid` lives."""
    lock = run_lock(repository)
    deadline = time.monotonic() + HOLD_WAIT
    while True:
        try:
            fcntl.flock(lock, fcntl.LOCK_SH | fcntl.LOCK_NB)
            break
        except BlockingIOError:
            if time.monotonic() >= deadline:
                print(f"FAIL\ta sweep held target/{RUN_LOCK} for more than {HOLD_WAIT} s")
                return 1
            time.sleep(0.5)
    try:
        process = os.pidfd_open(pid)
    except ProcessLookupError:
        return 0
    print("HELD", flush=True)
    sys.stdout.close()
    poll = select.poll()
    poll.register(process, select.POLLIN)
    while not poll.poll():
        continue
    return 0


# ---------------------------------------------------------------------------
# Its own cases: planted profile directories, swept, must lose exactly what
# the rules say.
# ---------------------------------------------------------------------------

HOUR = 3600
RUN = "run-build-script-build-script-build"
BOOT = "planted-boot"
RECORD = {
    "rustc": 1,
    "features": "[]",
    "target": 2,
    "profile": 3,
    "path": 4,
    "deps": [],
    "local": [{"CheckDepInfo": {"dep_info": "x", "fingerprint": "mtime"}}],
    "rustflags": [],
    "config": 5,
    "compile_kind": 0,
}


def base36(number):
    """A number as rustc writes it in a session's name."""
    digits = ""
    while True:
        number, digit = divmod(number, 36)
        digits = "0123456789abcdefghijklmnopqrstuvwxyz"[digit] + digits
        if number == 0:
            return digits


class Planting:
    """The trees a case plants, and every time it set in them, by path.

    The sweep's rules are given these times (`times`), not the file
    system's: they judge what was planted, whatever reads a planted file
    afterwards. Setting a time moves the change time on, so relatime notes
    the next read (strictatime, as systemd mounts /tmp, notes every one),
    and a read by another program -- Microsoft Defender's sensor, while it
    watches, reads each file written once it is closed, the later the busier
    the host (measurement 0096) -- would turn a planted "read five hours
    ago" into "read now". Whether the kernel notes cargo's reads is asked at
    sweep time (`reads_noted`), not here."""

    def __init__(self):
        self.recorded = {}

    def set_times(self, path, read, modified):
        """A path's access and modification times set, and recorded; no
        link followed."""
        os.utime(path, (read, modified), follow_symlinks=False)
        self.recorded[os.fspath(path)] = (read, modified)

    def times(self, path, status):
        """A path's times as planted; as its status records them where none
        were set."""
        planted = self.recorded.get(os.fspath(path))
        return file_times(path, status) if planted is None else planted

    def replace_by_link(self, path, target):
        """A planted file or tree replaced by a symbolic link to `target`,
        its own record forgotten; what was beneath a tree is never asked
        for, since no link is followed."""
        if is_directory(path):
            shutil.rmtree(path)
        else:
            path.unlink()
        self.recorded.pop(os.fspath(path), None)
        path.symlink_to(target)

    def plant(self, at, package, hash_, read, compiled, stems=None, invoked=None, changed=None,
              broken=False, failed=False):
        """A unit of the layout cargo 1.100 writes, its fingerprints' times
        set; `changed` replaces fields of its record, `broken` makes it
        unreadable, `failed` empties its fingerprints as a failed build
        does."""
        fingerprint = at / "build" / package / hash_ / "fingerprint"
        fingerprint.mkdir(parents=True)
        (fingerprint.parent / "out").mkdir()
        (fingerprint.parent / "out" / "program").write_bytes(b"\0" * 64)
        record = dict(RECORD, **(changed or {}))
        for stem in stems or [f"test-lib-{package.replace('-', '_')}"]:
            text = "{" if broken else json.dumps(record)
            (fingerprint / f"{stem}.json").write_text(text, encoding="utf-8")
            # Made and sized, never opened for writing: a program that reads
            # each file written once it is closed, as Defender's sensor does,
            # never reads it, and arming's check sees the times arming left.
            os.mknod(fingerprint / stem, 0o644 | stat.S_IFREG)
            os.truncate(fingerprint / stem, 0 if failed else 16)
            self.set_times(fingerprint / stem, read, compiled)
        if stems != [RUN]:
            (fingerprint / "invoked.timestamp").write_bytes(b"")
            when = compiled - 30 if invoked is None else invoked
            self.set_times(fingerprint / "invoked.timestamp", when, when)
        return fingerprint.parent

    def plant_state(self, profile, name, began, ended, working=False):
        """A unit's incremental state, with one finished session (and an
        unfinished one after it, if `working`)."""
        state = profile / "incremental" / name
        session = state / f"s-{base36(int(began * 1e6))}-1a2b-{'0' * 20}"
        session.mkdir(parents=True)
        (session / "dep-graph.bin").write_bytes(b"\0" * 64)
        (state / f"s-{base36(int(began * 1e6))}-1a2b.lock").write_bytes(b"")
        if working:
            (state / f"s-{base36(int(ended * 1e6))}-3c4d-working").mkdir()
        self.aged(state, ended)
        return state

    def aged(self, path, when):
        """Every entry of a tree given one modification time; no link
        followed."""
        for directory, directories, files in os.walk(path):
            for name in directories + files:
                self.set_times(os.path.join(directory, name), when, when)
        self.set_times(path, when, when)

    def outside(self, at, now):
        """A tree outside the profile directory, old enough that any rule
        would remove it, for links to point to."""
        target = at / "outside"
        self.plant(target, "serde", "e" * 16, now - 9 * DAY, now - 9 * DAY)
        for name in ("deps", "incremental-state"):
            (target / name).mkdir()
            (target / name / "file").write_bytes(b"\0")
        self.aged(target, now - 9 * DAY)
        return target


def planted(at, now, former_age=5 * DAY):
    """The planted profile directory: what must go, and what must stay, and
    the planting that set their times; what cargo 1.99 left was last read
    `former_age` ago."""
    planting = Planting()
    # The planting's methods, by the names the cases below use.
    plant, plant_state, aged = planting.plant, planting.plant_state, planting.aged
    outside, replace_by_link = planting.outside, planting.replace_by_link
    profile = at / "debug"
    profile.mkdir(parents=True)
    (profile / ".cargo-lock").write_bytes(b"")
    sweeps = [now - 6 * HOUR, now - 4 * HOUR, now - 2 * HOUR, now - 20 * 60]
    write_text(profile / STATE, "".join(f"{each} {BOOT} {each - now + 1e6}\n" for each in sweeps))
    going, staying = set(), set()

    def case(gone, path):
        (going if gone else staying).add(path)
        return path

    # Read last before the sweep four hours ago, after which the unit of its
    # slot was compiled anew; and that unit, read since the last sweep.
    superseded = case(True, plant(profile, "atomos-a", "a" * 16, now - 5 * HOUR, now - 5 * HOUR))
    case(False, plant(profile, "atomos-a", "b" * 16, now - 3 * HOUR, now - 3 * HOUR))
    # Another feature set's, not built since: another slot.
    case(False, plant(profile, "atomos-a", "c" * 16, now - 5 * HOUR, now - 5.5 * HOUR,
                      changed={"features": '["qemu"]'}))
    # Read after its slot's other unit was compiled, never since: an
    # alternative a build uses.
    case(False, plant(profile, "atomos-a", "d" * 16, now - 2.5 * HOUR, now - 7 * HOUR))
    # Each field of the slot, and the stem: a newer unit that differs in it
    # alone supersedes nothing.
    # Named here, not taken from SLOT_FIELDS: a field dropped there must
    # fail its case, not lose it.
    fields = ("features", "target", "profile", "path", "compile_kind", "rustflags", "config")
    for index, name in enumerate(fields + ("stem",)):
        package = f"atomos-field{index}"
        case(False, plant(profile, package, "a" * 16, now - 5 * HOUR, now - 5 * HOUR))
        if name == "stem":
            case(False, plant(profile, package, "b" * 16, now - 3 * HOUR, now - 3 * HOUR,
                              stems=["test-lib-other"]))
        else:
            case(False, plant(profile, package, "b" * 16, now - 3 * HOUR, now - 3 * HOUR,
                              changed={name: "other"}))
    # The grace from the last use: first read three hours ago, but the first
    # sweep after that read was twenty minutes ago, so it may have been read
    # until then; its slot compiled anew ten minutes ago.
    case(False, plant(profile, "atomos-g", "a" * 16, now - 1.5 * HOUR, now - 1.5 * HOUR))
    case(False, plant(profile, "atomos-g", "b" * 16, now - 10 * 60, now - 10 * 60))
    # Read at the very time of a sweep: perhaps after it armed, so read since.
    case(False, plant(profile, "atomos-i", "a" * 16, now - 4 * HOUR, now - 4 * HOUR))
    case(False, plant(profile, "atomos-i", "b" * 16, now - 3 * HOUR, now - 3 * HOUR))
    # A build script's run, superseded: a member's by its package.
    case(True, plant(profile, "atomos-r", "a" * 16, now - 5 * HOUR, now - 5 * HOUR, stems=[RUN]))
    case(False, plant(profile, "atomos-r", "b" * 16, now - 2 * HOUR, now - 2 * HOUR, stems=[RUN]))
    # Rustdoc's unit of a library and a program: two fingerprints, one unit.
    doc = ["doc-lib-atomos_d", "doc-bin-atomos"]
    case(True, plant(profile, "atomos-d", "a" * 16, now - 5 * HOUR, now - 5 * HOUR, stems=doc))
    case(False, plant(profile, "atomos-d", "b" * 16, now - 3 * HOUR, now - 3 * HOUR, stems=doc))
    # A record that cannot be read: no slot, so nothing supersedes it.
    case(False, plant(profile, "atomos-j", "a" * 16, now - 5 * HOUR, now - 5 * HOUR, broken=True))
    case(False, plant(profile, "atomos-j", "b" * 16, now - 3 * HOUR, now - 3 * HOUR))
    # A dependency's units: never superseded, only unused -- its last use
    # bounded by relatime's day after the read it noted.
    case(True, plant(profile, "serde", "a" * 16, now - 4.5 * DAY, now - 4.5 * DAY))
    case(False, plant(profile, "serde", "b" * 16, now - 3.5 * DAY, now - 3.5 * DAY))
    case(False, plant(profile, "serde", "c" * 16, now - 5 * HOUR, now - 5 * HOUR))
    case(False, plant(profile, "serde", "d" * 16, now - 3 * HOUR, now - 3 * HOUR))
    # A unit a build stopped in, and one a build is making.
    stopped = profile / "build" / "atomos-a" / ("5" * 16) / "out"
    stopped.mkdir(parents=True)
    aged(stopped.parent, now - 2 * HOUR)
    case(True, stopped.parent)
    building = profile / "build" / "atomos-a" / ("6" * 16) / "out"
    building.mkdir(parents=True)
    case(False, building.parent)
    # Incremental states, each with the unit it belongs to: the superseded
    # unit's goes; a unit used though compiled four days ago keeps its own.
    case(True, plant_state(profile, "atomos_a-0aaaaaaaaaaaa", now - 5 * HOUR - 30, now - 5 * HOUR))
    case(False, plant(profile, "atomos-k", "a" * 16, now - HOUR, now - 4 * DAY))
    case(False, plant_state(profile, "atomos_k-0aaaaaaaaaaaa", now - 4 * DAY - 30, now - 4 * DAY))
    # One crate's library and test harness: the library's unit superseded,
    # the harness's kept; their states go and stay with them.
    case(True, plant(profile, "atomos-l", "a" * 16, now - 5 * HOUR, now - 5 * HOUR,
                     stems=["lib-atomos_l"]))
    case(False, plant(profile, "atomos-l", "b" * 16, now - 3 * HOUR, now - 3 * HOUR,
                      stems=["lib-atomos_l"]))
    case(False, plant(profile, "atomos-l", "c" * 16, now - 1.5 * HOUR, now - 4.5 * HOUR))
    case(True, plant_state(profile, "atomos_l-0aaaaaaaaaaaa", now - 5 * HOUR - 30, now - 5 * HOUR))
    case(False, plant_state(profile, "atomos_l-0bbbbbbbbbbbb",
                            now - 4.5 * HOUR - 30, now - 4.5 * HOUR))
    # Two units of one crate compiled together: a state matching both is
    # judged by age alone, though one of them is superseded.
    case(True, plant(profile, "atomos-m", "a" * 16, now - 5 * HOUR, now - 5 * HOUR))
    case(False, plant(profile, "atomos-m", "b" * 16, now - 3 * HOUR, now - 3 * HOUR))
    case(False, plant(profile, "atomos-m", "c" * 16, now - HOUR, now - 5 * HOUR + 1,
                      changed={"features": '["qemu"]'}))
    case(False, plant_state(profile, "atomos_m-0aaaaaaaaaaaa", now - 5 * HOUR - 30, now - 5 * HOUR))
    # A crate one of whose units' last build failed: its states by age alone.
    case(True, plant(profile, "atomos-f", "a" * 16, now - 5 * HOUR, now - 5 * HOUR))
    case(False, plant(profile, "atomos-f", "b" * 16, now - 3 * HOUR, now - 3 * HOUR, failed=True))
    case(False, plant_state(profile, "atomos_f-0aaaaaaaaaaaa", now - 5 * HOUR - 30, now - 5 * HOUR))
    # A state with an unfinished session after its finished one.
    case(True, plant(profile, "atomos-w", "a" * 16, now - 5 * HOUR, now - 5 * HOUR))
    case(False, plant(profile, "atomos-w", "b" * 16, now - 3 * HOUR, now - 3 * HOUR))
    case(False, plant_state(profile, "atomos_w-0aaaaaaaaaaaa", now - 5 * HOUR - 30, now - 5 * HOUR,
                            working=True))
    # States of no unit: by age.
    case(True, plant_state(profile, "atomos_gone-0aaaaaaaaaaaa", now - 4 * DAY, now - 4 * DAY))
    case(False, plant_state(profile, "atomos_gone-0bbbbbbbbbbbb", now - 1.5 * DAY, now - 1.5 * DAY))
    # Links where a package, a unit, a state, a fingerprint, the fingerprints
    # and cargo 1.99's parts should be: left, and what they point to kept.
    target = outside(at, now)
    links = [
        (profile / "build" / "serde-linked", target / "build" / "serde"),
        (profile / "build" / "serde" / ("f" * 16), target / "build" / "serde" / ("e" * 16)),
        (profile / "incremental" / "atomos_link-0aaaaaaaaaaaa", target / "incremental-state"),
    ]
    for link, pointed in links:
        link.symlink_to(pointed)
        case(False, link)
    fingerprint = plant(profile, "atomos-s", "a" * 16, now - 5 * HOUR, now - 5 * HOUR)
    case(False, fingerprint)
    case(False, plant(profile, "atomos-s", "b" * 16, now - 3 * HOUR, now - 3 * HOUR))
    replace_by_link(
        fingerprint / "fingerprint" / "test-lib-atomos_s",
        target / "build" / "serde" / ("e" * 16) / "fingerprint" / "test-lib-serde",
    )
    linked = plant(profile, "atomos-t", "a" * 16, now - 5 * HOUR, now - 5 * HOUR)
    replace_by_link(
        linked / "fingerprint", target / "build" / "serde" / ("e" * 16) / "fingerprint"
    )
    aged(linked, now - 2 * HOUR)
    case(True, linked)
    for former, part in (
        (".fingerprint/x-" + "7" * 16, ".fingerprint"),
        ("deps", "deps"),
        ("build/x-" + "7" * 16, "build/x-" + "7" * 16),
    ):
        (profile / former).mkdir(parents=True)
        (profile / former / "file").write_bytes(b"")
        aged(profile / former, now - former_age)
        case(former_age > 3 * DAY, profile / part)
    return profile, going, staying, target, planting


def present(paths):
    """The paths of a set that exist, links included."""
    return {path for path in paths if os.path.lexists(path)}


def fingerprint_times(profile):
    """Each regular fingerprint's times, by path; no link followed."""
    times = {}
    build = profile / "build"
    for package in listing(build):
        for name in listing(build / package):
            if not is_directory(build / package / name):
                continue
            for stem in listing(build / package / name / "fingerprint"):
                path = build / package / name / "fingerprint" / stem
                status = lstat(path)
                if status is not None and stat.S_ISREG(status.st_mode) and not path.suffix:
                    times[path] = (status.st_atime_ns, status.st_mtime_ns, status.st_ctime_ns)
    return times


def tree_times(path):
    """Every entry of a tree and its times, links not followed."""
    found = {}
    for directory, directories, files in os.walk(path):
        for name in directories + files:
            status = os.lstat(os.path.join(directory, name))
            found[os.path.join(directory, name)] = (status.st_mtime_ns, status.st_ctime_ns)
    return found


def planted_clock(now):
    """A clock consistent with the planted records."""
    return lambda: (now, BOOT, 1e6)


def main_case(now):
    """The planted directory swept once: what it finds broken."""
    wrong = []
    with tempfile.TemporaryDirectory(prefix="atomos-sweep-breaker-") as directory:
        profile, going, staying, target, planting = planted(Path(directory), now)
        before = fingerprint_times(profile)
        outside_before = tree_times(target)
        # The change time's clock is coarse: a tick between planting and arming.
        time.sleep(0.05)
        counts = sweep_profile(profile, 3, MEMBERS, Budget.fresh(), noted=lambda _: True,
                               clock=planted_clock(now), times=planting.times)
        for path in sorted(present(going)):
            wrong.append(f"FAIL\tbuild-sweep.py keeps {path.relative_to(profile)}, which must go")
        for path in sorted(staying - present(staying)):
            wrong.append(f"FAIL\tbuild-sweep.py removes {path.relative_to(profile)}, which must stay")
        if tree_times(target) != outside_before:
            wrong.append("FAIL\tbuild-sweep.py followed a link out of the build directory")
        after = fingerprint_times(profile)
        for path, (atime, mtime, ctime) in sorted(after.items()):
            was = before.get(path)
            if was is None or (atime, mtime) != was[:2]:
                wrong.append(f"FAIL\tbuild-sweep.py changed the times of {path.relative_to(profile)}")
            elif ctime <= was[2]:
                wrong.append(f"FAIL\tbuild-sweep.py did not arm {path.relative_to(profile)}")
        expected = {
            SUPERSEDED: 7,
            UNUSED: 1,
            INCOMPLETE: 2,
            SUPERSEDED + " incremental": 2,
            UNUSED + " incremental": 1,
            "former": 3,
        }
        if dict(counts) != expected:
            wrong.append(f"FAIL\tbuild-sweep.py counted {dict(counts)}, not {expected}")
        records = records_of(profile / STATE)
        if len(records) != 5 or records[-1].wall != now or records[-1].boot != BOOT:
            wrong.append(f"FAIL\tbuild-sweep.py kept the sweeps as {records}")
    return wrong


def disturbed(profile):
    """Every access and modification time on disk under a profile directory
    made now -- more than another program's read changes; no link
    followed."""
    for top, directories, files in os.walk(profile):
        for name in directories + files:
            os.utime(os.path.join(top, name), follow_symlinks=False)


def given_times_case(now):
    """The planted directory swept after every time on disk was made now:
    the rules judge by the times they are given, so nothing may go or stay
    otherwise, and arming keeps the times on disk."""
    wrong = []
    with tempfile.TemporaryDirectory(prefix="atomos-sweep-breaker-") as directory:
        profile, going, staying, _, planting = planted(Path(directory), now)
        # Its access time differs from its modification time.
        used = profile / "build" / "atomos-k" / ("a" * 16) / "fingerprint" / "test-lib-atomos_k"
        status = os.lstat(used)
        if file_times(used, status) != (status.st_atime, status.st_mtime):
            wrong.append("FAIL\tbuild-sweep.py does not read a sweep's times from the status")
        # Planted as a file, then replaced by a link: not the file planted.
        replaced = profile / "build" / "atomos-s" / ("a" * 16) / "fingerprint" / "test-lib-atomos_s"
        status = os.lstat(replaced)
        if planting.times(replaced, status) != file_times(replaced, status):
            wrong.append("FAIL\tbuild-sweep.py's planting answers for a file it did not plant")
        disturbed(profile)
        before = fingerprint_times(profile)
        sweep_profile(profile, 3, MEMBERS, Budget.fresh(), noted=lambda _: True,
                      clock=planted_clock(now), times=planting.times)
        if present(going) or present(staying) != staying:
            kept = sorted(str(path.relative_to(profile)) for path in present(going))
            removed = sorted(str(path.relative_to(profile)) for path in staying - present(staying))
            wrong.append(
                "FAIL\tbuild-sweep.py judged by the times on disk, not by the times it was "
                f"given: kept {kept}, removed {removed}"
            )
        if any(found[:2] != before[path][:2] for path, found in fingerprint_times(profile).items()):
            wrong.append("FAIL\tbuild-sweep.py armed with the times it was given, not the file's")
    return wrong


def refusals(now):
    """What must keep everything: a held lock, no read noted, a clock that
    jumped, the bound reached."""
    wrong = []
    with tempfile.TemporaryDirectory(prefix="atomos-sweep-breaker-") as directory:
        profile, going, staying, _, planting = planted(Path(directory), now)
        holder = os.open(profile / ".cargo-lock", os.O_RDWR)
        try:
            fcntl.flock(holder, fcntl.LOCK_EX)
            budget = Budget(time.monotonic() + BOUND, 0)
            if sweep_profile(profile, 3, MEMBERS, budget, noted=lambda _: True,
                             clock=planted_clock(now), times=planting.times) is not None:
                wrong.append("FAIL\tbuild-sweep.py swept a directory a build holds")
            if present(going | staying) != going | staying:
                wrong.append("FAIL\tbuild-sweep.py removed from a directory a build holds")
        finally:
            os.close(holder)
    with tempfile.TemporaryDirectory(prefix="atomos-sweep-breaker-") as directory:
        profile, going, staying, _, planting = planted(Path(directory), now)
        before = records_of(profile / STATE)
        sweep_profile(profile, 3, MEMBERS, Budget.fresh(), noted=lambda _: False,
                      clock=planted_clock(now), times=planting.times)
        if records_of(profile / STATE) != before:
            wrong.append("FAIL\tbuild-sweep.py recorded a sweep where no read is noted")
        stopped = {profile / "build" / "atomos-a" / ("5" * 16),
                   profile / "build" / "atomos-t" / ("a" * 16)}
        if present(going | staying) != (going | staying) - stopped:
            wrong.append(
                "FAIL\tbuild-sweep.py, where no read is noted, removed more or less than what "
                "stopped builds left"
            )
    for clock, why in (
        (lambda: (now - 30 * 60, BOOT, 1e6), "a clock gone back before a recorded sweep"),
        (lambda: (now + DAY, BOOT, 1e6 + 20 * 60), "a clock gone forward against the boot"),
        (lambda: (now, BOOT, 1e6 + 4 * HOUR), "a clock gone back against the boot"),
    ):
        with tempfile.TemporaryDirectory(prefix="atomos-sweep-breaker-") as directory:
            profile, going, staying, _, planting = planted(Path(directory), now)
            counts = sweep_profile(profile, 3, MEMBERS, Budget.fresh(), noted=lambda _: True,
                                   clock=clock, times=planting.times)
            if present(going | staying) != going | staying:
                wrong.append(f"FAIL\tbuild-sweep.py removed units after {why}")
            if not any(reason.startswith("clock: ") for reason in counts):
                wrong.append(f"FAIL\tbuild-sweep.py did not say it saw {why}")
            records = records_of(profile / STATE)
            if any(record.wall > clock()[0] for record in records):
                wrong.append(f"FAIL\tbuild-sweep.py kept a sweep recorded after now, after {why}")
    with tempfile.TemporaryDirectory(prefix="atomos-sweep-breaker-") as directory:
        profile, going, staying, _, planting = planted(Path(directory), now)
        before = fingerprint_times(profile)
        time.sleep(0.05)
        counts = sweep_profile(profile, 3, MEMBERS, Budget(time.monotonic() - 1, 0),
                               noted=lambda _: True, clock=planted_clock(now),
                               times=planting.times)
        if present(going | staying) != going | staying or "bound" not in counts:
            wrong.append("FAIL\tbuild-sweep.py removed units past its bound")
        if any(ctime <= before[path][2] for path, (_, _, ctime) in fingerprint_times(profile).items()):
            wrong.append("FAIL\tbuild-sweep.py, stopped by its bound, did not arm what it kept")
    with tempfile.TemporaryDirectory(prefix="atomos-sweep-breaker-") as directory:
        profile, going, staying, _, planting = planted(Path(directory), now, former_age=DAY)
        sweep_profile(profile, 3, MEMBERS, Budget.fresh(), noted=lambda _: True,
                      clock=planted_clock(now), times=planting.times)
        if present(staying) != staying:
            wrong.append("FAIL\tbuild-sweep.py removes what cargo 1.99 left though it was read")
    return wrong


def roots_cases(now):
    """A repository's build directories: the limit, the depth, the run lock
    and the programs a sweep keeps away from."""
    wrong = []
    for limit, said in ((100, "no build read for 3 days"), (0, "no build read for 2 days")):
        with tempfile.TemporaryDirectory(prefix="atomos-sweep-breaker-") as directory:
            root = Path(directory)
            profile, going, staying, _, planting = planted(root / "llvm-cov-target", now)
            if limit == 0:
                older = profile / "build" / "serde" / ("b" * 16)
                staying.discard(older)
                going.add(older)
            # No profile directory: no lock of cargo's beside it.
            scratch = root / "tmp" / "build" / "atomos-a" / ("a" * 16)
            scratch.mkdir(parents=True)
            planting.aged(scratch, now - 5 * DAY)
            staying.add(scratch)
            # A profile directory deeper than a build directory's: a run's
            # own scratch, which the pipeline removes as a whole.
            deeper = root / "manual" / "run" / "target" / "debug"
            deeper.mkdir(parents=True)
            (deeper / ".cargo-lock").write_bytes(b"")
            staying.add(planting.plant(deeper, "serde", "f" * 16, now - 9 * DAY, now - 9 * DAY))
            # The times on disk unlike those planted: `sweep` must hand its
            # `times` on.
            disturbed(profile)
            lines = sweep(root, 3, limit, [root], MEMBERS, table=[], noted=lambda _: True,
                          clock=planted_clock(now), times=planting.times)
            if present(going) or present(staying) != staying:
                wrong.append(
                    f"FAIL\tbuild-sweep.py, past a limit of {limit} GB, kept "
                    f"{sorted(map(str, present(going)))} and removed "
                    f"{sorted(map(str, staying - present(staying)))}"
                )
            if not lines or not lines[0].startswith("NOTE\t.: ") or said not in lines[0]:
                wrong.append(f"FAIL\tbuild-sweep.py said {lines}")
    repository_cases = (
        ("a run holds the run lock", []),
        ("cargo works in the repository", [(1, "/usr/bin/cargo", "{root}/crates/x", [])]),
        ("cargo is pointed at the repository",
         [(1, "/usr/bin/cargo", "/", ["--manifest-path={root}/Cargo.toml"])]),
        ("cargo is pointed at the build directory", [(1, "/usr/bin/cargo", "/", ["{root}/target"])]),
        ("a program of the build directory runs",
         [(1, "{root}/target/debug/build/atomos-a/{hash}/out/program", "/", [])]),
    )
    for why, table in repository_cases:
        with tempfile.TemporaryDirectory(prefix="atomos-sweep-breaker-") as directory:
            root = Path(directory)
            profile, going, staying, _, planting = planted(root / "target", now)
            holder = run_lock(root)
            try:
                if not table:
                    fcntl.flock(holder, fcntl.LOCK_SH)
                rows = [
                    (pid, program.format(root=root, hash="a" * 16), cwd.format(root=root),
                     [each.format(root=root) for each in arguments])
                    for pid, program, cwd, arguments in table
                ]
                lines = sweep(root, 3, 100, [root / "target"], MEMBERS, table=rows,
                              noted=lambda _: True, clock=planted_clock(now),
                              times=planting.times)
            finally:
                os.close(holder)
            if present(going | staying) != going | staying or "not swept" not in lines[0]:
                wrong.append(f"FAIL\tbuild-sweep.py swept while {why}: {lines}")
    with tempfile.TemporaryDirectory(prefix="atomos-sweep-breaker-") as directory:
        root = Path(directory)
        elsewhere = [(1, "/usr/bin/cargo", "/srv", ["--manifest-path=/srv/Cargo.toml"]),
                     (2, "/usr/bin/bash", str(root), [])]
        if users(root, [root / "target"], elsewhere):
            wrong.append("FAIL\tbuild-sweep.py keeps away from processes that use no unit of it")
    with tempfile.TemporaryDirectory(prefix="atomos-sweep-breaker-") as directory:
        pointed = os.path.join(directory, "target")
        with subprocess.Popen(
            [sys.executable, "-I", "-c", "import time; time.sleep(30)", "--named"],
            env={"CARGO_TARGET_DIR": pointed},
            cwd=directory,
        ) as child:
            try:
                # Until the child has executed its program, /proc shows the
                # parent's.
                deadline = time.monotonic() + 10
                rows = []
                while time.monotonic() < deadline and not any("--named" in row[3] for row in rows):
                    rows = [row for row in processes() if row[0] == child.pid]
                    time.sleep(0.02)
                seen = (os.path.realpath(sys.executable), directory)
                if not rows or rows[0][1:3] != seen or rows[0][3][-2:] != ["--named", pointed]:
                    wrong.append(f"FAIL\tbuild-sweep.py does not see a process as it is: {rows}")
            finally:
                child.kill()
    return wrong


def lock_cases():
    """The run lock held by `hold` for as long as the process lives, and the
    probe of the file system."""
    wrong = []
    with tempfile.TemporaryDirectory(prefix="atomos-sweep-breaker-") as directory:
        root = Path(directory)
        with subprocess.Popen([sys.executable, "-I", "-c", "import time; time.sleep(30)"]) as process:
            with subprocess.Popen(
                [sys.executable, "-I", __file__, "hold", str(root), str(process.pid)],
                stdout=subprocess.PIPE,
                text=True,
            ) as holding:
                said = holding.stdout.readline().strip()
                probe = run_lock(root)
                try:
                    # A holder that let go would have done so by now.
                    time.sleep(0.3)
                    if holding.poll() is not None:
                        wrong.append("FAIL\tbuild-sweep.py hold ended while the run lives")
                    try:
                        fcntl.flock(probe, fcntl.LOCK_EX | fcntl.LOCK_NB)
                        wrong.append("FAIL\tbuild-sweep.py hold did not hold the run lock")
                    except BlockingIOError:
                        pass
                    process.kill()
                    process.wait(timeout=10)
                    holding.wait(timeout=10)
                    fcntl.flock(probe, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError:
                    wrong.append("FAIL\tbuild-sweep.py hold kept the run lock after the run ended")
                except subprocess.TimeoutExpired:
                    holding.kill()
                    wrong.append("FAIL\tbuild-sweep.py hold did not end with the run")
                finally:
                    os.close(probe)
                if said != "HELD":
                    wrong.append(f"FAIL\tbuild-sweep.py hold said {said!r}, not HELD")

    def unnoting_read(path):
        descriptor = os.open(path, os.O_RDONLY | os.O_NOATIME)
        try:
            os.read(descriptor, 1)
        finally:
            os.close(descriptor)

    with tempfile.TemporaryDirectory(prefix="atomos-sweep-breaker-") as directory:
        probe = Path(directory) / PROBE
        if not reads_noted(probe):
            wrong.append("FAIL\tbuild-sweep.py finds no read noted where reads are")
        if reads_noted(probe, read=unnoting_read):
            wrong.append("FAIL\tbuild-sweep.py finds a read noted where none is")
    return wrong


MEMBERS = {f"atomos-{name}" for name in "adfgijklmrstw"} | {f"atomos-field{i}" for i in range(8)}


def breakers():
    """What of the rules the planted directories find broken."""
    # Whole seconds, so that each time planted reads back as it was set.
    now = float(int(time.time()))
    return (
        main_case(now) + given_times_case(now) + refusals(now) + roots_cases(now) + lock_cases()
    )


def main(arguments):
    """The command line."""
    if arguments == ["check"]:
        wrong = breakers()
        print("\n".join(wrong) if wrong else "NOTE\tthe sweep's planted directories swept as they must be")
        return 1 if wrong else 0
    if len(arguments) == 3 and arguments[0] == "hold" and arguments[2].isdigit():
        return hold(Path(arguments[1]), int(arguments[2]))
    if len(arguments) < 5 or arguments[0] != "sweep":
        print(
            "usage: build-sweep.py sweep <repository> <days> <limit-gb> <root>... "
            "| hold <repository> <pid> | check",
            file=sys.stderr,
        )
        return 2
    wrong = breakers()
    if wrong:
        print("\n".join(wrong))
        return 1
    try:
        days, limit = int(arguments[2]), int(arguments[3])
    except ValueError:
        print("build-sweep.py: days and limit are whole numbers", file=sys.stderr)
        return 2
    repository = Path(arguments[1])
    try:
        own = members(repository)
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
        print(f"build-sweep.py: cargo metadata could not name the workspace's members: {error}",
              file=sys.stderr)
        return 2
    roots = [Path(root) for root in arguments[4:] if os.path.lexists(root)]
    print("\n".join(sweep(repository, days, limit, roots, own)))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
