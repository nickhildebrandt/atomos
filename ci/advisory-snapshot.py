#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""The local advisory snapshot the `deps` stage judges against (Q-625, the
owner's CI question 3, 2026-12-20; CONTRIBUTING section 10, "The advisory
snapshot, a portable job").

Stages 1 and 2 read the RustSec advisory database from this machine, never
from the network: `cargo deny --offline` and `cargo audit --no-fetch` both
read the one copy `cargo deny fetch db` keeps under
`$CARGO_HOME/advisory-dbs`. A copy is current for 24 hours from the moment a
refresh finished, which the refresh writes beside it (`atomos-refreshed`,
RFC 3339); an older one, one with no such moment, one whose moment lies more
than an hour past this machine's clock, or a place with no copy or two, is
refused, and the stage says to refresh. A timer refreshes it at least daily
(`ci/jobs/atomos-advisory-snapshot.timer`, a portable job); stage 3 and a
release refresh first. An advisory published within the day is caught at
the next refresh, not at the commit: the trade the owner chose for a stage 1
that runs offline.

    advisory-snapshot.py check     the copy's path on standard output, and
                                   exit 0, where it is current; why not and
                                   exit 1 otherwise
    advisory-snapshot.py refresh [<checkout>]
                                   fetch the database anew and stamp it,
                                   then the index entries the yanked check
                                   reads
    advisory-snapshot.py refresh --adopted <lock> <channel>
                                   the same, with the crates of <lock> (as
                                   `ci/adopted.py lock` writes it) and the
                                   Rust release <channel> in place of a
                                   checkout's: for a machine's own account,
                                   handed them as data
    advisory-snapshot.py install   the job, for this user: the script copied
                                   to ~/.local/libexec/atomos, the units of
                                   ci/jobs/ to ~/.config/systemd/user, the
                                   timer started

The yanked check of the versions adopted code follows (`cargo audit` of
`ci/adopted.py lock`, decision 0125) reads crates.io's index entries of
crates no fetch of the workspace's brings. The refresh keeps them too, in a
cargo home of their own beside the database (`atomos-index`, whose `registry`
the deps stage links into a cargo home of the run's own, where cargo audit
takes its lock), fetched by cargo audit itself, so that they are in the form
it reads. Which crates: those of every checkout a refresh was given, by
name (`atomos-index.lock`, a union: a crate's entry holds all its versions);
the timer, which has no checkout, refreshes the crates last recorded. cargo
audit names the index's directory after cargo's version, so it runs with the
Rust release the checkout pins (`rust-toolchain.toml`), recorded in the same
file for the timer, which runs where rustup names no default. The database
is stamped before the index entries are fetched: entries that cannot be
fetched fail the refresh, and leave the advisories current all the same.
One refresh at a time (`.atomos-refresh.lock`, waited for at most 30
minutes): a sweep of one would remove the entries of another.

Every command first answers its fixed cases (FIXED below); a case answered
wrongly fails the command, so that a judgement that cannot refuse is found
before it is trusted.
"""

import datetime
import fcntl
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import time
import tomllib

# How long a refreshed copy is current.
LIFETIME = datetime.timedelta(hours=24)
# How far past this machine's clock a stamp may lie and still be credible:
# a stamp written by a clock that kept time is never ahead by this much.
SKEW = datetime.timedelta(hours=1)
# The file a finished refresh writes, in the databases' place.
STAMP = "atomos-refreshed"
# The name `cargo deny` gives a database's copy: the URL's last part and a
# hash of it.
COPY = "advisory-db-"
# The cargo home holding the index entries the yanked check reads, a link to
# the refresh's newest; the crates it holds, as a Cargo.lock.
INDEX = "atomos-index"
INDEX_LOCK = "atomos-index.lock"
# The Rust release the entries are fetched with, the recorded lock's first
# line.
TOOLCHAIN = re.compile(r'^# toolchain = "([0-9]+\.[0-9]+\.[0-9]+)"$', re.M)
# One refresh at a time, and how long the next waits for it.
REFRESH_LOCK = ".atomos-refresh.lock"
REFRESH_WAIT = 1800


def place(environment):
    """Where `cargo deny` keeps its copies by default: under CARGO_HOME."""
    home = environment.get("CARGO_HOME") or os.path.join(
        environment.get("HOME", "~"), ".cargo"
    )
    return pathlib.Path(home) / "advisory-dbs"


def moment(text):
    """The moment an RFC 3339 stamp names, or None."""
    try:
        read = datetime.datetime.fromisoformat(text.strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    return read if read.tzinfo is not None else None


def judged(stamp, copies, now):
    """Whether a place whose stamp says `stamp` (None: no stamp) and which
    holds the copies `copies` is current at `now`: (current, what to say)."""
    if len(copies) != 1:
        return False, (
            f"the advisory snapshot holds {len(copies)} copies of the database, not one"
        )
    if stamp is None:
        return False, "the advisory snapshot was never refreshed here"
    refreshed = moment(stamp)
    if refreshed is None:
        return False, f"the advisory snapshot's stamp says no moment: {stamp.strip()!r}"
    if refreshed > now + SKEW:
        return False, (
            f"the advisory snapshot says it was refreshed at {stamp.strip()}, "
            "ahead of this machine's clock"
        )
    hours = int((now - refreshed).total_seconds() // 3600) if refreshed < now else 0
    ago = "1 hour" if hours == 1 else f"{hours} hours"
    if now - refreshed > LIFETIME:
        return False, (
            f"the advisory snapshot was refreshed {ago} ago, "
            f"past the {int(LIFETIME.total_seconds() // 3600)} hours it is current for"
        )
    return True, f"the advisory snapshot was refreshed {ago} ago"


NOW = datetime.datetime(2026, 12, 21, 12, 0, 0, tzinfo=datetime.timezone.utc)
ONE = ["advisory-db-3157b0e258782691"]
# (stamp, copies, current, the start of what is said)
FIXED = [
    ("2026-12-21T11:00:00Z", ONE, True, "the advisory snapshot was refreshed 1 hour ago"),
    ("2026-12-20T12:00:00Z", ONE, True, "the advisory snapshot was refreshed 24 hours ago"),
    ("2026-12-20T11:59:59Z", ONE, False, "the advisory snapshot was refreshed 24 hours ago, past"),
    ("2026-12-21T13:00:00+01:00", ONE, True, "the advisory snapshot was refreshed 0 hours"),
    ("2026-12-21T13:00:00Z", ONE, True, "the advisory snapshot was refreshed 0 hours"),
    ("2026-12-21T13:00:01Z", ONE, False, "the advisory snapshot says it was refreshed at"),
    ("2026-12-21T11:00:00", ONE, False, "the advisory snapshot's stamp says no moment"),
    ("yesterday", ONE, False, "the advisory snapshot's stamp says no moment"),
    (None, ONE, False, "the advisory snapshot was never refreshed here"),
    ("2026-12-21T11:00:00Z", [], False, "the advisory snapshot holds 0 copies"),
    ("2026-12-21T11:00:00Z", ONE + ["advisory-db-0"], False, "the advisory snapshot holds 2"),
]


def packages(text):
    """A Cargo.lock's packages: {name: (version, source, checksum)}."""
    found, name, fields = {}, None, {}
    for line in text.splitlines() + ["[[package]]"]:
        line = line.strip()
        if line == "[[package]]":
            if name is not None:
                found[name] = (fields.get("version"), fields.get("source"), fields.get("checksum"))
            name, fields = None, {}
            continue
        key, _, value = line.partition(" = ")
        if key in ("name", "version", "source", "checksum") and value.startswith('"'):
            value = value.strip('"')
            if key == "name":
                name = value
            else:
                fields[key] = value
    return found


def merged(recorded, given):
    """The crates whose index entries a refresh keeps: those recorded and
    those of the lock given, by name, the given one's version where both
    name a crate; as a Cargo.lock, in the order of the names."""
    crates = {**packages(recorded), **packages(given)}
    lines = ["version = 4"]
    for name in sorted(crates):
        version, source, checksum = crates[name]
        lines += ["", "[[package]]", f'name = "{name}"', f'version = "{version}"']
        if source:
            lines.append(f'source = "{source}"')
        if checksum:
            lines.append(f'checksum = "{checksum}"')
    return "\n".join(lines) + "\n"


CRATES = 'source = "registry+https://github.com/rust-lang/crates.io-index"'
# (recorded, given, the names kept, and the version kept of the last)
MERGES = [
    ("", f'version = 4\n\n[[package]]\nname = "rug"\nversion = "1.28.0"\n{CRATES}\n', ["rug"], "1.28.0"),
    (
        f'version = 4\n\n[[package]]\nname = "rug"\nversion = "1.27.0"\n{CRATES}\n',
        f'version = 4\n\n[[package]]\nname = "calloop"\nversion = "0.14.3"\n{CRATES}\n',
        ["calloop", "rug"],
        "1.27.0",
    ),
    (
        f'version = 4\n\n[[package]]\nname = "rug"\nversion = "1.27.0"\n{CRATES}\n',
        f'version = 4\n\n[[package]]\nname = "rug"\nversion = "1.28.0"\n{CRATES}\n',
        ["rug"],
        "1.28.0",
    ),
]


def wrongly_answered():
    """What of FIXED and MERGES is answered wrongly now."""
    wrong = []
    for recorded, given, names, version in MERGES:
        kept = packages(merged(recorded, given))
        if sorted(kept) != names or kept[names[-1]][0] != version:
            wrong.append(f"FAIL\tadvisory-snapshot.py merges {names} as {kept}")
    for stamp, copies, current, said in FIXED:
        got = judged(stamp, copies, NOW)
        if got[0] != current or not got[1].startswith(said):
            wrong.append(
                f"FAIL\tadvisory-snapshot.py judges {stamp!r} of {len(copies)} copies as {got}"
            )
    return wrong


def copies_in(where):
    """The database copies `cargo deny` keeps in `where`."""
    if not where.is_dir():
        return []
    return sorted(
        entry.name
        for entry in where.iterdir()
        if entry.name.startswith(COPY) and (entry / "crates").is_dir()
    )


def check(where, now):
    """The `check` command."""
    copies = copies_in(where)
    try:
        stamp = (where / STAMP).read_text(encoding="utf-8")
    except FileNotFoundError:
        stamp = None
    current, said = judged(stamp, copies, now)
    if not current:
        print(
            f"{said} ({where}): refresh it with ci/advisory-snapshot.py refresh",
            file=sys.stderr,
        )
        return 1
    print(f"{said} ({where})", file=sys.stderr)
    print(where / copies[0])
    return 0


def refresh(where, given=None, toolchain=None):
    """The `refresh` command, one at a time: `cargo-deny fetch db` into
    `where`, from a crate of its own -- the fetch needs a manifest, and the
    job needs no checkout -- then the stamp, written whole or not at all,
    then the index entries (`refresh_index`). cargo-deny's own binary, not
    `cargo deny`: the fetch reads no metadata, and a machine whose rustup
    names no default toolchain has no `cargo` outside a checkout."""
    where.mkdir(parents=True, exist_ok=True)
    with open(where / REFRESH_LOCK, "a", encoding="utf-8") as lock:
        waited = time.monotonic()
        while True:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() - waited > REFRESH_WAIT:
                    print(f"another refresh held {where / REFRESH_LOCK} for {REFRESH_WAIT} s", file=sys.stderr)
                    return 1
                time.sleep(1)
        return refreshed(where, given, toolchain)


def refreshed(where, given, toolchain):
    """`refresh`'s work, its lock held."""
    with tempfile.TemporaryDirectory(prefix="atomos-advisories-") as scratch:
        crate = pathlib.Path(scratch)
        (crate / "src").mkdir()
        (crate / "src" / "lib.rs").write_text("", encoding="utf-8")
        (crate / "Cargo.toml").write_text(
            '[package]\nname = "advisory-snapshot"\nversion = "0.0.0"\nedition = "2024"\n',
            encoding="utf-8",
        )
        (crate / "deny.toml").write_text(
            f"[advisories]\ndb-path = {json.dumps(str(where))}\n", encoding="utf-8"
        )
        if shutil.which("cargo-deny") is None:
            print("cargo-deny is not installed: ci/host-setup.sh installs it", file=sys.stderr)
            return 1
        fetched = subprocess.run(
            [
                "cargo-deny",
                "--manifest-path",
                str(crate / "Cargo.toml"),
                "--config",
                str(crate / "deny.toml"),
                "fetch",
                "db",
            ],
            check=False,
        )
    if fetched.returncode != 0:
        print(f"the advisory database could not be fetched into {where}", file=sys.stderr)
        return 1
    copies = copies_in(where)
    if len(copies) != 1:
        print(f"{where} holds {len(copies)} copies of the database, not one", file=sys.stderr)
        return 1
    now = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
    written = where / f".{STAMP}.{os.getpid()}"
    written.write_text(now.isoformat().replace("+00:00", "Z") + "\n", encoding="utf-8")
    os.replace(written, where / STAMP)
    print(f"the advisory snapshot refreshed at {now.isoformat()} ({where / copies[0]})")
    return refresh_index(where, where / copies[0], given, toolchain)


def refresh_index(where, database, given, toolchain):
    """The index entries the yanked check reads, fetched anew by `cargo
    audit` with the Rust release recorded into a cargo home of their own,
    then made `INDEX` -- a link replaced whole, so that a reader sees the
    old entries or the new -- for the crates of `INDEX_LOCK`, merged first
    with the crates and the release `given` and `toolchain` name, where a
    checkout or a lock gave them."""
    recorded = where / INDEX_LOCK
    old = recorded.read_text(encoding="utf-8") if recorded.exists() else ""
    if given is not None:
        found = TOOLCHAIN.search(old)
        new = merged(old, given)
        named = toolchain or (found.group(1) if found else None)
        if named:
            new = f'# toolchain = "{named}"\n' + new
        if new != old:
            written = where / f".{INDEX_LOCK}.{os.getpid()}"
            written.write_text(new, encoding="utf-8")
            os.replace(written, recorded)
            old = new
    crates = packages(old)
    if not crates:
        print(
            f"no crate's index entries are kept yet ({recorded}): refresh once with a checkout",
            file=sys.stderr,
        )
        return 0
    if shutil.which("cargo-audit") is None:
        print("cargo-audit is not installed: cargo xtask setup installs it", file=sys.stderr)
        return 1
    found = TOOLCHAIN.search(old)
    if found is None:
        print(f"{recorded} names no Rust release to fetch with: refresh once with a checkout", file=sys.stderr)
        return 1
    home = pathlib.Path(tempfile.mkdtemp(prefix=f".{INDEX}-", dir=where))
    fetched = subprocess.run(
        ["cargo-audit", "audit", "--db", str(database), "--file", str(recorded)],
        env={**os.environ, "CARGO_HOME": str(home), "RUSTUP_TOOLCHAIN": found.group(1)},
        capture_output=True, text=True, check=False,
    )
    missing = [
        name for name in crates
        if not any(home.glob(f"registry/index/*/.cache/**/{name}"))
    ]
    if missing:
        print(
            f"the index entries of {', '.join(missing)} could not be fetched "
            f"(cargo audit: {fetched.stderr.strip()[-400:]})",
            file=sys.stderr,
        )
        shutil.rmtree(home, ignore_errors=True)
        return 1
    home.chmod(0o755)
    link = where / f".{INDEX}.{os.getpid()}"
    link.symlink_to(home.name)
    previous = (where / INDEX).resolve() if (where / INDEX).is_symlink() else None
    os.replace(link, where / INDEX)
    # The one before is kept for a reader that may still be in it; older go.
    for stale in where.glob(f".{INDEX}-*"):
        if stale.is_dir() and stale.resolve() not in (home.resolve(), previous):
            shutil.rmtree(stale, ignore_errors=True)
    print(f"the index entries of {len(crates)} crate(s) refreshed ({where / INDEX})")
    return 0


def pinned(checkout):
    """What a checkout gives a refresh: the versions its adopted code
    follows, as `ci/adopted.py lock` writes them, and the Rust release its
    `rust-toolchain.toml` pins; (None, None) said where either cannot be
    read, and the refresh then keeps what it recorded."""
    given = subprocess.run(
        [sys.executable, "-I", str(checkout / "ci" / "adopted.py"), "lock", str(checkout)],
        capture_output=True, text=True, check=False,
    )
    pins = checkout / "rust-toolchain.toml"
    try:
        channel = tomllib.loads(pins.read_text(encoding="utf-8"))["toolchain"]["channel"]
    except (OSError, KeyError, tomllib.TOMLDecodeError):
        channel = None
    if given.returncode != 0 or not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", str(channel)):
        print(
            f"{checkout} gives no adopted crates or no Rust release "
            f"({given.stderr.strip() or pins}): the crates recorded are refreshed",
            file=sys.stderr,
        )
        return None, None
    return given.stdout, channel


def install(repository):
    """The `install` command: the job for this user, under systemd."""
    jobs = repository / "ci" / "jobs"
    if not jobs.is_dir():
        print("no ci/jobs/ beside this script: run install from a checkout", file=sys.stderr)
        return 1
    home = pathlib.Path.home()
    libexec = home / ".local" / "libexec" / "atomos"
    units = home / ".config" / "systemd" / "user"
    libexec.mkdir(parents=True, exist_ok=True)
    units.mkdir(parents=True, exist_ok=True)
    shutil.copy2(pathlib.Path(__file__), libexec / "advisory-snapshot.py")
    for unit in ("atomos-advisory-snapshot.service", "atomos-advisory-snapshot.timer"):
        shutil.copy2(jobs / unit, units / unit)
    for command in (
        ["systemctl", "--user", "daemon-reload"],
        ["systemctl", "--user", "enable", "--now", "atomos-advisory-snapshot.timer"],
    ):
        if subprocess.run(command, check=False).returncode != 0:
            print(f"{' '.join(command)} failed", file=sys.stderr)
            return 1
    print(f"the advisory snapshot's timer installed in {units}")
    return 0


def main(arguments):
    """The command line."""
    wrong = wrongly_answered()
    if wrong:
        # Standard error: `check`'s standard output is the copy's path alone.
        print("\n".join(wrong), file=sys.stderr)
        return 1
    where = place(os.environ)
    if arguments == ["check"]:
        return check(where, datetime.datetime.now(datetime.timezone.utc))
    if arguments == ["refresh"]:
        return refresh(where)
    if len(arguments) == 2 and arguments[0] == "refresh":
        return refresh(where, *pinned(pathlib.Path(arguments[1]).resolve()))
    if len(arguments) == 4 and arguments[:2] == ["refresh", "--adopted"]:
        if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", arguments[3]):
            print(f"{arguments[3]!r} is no Rust release", file=sys.stderr)
            return 2
        return refresh(where, pathlib.Path(arguments[2]).read_text(encoding="utf-8"), arguments[3])
    if arguments == ["install"]:
        return install(pathlib.Path(__file__).resolve().parent.parent)
    print(
        "usage: advisory-snapshot.py check | refresh [<checkout> | --adopted <lock> <channel>] | install",
        file=sys.stderr,
    )
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
