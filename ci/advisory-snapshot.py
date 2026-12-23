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
    advisory-snapshot.py refresh   fetch the database anew, then stamp it
    advisory-snapshot.py install   the job, for this user: the script copied
                                   to ~/.local/libexec/atomos, the units of
                                   ci/jobs/ to ~/.config/systemd/user, the
                                   timer started

One refresh at a time (`.atomos-refresh.lock`, waited for at most 30
minutes): two fetches into the one place would write the same copy at
once.

Every command first answers its fixed cases (FIXED below); a case answered
wrongly fails the command, so that a judgement that cannot refuse is found
before it is trusted.
"""

import datetime
import fcntl
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import time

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


def wrongly_answered():
    """What of FIXED is answered wrongly now."""
    wrong = []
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


def refresh(where):
    """The `refresh` command, one at a time: `cargo-deny fetch db` into
    `where`, from a crate of its own -- the fetch needs a manifest, and the
    job needs no checkout -- then the stamp, written whole or not at all.
    cargo-deny's own binary, not `cargo deny`: the fetch reads no metadata,
    and a machine whose rustup names no default toolchain has no `cargo`
    outside a checkout."""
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
        return refreshed(where)


def refreshed(where):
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
    return 0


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
    if arguments == ["install"]:
        return install(pathlib.Path(__file__).resolve().parent.parent)
    print("usage: advisory-snapshot.py check | refresh | install", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
