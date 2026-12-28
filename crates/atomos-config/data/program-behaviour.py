#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Regenerate program-behaviour.tab: what the programs atomos's images install take when they run.

The program behaviour catalogue (roadmap M3.165 point 5, re-scoped
2026-12-24). What a daemon binds, which bus names it asks for and which
privileged operations it attempts follow from its configuration and from
defaults no metadata states: of two resolvers one binds the wildcard on 53,
Unbound loopback only. They are known only by running the program. This
generator runs the programs of the packages atomos's example images install
with their packaged configuration and records what it measured, as facts,
one per row, each with the run that measured it. It judges nothing: the
conflict judgement (M3.167) and the configuration readers (M3.168) read the
table, and every reader's prediction for a packaged configuration is held to
what was observed here. The observer itself -- `observe`, one package's
programs in a root that is there -- is the oracle a module's declared claims
are held to (02-conflictruntimeclaims).

Until the Debian path ends (roadmap M24.29) the packages are Debian's, at
the archive state the repository's lock pins; from then on the recipes'
outputs, keyed by the signed base-line index (M24.7), take their place.

Run it on a build VM, never on a workstation, right after the archive state
the repository pins is raised (`cargo xtask oracle update`), from the
repository's root:

    python3 -I crates/atomos-config/data/program-behaviour.py generate \\
        --work /srv/work/<scratch>

It refuses an archive whose state is not the one `ci/oracles/packages.lock`
names: the table and the lock name one state, which atomos-conformance's
catalogue rule (CONTRIBUTING section 13) holds in the lint stage. A package
whose version the table already measured keeps its rows; `--all` measures
every one again.

What it does:

1. **The archive.** The release files of trixie, trixie-updates and
   trixie-security, each checked by gpgv against Debian's keyring, their
   state computed as atomos's engine computes it, and compared with the
   lock's.
2. **The selection.** The packages the example images install:
   `crates/atomos-modules/data/example-installs.tab` names, for each
   machine of atomos's examples, the packages the steps of its plan declare
   (a test of atomos-modules writes it from the plans and holds it to them);
   each machine's names are resolved in the base root as its image installs
   them -- apt's simulation, Depends and Pre-Depends only -- and with the
   base's own packages they are the candidates. Of those, read from each
   candidate's own `.deb` (held to the index's SHA-256), the ones whose
   units take network or kernel capabilities, run as root without a
   bounding set, ship a socket unit, own a bus name on the system or the
   session bus, or that provide a role virtual (roadmap M3.165 point 5);
   and, said apart as `system-service`, every other package that ships a
   system service, since a service of no privilege binds its ports too.
3. **The roots.** One root of Debian's essential and required packages,
   Recommends off -- the root every atomos image starts from (the apt
   module's `ROOT`) -- and systemd, laid once by mmdebstrap; per package a reflink copy of
   it, the package installed by apt with Depends and Pre-Depends only, as
   atomos's package step installs it, maintainer scripts run, no service
   started. A program that does not start under that policy (Unbound without
   `dns-root-data`) is recorded as not starting, never as listening on
   nothing.
4. **The observation.** Each program -- a system unit, a user unit, a D-Bus
   activation file's program -- in a user, mount, network, PID, IPC and UTS
   namespace of its own, on an overlay of its package's root whose upper
   layer is thrown away: started as its unit starts it (ExecStartPre, then
   ExecStart; User=, Group=, AmbientCapabilities=, the environment, the
   directories), beside a private system and session bus, a loopback and a
   dummy `eth0` (192.0.2.1/24, 2001:db8::1/64), under strace. After it
   settled: every socket (`ss`, the kernel's socket diagnostics) with its
   bound device and `v6only`, `SO_REUSEPORT` from the traced `setsockopt`;
   every bus name it took (the bus's own `NameOwnerChanged`); every
   privileged operation it attempted, from the trace -- clock adjustment,
   netfilter and rtnetlink writes, writes under `/proc/sys`, opens of
   `/dev/watchdog*`, `/dev/tpm*`, `/dev/rfkill` and the kernel's log, writes
   to the resolver's configuration, a bind of the system log's socket. The
   calls run for real and fail with EPERM where the namespace forbids them:
   the attempt is the fact.
5. **The controls.** `program-controls.tab`, beside the table, is written by
   hand: a row per program and control it takes (`clock`, `netfilter`,
   `link@`, ...), each with its evidence. atomos-conformance's catalogue
   rule checks it both ways: an attempt observed with no row fails, saying
   the row to write; a row that says `observed` and whose attempt the table
   does not hold fails too; a row whose attempt no namespace can show
   carries its written evidence instead. The generator does not read it.

A unit, activation file or policy file that does not read is reported with
its file and line, and the generator stops: it never guesses.

It needs, on the machine it runs on: the network, mmdebstrap, strace, ss
(iproute2), ip, unshare and the person's subordinate ids (util-linux,
uidmap), dbus-daemon and dbus-monitor, systemd-tmpfiles, dpkg-deb, gpgv and
Debian's archive keyring, and a filesystem with reflinks for --work.
"""

import argparse, ast, calendar, collections, concurrent.futures, ctypes, errno, glob, hashlib
import http.client, io, json, os, re, shlex, shutil, signal, socket, stat, struct
import subprocess, sys, tarfile, tempfile, threading, time, urllib.request
import xml.etree.ElementTree as ElementTree

HERE = os.path.dirname(os.path.abspath(__file__))
SELF = os.path.abspath(__file__)
# This generator, as a run line names it.
with open(SELF, "rb") as _source:
    GENERATOR = hashlib.sha256(_source.read()).hexdigest()[:16]
REPOSITORY = os.path.normpath(os.path.join(HERE, "..", "..", ".."))
TABLE = os.path.join(HERE, "program-behaviour.tab")
LOCK = os.path.join(REPOSITORY, "ci", "oracles", "packages.lock")
# What each machine of atomos's examples installs, by name: the selection.
IMAGES = os.path.join(REPOSITORY, "crates", "atomos-modules", "data", "example-installs.tab")

MIRROR = "http://deb.debian.org/"
# The release files the repository's lock names, in its order, and the suite
# whose date is the archive's moment (Q-277).
RELEASES = (("debian", "trixie"), ("debian", "trixie-updates"),
            ("debian-security", "trixie-security"))
OWN_SUITE = "trixie"
COMPONENTS = ("main", "contrib", "non-free", "non-free-firmware")
KEYRING = "/usr/share/keyrings/debian-archive-keyring.gpg"
PATH = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
# The role virtuals of Debian's virtual package list that name a function
# one program of a machine takes (roadmap M3.165 point 5): who provides one
# takes that function.
ROLE_VIRTUALS = ("time-daemon", "mail-transport-agent", "httpd", "ssh-server",
                 "dhcp-client", "dbus-system-bus", "resolvconf")
# The person a user unit and a session bus's program run as.
PERSON_UID = 1000
PERSON = "person"
# The first id a program's own PID namespace gives a process of it.
FIRST_PID = 30000
# The devices a root is given, bound from this machine's: no terminal.
DEVICES = ("null", "zero", "full", "random", "urandom")
# The machine id and boot id a specifier names in the observation (%m, %b).
MACHINE_ID = "5c1f0e2a9d4b4f6e8a7c3b2d1e0f9a8b"
# What the generator measures, as a number: raised whenever a change of the
# generator changes what it records of a program, so that the rows of runs of
# an older measurement are measured again -- the generator measures them
# anew, and atomos-conformance's catalogue rule fails a table that keeps
# them. The test `the_catalogue_reads_its_measurement_beside_its_code` holds
# this number beside a digest of the generator's code, and says which of the
# two to change when the code changes.
MEASUREMENT = 1
# How long a program is given to settle before it is looked at on a machine
# no busier than its processors, and how long a oneshot unit may run: the
# lab's 6 to 8 s (RESULTS.md L3). On a busier machine the settle follows the
# load, up to SETTLE_CEILING times as long: a program's start takes longer
# where it waits for a processor (measurement 0198: nine packages' facts
# came and went with the load).
SETTLE = 6.0
SETTLE_CEILING = 6.0
ONESHOT = 30.0
STRACED = ("adjtimex,clock_adjtime,settimeofday,clock_settime,socket,bind,"
           "setsockopt,sendto,sendmsg,open,openat,openat2,creat,rename,"
           "renameat,renameat2,link,linkat,symlink,symlinkat,unlink,unlinkat,"
           "writev,execve,ioctl")

# The surfaces of a package that make it a candidate: where it ships units,
# D-Bus activation and D-Bus policy.
SYSTEM_UNIT = re.compile(r"^(?:usr/)?lib/systemd/system/([^/]+\.(?:service|socket))$")
SYSTEM_DROPIN = re.compile(r"^(?:usr/)?lib/systemd/system/([^/]+\.(?:service|socket))\.d/([^/]+\.conf)$")
USER_UNIT = re.compile(r"^usr/lib/systemd/user/([^/]+\.service)$")
# What names a template's instance: a target's or a link directory's.
TARGET_UNIT = re.compile(r"^(?:usr/)?lib/systemd/system/([^/]+\.target)$")
UNIT_LINK = re.compile(r"^(?:usr/)?lib/systemd/system/[^/]+\.(?:wants|requires|upholds)/([^/]+)$")
SYSTEM_ACTIVATION = re.compile(r"^usr/share/dbus-1/system-services/([^/]+\.service)$")
SESSION_ACTIVATION = re.compile(r"^usr/share/dbus-1/services/([^/]+\.service)$")
SYSTEM_POLICY = re.compile(r"^(?:usr/share|etc)/dbus-1/system\.d/([^/]+\.conf)$")
SESSION_POLICY = re.compile(r"^(?:usr/share|etc)/dbus-1/session\.d/([^/]+\.conf)$")
SURFACES = (SYSTEM_UNIT, SYSTEM_DROPIN, USER_UNIT, SYSTEM_ACTIVATION,
            SESSION_ACTIVATION, SYSTEM_POLICY, SESSION_POLICY, TARGET_UNIT, UNIT_LINK)

# Capabilities, by number (linux/capability.h).
CAPABILITIES = (
    "CHOWN", "DAC_OVERRIDE", "DAC_READ_SEARCH", "FOWNER", "FSETID", "KILL",
    "SETGID", "SETUID", "SETPCAP", "LINUX_IMMUTABLE", "NET_BIND_SERVICE",
    "NET_BROADCAST", "NET_ADMIN", "NET_RAW", "IPC_LOCK", "IPC_OWNER",
    "SYS_MODULE", "SYS_RAWIO", "SYS_CHROOT", "SYS_PTRACE", "SYS_PACCT",
    "SYS_ADMIN", "SYS_BOOT", "SYS_NICE", "SYS_RESOURCE", "SYS_TIME",
    "SYS_TTY_CONFIG", "MKNOD", "LEASE", "AUDIT_WRITE", "AUDIT_CONTROL",
    "SETFCAP", "MAC_OVERRIDE", "MAC_ADMIN", "SYSLOG", "WAKE_ALARM",
    "BLOCK_SUSPEND", "AUDIT_READ", "PERFMON", "BPF", "CHECKPOINT_RESTORE")
# Those that reach the network or the kernel: what makes a unit that holds
# one a program the catalogue runs.
NETWORK_OR_KERNEL = frozenset({
    "NET_BIND_SERVICE", "NET_BROADCAST", "NET_ADMIN", "NET_RAW", "IPC_LOCK",
    "SYS_MODULE", "SYS_RAWIO", "SYS_PTRACE", "SYS_PACCT", "SYS_ADMIN",
    "SYS_BOOT", "SYS_NICE", "SYS_RESOURCE", "SYS_TIME", "SYS_TTY_CONFIG",
    "MKNOD", "LINUX_IMMUTABLE", "AUDIT_WRITE", "AUDIT_CONTROL", "AUDIT_READ",
    "MAC_OVERRIDE", "MAC_ADMIN", "SYSLOG", "WAKE_ALARM", "BLOCK_SUSPEND",
    "PERFMON", "BPF", "CHECKPOINT_RESTORE"})

FACTS = ("selected", "role", "outcome", "unit-conflicts", "listen",
         "listen-declared", "bus", "bus-declared", "attempt")


class Malformed(Exception):
    """A file of a package that does not read, with where it does not."""


class Refused(Exception):
    """A state the generator does not go on from, with why."""


# ---------------------------------------------------------------------------
# The table's format: one fact a row, tab-separated, every field escaped.

def escaped(text):
    """A field as the table writes it: printable ASCII but the backslash
    itself; every other byte of its UTF-8 as `\\xNN`, tab and newline as
    `\\t` and `\\n`, the backslash doubled."""
    out = []
    for byte in text.encode("utf-8", "surrogatepass"):
        if byte == 0x5C:
            out.append("\\\\")
        elif byte == 0x09:
            out.append("\\t")
        elif byte == 0x0A:
            out.append("\\n")
        elif 0x20 <= byte < 0x7F:
            out.append(chr(byte))
        else:
            out.append(f"\\x{byte:02x}")
    return "".join(out)


def unescaped(field, where):
    """The text a field of the table stands for; a field no `escaped` writes
    is refused with where it is."""
    out = bytearray()
    index = 0
    while index < len(field):
        char = field[index]
        if char != "\\":
            if not 0x20 <= ord(char) < 0x7F:
                raise Malformed(f"{where}: a raw byte {ord(char):#04x} where the table escapes it")
            out.append(ord(char))
            index += 1
            continue
        escape = field[index + 1:index + 2]
        if escape == "\\":
            out.append(0x5C)
            index += 2
        elif escape == "t":
            out.append(0x09)
            index += 2
        elif escape == "n":
            out.append(0x0A)
            index += 2
        elif escape == "x" and re.fullmatch(r"[0-9a-f]{2}", field[index + 2:index + 4]):
            out.append(int(field[index + 2:index + 4], 16))
            index += 4
        else:
            raise Malformed(f"{where}: `\\{escape}` is no escape the table writes")
    try:
        return out.decode("utf-8", "surrogatepass")
    except UnicodeDecodeError as error:
        raise Malformed(f"{where}: escapes that make no UTF-8 ({error})") from None


Row = collections.namedtuple("Row", "package version program fact value run")
Run = collections.namedtuple("Run", "id date archive settle measurement generator")
Table = collections.namedtuple("Table", "state runs rows")


def write_table(table, out):
    out.write(
        "# The program behaviour catalogue (roadmap M3.165 point 5):\n"
        "# what each selected package's programs took when they ran with their\n"
        "# packaged configuration, measured by program-behaviour.py. Facts, one a\n"
        "# row, each with the run that measured it; no judgement. Not edited by hand.\n"
        "# The archive's state the table is of, in the lock list's own lines:\n")
    for line in table.state:
        out.write(line + "\n")
    out.write("# The runs its rows were measured in: id, date, archive state, settle seconds\n"
              "# (on an idle machine; the load lengthens it), the generator's measurement,\n"
              "# and the generator that measured them (its SHA-256, the first 16 digits).\n")
    for run in sorted(table.runs.values()):
        out.write("\t".join(["run", *(escaped(field) for field in run)]) + "\n")
    out.write(COLUMNS + "\n")
    for row in sorted(set(table.rows)):
        out.write("\t".join(escaped(field) for field in row) + "\n")


COLUMNS = "# package\tversion\tprogram\tfact\tvalue\trun"


def read_table(text, where):
    """The table `text` holds, every line read or refused with its number:
    the header -- comments, the archive's state, the runs -- to the line
    that names the columns, and a row on every line after it."""
    state, runs, rows = [], {}, []
    lines = text.split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    if COLUMNS not in lines:
        raise Malformed(f"{where}: no line names the columns, `{escaped(COLUMNS)}`")
    columns = lines.index(COLUMNS)
    for number, line in enumerate(lines[:columns], 1):
        at = f"{where}:{number}"
        if not line or line.startswith("#"):
            continue
        if line.split(" ", 1)[0] in ("archive", "release", "index"):
            state.append(line)
            continue
        fields = [unescaped(field, at) for field in line.split("\t")]
        if fields[0] != "run" or len(fields) != 1 + len(Run._fields):
            raise Malformed(f"{at}: a header line is a comment, a line of the archive's state or a run "
                            f"line of {1 + len(Run._fields)} fields")
        run = Run(*fields[1:])
        if run.id in runs:
            raise Malformed(f"{at}: the run {run.id} said a second time")
        runs[run.id] = run
    for number, line in enumerate(lines[columns + 1:], columns + 2):
        at = f"{where}:{number}"
        fields = [unescaped(field, at) for field in line.split("\t")]
        if len(fields) != 6:
            raise Malformed(f"{at}: a row has 6 fields, this one {len(fields)}")
        row = Row(*fields)
        if row.fact not in FACTS:
            raise Malformed(f"{at}: `{row.fact}` is no fact the table records")
        if row.run not in runs:
            raise Malformed(f"{at}: the row names the run {row.run}, which no run line says")
        rows.append(row)
    return Table(state, runs, rows)


# ---------------------------------------------------------------------------
# The archive's state, as atomos's engine computes it
# (`atomos_engine::upstream::state_of`): the framed digest of the domain
# "atomos archive state" and each release file's lines -- an index by its
# path, SHA-256 and size, and the own suite's date -- each field hashed
# with its length (`atomos_cryptography::digest::Framed`). A release file
# is named by its path below the root of Debian's archives, which is the
# same whichever mirror served it (roadmap M15.58).

# The domain of the archive's state, the first field of its framed digest.
STATE_DOMAIN = b"atomos archive state"


def state_lines(releases):
    """The archive's lines for `releases` as fetched now: (path below the
    archives' root, date, [(index path, sha, size)]) in order, each release
    file without a moment, which no fetch knows and the state is not made
    of. Only the state they make is held to the lock's; the table takes the
    lock's own lines, moments included (`command_generate`)."""
    lines = []
    for release, date, indexes in releases:
        lines.append(f"release {release} {date}")
        for path, digest, size in indexes:
            lines.append(f"index {path} {digest} {size}" if digest else f"index {path} absent")
    return lines


def state_of(lines):
    """The digest of the release and index lines `lines` (no `archive`
    line), as the engine's `state_of` makes it: a release line's moment,
    its fourth field where the lock list holds one, is no part of it."""
    hasher = hashlib.sha256()
    hasher.update(struct.pack("<Q", len(STATE_DOMAIN)))
    hasher.update(STATE_DOMAIN)
    release = None
    pending = []

    def flush():
        if release is None:
            return
        for said in pending:
            hasher.update(struct.pack("<Q", len(said.encode())))
            hasher.update(said.encode())
        suite = release.rsplit("/dists/", 1)[-1].removesuffix("/InRelease")
        if suite == OWN_SUITE:
            said = f"{release} Date {date}"
            hasher.update(struct.pack("<Q", len(said.encode())))
            hasher.update(said.encode())

    for line in lines:
        words = line.split(" ")
        if words[0] == "release":
            flush()
            release, date, pending = words[1], words[2], []
        elif words[0] == "index":
            pending.append(f"{release} {words[1]} absent" if words[2] == "absent"
                           else f"{release} {words[1]} {words[2]} {words[3]}")
    flush()
    return hasher.hexdigest()


def lock_state(path):
    """The `archive`, `release` and `index` lines of the lock list at
    `path`, held to the state its own lines make."""
    lines = []
    with open(path, encoding="utf-8") as lock:
        for line in lock:
            line = line.rstrip("\n")
            if line.split(" ", 1)[0] in ("archive", "release", "index"):
                lines.append(line)
    checked_state(lines, path)
    return lines


def checked_state(lines, where):
    archive = [line for line in lines if line.startswith("archive ")]
    rest = [line for line in lines if not line.startswith("archive ")]
    if len(archive) != 1 or not rest:
        raise Refused(f"{where} names no archive state: one `archive` line and its release files")
    named = archive[0].split(" ", 1)[1]
    made = state_of(rest)
    if named != made:
        raise Refused(f"{where} names the archive state {named}, and its release files make {made}")
    return named


def fetch(url):
    request = urllib.request.Request(url, headers={"User-Agent": "atomos-program-behaviour"})
    for attempt in range(5):
        try:
            with urllib.request.urlopen(request, timeout=120) as answer:
                return answer.read()
        except (OSError, http.client.HTTPException):
            if attempt == 4:
                raise
            time.sleep(2 ** attempt)
    return b""


def verified_release(url, scratch):
    """The InRelease at `url`, held to Debian's keyring by gpgv: its signed
    text and its bytes."""
    data = fetch(url)
    path = os.path.join(scratch, re.sub(r"[^A-Za-z0-9]+", "_", url))
    with open(path, "wb") as out:
        out.write(data)
    checked = subprocess.run(["gpgv", "--keyring", KEYRING, "--output", "-", path],
                             capture_output=True, timeout=120, check=False)
    if checked.returncode != 0:
        raise Refused(f"{url}: its signature does not hold against {KEYRING}: "
                      f"{checked.stderr.decode(errors='replace').strip()}")
    return checked.stdout.decode(), data


def release_fields(text):
    fields, key = {}, None
    for line in text.split("\n"):
        if line.startswith(" ") and key:
            fields[key] += "\n" + line.strip()
        elif ":" in line:
            key, _, value = line.partition(":")
            fields[key] = value.strip()
    return fields


def archive_now(scratch):
    """The archive's state as it is now: its lines, and the signed release
    files' bytes by URL."""
    releases, signed = [], {}
    for archive, suite in RELEASES:
        url = f"{MIRROR}{archive}/dists/{suite}/InRelease"
        text, data = verified_release(url, scratch)
        signed[url] = data
        fields = release_fields(text)
        table = {}
        for line in fields.get("SHA256", "").split("\n"):
            parts = line.split()
            if len(parts) == 3:
                table[parts[2]] = (parts[0], int(parts[1]))
        date = calendar.timegm(time.strptime(fields["Date"], "%a, %d %b %Y %H:%M:%S %Z"))
        indexes = []
        for component in COMPONENTS:
            path = f"{component}/binary-amd64/Packages"
            digest, size = table.get(path, (None, None))
            indexes.append((path, digest, size))
        releases.append((f"{archive}/dists/{suite}/InRelease", date, indexes))
    lines = state_lines(releases)
    return [f"archive {state_of(lines)}"] + lines, signed


# ---------------------------------------------------------------------------
# Packages: the indexes, Debian's version order, and a package's own files.

def stanzas(text):
    for stanza in text.split("\n\n"):
        fields, key = {}, None
        for line in stanza.split("\n"):
            if line.startswith((" ", "\t")) and key:
                fields[key] += "\n" + line.strip()
            elif ":" in line:
                key, _, value = line.partition(":")
                fields[key] = value.strip()
        if "Package" in fields:
            yield fields


def order_of_character(char):
    """A character's place in a version's non-digit part (deb-version(7)):
    `~` before the end, the end before letters, letters before the rest."""
    if char == "~":
        return -1
    if char == "":
        return 0
    if char.isalpha():
        return ord(char)
    return ord(char) + 256


def compared_part(left, right):
    """dpkg's verrevcmp: the sign of `left` against `right`."""
    while left or right:
        letters_left = re.match(r"[^0-9]*", left).group(0)
        letters_right = re.match(r"[^0-9]*", right).group(0)
        for index in range(max(len(letters_left), len(letters_right))):
            a = order_of_character(letters_left[index:index + 1])
            b = order_of_character(letters_right[index:index + 1])
            if a != b:
                return -1 if a < b else 1
        left, right = left[len(letters_left):], right[len(letters_right):]
        digits_left = re.match(r"[0-9]*", left).group(0)
        digits_right = re.match(r"[0-9]*", right).group(0)
        if int(digits_left or "0") != int(digits_right or "0"):
            return -1 if int(digits_left or "0") < int(digits_right or "0") else 1
        left, right = left[len(digits_left):], right[len(digits_right):]
    return 0


def compared_versions(left, right):
    """Debian's version order (deb-version(7)): the sign of `left` against
    `right`."""
    def split(version):
        epoch, _, rest = version.rpartition(":")
        upstream, _, revision = rest.rpartition("-") if "-" in rest else (rest, "", "")
        return int(epoch or "0"), upstream, revision

    (epoch_left, upstream_left, revision_left) = split(left)
    (epoch_right, upstream_right, revision_right) = split(right)
    if epoch_left != epoch_right:
        return -1 if epoch_left < epoch_right else 1
    return compared_part(upstream_left, upstream_right) or compared_part(revision_left, revision_right)


def dpkg_deb(arguments, timeout=300):
    done = subprocess.run(["dpkg-deb", *arguments], capture_output=True, timeout=timeout, check=False)
    if done.returncode != 0:
        raise Malformed(f"dpkg-deb {' '.join(arguments)}: {done.stderr.decode(errors='replace').strip()}")
    return done.stdout


def surfaces_of(deb):
    """Every file of `deb` that is a surface of SURFACES: its path, without
    the leading `./`, and its content -- a symbolic link as `-> target`."""
    found = {}
    with subprocess.Popen(["dpkg-deb", "--fsys-tarfile", deb], stdout=subprocess.PIPE) as tar_process:
        with tarfile.open(fileobj=tar_process.stdout, mode="r|") as tar:
            for member in tar:
                path = member.name.removeprefix("./")
                if not any(surface.match(path) for surface in SURFACES):
                    continue
                if member.issym() or member.islnk():
                    found[path] = "-> " + member.linkname
                elif member.isfile():
                    found[path] = tar.extractfile(member).read()
        if tar_process.wait() != 0:
            raise Malformed(f"{deb}: dpkg-deb could not unpack its data")
    return found


def control_of(deb):
    return next(stanzas(dpkg_deb(["-f", deb]).decode("utf-8", "replace")))


# ---------------------------------------------------------------------------
# systemd's unit files (systemd.syntax(7)), read strictly.

def decoded(content, where):
    try:
        return content.decode("utf-8")
    except UnicodeDecodeError as error:
        raise Malformed(f"{where}: not UTF-8 ({error})") from None


def read_unit(text, where, unit=None):
    """A unit file's sections, each a dict of a key and its values in order;
    an empty assignment empties what came before (systemd's reset). `unit`
    is added to: a drop-in read over its unit."""
    sections = unit if unit is not None else {}
    section = None
    lines = text.split("\n")
    index = 0
    while index < len(lines):
        number = index + 1
        line = lines[index].strip()
        index += 1
        if not line or line[0] in "#;":
            continue
        while line.endswith("\\"):
            line = line[:-1] + " "
            while index < len(lines) and lines[index].strip()[:1] in ("#", ";"):
                index += 1
            if index >= len(lines):
                break
            line += lines[index].strip()
            index += 1
        if line.startswith("["):
            if not line.endswith("]") or len(line) < 3 or "[" in line[1:-1] or "]" in line[1:-1]:
                raise Malformed(f"{where}:{number}: `{line}` is no section header")
            section = sections.setdefault(line[1:-1], {})
            continue
        if "=" not in line:
            raise Malformed(f"{where}:{number}: `{line}` is neither a section, an assignment nor a comment")
        if section is None:
            raise Malformed(f"{where}:{number}: an assignment before any section")
        key, _, value = line.partition("=")
        key, value = key.strip(), value.strip()
        if not re.fullmatch(r"[A-Za-z0-9_-]+", key):
            raise Malformed(f"{where}:{number}: `{key}` is no key")
        if value == "":
            section[key] = []
        else:
            section.setdefault(key, []).append(value)
    return sections


def last(section, key, default=None):
    values = section.get(key) or []
    return values[-1] if values else default


def words(section, key):
    return [word for value in section.get(key, []) for word in value.split()]


def boolean(text):
    return text is not None and text.lower() in ("1", "yes", "true", "on")


def capability_set(values):
    """The capabilities a list of `CapabilityBoundingSet=` or
    `AmbientCapabilities=` assignments leaves, as systemd.exec(5) merges
    them; None where none was made (no bound)."""
    if values is None:
        return None
    result = None
    for value in values:
        if value == "":
            result = set()
            continue
        invert = value.startswith("~")
        names = {name.upper().removeprefix("CAP_") for name in value.lstrip("~").split()}
        if invert:
            result = (set(CAPABILITIES) if result is None else result) - names
        else:
            result = (set() if result is None else result) | names
    return result


def capability_values(sections, key):
    service = sections.get("Service", {})
    if key not in service:
        return None
    # An empty assignment was kept as an empty list by read_unit: it resets.
    return service[key] if service[key] else [""]


SPECIFIER = re.compile(r"%(.)")


def specified(text, unit_name, instance, user_unit):
    """`text` with systemd's specifiers (systemd.unit(5)) filled for the
    unit `unit_name`. A `%` before a letter that is no specifier stays as
    written, as systemd 257 keeps it: sabnzbdplus.service's shell
    `${USER%:*}` reaches the shell whole (systemd-analyze verify, atomos-build,
    2026-12-22)."""
    prefix = unit_name.split("@")[0].rsplit(".", 1)[0] if "@" in unit_name else unit_name.rsplit(".", 1)[0]

    def unescape(value):
        value = value.replace("-", "/")
        return re.sub(r"\\x([0-9a-fA-F]{2})", lambda match: chr(int(match.group(1), 16)), value)

    home = f"/home/{PERSON}" if user_unit else "/root"
    runtime = f"/run/user/{PERSON_UID}" if user_unit else "/run"
    filled = {
        "n": unit_name, "N": unit_name.rsplit(".", 1)[0], "p": prefix,
        "P": unescape(prefix), "i": instance, "I": unescape(instance),
        "j": prefix.rsplit("-", 1)[-1], "J": unescape(prefix.rsplit("-", 1)[-1]),
        "f": "/" + unescape(instance or prefix).lstrip("/"),
        "t": runtime, "T": "/tmp", "V": "/var/tmp",
        "S": f"{home}/.local/state" if user_unit else "/var/lib",
        "C": f"{home}/.cache" if user_unit else "/var/cache",
        "L": f"{home}/.local/state/log" if user_unit else "/var/log",
        "E": f"{home}/.config" if user_unit else "/etc",
        "h": home, "u": PERSON if user_unit else "root",
        "U": str(PERSON_UID) if user_unit else "0", "g": PERSON if user_unit else "root",
        "G": str(PERSON_UID) if user_unit else "0", "s": "/bin/sh",
        "H": "localhost", "l": "localhost", "q": "localhost", "%": "%",
        "y": f"/usr/lib/systemd/{'user' if user_unit else 'system'}/{unit_name}",
        "Y": f"/usr/lib/systemd/{'user' if user_unit else 'system'}",
        "d": f"{runtime}/credentials/{unit_name}",
        "D": f"{home}/.local/share" if user_unit else "/usr/share",
        # The machine's own, fixed for the observation, so that two runs
        # start a program alike: Debian 13 on x86-64, an image of no
        # version, its machine and boot ids made up.
        "a": "x86-64", "o": "debian", "w": "13", "W": "", "A": "", "B": "", "M": "",
        "v": "6.12.0-amd64", "m": MACHINE_ID, "b": MACHINE_ID,
    }

    def one(match):
        return filled.get(match.group(1), match.group(0))

    return SPECIFIER.sub(one, text)


# ---------------------------------------------------------------------------
# D-Bus: activation files (the desktop-entry syntax) and policy files.

def read_activation(text, where):
    group, fields = None, {}
    for number, raw in enumerate(text.split("\n"), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("["):
            if not line.endswith("]"):
                raise Malformed(f"{where}:{number}: `{line}` is no group header")
            group = line[1:-1]
            continue
        if "=" not in line:
            raise Malformed(f"{where}:{number}: `{line}` is neither a group, a key nor a comment")
        if group is None:
            raise Malformed(f"{where}:{number}: a key before any group")
        key, _, value = line.partition("=")
        if group == "D-BUS Service":
            fields[key.strip()] = value.strip()
    if "Name" not in fields or "Exec" not in fields:
        raise Malformed(f"{where}: an activation file names its bus name and its program "
                        "(`Name=` and `Exec=` in `[D-BUS Service]`), and this one does not")
    return fields


def policy_owns(content, where):
    """The bus names a D-Bus policy file allows somebody to own:
    `<allow own=...>` and `<allow own_prefix=...>` (as `prefix.*`)."""
    try:
        root = ElementTree.fromstring(content)
    except ElementTree.ParseError as error:
        raise Malformed(f"{where}: {error}") from None
    owned = set()
    for allow in root.iter("allow"):
        if allow.get("own"):
            owned.add(allow.get("own"))
        if allow.get("own_prefix"):
            owned.add(allow.get("own_prefix") + ".*")
    return owned


# ---------------------------------------------------------------------------
# What a package ships, and why it is selected.

Program = collections.namedtuple("Program", "name kind sections dependencies")


def package_surfaces(files, deb):
    """What the files `files` of `deb` make: its units by name (with their
    drop-ins read over them), its aliases, its activation files and its
    owned bus names."""
    units, aliases, user_units, activations, owned = {}, {}, {}, [], set()
    dropins = collections.defaultdict(list)
    for path, content in sorted(files.items()):
        where = f"{deb}:{path}"
        link = UNIT_LINK.match(path)
        if link:
            aliases.setdefault(link.group(1), link.group(1))
            continue
        target = TARGET_UNIT.match(path)
        if target:
            if not isinstance(content, str):
                units[target.group(1)] = (decoded(content, where), where)
            continue
        if isinstance(content, str):
            match = SYSTEM_UNIT.match(path) or USER_UNIT.match(path)
            if match:
                aliases[match.group(1)] = content[3:].rsplit("/", 1)[-1]
            continue
        match = SYSTEM_DROPIN.match(path)
        if match:
            dropins[match.group(1)].append((match.group(2), decoded(content, where), where))
            continue
        match = SYSTEM_UNIT.match(path)
        if match:
            units[match.group(1)] = (decoded(content, where), where)
            continue
        match = USER_UNIT.match(path)
        if match:
            user_units[match.group(1)] = (decoded(content, where), where)
            continue
        for bus, pattern in (("system", SYSTEM_ACTIVATION), ("session", SESSION_ACTIVATION)):
            if pattern.match(path):
                activations.append((bus, path.rsplit("/", 1)[-1],
                                    read_activation(decoded(content, where), where)))
        for bus, pattern in (("system", SYSTEM_POLICY), ("session", SESSION_POLICY)):
            if pattern.match(path):
                owned.update((bus, name) for name in policy_owns(content, where))
    read_units = {}
    for name, (text, where) in units.items():
        sections = read_unit(text, where)
        for _, dropin, dropin_where in sorted(dropins.get(name, [])):
            read_unit(dropin, dropin_where, sections)
        read_units[name] = sections
    read_user = {name: read_unit(text, where) for name, (text, where) in user_units.items()}
    # The names `systemctl enable` links to a unit (`[Install] Alias=`), as
    # D-Bus activation reaches avahi-daemon and systemd-timesyncd.
    for name, sections in read_units.items():
        for alias in words(sections.get("Install", {}), "Alias"):
            aliases.setdefault(alias, name)
    return read_units, aliases, read_user, activations, owned


def criteria(control, units, activations, owned):
    """Why a package is selected: each criterion of roadmap M3.165 point 5
    it meets, and `system-service` for a service that meets none."""
    met = set()
    for name, sections in units.items():
        if name.endswith(".socket"):
            met.add(f"socket-unit {name}")
            continue
        if not name.endswith(".service"):
            continue
        service = sections.get("Service", {})
        user = last(service, "User", "root")
        dynamic = boolean(last(service, "DynamicUser"))
        bound = capability_set(capability_values(sections, "CapabilityBoundingSet"))
        if user in ("root", "0") and not dynamic:
            if bound is None or bound >= set(CAPABILITIES):
                met.add(f"root-unbounded {name}")
            elif bound & NETWORK_OR_KERNEL:
                met.add(f"capabilities {name} {','.join(sorted(bound & NETWORK_OR_KERNEL))}")
            else:
                met.add(f"system-service {name}")
        else:
            ambient = capability_set(capability_values(sections, "AmbientCapabilities")) or set()
            if bound is not None:
                ambient &= bound
            if ambient & NETWORK_OR_KERNEL:
                met.add(f"capabilities {name} {','.join(sorted(ambient & NETWORK_OR_KERNEL))}")
            else:
                # A service of no privilege still binds what its
                # configuration says -- a web application on 8080, an
                # exporter on 9100 -- and a `listen:` claim is a claim
                # whoever holds it (decision 0275): beyond roadmap M3.165's
                # criteria, said apart (roadmap M3.165).
                met.add(f"system-service {name}")
    for bus, _, fields in activations:
        met.add(f"bus-name {bus} {fields['Name']}")
    for bus, name in owned:
        met.add(f"bus-name {bus} {name}")
    for virtual in role_relations(control).get("provides", ()):
        met.add(f"role-virtual {re.split(r'[\s(:]', virtual)[0]}")
    return met


def role_relations(control):
    """The package's Provides, Conflicts and Replaces of a role virtual,
    each as the package says it, its version range kept."""
    relations = {}
    for field, word in (("Provides", "provides"), ("Conflicts", "conflicts"), ("Replaces", "replaces")):
        found = set()
        for relation in control.get(field, "").split(","):
            for alternative in relation.split("|"):
                alternative = " ".join(alternative.split())
                if alternative and re.split(r"[\s(:]", alternative)[0] in ROLE_VIRTUALS:
                    found.add(alternative)
        if found:
            relations[word] = sorted(found)
    return relations


def unit_conflicts(units):
    """The units each unit declares itself exclusive with (`Conflicts=`),
    but the targets of shutdown and the rescue modes every unit names."""
    rows = []
    for name, sections in units.items():
        for other in words(sections.get("Unit", {}), "Conflicts"):
            if other.endswith(".target") or other in ("emergency.service", "rescue.service"):
                continue
            rows.append((name, other))
    return rows


def programs_of(units, aliases, user_units, activations):
    """Every program the package starts: each system service, each instance
    a template names by `DefaultInstance=` or that another unit or a shipped
    link names, each user service, each activation file's program that no
    unit carries."""
    found = []
    named_instances = collections.defaultdict(set)
    for sections in units.values():
        for section in sections.values():
            for key in ("Wants", "Requires", "BindsTo", "Also", "Upholds"):
                for word in words(section, key):
                    if re.fullmatch(r"[^@%]+@[^.%]+\.service", word):
                        template = re.sub(r"@[^.]+\.", "@.", word)
                        named_instances[template].add(word.split("@", 1)[1].rsplit(".", 1)[0])
    for alias in aliases:
        if re.fullmatch(r"[^@%]+@[^.%]+\.service", alias):
            named_instances[re.sub(r"@[^.]+\.", "@.", alias)].add(alias.split("@", 1)[1].rsplit(".", 1)[0])
    for name, sections in sorted(units.items()):
        if not name.endswith(".service"):
            continue
        if name.endswith("@.service"):
            instances = set(named_instances.get(name, ()))
            default = last(sections.get("Install", {}), "DefaultInstance")
            if default:
                instances.add(default)
            if not instances:
                found.append(Program(name, "template", sections, ()))
            for instance in sorted(instances):
                found.append(Program(name.replace("@.", f"@{instance}."), "system", sections, ()))
            continue
        found.append(Program(name, "system", sections, ()))
    for name, sections in sorted(user_units.items()):
        found.append(Program(f"user:{name}", "template" if name.endswith("@.service") else "user", sections, ()))
    for bus, file, fields in activations:
        # A name activated by a unit is that unit's, whether this package
        # ships it or not: the bus starts the unit, never the file's Exec
        # (decision 0228's broker activates through systemd alone).
        if fields.get("SystemdService"):
            continue
        sections = {"Service": {"ExecStart": [fields["Exec"]]}}
        # `Exec=/bin/false`: the D-Bus specification's way of saying the bus
        # never starts the name itself (systemd's own org.freedesktop.systemd1).
        if fields["Exec"].split()[0] in ("/bin/false", "/usr/bin/false"):
            found.append(Program(f"dbus-{bus}:{file}", "inert", sections, ()))
            continue
        if bus == "system" and fields.get("User"):
            sections["Service"]["User"] = [fields["User"]]
        found.append(Program(f"dbus-{bus}:{file}", "system" if bus == "system" else "user", sections, ()))
    return found


# ---------------------------------------------------------------------------
# A program's start, as its unit says it.

def located(layers, path):
    """The file at `path` of the root the `layers` make, topmost first, as a
    path of this machine: every symbolic link on the way followed inside
    that root, as the root's own processes see it -- never out of it, as
    joining the path to a layer's would follow `/etc/default/x ->
    /usr/share/...` on this machine. None where nothing is there."""
    pending = [part for part in path.split("/") if part not in ("", ".")]
    resolved, hops = [], 0
    while pending:
        part = pending.pop(0)
        if part == "..":
            resolved = resolved[:-1]
            continue
        candidate = resolved + [part]
        found = next((os.path.join(layer, *candidate) for layer in layers
                      if os.path.lexists(os.path.join(layer, *candidate))), None)
        if found is None:
            return None
        if os.path.islink(found):
            hops += 1
            if hops > 40:
                return None
            target = os.readlink(found)
            if target.startswith("/"):
                resolved = []
            pending = [part for part in target.split("/") if part not in ("", ".")] + pending
            continue
        resolved = candidate
    return next((os.path.join(layer, *resolved) for layer in layers
                 if os.path.lexists(os.path.join(layer, *resolved))), None)


def environment_of(service, user_unit, unit_name, instance):
    """The environment a unit sets itself, `Environment=` with its
    specifiers filled, and the files `EnvironmentFile=` names, each with
    whether it may be missing: the launcher reads those inside the root, as
    its root, as systemd reads them -- a file the package made readable to
    root alone among them."""
    environment = {"PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin",
                   "LANG": "C.UTF-8", "INVOCATION_ID": hashlib.md5(unit_name.encode()).hexdigest()}
    for value in service.get("Environment", []):
        try:
            assignments = shlex.split(specified(value, unit_name, instance, user_unit))
        except ValueError as error:
            raise Malformed(f"{unit_name}: `Environment={value}` does not split ({error})") from None
        for word in assignments:
            key, _, assigned = word.partition("=")
            environment[key] = assigned
    files = [{"path": specified(value.removeprefix("-"), unit_name, instance, user_unit),
              "optional": value.startswith("-")}
             for value in service.get("EnvironmentFile", [])]
    return environment, files


def environment_file(path):
    """The assignments of the environment file at `path`, as systemd.exec(5)
    reads one: a line `KEY=value`, quotes taken off, `#` and `;` comments."""
    assigned = {}
    with open(path, encoding="utf-8", errors="replace") as file:
        for line in file:
            line = line.strip()
            if not line or line[0] in "#;" or "=" not in line:
                continue
            key, _, value = line.partition("=")
            key = key.removeprefix("export ").strip()
            try:
                value = " ".join(shlex.split(value))
            except ValueError:
                value = value.strip("\"'")
            assigned[key] = value
    return assigned


def command_of(value, unit_name, instance, user_unit, where):
    """An Exec line as systemd.service(5) reads it before the environment:
    its prefixes, its specifiers filled, its words."""
    prefixes = re.match(r"^[-@:+!|]*", value).group(0)
    # `:` turns off the environment's substitution, not the specifiers'.
    rest = specified(value[len(prefixes):], unit_name, instance, user_unit)
    try:
        split = shlex.split(rest)
    except ValueError as error:
        raise Malformed(f"{where}: `{value}` does not split ({error})") from None
    if not split:
        raise Malformed(f"{where}: `{value}` names no program")
    return {"words": split, "substituted": ":" not in prefixes, "named": "@" in prefixes,
            "ignore_failure": "-" in prefixes, "privileged": "+" in prefixes or "!" in prefixes}


def expanded(command, environment):
    """An Exec line's program and arguments with the environment in it:
    `$NAME` alone a word split in words, `${NAME}` substituted
    (systemd.service(5)); with `@`, the second word is the program's name."""
    argv = []
    for word in command["words"]:
        if command["substituted"]:
            whole = re.fullmatch(r"\$([A-Za-z_][A-Za-z0-9_]*)", word)
            if whole:
                argv.extend(environment.get(whole.group(1), "").split())
                continue
            word = re.sub(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}",
                          lambda match: environment.get(match.group(1), ""), word)
        argv.append(word)
    if not argv:
        raise LookupError(f"`{' '.join(command['words'])}` names no program once its variables are in it")
    return argv[0], argv[1:] if command["named"] else argv


def start_of(program):
    """How `program` is started: a dict the launcher reads, or the outcome
    that says why it is not -- `not-started` where it runs no program (a
    unit without ExecStart, as systemd-exit.service, which is its
    SuccessAction alone)."""
    unit_name = program.name.split(":", 1)[-1]
    instance = unit_name.split("@", 1)[1].rsplit(".", 1)[0] if "@" in unit_name else ""
    user_unit = program.kind == "user"
    where = program.name
    service = program.sections.get("Service", {})
    environment, files = environment_of(service, user_unit, unit_name, instance)
    if user_unit:
        environment.update({"HOME": f"/home/{PERSON}", "USER": PERSON, "LOGNAME": PERSON,
                            "XDG_RUNTIME_DIR": f"/run/user/{PERSON_UID}",
                            "DBUS_SESSION_BUS_ADDRESS": f"unix:path=/run/user/{PERSON_UID}/bus"})
    user = PERSON if user_unit else last(service, "User", "root")
    group = None if user_unit else last(service, "Group")
    if boolean(last(service, "DynamicUser")) and user == "root":
        user = unit_name.split("@")[0].rsplit(".", 1)[0]
    directories = []
    for key, base in (("RuntimeDirectory", f"/run/user/{PERSON_UID}" if user_unit else "/run"),
                      ("StateDirectory", "/var/lib"), ("CacheDirectory", "/var/cache"),
                      ("LogsDirectory", "/var/log"), ("ConfigurationDirectory", "/etc")):
        mode = int(last(service, key + "Mode", "0755"), 8)
        for value in words(service, key):
            path = specified(value.split(":")[0], unit_name, instance, user_unit)
            directories.append({"path": f"{base}/{path}", "mode": mode,
                                "owned": key != "ConfigurationDirectory"})
            environment[key.upper().replace("DIRECTORY", "_DIRECTORY")] = f"{base}/{path}"
    commands = {}
    for key in ("ExecStartPre", "ExecStart", "ExecStartPost"):
        commands[key] = [command_of(value, unit_name, instance, user_unit, where)
                         for value in service.get(key, [])]
    if not commands["ExecStart"]:
        return None, "not-started it names no ExecStart: it runs no program"
    ambient = capability_set(capability_values(program.sections, "AmbientCapabilities")) or set()
    working = last(service, "WorkingDirectory")
    working_optional = bool(working and working.startswith("-"))
    if working:
        working = specified(working.removeprefix("-"), unit_name, instance, user_unit)
        if working == "~":
            working = f"/home/{PERSON}" if user_unit else "/root"
    return {"user": user, "group": group,
            "supplementary": words(service, "SupplementaryGroups"),
            "dynamic": boolean(last(service, "DynamicUser")),
            "ambient": sorted(ambient), "environment": environment, "environment_files": files,
            "unset": [key.split("=")[0] for key in words(service, "UnsetEnvironment")],
            "directories": directories, "working": working, "working_optional": working_optional,
            "umask": int(last(service, "UMask", "0022"), 8),
            "type": last(service, "Type", "simple"),
            "commands": commands}, None


def condition_holds(kind, path, layers):
    """Whether the path condition `kind` (systemd.unit(5), without its
    Condition or Assert) holds of `path` in the root `layers` make; None for
    a kind this generator does not judge."""
    if kind == "PathIsSymbolicLink":
        parent = located(layers, os.path.dirname(path))
        return parent is not None and os.path.islink(os.path.join(parent, os.path.basename(path)))
    if kind == "PathExistsGlob":
        return any(glob.glob(os.path.join(layer, path.lstrip("/"))) for layer in layers)
    full = located(layers, path)
    judged = {
        "PathExists": lambda: full is not None,
        "PathIsDirectory": lambda: full is not None and os.path.isdir(full),
        "FileNotEmpty": lambda: full is not None and os.path.isfile(full) and os.path.getsize(full) > 0,
        "DirectoryNotEmpty": lambda: full is not None and os.path.isdir(full) and bool(os.listdir(full)),
        "FileIsExecutable": lambda: full is not None and os.path.isfile(full) and os.access(full, os.X_OK),
    }
    return judged[kind]() if kind in judged else None


def unmet_condition(sections, layers):
    """The unit's conditions on a path of the image that do not hold in the
    root `layers` make, as systemd.unit(5) combines them -- the Condition
    and the Assert lines each a list of their own, of which every plain one
    must hold, and of the triggering ones (`|`) one at least -- or None.
    Those on paths a running machine makes (/dev, /proc, /sys, /run) and
    those on the machine itself are not judged here; a list with a
    triggering condition not judged is not judged either."""
    unit = sections.get("Unit", {})
    for kind in ("Condition", "Assert"):
        triggering, held, unjudged = [], False, False
        for key in sorted(unit):
            if not key.startswith(kind):
                continue
            for value in unit[key]:
                trigger = value.startswith("|")
                negated = value.removeprefix("|").startswith("!")
                path = value.lstrip("|!")
                judged = (path.startswith("/") and "%" not in path
                          and path.split("/")[1] not in ("dev", "proc", "sys", "run"))
                holds = condition_holds(key.removeprefix(kind), path, layers) if judged else None
                if holds is None:
                    unjudged = unjudged or trigger
                    continue
                if trigger:
                    triggering.append(f"{key}={value}")
                    held = held or holds != negated
                elif holds == negated:
                    return f"its condition {key}={value} does not hold in the root"
        if triggering and not held and not unjudged:
            return f"none of its conditions {' '.join(triggering)} holds in the root"
    return None


# ---------------------------------------------------------------------------
# What the trace says: the privileged attempts and SO_REUSEPORT.

TRACE_LINE = re.compile(r"^(\d+)\s+(.*)$")
NETLINK_TYPE = re.compile(r"nlmsg_type=([A-Za-z0-9_<|]+)")


def joined_trace(text):
    """The trace's calls, each whole: a call strace split in `<unfinished
    ...>` and `<... resumed>` joined, every one with its process."""
    pending, calls = {}, []
    for line in text.split("\n"):
        match = TRACE_LINE.match(line)
        if not match:
            continue
        pid, rest = int(match.group(1)), match.group(2)
        if rest.endswith("<unfinished ...>"):
            pending[pid] = rest[:-len("<unfinished ...>")].rstrip()
            continue
        resumed = re.match(r"^<\.\.\. \S+ resumed>\s?(.*)$", rest)
        if resumed:
            rest = pending.pop(pid, "") + resumed.group(1)
        calls.append((pid, rest))
    return calls


def failed(call):
    return re.search(r"\) = -1 ([A-Z]+)", call)


# A path argument as strace -yy writes it: a quoted string, after the
# directory descriptor it is relative to where the call takes one --
# `openat(AT_FDCWD</etc>, "hostname", ...)`.
PATH_ARGUMENT = re.compile(r'(?:(?:AT_FDCWD|-?\d+)(?:<((?:[^>\\]|\\.)*)>)?, )?"((?:[^"\\]|\\.)*)"')


def paths_of(call):
    """Each path argument of `call`, absolute where its directory is known,
    with the offset where the argument ends."""
    found = []
    for match in PATH_ARGUMENT.finditer(call):
        directory, path = match.group(1), match.group(2)
        if directory and not path.startswith("/"):
            path = os.path.normpath(os.path.join(directory, path)) if path else directory
        found.append((path, match.end()))
    return found


def written_path(call):
    """The path a call opens for writing, renames onto, links or unlinks;
    None for a call that writes no path."""
    name = call.split("(", 1)[0]
    paths = paths_of(call)
    if name in ("open", "openat", "openat2", "creat") and paths:
        path, end = paths[0]
        flags = call[end:].split(")")[0]
        if name == "creat" or re.search(r"O_WRONLY|O_RDWR|O_CREAT|O_TRUNC", flags):
            return path
        return None
    if name in ("rename", "renameat", "renameat2", "link", "linkat", "symlink", "symlinkat") and len(paths) >= 2:
        return paths[-1][0]
    if name in ("unlink", "unlinkat") and paths:
        return paths[0][0]
    return None


def opened(call):
    """The path an open call names and the flags it opens with, or None for
    a call that is none."""
    name = call.split("(", 1)[0]
    paths = paths_of(call)
    if name in ("open", "openat", "openat2") and paths:
        path, end = paths[0]
        return path, call[end:].split(")")[0]
    return None


RESOLVER = re.compile(r"^/(?:etc/resolv\.conf|run/systemd/resolve/.*|run/resolvconf/.*|etc/resolvconf/run/.*)$")
JOURNAL_SOCKETS = ("/dev/log", "/run/systemd/journal/socket", "/run/systemd/journal/stdout",
                   "/run/systemd/journal/dev-log", "/run/systemd/journal/syslog")
WRITE_NETLINK = re.compile(r"_(?:NEW|DEL|SET|DESTROY|FLUSH|CREATE|DESTROY|ADD|SWAP|RENAME)")
LEGACY_NETFILTER = re.compile(r"\b(IPT_SO_SET_REPLACE|IPT_SO_SET_ADD_COUNTERS|IP6T_SO_SET_REPLACE|"
                              r"IP6T_SO_SET_ADD_COUNTERS|ARPT_SO_SET_REPLACE|EBT_SO_SET_ENTRIES|"
                              r"EBT_SO_SET_COUNTERS)\b")


LINK_IOCTL = re.compile(r"SIOCSIF[A-Z0-9]+|SIOCADDRT|SIOCDELRT|SIOCSARP|SIOCDARP|SIOCBRADDBR|SIOCBRDELBR")


def attempts_of(calls):
    """Every privileged attempt the calls show, as the table says them, and
    the socket inodes given SO_REUSEPORT."""
    found, reuseport = set(), set()
    for _, call in calls:
        name = call.split("(", 1)[0]
        if name in ("adjtimex", "clock_adjtime"):
            realtime = name == "adjtimex" or "CLOCK_REALTIME" in call or "CLOCK_TAI" in call
            modes = re.search(r"modes=([^,}]+)", call)
            if realtime and (failed(call) and failed(call).group(1) == "EPERM"
                             or modes and modes.group(1) not in ("0", "ADJ_OFFSET_SS_READ")):
                result = failed(call).group(1) if failed(call) else "0"
                found.add(f"clock {name} {result}")
        elif name in ("settimeofday", "clock_settime"):
            if name == "settimeofday" or "CLOCK_REALTIME" in call or "CLOCK_TAI" in call:
                found.add(f"clock {name} {failed(call).group(1) if failed(call) else '0'}")
        elif name == "setsockopt":
            if "SO_REUSEPORT" in call and re.search(r"SO_REUSEPORT, \[[1-9]", call):
                inode = re.search(r"<[A-Za-z0-9]+:\[(\d+)\]>", call)
                if inode:
                    reuseport.add(inode.group(1))
            legacy = LEGACY_NETFILTER.search(call)
            if legacy:
                found.add(f"netfilter x_tables {legacy.group(1)}")
        elif name in ("sendto", "sendmsg"):
            for kind in NETLINK_TYPE.findall(call):
                if kind.startswith("RTM_") and WRITE_NETLINK.search(kind):
                    device = re.search(r'(?:ifi_index|ifa_index|ifm_index)=if_nametoindex\("([^"]+)"\)', call)
                    found.add(f"rtnetlink {kind} dev={device.group(1) if device else '-'}")
                elif kind.startswith("NFNL_SUBSYS_") and "<<8|" in kind:
                    subsystem, message = kind.split("<<8|", 1)
                    # A queue's or a log group's bind is a CONFIG message:
                    # one program a queue (Suricata inline, ulogd's group).
                    if WRITE_NETLINK.search(message) or message in ("NFQNL_MSG_CONFIG", "NFULNL_MSG_CONFIG"):
                        found.add(f"netfilter {subsystem.removeprefix('NFNL_SUBSYS_').lower()} {message}")
        elif name == "ioctl":
            # The older way to the same objects: a link's address, flags or
            # routes by socket ioctls (ifconfig, route), the clock by its
            # real-time clock's.
            request = re.match(r"ioctl\([^,]*, ([A-Z0-9_]+)", call)
            if request and LINK_IOCTL.fullmatch(request.group(1)):
                device = re.search(r'ifr_name="([^"]*)"', call)
                found.add(f"link ioctl {request.group(1)} dev={device.group(1) if device else '-'}")
            elif request and request.group(1) in ("RTC_SET_TIME", "RTC_EPOCH_SET"):
                found.add(f"clock ioctl {request.group(1)} {failed(call).group(1) if failed(call) else '0'}")
        elif name == "bind":
            path = re.search(r'sun_path="((?:[^"\\]|\\.)*)"', call)
            if path and path.group(1) in JOURNAL_SOCKETS:
                found.add(f"journal bind {path.group(1)}")
        written = written_path(call)
        if written:
            if written.startswith("/proc/sys/"):
                if not failed(call) or failed(call).group(1) in ("EPERM", "EACCES", "EROFS"):
                    found.add("sysctl " + written.removeprefix("/proc/sys/").replace("/", "."))
            elif RESOLVER.match(written):
                found.add(f"resolver {written}")
        if opened(call):
            path, flags = opened(call)
            if re.fullmatch(r"/dev/watchdog\d*", path):
                found.add(f"watchdog {path}")
            elif re.fullmatch(r"/dev/tpm(?:rm)?\d+", path):
                found.add(f"tpm {path}")
            elif path == "/dev/rfkill" and re.search(r"O_WRONLY|O_RDWR", flags):
                found.add(f"rfkill {path}")
            elif path == "/proc/kmsg" or path == "/dev/kmsg" and not re.search(r"O_WRONLY", flags):
                found.add(f"journal open {path}")
    return found, reuseport


def traced_pids(calls):
    return {pid for pid, _ in calls}


def namespace_members(pids):
    """Every process that runs in a PID namespace below this one that a
    process of `pids` runs in: the program's processes, whether or not the
    trace shows a call of theirs -- a daemon's child that holds the socket
    its parent bound, and only sleeps."""
    def space(pid):
        try:
            with open(f"/proc/{pid}/status", encoding="ascii", errors="replace") as file:
                line = next((line for line in file if line.startswith("NSpid:")), "")
            return os.readlink(f"/proc/{pid}/ns/pid") if len(line.split()) > 2 else None
        except OSError:
            return None

    spaces = {space(pid) for pid in pids} - {None}
    return {int(entry) for entry in os.listdir("/proc") if entry.isdigit() and space(entry) in spaces}


def numbered_pids(pids):
    """The ids the processes `pids` that still run have in the program's own
    PID namespace (`NSpid`'s last), which start at FIRST_PID: the ids a
    socket's name may carry, and no digits of a name else."""
    numbers = set()
    for pid in pids:
        try:
            with open(f"/proc/{pid}/status", encoding="ascii", errors="replace") as file:
                line = next((line for line in file if line.startswith("NSpid:")), "")
        except OSError:
            continue
        ids = [int(word) for word in line.split()[1:]]
        if ids and ids[-1] >= FIRST_PID:
            numbers.add(ids[-1])
    return numbers


# ---------------------------------------------------------------------------
# What ss says: the sockets a program holds.

SS_USERS = re.compile(r'\("((?:[^"\\]|\\.)*)",pid=(\d+),fd=(\d+)\)')


def split_address(text):
    """An inet address as ss prints it, `addr%dev:port`, as (addr, dev,
    port)."""
    address, _, port = text.rpartition(":")
    device = "-"
    if "%" in address:
        address, device = address.split("%", 1)
    return address.strip("[]"), device, port


def bound_inodes(calls):
    """The socket inodes a traced bind(2) gave a port of its own: a port
    the program asked for, never one the kernel chose."""
    bound = set()
    for _, call in calls:
        if call.startswith("bind(") and re.search(r"sin6?_port=htons\((?!0\))\d+\)", call):
            inode = re.search(r"<[A-Za-z0-9]+:\[(\d+)\]>", call)
            if inode:
                bound.add(inode.group(1))
    return bound


def sockets_of(text, pids, reuseport, ephemeral, bound=frozenset(), numbered=frozenset()):
    """The sockets ss listed in `text` that a process of `pids` holds, as
    the table says them: TCP listening, UDP, raw and SCTP bound and not
    connected, Unix listening or named datagram, packet. ss writes IPv6's
    wildcard without IPV6_V6ONLY -- dual-stack -- as `*`. A socket at a
    port of the ephemeral range that no traced bind asked for (`bound`)
    holds one the kernel chose: said as `ephemeral`. A Unix socket's name
    that holds a process id of `numbered` says it as `<pid>`."""
    found = set()
    for line in text.split("\n"):
        parts = line.split()
        if len(parts) < 6:
            continue
        owners = {int(pid) for _, pid, _ in SS_USERS.findall(line)}
        if not owners & pids:
            continue
        netid, state = parts[0], parts[1]
        inode = re.search(r"\bino:(\d+)", line)
        inode = inode.group(1) if inode else None
        if netid in ("tcp", "udp", "raw", "sctp"):
            local, peer = parts[4], parts[5]
            address, device, port = split_address(local)
            if netid == "tcp" and state != "LISTEN":
                continue
            if netid in ("udp", "raw") and not peer.endswith(":*"):
                continue
            if address == "*":
                family, address, v6only = "ipv6", "::", "0"
            else:
                family = "ipv6" if ":" in address else "ipv4"
                v6only = "-" if family == "ipv4" else ("1" if "v6only:1" in line else "0")
            # A port the kernel chose -- at bind(2) with port 0, or at
            # listen(2) or sendto(2) unbound -- is drawn anew every run, and
            # no fact of the program's but that it takes one.
            if (netid != "raw" and inode not in bound and port.isdigit()
                    and ephemeral[0] <= int(port) <= ephemeral[1]):
                port = "ephemeral"
            if netid == "raw":
                port = f"proto={port}"
            shown = f"[{address}]" if family == "ipv6" else address
            found.add(f"{netid} {family} {shown}:{port} dev={device} v6only={v6only} "
                      f"reuseport={1 if inode in reuseport else 0}")
        elif netid in ("u_str", "u_seq", "u_dgr"):
            name = parts[4]
            kind = {"u_str": "stream", "u_seq": "seqpacket", "u_dgr": "dgram"}[netid]
            if name == "*" or (kind != "dgram" and state != "LISTEN"):
                continue
            # A name that carries a process id of the program's -- its own,
            # or one it had while it bound (haproxy's `admin.sock.2.tmp`) --
            # said with `<pid>`, as the next run's would differ.
            for pid in numbered:
                name = re.sub(rf"(?<![0-9]){pid}(?![0-9])", "<pid>", name)
            found.add(f"unix {kind} {name}")
        elif netid in ("p_raw", "p_dgr"):
            protocol, _, device = parts[4].rpartition(":")
            protocol = protocol.strip("[]")
            if protocol.isdigit():
                protocol = f"0x{int(protocol):04x}"
            found.add(f"packet {'raw' if netid == 'p_raw' else 'dgram'} {protocol} dev={device or '*'}")
    return found


def requested(trace, name):
    """Whether a trace shows a process ask the bus for `name`: a message to
    the bus that says RequestName and the name, as strace shows what a
    process sends -- the name whole, as D-Bus marshals a string: after its
    length, whose last byte is nought for any name a bus takes, and before
    its terminating nought."""
    whole = re.compile(r"\\0" + re.escape(name) + r"\\0")
    return any("RequestName" in line and whole.search(line) for line in trace.split("\n")
               if re.match(r"^\d+\s+(?:sendmsg|sendto|writev)\(", line))


def bus_names(text):
    """The well-known names a bus monitor's NameOwnerChanged signals show
    taken."""
    names = set()
    blocks = re.split(r"\n(?=signal |method |error |method return )", text)
    for block in blocks:
        if "member=NameOwnerChanged" not in block:
            continue
        strings = re.findall(r'string "((?:[^"\\]|\\.)*)"', block)
        if len(strings) == 3 and strings[2] and not strings[0].startswith(":"):
            names.add(strings[0])
    return names


# ---------------------------------------------------------------------------
# The launcher: in the program's root, as its unit says, under strace.

def capset(capabilities):
    libc = ctypes.CDLL(None, use_errno=True)
    mask = 0
    for name in capabilities:
        mask |= 1 << CAPABILITIES.index(name)
    header = struct.pack("Ii", 0x20080522, 0)
    data = struct.pack("IIIIII", mask & 0xFFFFFFFF, mask & 0xFFFFFFFF, mask & 0xFFFFFFFF,
                       mask >> 32, mask >> 32, mask >> 32)
    header_buffer = ctypes.create_string_buffer(header)
    data_buffer = ctypes.create_string_buffer(data)
    if libc.syscall(126, header_buffer, data_buffer) != 0:
        raise OSError(ctypes.get_errno(), "capset")
    for name in capabilities:
        if libc.prctl(47, 2, CAPABILITIES.index(name), 0, 0) != 0:
            raise OSError(ctypes.get_errno(), f"raising CAP_{name} ambient")


def account(user, group, supplementary, dynamic):
    """The ids of `user` and `group` in the root's own files, read from
    inside the root."""
    passwd = {}
    groups = {}
    for name, table in (("passwd", passwd), ("group", groups)):
        try:
            with open(f"/etc/{name}", encoding="utf-8", errors="replace") as file:
                for line in file:
                    fields = line.rstrip("\n").split(":")
                    if len(fields) >= 4:
                        table[fields[0]] = fields
        except OSError:
            pass
    if dynamic:
        return 61184, 61184, [], f"/var/lib/{user}"
    if user.isdigit():
        uid, gid, home = int(user), int(user), "/"
    elif user in passwd:
        uid, gid, home = int(passwd[user][2]), int(passwd[user][3]), passwd[user][5]
    else:
        raise LookupError(f"the user {user} is not in the root's /etc/passwd")
    if group:
        if group.isdigit():
            gid = int(group)
        elif group in groups:
            gid = int(groups[group][2])
        else:
            raise LookupError(f"the group {group} is not in the root's /etc/group")
    extra = [int(fields[2]) for name, fields in groups.items()
             if user in fields[3].split(",") or name in supplementary]
    return uid, gid, extra, home


MS_RDONLY, MS_REMOUNT, MS_BIND, MS_REC, MS_PRIVATE = 0x1, 0x20, 0x1000, 0x4000, 0x40000
MS_NOSUID, MS_NODEV, MS_NOEXEC, MS_NOATIME, MS_NODIRATIME = 0x2, 0x4, 0x8, 0x400, 0x800
MS_RELATIME, MS_STRICTATIME = 0x200000, 0x1000000
MNT_DETACH = 2
SYS_PIVOT_ROOT = 155


def entered(root):
    """This process's mount namespace rooted at `root`, the old root
    detached, so that no path leads back to this machine's files:
    pivot_root(2), never chroot(2), which a process that holds
    CAP_SYS_CHROOT -- every root program here -- climbs out of."""
    libc = ctypes.CDLL(None, use_errno=True)

    def done(result, what):
        if result != 0:
            raise OSError(ctypes.get_errno(), what)

    done(libc.mount(b"none", b"/", None, MS_REC | MS_PRIVATE, None), "making the mounts private")
    done(libc.mount(root.encode(), root.encode(), None, MS_BIND | MS_REC, None), "binding the root")
    os.chdir(root)
    done(libc.syscall(SYS_PIVOT_ROOT, b".", b"."), "pivot_root")
    done(libc.umount2(b".", MNT_DETACH), "detaching the old root")
    os.chdir("/")


def launch(specification_path):
    """The launcher's body: read the start; in a mount and PID namespace of
    the program's own, enter the root and mount its /proc -- so that the
    program sees its own processes only, and through none of them this
    machine's files -- then run each command as the unit says, and say how
    each ended."""
    with open(specification_path, encoding="utf-8") as file:
        start = json.load(file)
    status = open(start["status"], "w", encoding="utf-8", buffering=1)
    log = os.open(start["log"], os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o644)
    null = os.open(os.devnull, os.O_RDONLY)
    os.unshare(os.CLONE_NEWNS | os.CLONE_NEWPID)
    first = os.fork()
    if first:
        # The namespace's PID 1 ends when its last process has.
        return os.waitstatus_to_exitcode(os.waitpid(first, 0)[1])
    try:
        # The PID namespace's /proc before the root is entered: the kernel
        # mounts a /proc only where one is wholly visible already.
        libc = ctypes.CDLL(None, use_errno=True)
        proc = os.path.join(start["root"], "proc")
        os.makedirs(proc, exist_ok=True)
        if libc.mount(b"proc", proc.encode(), b"proc", MS_NOSUID | MS_NODEV | MS_NOEXEC, None) != 0:
            raise OSError(ctypes.get_errno(), "mounting /proc")
        # The program's processes from FIRST_PID on, not 2, 3, ...: an id in
        # a socket's name is then told from the digits of its name.
        with open(os.path.join(proc, "sys/kernel/ns_last_pid"), "w", encoding="ascii") as file:
            file.write(str(FIRST_PID - 1))
        entered(start["root"])
        uid, gid, extra, home = account(start["user"], start["group"], start["supplementary"], start["dynamic"])
        for directory in start["directories"]:
            os.makedirs(directory["path"], exist_ok=True)
            os.chmod(directory["path"], directory["mode"])
            if directory["owned"]:
                os.chown(directory["path"], uid, gid)
        environment = dict(start["environment"])
        for named in start["environment_files"]:
            if not os.path.isfile(named["path"]):
                if named["optional"]:
                    continue
                raise LookupError(f"its EnvironmentFile {named['path']} is not there")
            environment.update(environment_file(named["path"]))
        for key in start["unset"]:
            environment.pop(key, None)
        working = start["working"] or "/"
        if not (start["working_optional"] and not os.path.isdir(working)):
            os.chdir(working)
        os.umask(start["umask"])
    except (OSError, LookupError) as error:
        status.write(json.dumps({"failed": str(error)}) + "\n")
        os._exit(1)
    if start["user"] != "root":
        environment.setdefault("HOME", home)
        environment.setdefault("USER", start["user"])
        environment.setdefault("LOGNAME", start["user"])

    def run(command, wait):
        try:
            path, argv = expanded(command, environment)
        except LookupError as error:
            return None, {"path": " ".join(command["words"]), "status": str(error)}
        child = os.fork()
        if child == 0:
            try:
                os.dup2(null, 0)
                os.dup2(log, 1)
                os.dup2(log, 2)
                if start["user"] != "root" and not command["privileged"]:
                    os.setgroups(extra)
                    os.setresgid(gid, gid, gid)
                    if start["ambient"]:
                        ctypes.CDLL(None, use_errno=True).prctl(8, 1, 0, 0, 0)
                    os.setresuid(uid, uid, uid)
                    if start["ambient"]:
                        capset(start["ambient"])
                program = path
                if not program.startswith("/"):
                    program = next((os.path.join(directory, program) for directory in
                                    environment["PATH"].split(":")
                                    if os.access(os.path.join(directory, program), os.X_OK)), program)
                os.execve(program, argv, environment)
            except OSError as error:
                os.write(2, f"exec {path}: {error}\n".encode())
                os._exit(127)
        said = {"path": path, "pid": child, "started": time.time()}
        if not wait:
            return child, said
        deadline = time.time() + ONESHOT
        while True:
            done, code = os.waitpid(child, os.WNOHANG)
            if done:
                said["status"] = os.waitstatus_to_exitcode(code)
                return child, said
            if time.time() > deadline:
                said["status"] = "timeout"
                return child, said
            time.sleep(0.05)

    for command in start["commands"]["ExecStartPre"]:
        _, said = run(command, True)
        status.write(json.dumps({"pre": said}) + "\n")
        if said["status"] != 0 and not command["ignore_failure"]:
            status.write(json.dumps({"failed": f"ExecStartPre {said['path']} ended {said['status']}"}) + "\n")
            os._exit(1)
    main, said = run(start["commands"]["ExecStart"][0], start["type"] == "oneshot")
    status.write(json.dumps({"main": said}) + "\n")
    if main is None:
        status.write(json.dumps({"failed": f"ExecStart {said['status']}"}) + "\n")
        os._exit(1)
    for command in start["commands"]["ExecStart"][1:] if start["type"] == "oneshot" else []:
        _, more = run(command, True)
        status.write(json.dumps({"main": more}) + "\n")
    for command in start["commands"]["ExecStartPost"]:
        _, post = run(command, True)
        status.write(json.dumps({"post": post}) + "\n")
    if start["type"] != "oneshot":
        _, code = os.waitpid(main, 0)
        status.write(json.dumps({"ended": os.waitstatus_to_exitcode(code), "at": time.time()}) + "\n")
    # As the namespace's PID 1, stay while any process of it does: the
    # child a forking daemon leaves is this process's now, and the
    # namespace ends with it.
    while True:
        try:
            os.wait()
        except ChildProcessError:
            os._exit(0)


# ---------------------------------------------------------------------------
# The namespace a program is observed in: the generator as its PID 1.

def tool(name):
    for directory in PATH.split(":"):
        path = os.path.join(directory, name)
        if os.access(path, os.X_OK):
            return path
    raise Refused(f"{name} is not on this machine, and the generator needs it")


def waited_for(process, within):
    """Until `process` ends, or `within` seconds have passed."""
    deadline = time.time() + within
    while process.poll() is None and time.time() < deadline:
        time.sleep(0.05)


def quiet(arguments, **keywords):
    return subprocess.run(arguments, capture_output=True, timeout=60, check=False, **keywords)


def mounted(arguments, what):
    done = quiet([tool("mount"), *arguments])
    if done.returncode != 0:
        raise Refused(f"mounting {what}: {done.stderr.decode(errors='replace').strip()}")


BUS_CONFIGURATION = """<!DOCTYPE busconfig PUBLIC "-//freedesktop//DTD D-Bus Bus Configuration 1.0//EN"
 "http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd">
<busconfig>
  <type>{kind}</type>
  <listen>unix:path={path}</listen>
  <auth>EXTERNAL</auth>
  <policy context="default">
    <allow user="*"/>
    <allow own="*"/>
    <allow send_type="method_call"/>
    <allow send_type="signal"/>
    <allow send_type="method_return"/>
    <allow send_type="error"/>
    <allow receive_type="method_call"/>
    <allow receive_type="signal"/>
    <allow receive_type="method_return"/>
    <allow receive_type="error"/>
    <allow eavesdrop="true"/>
  </policy>
</busconfig>
"""


def connectable(path):
    """Whether a Unix stream socket at `path` takes a connection."""
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as probe:
        try:
            probe.connect(path)
        except OSError:
            return False
    return True


def text_of(path):
    with open(path, encoding="utf-8", errors="replace") as file:
        return file.read()


def waited(holds, what, within=60.0):
    """`holds()` come true within `within` seconds, or the observation
    refused: a namespace whose bus or monitor never came up observes
    nothing it could say."""
    deadline = time.time() + within
    while not holds():
        if time.time() > deadline:
            raise Refused(f"{what} did not come up within {within:.0f} s")
        time.sleep(0.02)


def inside(job_path):
    """PID 1 of a program's namespaces: lay the root, the network, the buses
    and the log; start the program and what it requires; let it settle;
    record what it holds and what it attempted."""
    with open(job_path, encoding="utf-8") as file:
        job = json.load(file)
    work = job["work"]
    result = {"program": job["program"], "outcome": None, "listen": [], "bus": [], "attempt": [],
              "log": ""}
    os.environ["PATH"] = PATH
    mounted(["-t", "proc", "proc", "/proc"], "/proc")
    name_the_namespace()
    for arguments in (["link", "set", "lo", "up"], ["link", "add", "eth0", "address", "02:00:00:00:00:01", "type", "dummy"],
                      ["addr", "add", "192.0.2.1/24", "dev", "eth0"],
                      ["-6", "addr", "add", "2001:db8::1/64", "dev", "eth0", "nodad"],
                      ["link", "set", "eth0", "up"]):
        done = quiet([tool("ip"), *arguments])
        if done.returncode != 0:
            raise Refused(f"ip {' '.join(arguments)}: {done.stderr.decode(errors='replace').strip()}")
    # The root at a short path of this namespace's own: a socket's address
    # holds 108 bytes, and the bus's and the log's sockets are made in it.
    mounted(["-t", "tmpfs", "-o", "mode=0755", "tmpfs", "/mnt"], "/mnt")
    root = "/mnt/root"
    os.makedirs(root)
    for name in ("upper", "overlay-work", "dev"):
        os.makedirs(os.path.join(work, name), exist_ok=True)
    lower = ":".join(job["layers"])
    mounted(["-t", "overlay", "overlay", "-o",
             f"lowerdir={lower},upperdir={work}/upper,workdir={work}/overlay-work", root], "the root")
    # No /proc here: the launcher mounts the program's own, in a PID
    # namespace of its own, where no process of this machine's view is.
    mounted(["-t", "sysfs", "-o", "ro", "sysfs", f"{root}/sys"], "the root's /sys")
    for path, mode in (("run", "0755"), ("tmp", "1777")):
        os.makedirs(f"{root}/{path}", exist_ok=True)
        mounted(["-t", "tmpfs", "-o", f"mode={mode}", "tmpfs", f"{root}/{path}"], f"the root's /{path}")
    # The devices, each bound onto a file of a directory on the work's own
    # filesystem: a device bound onto a file of a filesystem this namespace
    # mounted does not open (measured on atomos-build, 2026-12-22).
    devices = os.path.join(work, "dev")
    for device in DEVICES:
        open(os.path.join(devices, device), "a").close()
        mounted(["--bind", f"/dev/{device}", os.path.join(devices, device)], f"/dev/{device}")
    for directory in ("pts", "shm"):
        os.makedirs(os.path.join(devices, directory), exist_ok=True)
    for name, target in (("fd", "/proc/self/fd"), ("stdin", "/proc/self/fd/0"),
                         ("stdout", "/proc/self/fd/1"), ("stderr", "/proc/self/fd/2"),
                         ("ptmx", "pts/ptmx")):
        if not os.path.lexists(os.path.join(devices, name)):
            os.symlink(target, os.path.join(devices, name))
    os.makedirs(f"{root}/dev", exist_ok=True)
    mounted(["--rbind", devices, f"{root}/dev"], "the root's /dev")
    mounted(["-t", "devpts", "-o", "newinstance,ptmxmode=0666", "devpts", f"{root}/dev/pts"], "/dev/pts")
    mounted(["-t", "tmpfs", "-o", "mode=1777", "tmpfs", f"{root}/dev/shm"], "/dev/shm")
    logged = []
    syslog = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    syslog.bind(f"{root}/dev/log")

    def catch():
        while True:
            try:
                logged.append(syslog.recv(65536).decode(errors="replace"))
            except OSError:
                return

    threading.Thread(target=catch, daemon=True).start()
    # What a user namespace cannot apply -- an owner it does not map, an
    # attribute -- tmpfiles leaves undone, as in a container's systemd.
    quiet([tool("systemd-tmpfiles"), f"--root={root}", "--create", "--boot"])
    os.makedirs(f"{root}/run/dbus", exist_ok=True)
    os.makedirs(f"{root}/run/user/{PERSON_UID}", exist_ok=True)
    os.chown(f"{root}/run/user/{PERSON_UID}", PERSON_UID, PERSON_UID)
    os.chmod(f"{root}/run/user/{PERSON_UID}", 0o700)
    # The person's home and accounts, each at its place in the root as the
    # root's own links lead -- never along a link out of it.
    homes = located([root], "/home") or os.path.join(root, "home")
    home = os.path.join(homes, PERSON)
    os.makedirs(home, exist_ok=True)
    if not stat.S_ISDIR(os.lstat(home).st_mode):
        raise Refused(f"the root's /home/{PERSON} is no directory of its own")
    os.chown(home, PERSON_UID, PERSON_UID, follow_symlinks=False)
    for name, lines in (("passwd", f"{PERSON}:x:{PERSON_UID}:{PERSON_UID}::/home/{PERSON}:/bin/sh\n"
                                   "dynamic:x:61184:61184::/nonexistent:/usr/sbin/nologin\n"),
                        ("group", f"{PERSON}:x:{PERSON_UID}:\ndynamic:x:61184:\n")):
        accounts = os.path.join(located([root], "/etc") or os.path.join(root, "etc"), name)
        descriptor = os.open(accounts, os.O_WRONLY | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW, 0o644)
        with os.fdopen(descriptor, "a", encoding="utf-8") as file:
            file.write(lines)
    buses, monitors = [], []
    for kind, path in (("system", f"{root}/run/dbus/system_bus_socket"),
                       ("session", f"{root}/run/user/{PERSON_UID}/bus")):
        configuration = os.path.join(work, f"{kind}-bus.conf")
        with open(configuration, "w", encoding="utf-8") as file:
            file.write(BUS_CONFIGURATION.format(kind=kind, path=path))
        buses.append(subprocess.Popen([tool("dbus-daemon"), f"--config-file={configuration}", "--nofork",
                                       "--nopidfile"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
        # The socket's file is there at bind(2), before the daemon listens:
        # its bus is up when a connection is taken.
        waited(lambda: connectable(path), f"the private {kind} bus")
        if kind == "session":
            os.chown(path, PERSON_UID, PERSON_UID)
        said = os.path.join(work, f"{kind}-monitor.txt")
        monitor_out = open(said, "w", encoding="utf-8")
        monitors.append((kind, subprocess.Popen(
            [tool("dbus-monitor"), "--address", f"unix:path={path}", "--monitor",
             "type='signal',sender='org.freedesktop.DBus',member='NameOwnerChanged'"],
            stdout=monitor_out, stderr=subprocess.STDOUT), monitor_out))
        # A monitor says NameLost for its own name once it monitors: no
        # program starts before then, so that no name it takes is missed.
        monitor = monitors[-1][1]
        waited(lambda: "member=NameLost" in text_of(said) or monitor.poll() is not None,
               f"the {kind} bus's monitor")
        if monitor.poll() is not None:
            raise Refused(f"the {kind} bus's monitor ended: {text_of(said).strip()[-500:]}")
    started = []
    for index, start in enumerate(job["starts"]):
        start["root"] = root
        start["status"] = os.path.join(work, f"status.{index}")
        start["log"] = os.path.join(work, "program.log")
        specification = os.path.join(work, f"start.{index}.json")
        with open(specification, "w", encoding="utf-8") as file:
            json.dump(start, file)
        trace = os.path.join(work, f"trace.{index}")
        process = subprocess.Popen(
            [tool("strace"), "-f", "-qq", "--seccomp-bpf", "-yy", "-s", "512", "-o", trace,
             "-e", f"trace={STRACED}", "-e", "signal=none", sys.executable, "-I", SELF, "launch", specification],
            stdout=subprocess.DEVNULL, stderr=open(os.path.join(work, f"strace.{index}.log"), "w"))
        started.append((process, trace, start))
        # As systemd orders a start: a oneshot the program, or a unit it is
        # ordered after, is waited for until it ends; another unit it is
        # ordered after until it is up, which the settle stands for; one it
        # is not ordered after starts with it.
        last = index == len(job["starts"]) - 1
        if last or start.get("ordered"):
            if start["type"] == "oneshot":
                waited_for(process, ONESHOT)
            elif not last:
                waited_for(process, job["settle"])
    process, trace, start = started[-1]
    waited_for(process, job["settle"])
    running = process.poll() is None
    time.sleep(0.2)
    sockets = quiet([tool("ss"), "-H", "-n", "-a", "-e", "-p", "-O", "-t", "-u", "-w", "-x", "-0", "-S"]).stdout.decode(
        errors="replace")
    with open(trace, encoding="utf-8", errors="replace") as file:
        members = namespace_members(traced_pids(joined_trace(file.read())))
    numbered = numbered_pids(members)
    with open(f"/proc/sys/net/ipv4/ip_local_port_range", encoding="ascii") as file:
        ephemeral = tuple(int(word) for word in file.read().split())
    for program_process, _, _ in started:
        if program_process.poll() is None:
            program_process.send_signal(signal.SIGINT)
    for program_process, _, _ in started:
        try:
            program_process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            program_process.kill()
    with open(trace, encoding="utf-8", errors="replace") as file:
        calls = joined_trace(file.read())
    attempts, reuseport = attempts_of(calls)
    result["attempt"] = sorted(attempts)
    result["listen"] = sorted(sockets_of(sockets, traced_pids(calls) | members, reuseport, ephemeral,
                                         bound_inodes(calls), numbered))
    traces = []
    for _, other_trace, _ in started:
        with open(other_trace, encoding="utf-8", errors="replace") as file:
            traces.append(file.read())
    for kind, monitor, monitor_out in monitors:
        monitor.terminate()
        monitor.wait(timeout=10)
        monitor_out.close()
        with open(os.path.join(work, f"{kind}-monitor.txt"), encoding="utf-8", errors="replace") as file:
            taken = bus_names(file.read())
        for name in sorted(taken):
            asked = [index for index, text in enumerate(traces) if requested(text, name)]
            # A name the program asked for is its own; one only a unit it
            # requires asked for is that unit's, measured as its own program.
            if len(started) == 1 or len(started) - 1 in asked:
                result["bus"].append(f"{kind} {name}")
            elif not asked:
                result["bus"].append(f"{kind} {name} unattributed")
    statuses = []
    with open(start["status"], encoding="utf-8") as file:
        statuses = [json.loads(line) for line in file if line.strip()]
    with open(start["log"], encoding="utf-8", errors="replace") as file:
        program_log = file.read()
    tail = [line.strip() for line in (program_log + "\n" + "\n".join(logged)).split("\n") if line.strip()]
    result["log"] = stable(tail[-1])[:240] if tail else ""
    result["outcome"] = outcome_of(running, start["type"], statuses, result["log"])
    with open(job["result"], "w", encoding="utf-8") as file:
        json.dump(result, file)
    for bus in buses:
        bus.terminate()
    return 0


def stable(line):
    """A program's last word as the table keeps it: what would differ from
    one run to the next -- the syslog priority and time, dates and times in
    any of their forms, an uptime, a process id, a client's port, a UUID, a
    long number, an address in memory, a temporary file's name -- taken
    out, so that two runs of the same program say it alike."""
    line = re.sub(r"^<\d+>", "", line)
    line = re.sub(r"^[A-Z][a-z]{2} [ \d]\d \d\d:\d\d:\d\d ", "", line)
    line = re.sub(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", "<uuid>", line)
    line = re.sub(r"\d{4}[-/]\d\d[-/]\d\d(?:[-_T ]\d\d[-:]\d\d(?:[-:]\d\d(?:[.,]\d+)?)?)?"
                  r"(?:Z|[+-]\d\d:?\d\d)?", "<time>", line)
    line = re.sub(r"(?<![0-9])20\d{6}(?![0-9])", "<date>", line)
    line = re.sub(r"\b\d\d:\d\d:\d\d(?:\.\d+)?\b", "<time>", line)
    line = re.sub(r"\[\s*\d+\.\d+\]|\[\s+\d+\]", "[<uptime>]", line)
    line = re.sub(r"\[\d+(?::\d+)?\]", "[<pid>]", line)
    line = re.sub(r"\(([\w.-]+):\d+\)", r"(\1:<pid>)", line)
    line = re.sub(r"\b(?:pid|PID)[ =]\d+", "pid <pid>", line)
    line = re.sub(r"<\d{3,}>", "<pid>", line)
    line = re.sub(r":\d{4,5}->", ":<port>->", line)
    line = re.sub(r"0x[0-9a-f]{8,}|\b[0-9a-f]{12,16}\b", "<address>", line)
    line = re.sub(r"\b\d{10,}(?:\.\d+)?\b", "<number>", line)
    line = re.sub(r"\btmp\.[A-Za-z0-9]{6,}", "tmp.<random>", line)
    return line


def outcome_of(running, kind, statuses, log):
    """What became of a program: running at the look; a oneshot that
    completed; a program that ran and ended well before the look, `exited`;
    or does-not-start, with why."""
    failed_said = next((status["failed"] for status in statuses if "failed" in status), None)
    said = f": {log}" if log else ""
    if failed_said:
        return f"does-not-start {failed_said}{said}"
    main = [status["main"] for status in statuses if "main" in status]
    if running and not main:
        # Still at an ExecStartPre when it was looked at: its program never
        # started, whatever runs.
        return f"does-not-start an ExecStartPre was still running at the look{said}"
    if running:
        return "running"
    ended = next((status["ended"] for status in statuses if "ended" in status), None)
    code = main[-1].get("status") if main and kind == "oneshot" else ended
    if kind == "oneshot" and main and all(status.get("status") == 0 for status in main):
        return "completed"
    if code == 0:
        return f"exited 0{said}"
    if isinstance(code, int) and code < 0:
        return f"does-not-start killed by signal {-code}{said}"
    return f"does-not-start ended {code}{said}"


# ---------------------------------------------------------------------------
# A package observed: every program in its own namespaces.

def namespaced(arguments, timeout):
    """`arguments` run in user, network, mount, PID, IPC and UTS namespaces
    of their own, in a session of their own with nothing to read: no
    program of a package reaches the terminal the generator runs at."""
    return subprocess.run(
        ["nice", "-n", "19", "timeout", "--signal=KILL", str(int(timeout)), tool("unshare"),
         "--map-root-user", "--map-auto", "--net", "--mount", "--pid", "--ipc", "--uts", "--fork",
         "--kill-child", *arguments],
        stdin=subprocess.DEVNULL, capture_output=True, start_new_session=True, timeout=timeout + 30,
        check=False)


def removed(path):
    """`path` removed, its subordinate ids' files with it."""
    if os.path.lexists(path):
        subprocess.run([tool("unshare"), "--map-root-user", "--map-auto", "rm", "-rf", "--one-file-system", path],
                       capture_output=True, timeout=600, check=False)


def declared_rows(package, version, deb, run):
    """What the package `deb` declares, read from its files without running
    anything -- why it is selected, its role relations, its units'
    conflicts, its socket units' listens, its bus names -- as rows of the
    table; and what its programs are read from."""
    control = control_of(deb)
    units, aliases, user_units, activations, owned = package_surfaces(surfaces_of(deb), deb)
    rows = set()

    def row(program, fact, value):
        rows.add(Row(package, version, program, fact, value, run))

    for criterion in sorted(criteria(control, units, activations, owned)):
        row("-", "selected", criterion)
    for relation, virtuals in role_relations(control).items():
        for virtual in virtuals:
            row("-", "role", f"{relation} {virtual}")
    for name, other in unit_conflicts(units):
        row(name, "unit-conflicts", other)
    for name, sections in units.items():
        if name.endswith(".socket"):
            for declared in declared_listens(name, sections):
                row(name, "listen-declared", declared)
    for bus, file, fields in activations:
        service = fields.get("SystemdService")
        carrier = aliases.get(service, service) if service else None
        row(f"dbus-{bus}:{file}", "bus-declared",
            f"{bus} activation {fields['Name']}" + (f" by {carrier}" if carrier else " by its Exec"))
    for bus, name in owned:
        row("-", "bus-declared", f"{bus} policy-own {name}")
    return rows, (units, aliases, user_units, activations)


def observe_package(package, version, deb, layers, work, settle, run):
    """Every fact of the package `deb`, observed in the root `layers`
    make: its rows of the table."""
    rows, (units, aliases, user_units, activations) = declared_rows(package, version, deb, run)

    def row(program, fact, value):
        rows.add(Row(package, version, program, fact, value, run))

    for program in programs_of(units, aliases, user_units, activations):
        if program.kind == "template":
            row(program.name, "outcome", "not-started a template no unit or link names an instance of")
            continue
        if program.kind == "inert":
            row(program.name, "outcome", "not-started its activation file's Exec is false: the bus never starts it")
            continue
        unmet = unmet_condition(program.sections, layers)
        if unmet:
            row(program.name, "outcome", f"not-started {unmet}")
            continue
        start, outcome = start_of(program)
        if start is None:
            row(program.name, "outcome", outcome)
            continue
        starts = []
        for required, ordered in required_units(program, units):
            required_start, _ = start_of(Program(required, "system", units[required], ()))
            if required_start:
                starts.append({**required_start, "ordered": ordered})
        starts.append(start)
        result = observed(package, program.name, starts, layers, work, settle)
        row(program.name, "outcome", result["outcome"])
        for fact in ("listen", "bus", "attempt"):
            for value in result[fact]:
                row(program.name, fact, value)
    return rows


def observed(package, program, starts, layers, work, settle):
    """What the program `program` of `package` -- after the units it
    requires, as `starts` says them -- took in namespaces of its own. A
    namespace that said nothing is tried once more: a build VM other work
    loads may leave a bus slow to come up; twice is a fault of the
    generator's, which stops it."""
    for attempt in (1, 2):
        job_work = tempfile.mkdtemp(prefix="observe.", dir=work)
        # The settle as the machine's load is when the program starts.
        given = settled(settle, os.getloadavg()[0], len(os.sched_getaffinity(0)))
        job = {"work": job_work, "layers": layers, "starts": starts, "settle": given,
               "program": program, "result": os.path.join(job_work, "result.json")}
        job_path = os.path.join(job_work, "job.json")
        with open(job_path, "w", encoding="utf-8") as file:
            json.dump(job, file)
        try:
            # The settle, each oneshot's bound, and the buses' and the
            # monitors' bound to come up, with a minute to end.
            done = namespaced([sys.executable, "-I", SELF, "inside", job_path],
                              given + ONESHOT * len(starts) + 4 * 60 + 60)
            try:
                with open(job["result"], encoding="utf-8") as file:
                    return json.load(file)
            except (OSError, ValueError):
                said = done.stderr.decode(errors="replace").strip()[-2000:]
        finally:
            removed(job_work)
        if attempt == 2:
            raise Refused(f"{package}: observing {program} said nothing, twice: {said}")
    return None


def declared_listens(name, sections):
    """What the socket unit `name` binds, as systemd.socket(5) says it
    would, its specifiers filled as for a system unit."""
    socket_section = sections.get("Socket", {})
    device = last(socket_section, "BindToDevice", "-")
    reuseport = "1" if boolean(last(socket_section, "ReusePort")) else "0"
    only = last(socket_section, "BindIPv6Only", "default")
    found = []
    for key, protocol in (("ListenStream", "tcp"), ("ListenDatagram", "udp"),
                          ("ListenSequentialPacket", "seqpacket")):
        for written in socket_section.get(key, []):
            # A template's instance is said as `%i`: no instance is known.
            value = specified(written, name, "%i" if "@." in name else "", False)
            if value.startswith(("/", "@")):
                kind = {"tcp": "stream", "udp": "dgram", "seqpacket": "seqpacket"}[protocol]
                found.append(f"unix {kind} {value}")
                continue
            if protocol == "seqpacket":
                continue
            if value.isdigit():
                found.append(f"{protocol} ipv6 [::]:{value} dev={device} "
                             f"v6only={'1' if only == 'ipv6-only' else '0'} reuseport={reuseport}")
                continue
            address, _, port = value.rpartition(":")
            family = "ipv6" if address.startswith("[") else "ipv4"
            found.append(f"{protocol} {family} {address}:{port} dev={device} "
                         f"v6only={('1' if only == 'ipv6-only' else '0') if family == 'ipv6' else '-'} "
                         f"reuseport={reuseport}")
    for key, kind in (("ListenNetlink", "netlink"), ("ListenFIFO", "fifo"), ("ListenSpecial", "special"),
                      ("ListenMessageQueue", "mqueue"), ("ListenUSBFunction", "usb-function")):
        for value in socket_section.get(key, []):
            found.append(f"{kind} {value}")
    return found


def required_units(program, units):
    """The services of the same package `program` requires (Requires=,
    BindsTo=, Requisite=), in the order the unit names them, each with
    whether `program` is ordered after it (After=): started before it, and
    waited for only where it is."""
    unit = program.sections.get("Unit", {})
    needed = [name for key in ("Requires", "BindsTo", "Requisite")
              for name in words(unit, key) if name in units and name.endswith(".service")
              and name != program.name and not name.endswith("@.service")]
    after = set(words(unit, "After"))
    return [(name, name in after) for name in dict.fromkeys(needed)]


# ---------------------------------------------------------------------------
# The commands.

def settled(settle, load, processors):
    """The settle a program is given: `settle` on a machine whose load is no
    more than its `processors`, and as many times longer as the load is,
    to SETTLE_CEILING times."""
    return settle * min(SETTLE_CEILING, max(1.0, load / processors))


def planned(previous, versions, only):
    """Which of the selected packages, by `versions` their versions in the
    archive, keep the rows `previous` holds of them and which are measured:
    a package keeps its rows where they are of its version and of runs of
    this measurement, unless `only` names it; with `only`, every package it
    does not name must keep its rows, or the plan is refused. The kept rows,
    the runs they name, and the packages to measure."""
    unknown = sorted(set(only or ()) - set(versions))
    if unknown:
        raise Refused(f"--only names {', '.join(unknown[:10])}, which the selection does not hold: "
                      "a name mistyped, or a package not selected")
    rows, runs, todo, stale = set(), {}, [], []
    for name in sorted(versions):
        kept = [row for row in previous.rows if row.package == name and row.version == versions[name]] \
            if previous else []
        current = bool(kept) and all(previous.runs[row.run].measurement == str(MEASUREMENT) for row in kept)
        if current and not (only and name in only):
            rows.update(kept)
            runs.update({row.run: previous.runs[row.run] for row in kept})
        elif only and name not in only:
            stale.append(name)
        else:
            todo.append(name)
    if stale:
        raise Refused(f"--only leaves {len(stale)} package(s) the table holds no rows of at the archive's "
                      f"version and this measurement, {', '.join(stale[:10])}: measure them too, or run "
                      "without --only")
    return rows, runs, todo


def code_digest(source):
    """The SHA-256 of what the generator's code does: its syntax tree with
    every docstring and comment left out, and without the line that says
    its MEASUREMENT."""
    tree = ast.parse(source)
    for node in ast.walk(tree):
        body = getattr(node, "body", None)
        if isinstance(body, list) and body and isinstance(body[0], ast.Expr) \
                and isinstance(body[0].value, ast.Constant) and isinstance(body[0].value.value, str):
            node.body = body[1:] or [ast.Pass()]
    tree.body = [node for node in tree.body
                 if not (isinstance(node, ast.Assign)
                         and any(isinstance(target, ast.Name) and target.id == "MEASUREMENT"
                                 for target in node.targets))]
    return hashlib.sha256(ast.dump(tree).encode()).hexdigest()


def command_measuring(_):
    """The generator's measurement, the Python whose syntax tree the digest
    is of (its form changes between Python's versions), and the digest of
    the generator's code, a line."""
    with open(SELF, encoding="utf-8") as file:
        print(MEASUREMENT, "%d.%d" % sys.version_info[:2], code_digest(file.read()))
    return 0


def command_state(arguments):
    """The archive state the lock list at `--lock` names, held to the one
    its release and index lines make as the engine makes it."""
    print(checked_state(lock_state(arguments.lock), arguments.lock))
    return 0


def command_plan(_):
    """`planned` over JSON in -- the table's text, the archive's versions,
    `only` -- and JSON out: the packages that keep their rows, and the ones
    measured."""
    given = json.load(sys.stdin)
    previous = read_table(given["table"], "the table given") if given["table"] is not None else None
    rows, runs, todo = planned(previous, given["versions"], given["only"])
    json.dump({"keep": sorted({row.package for row in rows}), "runs": sorted(runs), "measure": todo},
              sys.stdout)
    return 0


def command_images(arguments):
    """The machines the list at `--images` names, each with the names it
    installs, as JSON: `read_images` for its tests."""
    with open(arguments.images, encoding="utf-8") as file:
        json.dump(read_images(file.read(), arguments.images), sys.stdout)
    return 0


def command_simulated(_):
    """The packages apt's simulation on stdin installs, each with its
    version, as JSON: `simulated` for its tests."""
    json.dump(simulated(sys.stdin.read()), sys.stdout)
    return 0


def command_installed(arguments):
    """The packages dpkg's status in `--root` holds installed, each with its
    version, as JSON: `installed_in` for its tests."""
    json.dump(installed_in(arguments.root), sys.stdout)
    return 0


def command_candidates(_):
    """`candidates_from` over JSON in -- the packages installed, apt's
    simulations, the index's versions -- and the candidates out, as JSON."""
    given = json.load(sys.stdin)
    json.dump(sorted(candidates_from(given["installed"], given["simulations"], given["index"])), sys.stdout)
    return 0


def command_sealed(arguments):
    """What a process in the base `--base`, `sealed`, can write, as JSON:
    `sealed` for its tests."""
    done = in_the_base("probe-inside", {"base": os.path.abspath(arguments.base)}, arguments.work)
    if done.returncode != 0:
        raise Refused(f"the probe in the base ended {done.returncode}: {done.stderr.decode(errors='replace').strip()}")
    sys.stdout.write(done.stdout.decode(errors="replace"))
    return 0


def command_resolved(arguments):
    """`candidates_of` the base `--base` and the list `--images`, with the
    index's versions -- a name's version -- as JSON in, and the candidates
    out, as JSON."""
    with open(arguments.images, encoding="utf-8") as file:
        images = read_images(file.read(), arguments.images)
    index = {name: {"Version": version} for name, version in json.load(sys.stdin).items()}
    json.dump(sorted(candidates_of(os.path.abspath(arguments.base), images, index, arguments.work)), sys.stdout)
    return 0


def command_remount_flags(arguments):
    """`remount_flags` of the statvfs(3) flags `--kept`."""
    print(remount_flags(arguments.kept))
    return 0


def command_settle(arguments):
    """`settled` for a load and a number of processors."""
    print(settled(arguments.settle, arguments.load, arguments.processors))
    return 0


def command_observe(arguments):
    """One package's programs in a root that is already there: the rows,
    written as a table of one run."""
    run = Run(arguments.run, time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "-", str(arguments.settle),
              str(MEASUREMENT), GENERATOR)
    os.chmod(arguments.work, 0o700)
    control = control_of(arguments.deb)
    try:
        rows = observe_package(control["Package"], control["Version"], arguments.deb,
                               arguments.layer, arguments.work, arguments.settle, run.id)
    except (Malformed, Refused) as error:
        print(f"program-behaviour: {error}", file=sys.stderr)
        return 1
    write_table(Table([], {run.id: run}, sorted(rows)), sys.stdout)
    return 0


def command_roundtrip(_):
    """The table's format held to itself: rows as JSON in, the table written
    and read again, rows as JSON out."""
    given = json.load(sys.stdin)
    runs = {run[0]: Run(*run) for run in given["runs"]}
    rows = [Row(*row) for row in given["rows"]]
    for row in rows:
        if row.run not in runs:
            runs[row.run] = Run(row.run, "-", "-", "-", "-", "-")
    out = io.StringIO()
    write_table(Table([], runs, rows), out)
    table = read_table(out.getvalue(), "the written table")
    json.dump({"runs": sorted(list(run) for run in table.runs.values()),
               "rows": sorted(list(row) for row in table.rows)}, sys.stdout)
    return 0


def command_generate(arguments):
    started = time.time()
    work = os.path.abspath(arguments.work)
    os.makedirs(work, exist_ok=True)
    # The roots below hold Debian's set-user-ID programs, owned by this
    # person's id as the user namespace maps root: no one else may reach them.
    os.chmod(work, 0o700)
    for name in ("mmdebstrap", "strace", "ss", "ip", "unshare", "dbus-daemon", "dbus-monitor",
                 "systemd-tmpfiles", "dpkg-deb", "gpgv", "tar", "cp"):
        tool(name)
    with open(arguments.images, encoding="utf-8") as file:
        images = read_images(file.read(), arguments.images)
    # The release files fetched, laid anew each run: a stopped run's are
    # never read again.
    scratch = os.path.join(work, "archive")
    shutil.rmtree(scratch, ignore_errors=True)
    os.makedirs(scratch)
    state, signed = archive_now(scratch)
    locked = lock_state(arguments.lock)
    if state[0] != [line for line in locked if line.startswith("archive ")][0]:
        raise Refused(f"the archive is at {state[0].split(' ', 1)[1]} now, and {arguments.lock} names "
                      f"{locked[0].split(' ', 1)[1]}: raise the lock (cargo xtask oracle update) and "
                      "generate at once after it")
    # The same state, said in the lock's own lines: a release file of a
    # suite but trixie re-signed since the pin is dated anew, and indexes
    # the same -- its date is no part of the state -- so the table names
    # the state as the lock does, line for line.
    state = locked
    measured = {"archive": state[0], "phases": {}}
    previous = None
    if os.path.exists(arguments.table) and not arguments.all:
        with open(arguments.table, encoding="utf-8") as file:
            previous = read_table(file.read(), arguments.table)
    base = os.path.join(work, "base")
    phase = time.time()
    lay_base(base, signed)
    measured["phases"]["base"] = round(time.time() - phase, 1)
    phase = time.time()
    index = packages_index(base)
    candidates = candidates_of(base, images, index, work)
    measured["machines"] = len(images)
    measured["candidates"] = len(candidates)
    measured["phases"]["resolution"] = round(time.time() - phase, 1)
    phase = time.time()
    debs = os.path.join(work, "debs")
    os.makedirs(debs, exist_ok=True)
    selected, unselected = {}, {}
    with concurrent.futures.ThreadPoolExecutor(16) as pool:
        for name, deb, met in pool.map(lambda name: selection_of(index[name], debs), sorted(candidates)):
            (selected if met else unselected)[name] = deb
    measured["selected"] = len(selected)
    measured["unselected"] = sorted(unselected)
    measured["phases"]["selection"] = round(time.time() - phase, 1)
    run = Run(time.strftime("%Y%m%dT%H%M%SZ", time.gmtime()), time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
              state[0].split(" ", 1)[1], str(arguments.settle), str(MEASUREMENT), GENERATOR)
    run_id = run.id
    rows, runs, todo = planned(previous, {name: index[name]["Version"] for name in selected}, arguments.only)
    runs[run_id] = run
    measured["observed"] = len(todo)
    timings = {}
    phase = time.time()

    def one(name):
        version = index[name]["Version"]
        begun = time.time()
        root = tempfile.mkdtemp(prefix=f"root.{name}.", dir=work)
        try:
            installed, why = install(base, root, name, version, selected[name])
            laid = time.time() - begun
            if installed:
                observed_rows = observe_package(name, version, selected[name], [os.path.join(root, "root")],
                                                work, arguments.settle, run_id)
            else:
                # What it declares holds whether it installs or not.
                observed_rows = declared_rows(name, version, selected[name], run_id)[0]
                observed_rows.add(Row(name, version, "-", "outcome", f"not-installable {why}", run_id))
            looked = time.time() - begun - laid
        finally:
            removed(root)
        return name, observed_rows, laid, looked

    with concurrent.futures.ThreadPoolExecutor(arguments.jobs) as pool:
        try:
            for name, package_rows, laid, looked in pool.map(one, todo):
                rows.update(package_rows)
                timings[name] = (round(laid, 2), round(looked, 2))
                print(f"program-behaviour: {name}: root {laid:.1f} s, observation {looked:.1f} s", file=sys.stderr)
        except BaseException:
            # What is not yet begun is not begun: a run measures tens of
            # packages, and one stopped is run again whole.
            pool.shutdown(wait=True, cancel_futures=True)
            raise
    measured["phases"]["observation"] = round(time.time() - phase, 1)
    measured["timings"] = timings
    measured["total"] = round(time.time() - started, 1)
    table = Table(state, runs, sorted(rows))
    with open(arguments.table, "w", encoding="utf-8") as file:
        write_table(table, file)
    measured["table_bytes"] = os.path.getsize(arguments.table)
    with open(os.path.join(work, "measured.json"), "w", encoding="utf-8") as file:
        json.dump(measured, file, indent=1)
    removed(base)
    shutil.rmtree(scratch, ignore_errors=True)
    return 0


def lay_base(base, signed):
    """Debian's essential and required packages, Recommends off, as every
    image's root (the apt module's ROOT), and systemd, which every image
    boots and whose tmpfiles.d lay what units take for granted (/run/lock),
    in `base`; held to the release files the state was computed from."""
    removed(base)
    os.makedirs(base)
    sources = []
    for archive, suite in RELEASES:
        sources.append(f"deb {MIRROR}{archive} {suite} {' '.join(COMPONENTS)}")
    said = open(os.path.join(os.path.dirname(base), "mmdebstrap.log"), "w+b")
    strap = subprocess.Popen(
        ["nice", "-n", "19", tool("mmdebstrap"), "--mode=unshare", "--variant=minbase", "--format=tar",
         "--aptopt=APT::Install-Recommends \"false\"", "--skip=cleanup/apt/lists", "--include=systemd",
         "trixie", "-", *sources],
        stdout=subprocess.PIPE, stderr=said)
    unpack = subprocess.run(
        [tool("unshare"), "--map-root-user", "--map-auto", tool("tar"), "--same-owner", "--numeric-owner",
         "-xpf", "-", "-C", base, "--exclude=./dev/*"], stdin=strap.stdout, capture_output=True,
        timeout=3600, check=False)
    strap.stdout.close()
    strapped = strap.wait(timeout=3600)
    said.seek(0)
    if strapped != 0 or unpack.returncode != 0:
        raise Refused(f"the base root could not be laid: {said.read().decode(errors='replace')[-2000:]}"
                      f"{unpack.stderr.decode(errors='replace')[-500:]}")
    said.close()
    lists = os.path.join(base, "var/lib/apt/lists")
    for url, data in signed.items():
        name = url.removeprefix("http://").replace("/", "_")
        with open(os.path.join(lists, name), "rb") as file:
            if file.read() != data:
                raise Refused(f"the base root's {name} is not the release file the state was computed from: "
                              "the archive moved while it was laid; raise the lock and generate again")


def packages_index(base):
    """The package indexes apt verified in the base root, merged: each
    name's highest version."""
    lists = os.path.join(base, "var/lib/apt/lists")
    index = {}
    for name in sorted(os.listdir(lists)):
        if not name.endswith("_binary-amd64_Packages"):
            continue
        archive = "debian-security" if "debian-security" in name else "debian"
        with open(os.path.join(lists, name), encoding="utf-8", errors="replace") as file:
            for fields in stanzas(file.read()):
                fields["Archive"] = archive
                held = index.get(fields["Package"])
                if held is None or compared_versions(fields["Version"], held["Version"]) > 0:
                    index[fields["Package"]] = fields
    return index


# A line of the list of what each example machine installs: the machine,
# `<project>/<machine file>`, a tab, and the names it installs, sorted, a
# space apart -- each a package name as Debian policy writes one (5.6.1).
IMAGE_LINE = re.compile(r"^([a-z0-9][a-z0-9-]*/[A-Za-z0-9][A-Za-z0-9._-]*)\t([a-z0-9][a-z0-9+.-]+(?: [a-z0-9][a-z0-9+.-]+)*)$")


def read_images(text, where):
    """The machines the list `text` names, in order, each with the names it
    installs; a line out of the list's form -- or a machine named twice, or
    names not sorted or said twice, which the list's writer never writes --
    refused with where it is."""
    images = []
    for number, line in enumerate(text.split("\n"), 1):
        if not line or line.startswith("#"):
            continue
        match = IMAGE_LINE.match(line)
        if not match:
            raise Malformed(f"{where}:{number}: a line is a machine, a tab and the packages it installs, "
                            f"a space apart: `{escaped(line)}`")
        machine, names = match.group(1), match.group(2).split(" ")
        if names != sorted(set(names)):
            raise Malformed(f"{where}:{number}: {machine}'s packages are not each once and sorted")
        if any(machine == known for known, _ in images):
            raise Malformed(f"{where}:{number}: {machine} is named a second time")
        images.append((machine, names))
    if not images:
        raise Malformed(f"{where}: no machine is named")
    return images


# What apt's simulation says of a package it would install: `Inst <name>`,
# the version it replaces in brackets where it replaces one, and its version
# first in the parentheses.
SIMULATED = re.compile(r"^Inst (\S+) (?:\[[^\]]*\] )?\((\S+) ")


def simulated(text):
    """Each package apt's simulation `text` installs, with its version."""
    found = {}
    for line in text.split("\n"):
        match = SIMULATED.match(line)
        if match:
            found[match.group(1).split(":", 1)[0]] = match.group(2)
    return found


def installed_in(root):
    """Each package dpkg's status in `root` holds installed, with its
    version."""
    with open(os.path.join(root, "var/lib/dpkg/status"), encoding="utf-8", errors="replace") as file:
        return {fields["Package"]: fields["Version"] for fields in stanzas(file.read())
                if fields.get("Status", "").endswith(" installed")}


def candidates_from(installed, simulations, index):
    """The candidates: every package `installed` holds, and every package
    one of apt's `simulations` installs -- each at the version the
    archive's `index` (a name's version) names, or the run is refused: the
    base and the index are of one state."""
    candidates = dict(installed)
    for said in simulations:
        candidates.update(simulated(said))
    moved = sorted(f"{name} {version}" for name, version in candidates.items() if index.get(name) != version)
    if moved:
        raise Refused(f"the base or apt took a version the archive's index does not name: {', '.join(moved[:10])}")
    return set(candidates)


def candidates_of(base, images, index, work):
    """The candidates of the machines `images` names: the base's packages,
    and each machine's names resolved in the base by apt's simulation, as
    its image's package steps install them -- Depends and Pre-Depends
    only. apt stands in here for atomos's own resolver
    (`atomos_engine::resolve`), which installs an image step by step: the
    two agree on what a name depends on, and may choose differently between
    the alternatives of a relation or the providers of a virtual package
    (atomos takes the first installable alternative, and of providers the
    one of the highest Priority, then by name)."""
    simulations = []
    for machine, names in images:
        done = in_the_base("resolve-inside", {"base": base, "names": names}, work)
        said = done.stdout.decode(errors="replace")
        if done.returncode == UNSEALED:
            raise Refused(f"the base is not sealed for apt: {done.stderr.decode(errors='replace').strip()[-500:]}")
        if done.returncode != 0:
            refused = [line for line in said.split("\n") if line.startswith("E:") or " : " in line]
            raise Refused(f"{machine}: its packages do not resolve in the base: "
                          f"{'; '.join(refused[:5]) or done.stderr.decode(errors='replace').strip()[-500:]}")
        simulations.append(said)
    return candidates_from(installed_in(base), simulations,
                           {name: fields["Version"] for name, fields in index.items()})


# How `resolve-inside` ends where the base cannot be sealed: apt-get(8)
# ends 0 or 100, so the base's fault is never read as a machine's names'.
UNSEALED = 3


def in_the_base(step, job, work):
    """The internal command `step` of this generator over `job`, in a user
    and mount namespace of its own, as the person running it is root there:
    how it ended, and what it said on either output."""
    job_path = os.path.join(work, f"{step}.json")
    with open(job_path, "w", encoding="utf-8") as file:
        json.dump(job, file)
    try:
        return subprocess.run(
            ["nice", "-n", "19", "timeout", "--signal=KILL", "600", tool("unshare"), "--map-root-user",
             "--map-auto", "--mount", "--fork", "--kill-child", sys.executable, "-I", SELF, step, job_path],
            stdin=subprocess.DEVNULL, capture_output=True, start_new_session=True, timeout=660, check=False)
    finally:
        os.remove(job_path)


def remount_flags(kept):
    """The flags of the remount that makes the base read-only: a bind
    mount's, read-only, and each flag of `kept` -- the base's mount's, as
    statvfs(3) says them -- that a user namespace may not change (mount(2):
    nosuid, nodev, noexec and the access times), as mount(2) names it. The
    access times are said whole -- noatime, relatime, or else strictatime,
    which statvfs(3) has no flag for -- since a remount that names one of
    them, nodiratime among them, is relatime unless it says otherwise."""
    atime = MS_NOATIME if kept & os.ST_NOATIME else MS_RELATIME if kept & os.ST_RELATIME else MS_STRICTATIME
    return MS_REMOUNT | MS_BIND | MS_RDONLY | atime | sum(
        flag for statvfs, flag in ((os.ST_NOSUID, MS_NOSUID), (os.ST_NODEV, MS_NODEV), (os.ST_NOEXEC, MS_NOEXEC),
                                   (os.ST_NODIRATIME, MS_NODIRATIME)) if kept & statvfs)


def sealed(base):
    """This process's mount namespace rooted at `base` (`entered`), mounted
    read-only, with a /tmp of the namespace's own: nothing it runs writes
    the base -- every package's root after it -- and a write tried fails
    rather than change it; refused where the base cannot be so."""
    try:
        entered(base)
    except OSError as error:
        raise Refused(f"entering the base {base}: {error.strerror}: {os.strerror(error.errno)}") from None
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.mount(None, b"/", None, remount_flags(os.statvfs("/").f_flag), None) != 0:
        raise Refused(f"making the base read-only: {os.strerror(ctypes.get_errno())}")
    # apt writes a release file's signed message to /tmp as it reads it: a
    # /tmp of this namespace's own, which nothing keeps.
    if libc.mount(b"tmpfs", b"/tmp", b"tmpfs", MS_NOSUID | MS_NODEV, b"mode=1777") != 0:
        raise Refused(f"mounting /tmp over the base: {os.strerror(ctypes.get_errno())}")


def resolve_inside(job_path):
    """In a user and mount namespace of its own: the base `sealed`, and
    apt's simulation of installing the names, Recommends off, written to
    standard output."""
    with open(job_path, encoding="utf-8") as file:
        job = json.load(file)
    os.environ["PATH"] = PATH
    try:
        sealed(job["base"])
    except Refused as error:
        print(f"program-behaviour: {error}", file=sys.stderr)
        return UNSEALED
    simulation = subprocess.run(
        ["/usr/bin/env", "-i", "PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C.UTF-8", "apt-get", "install",
         "--simulate", "-q", "--no-install-recommends", "-o", "Debug::NoLocking=1", "-o",
         "Dir::Cache::pkgcache=", "-o", "Dir::Cache::srcpkgcache=", *job["names"]],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=540, check=False)
    sys.stdout.write(simulation.stdout.decode(errors="replace"))
    return simulation.returncode


def probe_inside(job_path):
    """For the tests, in a user and mount namespace of its own: the base
    `sealed`, and a file made at its top and in its /tmp, each said made or
    refused with the error's name, as JSON."""
    with open(job_path, encoding="utf-8") as file:
        job = json.load(file)
    sealed(job["base"])
    said = {}
    for path in ("/probe", "/tmp/probe"):
        try:
            os.close(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644))
            said[path] = "made"
        except OSError as error:
            said[path] = errno.errorcode.get(error.errno, str(error.errno))
    json.dump(said, sys.stdout)
    return 0


def selection_of(fields, debs):
    """The package fetched and held to its index's SHA-256, and whether it
    is selected."""
    deb = os.path.join(debs, os.path.basename(fields["Filename"]))
    if not os.path.exists(deb) or hashlib.sha256(open(deb, "rb").read()).hexdigest() != fields["SHA256"]:
        archive = fields["Archive"]
        data = fetch(f"{MIRROR}{archive}/{fields['Filename']}")
        if hashlib.sha256(data).hexdigest() != fields["SHA256"]:
            raise Refused(f"{fields['Filename']} is not the package its index names")
        with open(deb + ".part", "wb") as file:
            file.write(data)
        os.rename(deb + ".part", deb)
    files = surfaces_of(deb)
    units, _, _, activations, owned = package_surfaces(files, deb)
    return fields["Package"], deb, criteria(fields, units, activations, owned)


# How install-inside ends where the package is not installed: apt or dpkg
# refused it, a fact of the package's; or the archives could not be
# fetched, or the root not laid, a fault of the machine's.
NOT_INSTALLABLE = 1
INSTALL_FAULT = 3
# What apt says where the mirror, not the package, failed.
FETCH_FAULTS = ("E: Failed to fetch", "E: Unable to fetch some archives", "E: Some files failed to download")


def refusal(log):
    """Why apt or dpkg refused a package, from what they said: the first
    maintainer script dpkg says failed, with the script's own last word
    before it; else the first dependency apt could not satisfy; else apt's
    first error -- never `dpkg returned an error code`, which says only
    that one of these came before it."""
    lines = [line.strip() for line in log.split("\n") if line.strip()]
    for index, line in enumerate(lines):
        if line.startswith("dpkg: error processing"):
            failed = lines[index + 1] if index + 1 < len(lines) else ""
            said = stable(lines[index - 1]) if index > 0 else ""
            return f"{line} {failed}; its last word: {said}"[:240]
    unmet = [line for line in lines if re.search(r" : (?:Pre-)?Depends: ", line)]
    errors = [line for line in lines if line.startswith("E:")]
    named = unmet[:1] + errors[:1]
    return ("; ".join(named) if named else (lines or ["apt said nothing"])[-1])[:240]


def install(base, root, name, version, deb):
    """The package installed in a reflink copy of the base, by apt, with
    Depends and Pre-Depends only, no service started: whether it was, and
    why not."""
    job = {"base": base, "root": os.path.join(root, "root"), "package": name, "version": version,
           "deb": deb, "log": os.path.join(root, "apt.log")}
    with open(os.path.join(root, "install.json"), "w", encoding="utf-8") as file:
        json.dump(job, file)
    for _ in range(2):
        removed(job["root"])
        done = subprocess.run(
            ["nice", "-n", "19", "timeout", "--signal=KILL", "1500", tool("unshare"), "--map-root-user",
             "--map-auto", "--mount", "--pid", "--ipc", "--uts", "--fork", "--kill-child", sys.executable,
             "-I", SELF, "install-inside", os.path.join(root, "install.json")],
            stdin=subprocess.DEVNULL, capture_output=True, start_new_session=True, timeout=1560, check=False)
        if done.returncode == 0:
            return True, None
        if done.returncode == NOT_INSTALLABLE:
            with open(job["log"], encoding="utf-8", errors="replace") as file:
                return False, refusal(file.read())
    # A fault of the machine's or the generator's -- the mirror out of
    # reach, a copy past its deadline -- is no fact of the package's: twice
    # is the run's to stop at, and nothing of it is kept.
    said = done.stderr.decode(errors="replace").strip()[-500:]
    raise Refused(f"{name}: its root was not laid, twice (status {done.returncode}): {said}")


def install_inside(job_path):
    """The install's body, PID 1 of a user, mount and PID namespace: the
    base copied, the root entered by pivot_root(2), the package and what it
    depends on fetched by apt with the network, then installed -- maintainer
    scripts run -- in a network namespace of its own, without one."""
    with open(job_path, encoding="utf-8") as file:
        job = json.load(file)
    os.environ["PATH"] = PATH
    try:
        return installed_inside(job)
    except (Refused, OSError, subprocess.SubprocessError) as error:
        print(f"program-behaviour: {error}", file=sys.stderr)
        return INSTALL_FAULT


def installed_inside(job):
    """`install_inside`'s work: NOT_INSTALLABLE where apt or dpkg refused
    the package, INSTALL_FAULT where its archives could not be fetched."""
    copied = subprocess.run([tool("cp"), "-a", "--reflink=auto", job["base"], job["root"]],
                            capture_output=True, timeout=600, check=False)
    if copied.returncode != 0:
        raise Refused(f"copying the base: {copied.stderr.decode(errors='replace')}")
    root = job["root"]
    mounted(["-t", "proc", "proc", f"{root}/proc"], "/proc")
    for device in DEVICES:
        open(f"{root}/dev/{device}", "a").close()
        mounted(["--bind", f"/dev/{device}", f"{root}/dev/{device}"], f"/dev/{device}")
    shutil.copyfile("/etc/resolv.conf", f"{root}/etc/resolv.conf")
    with open(f"{root}/usr/sbin/policy-rc.d", "w", encoding="ascii") as file:
        file.write("#!/bin/sh\n# No service starts while a package is installed (M15.30).\nexit 101\n")
    os.chmod(f"{root}/usr/sbin/policy-rc.d", 0o755)
    shutil.copyfile(job["deb"], f"{root}/var/cache/apt/archives/{os.path.basename(job['deb'])}")
    log = open(job["log"], "w+", encoding="utf-8")
    entered(root)
    # What a maintainer script asks of the machine -- its name, `hostname
    # --fqdn` -- answered as a machine answers it, not by the build VM's
    # name, which no file of the root knows; the resolver stays the build
    # VM's until the archives are fetched.
    name_the_namespace()
    named_as_a_machine(resolver=False)
    apt = ["/usr/bin/env", "-i", "PATH=/usr/sbin:/usr/bin:/sbin:/bin", "DEBIAN_FRONTEND=noninteractive",
           "LC_ALL=C.UTF-8", "apt-get", "install", "-y", "-q", "--no-install-recommends", "-o",
           "Dpkg::Use-Pty=0", f"{job['package']}={job['version']}"]
    fetched = subprocess.run(apt + ["--download-only"], stdout=log, stderr=subprocess.STDOUT, timeout=600,
                             check=False)
    if fetched.returncode != 0:
        # The log's path is the machine's, which the entered root does not
        # reach: read through the file it is open as.
        log.flush()
        log.seek(0)
        unfetched = any(line.startswith(FETCH_FAULTS) for line in log)
        return INSTALL_FAULT if unfetched else NOT_INSTALLABLE
    installed = subprocess.run(apt + ["--no-download"], stdout=log, stderr=subprocess.STDOUT, timeout=600,
                               check=False, preexec_fn=lambda: os.unshare(os.CLONE_NEWNET))
    os.unlink("/usr/sbin/policy-rc.d")
    named_as_a_machine()
    return 0 if installed.returncode == 0 else NOT_INSTALLABLE


# What a Debian machine has that no package makes -- its name, its hosts
# file, a resolver's configuration -- fixed, so that a root says the same on
# every build VM and `localhost` resolves as on an image. 192.0.2.53 is a
# documentation address (RFC 5737), which nothing answers in the namespace.
HOSTNAME = "localhost"
HOSTS = ("127.0.0.1\tlocalhost\n::1\tlocalhost ip6-localhost ip6-loopback\n"
         "ff02::1\tip6-allnodes\nff02::2\tip6-allrouters\n")
RESOLVER_CONFIGURATION = "nameserver 192.0.2.53\n"


def name_the_namespace():
    """This UTS namespace named as the roots' machines are, not as the
    build VM it began with."""
    name = HOSTNAME.encode()
    if ctypes.CDLL(None, use_errno=True).sethostname(name, len(name)) != 0:
        raise Refused(f"naming the namespace: {os.strerror(ctypes.get_errno())}")


def named_as_a_machine(resolver=True):
    """The entered root's /etc/hostname, /etc/hosts and -- with `resolver`
    -- /etc/resolv.conf as a machine's -- no package ships them -- but where
    a package made one a link of its own, as systemd-resolved does
    /etc/resolv.conf."""
    files = [("/etc/hostname", HOSTNAME + "\n"), ("/etc/hosts", HOSTS)]
    if resolver:
        files.append(("/etc/resolv.conf", RESOLVER_CONFIGURATION))
    for path, content in files:
        if os.path.islink(path):
            continue
        with open(path, "w", encoding="ascii") as file:
            file.write(content)


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    commands = parser.add_subparsers(dest="command", required=True)
    generate = commands.add_parser("generate", help="measure every selected package and write the table")
    generate.add_argument("--work", required=True, help="a scratch directory on a filesystem with reflinks")
    generate.add_argument("--table", default=TABLE)
    generate.add_argument("--lock", default=LOCK)
    generate.add_argument("--images", default=IMAGES, help="what each example machine installs, by name")
    generate.add_argument("--jobs", type=int, default=12)
    generate.add_argument("--settle", type=float, default=SETTLE)
    generate.add_argument("--all", action="store_true", help="measure packages the table holds as well")
    generate.add_argument("--only", nargs="*", help="measure only these packages")
    observe = commands.add_parser("observe", help="one package's programs in a root that is there")
    observe.add_argument("--deb", required=True)
    observe.add_argument("--layer", action="append", required=True, help="a layer of the root, topmost first")
    observe.add_argument("--work", required=True)
    observe.add_argument("--settle", type=float, default=SETTLE)
    observe.add_argument("--run", default="observed")
    commands.add_parser("roundtrip", help="the table's format, JSON rows in and out")
    commands.add_parser("measuring", help="the generator's measurement and the digest of its code")
    state = commands.add_parser("state", help="the archive state a lock list names, held to its lines")
    state.add_argument("--lock", default=LOCK)
    commands.add_parser("plan", help="which packages keep their rows and which are measured, JSON in and out")
    images = commands.add_parser("images", help="the machines a list names and what each installs, as JSON")
    images.add_argument("--images", default=IMAGES)
    commands.add_parser("simulated", help="the packages apt's simulation on stdin installs, as JSON")
    installed = commands.add_parser("installed", help="the packages dpkg's status in a root holds, as JSON")
    installed.add_argument("--root", required=True)
    commands.add_parser("candidates", help="the candidates of what is installed and apt's simulations, JSON in and out")
    probe = commands.add_parser("sealed", help="what a process can write in a base sealed as apt's "
                                                "simulation runs in, as JSON")
    probe.add_argument("--base", required=True)
    probe.add_argument("--work", required=True)
    resolved = commands.add_parser("resolved", help="the candidates of a base and a list's machines, the index's "
                                                    "versions as JSON in")
    resolved.add_argument("--base", required=True)
    resolved.add_argument("--images", required=True)
    resolved.add_argument("--work", required=True)
    remount = commands.add_parser("remount-flags", help="the flags of the base's read-only remount, of its mount's")
    remount.add_argument("--kept", type=int, required=True, help="the base's mount's flags, as statvfs(3) says them")
    settle = commands.add_parser("settle", help="the settle a program is given at a load")
    settle.add_argument("--settle", type=float, default=SETTLE)
    settle.add_argument("--load", type=float, required=True)
    settle.add_argument("--processors", type=int, required=True)
    for name in ("inside", "launch", "install-inside", "resolve-inside", "probe-inside"):
        internal = commands.add_parser(name)
        internal.add_argument("path")
    arguments = parser.parse_args(argv)
    try:
        if arguments.command == "generate":
            return command_generate(arguments)
        if arguments.command == "observe":
            return command_observe(arguments)
        if arguments.command == "roundtrip":
            return command_roundtrip(arguments)
        if arguments.command in ("measuring", "state", "plan", "images", "simulated", "installed", "candidates",
                                 "sealed", "resolved", "remount-flags", "settle"):
            return {"measuring": command_measuring, "state": command_state, "plan": command_plan,
                    "images": command_images, "simulated": command_simulated,
                    "installed": command_installed, "candidates": command_candidates,
                    "sealed": command_sealed, "resolved": command_resolved,
                    "remount-flags": command_remount_flags,
                    "settle": command_settle}[arguments.command](arguments)
        if arguments.command == "inside":
            return inside(arguments.path)
        if arguments.command == "launch":
            return launch(arguments.path)
        if arguments.command == "resolve-inside":
            return resolve_inside(arguments.path)
        if arguments.command == "probe-inside":
            return probe_inside(arguments.path)
        return install_inside(arguments.path)
    except (Malformed, Refused) as error:
        print(f"program-behaviour: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
