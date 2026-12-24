# SPDX-License-Identifier: Apache-2.0
"""Adopted code: its upstream's releases as work items, and its record written (decision 0125).

Adopted code is another project's code taken into a crate of atomos's own and
held to the whole standard there -- never a copy kept as it was published,
which CONTRIBUTING §5d rule 47 leaves no room for (decision 0149) -- and
compatible with nothing upstream. What is kept of the source is a list:
ci/adopted.tsv names each adopted crate, the upstream crate and the version it
was taken from, and the version its code follows now, with that .crate file's
checksum; ci/adopted/<upstream>.sha256 is the SHA-256 of every upstream file
the crate's code follows, at that version, as sha256sum writes it; the crate's
ATTRIBUTION.md names the same files. A file the release's .crate does not
carry -- one of the repository beside the crate, as s3s's unpublished
generator, codegen/, is to s3s (decision 0348) -- is named by its path from
the crate's own directory, ../ first, and read from the repository at the
commit the release was packaged from, which the .crate's
.cargo_vcs_info.json names with the crate's place in it.

The `deps` stage judges that record, offline, in the CI driver
(crates/atomos-ci/src/adopted.rs, `cargo xtask adopted`): whether it agrees
with itself, and the advisories of the run's snapshot against the versions
followed. This script keeps what is no check of the tree:

  adopted.py record <root> <upstream>-<version>.crate
                            ci/adopted/<upstream>.sha256 written from the
                            .crate, once its SHA-256 is the checksum
                            ci/adopted.tsv names

A newer upstream release is a work item, not a failure of the tree. A
scheduled job outside the stages asks for it:

  adopted.py watch <root> <items.tsv>
                            asks crates.io for every release after the
                            version followed and keeps <items.tsv>, the open
                            work items: each release read against the one
                            before it, dated when first found, due 14 days
                            later, or 2 where a line it changes in a followed
                            file or its changelog speaks of security or is a
                            safety comment, or where the version followed is
                            yanked, not the file recorded, or recorded with
                            files not its own; a line OPENED, RAISED,
                            OVERDUE, CLOSED or WITHDRAWN for each item whose
                            state changed

Before it reads anything it asks itself the cases in FIXED, and answers with
lines starting FAIL instead where one is wrong, and exits 1. Exit 0 with the
lines said, 2 where what it reads could not be read or crates.io not be
asked -- never a silent pass on an outage, and an items file left as it was.
"""

import collections
import datetime
import difflib
import gzip
import hashlib
import io
import json
import os
import posixpath
import re
import sys
import tarfile
import urllib.error
import urllib.request

INDEX = "https://index.crates.io"
DOWNLOAD = "https://static.crates.io/crates"
# Where a repository's file is read at a commit: GitHub's raw files, the one
# host the upstreams followed beside their crates keep their repositories on.
RAW = "https://raw.githubusercontent.com"
GITHUB = re.compile(r'^repository\s*=\s*"https://github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(\.git)?/?"\s*$', re.MULTILINE)
COMMIT = re.compile(r"[0-9a-f]{40}")
# A generic client name: nothing of the person running it goes out.
AGENT = "atomos-ci-upstream-watch"
TIMEOUT = 60
VERSION = re.compile(r"(\d+)\.(\d+)\.(\d+)(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?")
SHA256 = re.compile(r"[0-9a-f]{64}")
# A changelog at the root of a .crate, by the names crates give theirs
# (rustix's CHANGES.md, rug's RELEASES.md, calloop's CHANGELOG.md).
CHANGELOG = re.compile(r"(CHANGELOG|CHANGES|RELEASES|NEWS|HISTORY)(\.[A-Za-z]+)?", re.IGNORECASE)
# What makes a release urgent, where a line it adds or removes says it: the
# three words of decision 0125's change, and the names of an advisory --
# unsoundness and undefined behaviour as RustSec words them, a vulnerability
# and the memory errors advisories name, an advisory's identifier
# (RustSec's, GitHub's, a CVE). The memory errors' words fire on none of the
# changed lines of rustix's 15 releases after 1.0.0 or rug's four after
# 1.27.0 (measurement 0178).
SECURITY = re.compile(
    r"\b(security|soundness|unsound(ness)?|undefined behaviou?r|vulnerab\w*|use[- ]after[- ]free"
    r"|out[- ]of[- ]bounds|double[- ]free|memory[- ]safety|buffer overflow|data race|CVE|RUSTSEC|GHSA)\b",
    re.IGNORECASE,
)
# And a changed comment that justifies unsafe code -- `// SAFETY:` as rustix
# writes it, `// Safety:` as rug does, a `# Safety` section of a function's
# documentation: a soundness fix changes the reasoning beside the unsafe code
# it fixes, whether or not its author says the word. Measured on rustix's 15
# releases after 1.0.0 (2026-12-22): the words alone fire on one, a
# documentation line, and miss both soundness fixes (1.0.8's `setns`,
# 1.1.6's extended attributes, RUSTSEC-2026-0486); a changed safety comment
# fires on four, both of them among the four (measurement 0178).
SAFETY_COMMENT = re.compile(r"(//|/\*)[/!*]?\s*(#\s*)?safety\b", re.IGNORECASE)
# Days from an item's finding to its deadline, by its urgency.
DAYS = {"security": 2, "routine": 14}
# An item of the watch: when it was first found and when it is due, its
# urgency, whether the job has said it opened or overdue, the adopting crate,
# the upstream crate, the version, and the work.
Item = collections.namedtuple(
    "Item", "found deadline urgency told directory upstream version what"
)
ITEMS_HEADER = """\
# Adopted code's upstream releases, the open work items (decision 0125,
# changed 2026-12-22), kept by ci/adopted.py watch -- not a gate.
# Each line: the day first found, the deadline, the urgency (security, 2
# days; routine, 14), what the job has said of it (opened, overdue), the
# adopting crate, the upstream crate, the version, a tab, the work.
"""


def registry(root):
    """ci/adopted.tsv's rows: directory, upstream, base, follows, checksum."""
    rows = []
    for line in open(os.path.join(root, "ci/adopted.tsv"), encoding="utf-8"):
        line = line.rstrip("\n")
        if not line or line.startswith("#"):
            continue
        # A debt's and a grant's columns, which the driver's rule C-LISTS-1
        # holds (CONTRIBUTING §10), passed over.
        fields = [field for field in line.split("\t") if not field.startswith(("until: ", "row: ", "granted: "))]
        if len(fields) != 6 or not fields[5].strip():
            raise ValueError(f"ci/adopted.tsv: {line!r} has {len(fields)} fields, not 5 and why")
        rows.append(fields[:5])
    return rows


def kept(path):
    """A .sha256 file: each kept upstream file's path and its SHA-256."""
    files = {}
    for line in open(path, encoding="utf-8"):
        digest, name = line.rstrip("\n").split("  ", 1)
        if not SHA256.fullmatch(digest):
            raise ValueError(f"{path}: {digest!r} is no SHA-256")
        files[name] = digest
    return files


def version_key(text):
    """A version's order, or None for a pre-release or no version at all: a
    pre-release is no release to follow."""
    match = VERSION.fullmatch(text)
    if not match or match.group(4):
        return None
    return tuple(int(part) for part in match.group(1, 2, 3))


def newer(entries, follows):
    """The index's entries (dicts with `vers`, `cksum`, `yanked`) released
    after `follows`, oldest first: neither yanked nor a pre-release."""
    floor = version_key(follows)
    found = []
    for entry in entries:
        key = version_key(entry.get("vers", ""))
        if key is None or entry.get("yanked") or floor is None or key <= floor:
            continue
        found.append((key, entry))
    return [entry for _key, entry in sorted(found, key=lambda pair: pair[0])]


def followed(entries, follows, checksum):
    """What is wrong with the version followed, as crates.io's index lists
    it -- not there, yanked, or another file than the checksum recorded --
    or None."""
    found = [entry for entry in entries if entry.get("vers") == follows]
    if not found:
        return f"{follows} is no release crates.io's index lists"
    if found[0].get("yanked"):
        return f"{follows} is yanked"
    if found[0].get("cksum") != checksum:
        return f"{follows}'s .crate has the checksum {found[0].get('cksum')}, not the {checksum} ci/adopted.tsv records"
    return None


def crate_contents(data):
    """A .crate file's bytes: its files, by their paths inside the crate, and
    their bytes; ValueError for anything but a directory or a regular file."""
    files = {}
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
        for member in archive.getmembers():
            if member.isdir():
                continue
            if not member.isfile():
                raise ValueError(f"{member.name} is no regular file")
            if "/" not in member.name:
                raise ValueError(f"{member.name} is outside the crate's one directory")
            files[member.name.split("/", 1)[1]] = archive.extractfile(member).read()
    return files


def outside(path):
    """Whether `path`, as a .sha256 file names it, is a file of the
    repository beside the crate: written from the crate's own directory,
    ../ first."""
    return path.startswith("../")


def repository_files(fetch, files, paths):
    """The files of `paths` outside the crate, by their paths, read through
    `fetch` from the repository at the commit the release was packaged from:
    `files` the release's .crate's, whose .cargo_vcs_info.json names the
    commit and the crate's place in the repository, and whose Cargo.toml
    names the repository. A file the repository does not hold at that commit
    is absent, as a file a release removed is; ValueError where the .crate
    does not say where it came from, or a path leaves the repository."""
    wanted = sorted(path for path in paths if outside(path))
    if not wanted:
        return {}
    try:
        vcs = json.loads(files[".cargo_vcs_info.json"])
        commit, place = vcs["git"]["sha1"], vcs.get("path_in_vcs", "")
    except (KeyError, TypeError, ValueError):
        raise ValueError("the .crate names no commit it was packaged from (.cargo_vcs_info.json)") from None
    found = GITHUB.search(files.get("Cargo.toml", b"").decode("utf-8", errors="replace"))
    if not COMMIT.fullmatch(str(commit)) or not found:
        raise ValueError("the .crate names no commit of a repository on GitHub it was packaged from")
    owner, name = found.group(1), found.group(2)
    read = {}
    for path in wanted:
        resolved = posixpath.normpath(posixpath.join(place, path))
        if resolved.startswith("..") or resolved.startswith("/"):
            raise ValueError(f"{path} leaves the repository the crate is {place or 'the root'} of")
        try:
            read[path] = fetch(f"{RAW}/{owner}/{name}/{commit}/{resolved}")
        except FileNotFoundError:
            continue
    return read


def release_files(fetch, upstream, version, checksum, paths):
    """A release's files: its .crate's, once its SHA-256 is `checksum`, and
    those of `paths` outside the crate, from its repository."""
    files = crate_contents(fetch_crate(fetch, upstream, version, checksum))
    files.update(repository_files(fetch, files, paths))
    return files


def digests(files):
    """Each file's SHA-256, by its path."""
    return {name: hashlib.sha256(data).hexdigest() for name, data in files.items()}


def changed_lines(old, new):
    """The lines a release removed from a file and added to it, in that
    order hunk by hunk: `old` and `new` the file's bytes before and after,
    None where it was not there."""
    before = old.decode("utf-8", errors="replace").splitlines() if old is not None else []
    after = new.decode("utf-8", errors="replace").splitlines() if new is not None else []
    lines = []
    matcher = difflib.SequenceMatcher(None, before, after, autojunk=False)
    for tag, start, end, new_start, new_end in matcher.get_opcodes():
        if tag != "equal":
            lines += before[start:end] + after[new_start:new_end]
    return lines


def one_line(text):
    """`text` with every control character -- a tab, a line break -- made a
    space: a line of an upstream's file goes into a tab-separated line."""
    return "".join(" " if ord(character) < 32 or ord(character) == 127 else character for character in text)


def security_evidence(sections):
    """The first changed line that speaks of security or of the safety of
    unsafe code, as `path: line` (cut to 120 characters, on one line), or
    None: `sections` each a path and the lines a release changed in it."""
    for path, lines in sections:
        for line in lines:
            if SECURITY.search(line) or SAFETY_COMMENT.search(line):
                return one_line(f"{path}: {line.strip()[:120]}")
    return None


def assess(directory, upstream, version, paths, before, release):
    """A release's work item: its key, its urgency and the work. `paths` the
    upstream paths the crate follows, `before` the files of the release
    before it -- the version followed, for the first -- and `release` its
    own: each release is read for what it changed itself, so that what one
    said is not said again of every release after it."""
    touched = sorted(path for path in paths if before.get(path) != release.get(path))
    sections = [(path, changed_lines(before.get(path), release.get(path))) for path in touched]
    sections += [
        (path, changed_lines(before.get(path), release[path]))
        for path in sorted(release)
        if CHANGELOG.fullmatch(path)
    ]
    evidence = security_evidence(sections)
    if touched:
        what = (
            f"{upstream} {version} changes {len(touched)} file(s) {directory} follows "
            f"({', '.join(touched)}): read them for what {directory} has to take over, then follow "
            f"{version} (ci/adopted.tsv, adopted.py record)"
        )
    else:
        what = (
            f"{upstream} {version} changes no file {directory} follows: "
            f"follow it (ci/adopted.tsv, adopted.py record)"
        )
    if evidence:
        what += f"; it speaks of security ({evidence})"
    return (directory, upstream, version), "security" if evidence else "routine", what


def fetch_crate(fetch, upstream, version, checksum):
    """A release's .crate through `fetch`, once its SHA-256 is `checksum`."""
    data = fetch(f"{DOWNLOAD}/{upstream}/{upstream}-{version}.crate")
    if hashlib.sha256(data).hexdigest() != checksum:
        raise ValueError(f"{upstream}-{version}.crate is not the file of checksum {checksum}")
    return data


def survey(rows, kept_files, fetch):
    """The work the upstream releases make, as a list of (key, urgency,
    work), and the crates whose releases could not be read, as (directory,
    upstream): `rows` ci/adopted.tsv's, `kept_files` each upstream's kept
    paths and their SHA-256, `fetch` what reads a URL's bytes."""
    found, unread = [], set()
    for directory, upstream, _base, follows, checksum in rows:
        raw = fetch(f"{INDEX}/{index_path(upstream)}").decode("utf-8")
        entries = [json.loads(line) for line in raw.splitlines() if line.strip()]
        wrong = followed(entries, follows, checksum)
        # A version followed that is yanked is still the file recorded, and
        # the releases after it are read against it; one crates.io does not
        # list as recorded is no base to read against.
        if wrong and not wrong.endswith("is yanked"):
            unread.add((directory, upstream))
            found.append(((directory, upstream, follows), "security",
                          f"{directory} follows {upstream} {follows}, and {wrong}: read why upstream withdrew "
                          f"or changed it, take over what matters, and follow a release that stands"))
            continue
        # What the offline check cannot see: the files recorded as followed
        # are that version's, as adopted.py record writes them.
        recorded = kept_files[upstream]
        base = release_files(fetch, upstream, follows, checksum, recorded)
        base_digests = digests(base)
        unlike = sorted(path for path, digest in recorded.items() if base_digests.get(path) != digest)
        problems = [wrong] if wrong else []
        if unlike:
            problems.append(
                f"ci/adopted/{upstream}.sha256 holds {len(unlike)} file(s) not as {follows} has them "
                f"({', '.join(unlike)}), so {follows} was recorded without being read"
            )
        if problems:
            found.append(((directory, upstream, follows), "security",
                          f"{directory} follows {upstream} {follows}, and {'; and '.join(problems)}: read why, "
                          f"take over what matters, and record a release that stands (adopted.py record)"))
        before = base
        for entry in newer(entries, follows):
            release = release_files(fetch, upstream, entry["vers"], entry["cksum"], recorded)
            found.append(assess(directory, upstream, entry["vers"], recorded, before, release))
            before = release
    return found, unread


def merge(previous, current, follows, unread, today):
    """The items after a survey, sorted, and what changed, as (word, item):
    `previous` the items kept by key, `current` the survey's (key, urgency,
    work), `follows` the version each (directory, upstream) follows now,
    `unread` the (directory, upstream) whose releases could not be read,
    `today` the date. An item keeps the day it was first found and its
    deadline; one found urgent later is due in two days at the latest; one
    past its deadline is said overdue once. One the survey no longer finds is
    closed where the version followed has reached it, withdrawn where it has
    not -- a release upstream yanked -- and kept as it was where its crate's
    releases could not be read."""
    items, said, seen = [], [], set()

    def overdue(item):
        if item.deadline < today and item.told != "overdue":
            item = item._replace(told="overdue")
            said.append(("OVERDUE", item))
        return item

    for key, urgency, what in current:
        seen.add(key)
        what = one_line(what)
        old = previous.get(key)
        if old is None:
            item = Item(today, today + datetime.timedelta(days=DAYS[urgency]), urgency, "opened", *key, what)
            said.append(("OPENED", item))
        elif urgency == "security" and old.urgency == "routine":
            deadline = min(old.deadline, today + datetime.timedelta(days=DAYS["security"]))
            item = old._replace(deadline=deadline, urgency=urgency, what=what)
            said.append(("RAISED", item))
        else:
            # The stricter of the two stays: evidence once found is not
            # unfound by a later reading.
            item = old._replace(what=what)
        items.append(overdue(item))
    for key, item in sorted(previous.items()):
        if key in seen:
            continue
        crate = key[:2]
        if crate in unread:
            items.append(overdue(item))
        elif crate not in follows or version_key(item.version) <= version_key(follows[crate]):
            said.append(("CLOSED", item))
        else:
            said.append(("WITHDRAWN", item))
    return sorted(items, key=lambda item: (item.deadline, item[4:7])), said


def format_items(items):
    """The items file's text."""
    lines = [
        "\t".join([item.found.isoformat(), item.deadline.isoformat(), *item[2:]]) for item in items
    ]
    return ITEMS_HEADER + "".join(line + "\n" for line in lines)


def parse_items(text):
    """The items of an items file's text, by key."""
    items = {}
    for line in text.splitlines():
        if not line or line.startswith("#"):
            continue
        fields = line.split("\t")
        if len(fields) != 8 or fields[2] not in DAYS or fields[3] not in ("opened", "overdue"):
            raise ValueError(f"an items file's line {line!r} is not 8 fields of an item")
        item = Item(datetime.date.fromisoformat(fields[0]), datetime.date.fromisoformat(fields[1]), *fields[2:])
        items[item[4:7]] = item
    return items


def index_path(crate):
    """Where crates.io's sparse index keeps a crate's entries."""
    name = crate.lower()
    if len(name) <= 2:
        return f"{len(name)}/{name}"
    if len(name) == 3:
        return f"3/{name[0]}/{name}"
    return f"{name[:2]}/{name[2:4]}/{name}"


def make_crate(name, version, files):
    """A .crate's bytes, as crates.io serves one: a gzip of a tar whose
    files sit under `<name>-<version>/`. The cases' own registry."""
    tar = io.BytesIO()
    with tarfile.open(fileobj=tar, mode="w") as archive:
        for inside, data in sorted(files.items()):
            member = tarfile.TarInfo(f"{name}-{version}/{inside}")
            member.size = len(data)
            archive.addfile(member, io.BytesIO(data))
    out = io.BytesIO()
    with gzip.GzipFile(fileobj=out, mode="wb", mtime=0) as packed:
        packed.write(tar.getvalue())
    return out.getvalue()


def fixture_registry():
    """A registry of the cases' own, as the rows, the kept files and a fetch
    that serves it:
    - `lib`, followed at 1.0.0: 1.1.0, whose change to a followed file
      speaks of soundness; 1.2.0, whose changelog alone speaks of a CVE;
      1.3.0, which changes nothing followed and keeps 1.2.0's entry in its
      changelog, as changelogs do, and has a changelog of its own below
      docs/ that speaks of security; 1.4.0, yanked.
    - `old`, followed at 2.0.0, which is yanked, and 2.1.0 after it, which
      changes the one file followed.
    - `gone`, followed at 3.0.0, which the index does not list, and 3.1.0.
    - `rec`, followed at 4.0.0, whose recorded file is not 4.0.0's.
    - `gen`, followed at 5.0.0 for a file of its repository beside the
      crate, `../../codegen/src/ops.rs`, besides one of its own: 5.1.0, the
      breaker, plants a change in that file alone; 5.2.0 changes nothing
      followed; 5.3.0 is packaged from a commit whose repository no longer
      holds the file."""
    soundness = b"// Soundness: a's length checked.\nfn a() {}\n"
    lib = {
        "1.0.0": {"src/a.rs": b"fn a() {}\n", "src/b.rs": b"fn b() {}\n", "CHANGES.md": b"# 1.0.0\n"},
        "1.1.0": {"src/a.rs": soundness, "src/b.rs": b"fn b() {}\n", "CHANGES.md": b"# 1.1.0\n# 1.0.0\n"},
        "1.2.0": {"src/a.rs": soundness, "src/b.rs": b"fn b() {}\n",
                  "CHANGES.md": b"# 1.2.0\nFixes CVE-2099-0001.\n# 1.1.0\n# 1.0.0\n"},
        "1.3.0": {"src/a.rs": soundness, "src/b.rs": b"fn b() {}\n", "src/c.rs": b"fn c() {}\n",
                  "CHANGES.md": b"# 1.3.0\n# 1.2.0\nFixes CVE-2099-0001.\n# 1.1.0\n# 1.0.0\n",
                  "docs/CHANGES.md": b"A security fix.\n"},
        "1.4.0": {"src/a.rs": b"fn a() {}\n"},
    }
    old = {"2.0.0": {"src/o.rs": b"fn o() {}\n"}, "2.1.0": {"src/o.rs": b"fn o() { }\n"}}
    gone = {"3.1.0": {"src/g.rs": b"fn g() {}\n"}}
    rec = {"4.0.0": {"src/r.rs": b"fn r() {}\n"}}
    served, index = {}, {"lib": [], "old": [], "gone": [], "rec": []}
    gen, generator = {}, {"5.0.0": b"fn ops() {}\n", "5.1.0": b"fn ops() { routes() }\n",
                          "5.2.0": b"fn ops() { routes() }\n", "5.3.0": None}
    for number, (version, source) in enumerate(generator.items()):
        commit = f"{number}" * 40
        gen[version] = {"src/s.rs": b"fn s() {}\n",
                        "Cargo.toml": b'[package]\nname = "gen"\nrepository = "https://github.com/up/gen"\n',
                        ".cargo_vcs_info.json": json.dumps({"git": {"sha1": commit}, "path_in_vcs": "crates/gen"}).encode()}
        if source is not None:
            served[f"{RAW}/up/gen/{commit}/codegen/src/ops.rs"] = source
    index["gen"] = []
    for name, releases in (("lib", lib), ("old", old), ("gone", gone), ("rec", rec), ("gen", gen)):
        for version, files in releases.items():
            data = make_crate(name, version, files)
            served[f"{DOWNLOAD}/{name}/{name}-{version}.crate"] = data
            yanked = (name, version) in (("lib", "1.4.0"), ("old", "2.0.0"))
            index[name].append({"vers": version, "cksum": hashlib.sha256(data).hexdigest(), "yanked": yanked})
    for name, entries in index.items():
        served[f"{INDEX}/{index_path(name)}"] = "".join(json.dumps(entry) + "\n" for entry in entries).encode()
    rows = [
        ["crates/atomos-lib", "lib", "1.0.0", "1.0.0", index["lib"][0]["cksum"]],
        ["crates/atomos-old", "old", "2.0.0", "2.0.0", index["old"][0]["cksum"]],
        ["crates/atomos-gone", "gone", "3.0.0", "3.0.0", "0" * 64],
        ["crates/atomos-rec", "rec", "4.0.0", "4.0.0", index["rec"][0]["cksum"]],
        ["crates/atomos-gen", "gen", "5.0.0", "5.0.0", index["gen"][0]["cksum"]],
    ]
    kept_files = {"lib": digests({k: v for k, v in lib["1.0.0"].items() if k.startswith("src/")}),
                  "old": digests(old["2.0.0"]), "gone": {"src/g.rs": "0" * 64}, "rec": {"src/r.rs": "1" * 64},
                  "gen": digests({"src/s.rs": gen["5.0.0"]["src/s.rs"],
                                  "../../codegen/src/ops.rs": generator["5.0.0"]})}

    def fetch(url):
        if url not in served:
            raise FileNotFoundError(url)
        return served[url]

    return rows, kept_files, fetch


def raised(function, *args):
    """The text of the ValueError `function(*args)` raises, or None."""
    try:
        function(*args)
    except ValueError as error:
        return str(error)
    return None


DAY = datetime.date(2099, 1, 10)
OPEN_ROUTINE = Item(datetime.date(2099, 1, 1), datetime.date(2099, 1, 15), "routine", "opened", "d", "u", "1.1.0", "w")
OPEN_LATE = Item(datetime.date(2098, 12, 1), datetime.date(2098, 12, 15), "routine", "opened", "d", "u", "1.0.1", "w")
CRATE = ("d", "u")

FIXED = [
    # Releases after the one followed, oldest first; no pre-release, no
    # yanked release, nothing at or before it.
    (
        "newer",
        (
            [
                {"vers": "1.1.8", "cksum": "b", "yanked": False},
                {"vers": "1.1.6", "cksum": "x", "yanked": False},
                {"vers": "1.1.7", "cksum": "a", "yanked": False},
                {"vers": "1.2.0-rc.1", "cksum": "c", "yanked": False},
                {"vers": "1.1.9", "cksum": "d", "yanked": True},
                {"vers": "1.0.10", "cksum": "e", "yanked": False},
                {"vers": "1.10.0", "cksum": "f", "yanked": False},
            ],
            "1.1.6",
        ),
        ["1.1.7", "1.1.8", "1.10.0"],
    ),
    ("newer", ([{"vers": "1.1.6", "cksum": "x", "yanked": False}], "1.1.6"), []),
    # The version followed: listed, not yanked, the file recorded.
    ("followed", ([{"vers": "1.1.6", "cksum": "a", "yanked": False}], "1.1.6", "a"), None),
    ("followed", ([{"vers": "1.1.6", "cksum": "a", "yanked": False}], "1.1.66", "a"),
     "1.1.66 is no release crates.io's index lists"),
    ("followed", ([{"vers": "1.1.6", "cksum": "a", "yanked": True}], "1.1.6", "a"), "1.1.6 is yanked"),
    ("followed", ([{"vers": "1.1.6", "cksum": "b", "yanked": False}], "1.1.6", "a"),
     "1.1.6's .crate has the checksum b, not the a ci/adopted.tsv records"),
    ("index_path", ("rustix",), "ru/st/rustix"),
    ("index_path", ("Cc",), "2/cc"),
    ("index_path", ("syn",), "3/s/syn"),
    ("version_key", ("1.2.3-rc.1",), None),
    ("version_key", ("1.2.3+build",), (1, 2, 3)),
    # A .crate read back: its files under its one directory, by their bytes;
    # one that is not the checksum's refused.
    ("crate_contents", (make_crate("x", "1.0.0", {"src/a.rs": b"a", "Cargo.toml": b"t"}),),
     {"src/a.rs": b"a", "Cargo.toml": b"t"}),
    ("raised", (fetch_crate, lambda _url: b"x", "u", "1.0.0", "0" * 64),
     "u-1.0.0.crate is not the file of checksum " + "0" * 64),
    # The lines removed and added, hunk by hunk; a file new, or gone, whole.
    # A repository's files are read only for paths outside the crate, and
    # only from a .crate that names its commit and its repository, and
    # never past the repository's root.
    ("repository_files", (None, {}, ["src/a.rs"]), {}),
    ("raised", (repository_files, None, {}, ["../x/src/a.rs"]),
     "the .crate names no commit it was packaged from (.cargo_vcs_info.json)"),
    ("raised", (repository_files, None, {".cargo_vcs_info.json": b'{"git": {"sha1": "' + b"a" * 40 + b'"}}',
                                         "Cargo.toml": b'repository = "https://gitlab.com/a/b"\n'},
                ["../x/src/a.rs"]),
     "the .crate names no commit of a repository on GitHub it was packaged from"),
    ("raised", (repository_files, None, {".cargo_vcs_info.json": b'{"git": {"sha1": "' + b"a" * 40 + b'"}, '
                                                                  b'"path_in_vcs": "crates/a"}',
                                         "Cargo.toml": b'repository = "https://github.com/a/b"\n'},
                ["../../../x/src/a.rs"]),
     "../../../x/src/a.rs leaves the repository the crate is crates/a of"),
    ("changed_lines", (b"a\nb\nc\n", b"a\nB\nc\nd\n"), ["b", "B", "d"]),
    ("changed_lines", (None, b"x\n"), ["x"]),
    ("changed_lines", (b"x\n", None), ["x"]),
    ("changed_lines", (b"same\n", b"same\n"), []),
    # The words that make a release urgent, as words, in any case; not
    # within another word.
    ("security_evidence", ([("src/a.rs", ["fn a()", "// Fixes a SOUNDNESS hole"])],),
     "src/a.rs: // Fixes a SOUNDNESS hole"),
    ("security_evidence", ([("CHANGES.md", ["Fixes CVE-2026-1234."])],), "CHANGES.md: Fixes CVE-2026-1234."),
    ("security_evidence", ([("CHANGES.md", ["See RUSTSEC-2026-0486 and GHSA-jh2m-fhpj-3vr7."])],),
     "CHANGES.md: See RUSTSEC-2026-0486 and GHSA-jh2m-fhpj-3vr7."),
    ("security_evidence", ([("src/a.rs", ["// was unsound; undefined behavior reachable"])],),
     "src/a.rs: // was unsound; undefined behavior reachable"),
    ("security_evidence", ([("CHANGES.md", ["Fix a vulnerability: use-after-free in Foo::drop"])],),
     "CHANGES.md: Fix a vulnerability: use-after-free in Foo::drop"),
    ("security_evidence", ([("CHANGES.md", ["An out-of-bounds read, a double free"])],),
     "CHANGES.md: An out-of-bounds read, a double free"),
    ("security_evidence", ([("src/a.rs", ["let secure = 1; // insecurities, cvec, sound, overflowing_add"])],),
     None),
    # A comment that justifies unsafe code, as each upstream spells it; the
    # word elsewhere, not.
    ("security_evidence", ([("src/a.rs", ["        // SAFETY: `getxattr` behaves"])],),
     "src/a.rs: // SAFETY: `getxattr` behaves"),
    ("security_evidence", ([("src/a.rs", ["// Safety: normalized_op2 lives long enough"])],),
     "src/a.rs: // Safety: normalized_op2 lives long enough"),
    ("security_evidence", ([("src/a.rs", ["/// # Safety"])],), "src/a.rs: /// # Safety"),
    ("security_evidence", ([("src/a.rs", ["/* safety: held */"])],), "src/a.rs: /* safety: held */"),
    ("security_evidence", ([("src/a.rs", ["let safety_margin = 2; // the margin", "/// Thread safety"])],), None),
    # Cut to 120 characters, and on one line: a tab of a Markdown table
    # becomes a space.
    ("security_evidence", ([("src/a.rs", ["x" * 200 + " security"])],), "src/a.rs: " + "x" * 120),
    ("security_evidence", ([("CHANGES.md", ["| fix |\tsecurity | x"])],), "CHANGES.md: | fix | security | x"),
    # The survey of the cases' registry: each release read against the one
    # before it -- 1.1.0's followed file speaks of soundness, urgent; 1.2.0's
    # changelog of a CVE, urgent; 1.3.0 keeps that entry and changes nothing
    # followed, routine, a changelog below docs/ no changelog of the crate's;
    # 1.4.0 yanked, nothing. A version followed that is yanked: urgent, and
    # the release after it read all the same. One the index does not list:
    # urgent, nothing read against it, and its crate unread. One whose
    # recorded files are not its own: urgent. A file of the repository
    # beside the crate followed (s3s's generator, decision 0348): the
    # breaker, a change planted in it alone, is a work item that names it;
    # a release that changes nothing followed, routine; one whose
    # repository no longer holds it, a change.
    ("surveyed", (), ([
        (("crates/atomos-lib", "lib", "1.1.0"), "security",
         "lib 1.1.0 changes 1 file(s) crates/atomos-lib follows (src/a.rs): read them for what "
         "crates/atomos-lib has to take over, then follow 1.1.0 (ci/adopted.tsv, adopted.py record); "
         "it speaks of security (src/a.rs: // Soundness: a's length checked.)"),
        (("crates/atomos-lib", "lib", "1.2.0"), "security",
         "lib 1.2.0 changes no file crates/atomos-lib follows: follow it (ci/adopted.tsv, adopted.py "
         "record); it speaks of security (CHANGES.md: Fixes CVE-2099-0001.)"),
        (("crates/atomos-lib", "lib", "1.3.0"), "routine",
         "lib 1.3.0 changes no file crates/atomos-lib follows: follow it (ci/adopted.tsv, adopted.py record)"),
        (("crates/atomos-old", "old", "2.0.0"), "security",
         "crates/atomos-old follows old 2.0.0, and 2.0.0 is yanked: read why, take over what matters, and "
         "record a release that stands (adopted.py record)"),
        (("crates/atomos-old", "old", "2.1.0"), "routine",
         "old 2.1.0 changes 1 file(s) crates/atomos-old follows (src/o.rs): read them for what "
         "crates/atomos-old has to take over, then follow 2.1.0 (ci/adopted.tsv, adopted.py record)"),
        (("crates/atomos-gone", "gone", "3.0.0"), "security",
         "crates/atomos-gone follows gone 3.0.0, and 3.0.0 is no release crates.io's index lists: read why "
         "upstream withdrew or changed it, take over what matters, and follow a release that stands"),
        (("crates/atomos-rec", "rec", "4.0.0"), "security",
         "crates/atomos-rec follows rec 4.0.0, and ci/adopted/rec.sha256 holds 1 file(s) not as 4.0.0 has "
         "them (src/r.rs), so 4.0.0 was recorded without being read: read why, take over what matters, and "
         "record a release that stands (adopted.py record)"),
        (("crates/atomos-gen", "gen", "5.1.0"), "routine",
         "gen 5.1.0 changes 1 file(s) crates/atomos-gen follows (../../codegen/src/ops.rs): read them for what "
         "crates/atomos-gen has to take over, then follow 5.1.0 (ci/adopted.tsv, adopted.py record)"),
        (("crates/atomos-gen", "gen", "5.2.0"), "routine",
         "gen 5.2.0 changes no file crates/atomos-gen follows: follow it (ci/adopted.tsv, adopted.py record)"),
        (("crates/atomos-gen", "gen", "5.3.0"), "routine",
         "gen 5.3.0 changes 1 file(s) crates/atomos-gen follows (../../codegen/src/ops.rs): read them for what "
         "crates/atomos-gen has to take over, then follow 5.3.0 (ci/adopted.tsv, adopted.py record)"),
    ], {("crates/atomos-gone", "gone")})),
    # Items: one new, routine, due in 14 days; one new, urgent, in 2; one
    # kept keeps its day and deadline, its work said anew; one raised is
    # due in 2 days, or by its own deadline where that comes first; one
    # past its deadline said overdue once, and due today not yet.
    ("merge", ({}, [(("d", "u", "1.1.0"), "routine", "w")], DAY),
     ([Item(DAY, datetime.date(2099, 1, 24), "routine", "opened", "d", "u", "1.1.0", "w")], ["OPENED"])),
    ("merge", ({}, [(("d", "u", "1.1.0"), "security", "w")], DAY),
     ([Item(DAY, datetime.date(2099, 1, 12), "security", "opened", "d", "u", "1.1.0", "w")], ["OPENED"])),
    ("merge", ({OPEN_ROUTINE[4:7]: OPEN_ROUTINE}, [(("d", "u", "1.1.0"), "routine", "w2")], DAY),
     ([OPEN_ROUTINE._replace(what="w2")], [])),
    ("merge", ({OPEN_ROUTINE[4:7]: OPEN_ROUTINE}, [(("d", "u", "1.1.0"), "security", "w2")], DAY),
     ([OPEN_ROUTINE._replace(urgency="security", deadline=datetime.date(2099, 1, 12), what="w2")], ["RAISED"])),
    ("merge", ({OPEN_ROUTINE[4:7]: OPEN_ROUTINE}, [(("d", "u", "1.1.0"), "security", "w")],
               datetime.date(2099, 1, 14)),
     ([OPEN_ROUTINE._replace(urgency="security")], ["RAISED"])),
    ("merge", ({OPEN_ROUTINE[4:7]: OPEN_ROUTINE._replace(urgency="security")},
               [(("d", "u", "1.1.0"), "routine", "w")], DAY),
     ([OPEN_ROUTINE._replace(urgency="security")], [])),
    ("merge", ({OPEN_LATE[4:7]: OPEN_LATE}, [(("d", "u", "1.0.1"), "routine", "w")], DAY),
     ([OPEN_LATE._replace(told="overdue")], ["OVERDUE"])),
    ("merge", ({OPEN_ROUTINE[4:7]: OPEN_ROUTINE}, [(("d", "u", "1.1.0"), "routine", "w")], OPEN_ROUTINE.deadline),
     ([OPEN_ROUTINE], [])),
    ("merge", ({OPEN_LATE[4:7]: OPEN_LATE._replace(told="overdue")}, [(("d", "u", "1.0.1"), "routine", "w")], DAY),
     ([OPEN_LATE._replace(told="overdue")], [])),
    # One no longer found: closed where the version followed reached it, or
    # its crate left the list; withdrawn where it did not; kept, and said
    # overdue in its time, where its crate's releases could not be read.
    ("merge", ({OPEN_ROUTINE[4:7]: OPEN_ROUTINE}, [], DAY, {CRATE: "1.1.0"}), ([], ["CLOSED"])),
    ("merge", ({OPEN_ROUTINE[4:7]: OPEN_ROUTINE}, [], DAY), ([], ["CLOSED"])),
    ("merge", ({OPEN_ROUTINE[4:7]: OPEN_ROUTINE}, [], DAY, {CRATE: "1.0.0"}), ([], ["WITHDRAWN"])),
    ("merge", ({OPEN_ROUTINE[4:7]: OPEN_ROUTINE}, [], DAY, {CRATE: "1.0.0"}, {CRATE}), ([OPEN_ROUTINE], [])),
    ("merge", ({OPEN_LATE[4:7]: OPEN_LATE}, [], DAY, {CRATE: "1.0.0"}, {CRATE}),
     ([OPEN_LATE._replace(told="overdue")], ["OVERDUE"])),
    # Work on one line, whatever an upstream wrote.
    ("merge", ({}, [(("d", "u", "1.1.0"), "routine", "a\tb\nc")], DAY),
     ([Item(DAY, datetime.date(2099, 1, 24), "routine", "opened", "d", "u", "1.1.0", "a b c")], ["OPENED"])),
    # The items file read back as written; a line of another shape refused.
    ("round_trip", ([OPEN_ROUTINE, OPEN_LATE._replace(told="overdue", urgency="security")],), True),
    ("parse_items", ("# a comment\n\n",), {}),
    ("raised", (parse_items, "2099-01-01\t2099-01-15\turgent\topened\td\tu\t1\tw\n"),
     "an items file's line '2099-01-01\\t2099-01-15\\turgent\\topened\\td\\tu\\t1\\tw' is not 8 fields of an item"),
    ("raised", (parse_items, "2099-01-01\t2099-01-15\troutine\tsaid\td\tu\t1\tw\n"),
     "an items file's line '2099-01-01\\t2099-01-15\\troutine\\tsaid\\td\\tu\\t1\\tw' is not 8 fields of an item"),
    ("raised", (parse_items, "2099-01-01\t2099-01-15\troutine\topened\td\tu\t1\tw\tx\n"),
     "an items file's line '2099-01-01\\t2099-01-15\\troutine\\topened\\td\\tu\\t1\\tw\\tx' is not 8 fields "
     "of an item"),
]


def selftest():
    """Every case in FIXED answered as it says, or a FAIL line for each."""

    def merged(previous, current, today, follows=None, unread=frozenset()):
        items, said = merge(previous, current, follows or {}, unread, today)
        return items, [word for word, _item in said]

    functions = {
        "newer": lambda *args: [entry["vers"] for entry in newer(*args)],
        "followed": followed,
        "index_path": index_path,
        "version_key": version_key,
        "crate_contents": crate_contents,
        "repository_files": repository_files,
        "raised": raised,
        "changed_lines": changed_lines,
        "security_evidence": security_evidence,
        "surveyed": lambda: survey(*fixture_registry()),
        "merge": merged,
        "round_trip": lambda items: sorted(parse_items(format_items(items)).values()) == sorted(items),
        "parse_items": parse_items,
    }
    wrong = 0
    for name, args, expected in FIXED:
        got = functions[name](*args)
        if got != expected:
            wrong += 1
            print(f"FAIL\tadopted.py's own case {name}{args!r} gave {got!r}, not {expected!r}")
    return wrong == 0


def fetch(url):
    """`url`'s bytes; FileNotFoundError where the server says it holds
    nothing there, any other failure as urllib raises it."""
    request = urllib.request.Request(url, headers={"User-Agent": AGENT})
    try:
        with urllib.request.urlopen(request, timeout=TIMEOUT) as response:
            return response.read()
    except urllib.error.HTTPError as error:
        if error.code == 404:
            raise FileNotFoundError(url) from None
        raise


def watch(root, items_path):
    rows = registry(root)
    kept_files = {upstream: kept(os.path.join(root, "ci/adopted", f"{upstream}.sha256"))
                  for _directory, upstream, *_rest in rows}
    current, unread = survey(rows, kept_files, fetch)
    previous = parse_items(open(items_path, encoding="utf-8").read()) if os.path.exists(items_path) else {}
    follows = {(directory, upstream): version for directory, upstream, _base, version, _checksum in rows}
    items, said = merge(previous, current, follows, unread, datetime.datetime.now(datetime.UTC).date())
    scratch = f"{items_path}.new"
    with open(scratch, "w", encoding="utf-8") as out:
        out.write(format_items(items))
    os.replace(scratch, items_path)
    for word, item in said:
        print(f"{word}\t{item.urgency}\t{item.deadline.isoformat()}\t{item.what}")


def record(root, crate_file):
    """Writes ci/adopted/<upstream>.sha256 from `crate_file` for the files it
    keeps already, once its SHA-256 is the checksum ci/adopted.tsv names."""
    name = os.path.basename(crate_file).removesuffix(".crate")
    rows = [row for row in registry(root) if f"{row[1]}-{row[3]}" == name]
    if not rows:
        print(f"adopted.py: ci/adopted.tsv follows no {name}", file=sys.stderr)
        return 2
    _directory, upstream, _base, _follows, checksum = rows[0]
    data = open(crate_file, "rb").read()
    if hashlib.sha256(data).hexdigest() != checksum:
        print(f"adopted.py: {crate_file} is not the .crate of checksum {checksum}", file=sys.stderr)
        return 2
    sums = os.path.join(root, "ci/adopted", f"{upstream}.sha256")
    files = kept(sums)
    contents = crate_contents(data)
    contents.update(repository_files(fetch, contents, files))
    release = digests(contents)
    gone = sorted(set(files) - set(release))
    if gone:
        print(f"adopted.py: {name} has no {', '.join(gone)}", file=sys.stderr)
        return 2
    with open(sums, "w", encoding="utf-8") as out:
        for inside in sorted(files):
            out.write(f"{release[inside]}  {inside}\n")
    return 0


def main(argv):
    if not selftest():
        return 1
    try:
        if len(argv) == 4 and argv[1] == "watch":
            watch(argv[2], argv[3])
            return 0
        if len(argv) == 4 and argv[1] == "record":
            return record(argv[2], argv[3])
    except Exception as error:
        # A truncated download, an index line without a field, an archive
        # laid out otherwise: whatever it is, what was asked could not be,
        # and the job fails rather than keeping a list that is not current.
        print(f"adopted.py: {type(error).__name__}: {error}", file=sys.stderr)
        return 2
    print("usage: adopted.py watch <root> <items.tsv> | adopted.py record <root> <crate>.crate", file=sys.stderr)
    return 3


if __name__ == "__main__":
    sys.exit(main(sys.argv))
