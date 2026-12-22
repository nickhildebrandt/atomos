# SPDX-License-Identifier: Apache-2.0
"""Adopted code, watched upstream (decision 0125).

Adopted code is another project's code taken into a crate of atomos's own and
held to the whole standard there -- never a copy kept as it was published,
which CONTRIBUTING §5d rule 4 leaves no room for (decision 0149) -- and
compatible with nothing upstream. What is kept of
the source is a list: ci/adopted.tsv names each adopted crate, the upstream
crate and the version it was taken from, and the version its code follows
now, with that .crate file's checksum; ci/adopted/<upstream>.sha256 is the
SHA-256 of every upstream file the crate's code follows, at that version, as
sha256sum writes it; the crate's ATTRIBUTION.md names the same files.

  adopted.py check <root>   the list is whole and agrees with itself, offline:
                            a line FAIL or NOTE, a tab, what was found
  adopted.py watch <root>   every release of an upstream crate newer than the
                            version followed, asked of crates.io: one that
                            changes a kept file FAILs until it is read and the
                            version followed is moved on (record); the newest
                            is said either way
  adopted.py lock <root>    a Cargo.lock of the versions followed, for cargo
                            audit to say every advisory against them
  adopted.py record <root> <upstream>-<version>.crate
                            ci/adopted/<upstream>.sha256 written from the
                            .crate, once its SHA-256 is the checksum
                            ci/adopted.tsv names

Before it reads anything it asks itself the cases in FIXED, and answers with
lines starting FAIL instead where one is wrong, and exits 1. Exit 0 with the
lines said, 2 where what it checks could not be read or crates.io not be
asked -- never a silent pass on an outage.
"""

import hashlib
import io
import json
import os
import re
import sys
import tarfile
import urllib.request

INDEX = "https://index.crates.io"
DOWNLOAD = "https://static.crates.io/crates"
# A generic client name: nothing of the person running it goes out.
AGENT = "atomos-ci-upstream-watch"
TIMEOUT = 60
VERSION = re.compile(r"(\d+)\.(\d+)\.(\d+)(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?")
SHA256 = re.compile(r"[0-9a-f]{64}")
PATH = re.compile(r"`(src/[A-Za-z0-9_/.-]+\.rs)`")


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


def changed(files, release):
    """The kept files a release has changed or no longer has, sorted:
    `files` the kept paths and their SHA-256, `release` a release's paths and
    theirs."""
    return sorted(name for name, digest in files.items() if release.get(name) != digest)


def attributed(text):
    """The upstream paths an ATTRIBUTION.md names, in backticks."""
    return set(PATH.findall(text))


def crate_files(data):
    """A .crate file's bytes: its files, by their paths inside the crate,
    and their SHA-256; ValueError for anything but a directory or a regular
    file."""
    files = {}
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
        for member in archive.getmembers():
            if member.isdir():
                continue
            if not member.isfile():
                raise ValueError(f"{member.name} is no regular file")
            if "/" not in member.name:
                raise ValueError(f"{member.name} is outside the crate's one directory")
            inside = member.name.split("/", 1)[1]
            files[inside] = hashlib.sha256(archive.extractfile(member).read()).hexdigest()
    return files


def index_path(crate):
    """Where crates.io's sparse index keeps a crate's entries."""
    name = crate.lower()
    if len(name) <= 2:
        return f"{len(name)}/{name}"
    if len(name) == 3:
        return f"3/{name[0]}/{name}"
    return f"{name[:2]}/{name[2:4]}/{name}"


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
    # A kept file changed, one gone: both said; one unchanged: not.
    ("changed", ({"src/a.rs": "1", "src/b.rs": "2", "src/c.rs": "3"}, {"src/a.rs": "1", "src/b.rs": "9"}),
     ["src/b.rs", "src/c.rs"]),
    ("changed", ({"src/a.rs": "1"}, {"src/a.rs": "1", "src/new.rs": "5"}), []),
    # The version followed: listed, not yanked, the file recorded.
    ("followed", ([{"vers": "1.1.6", "cksum": "a", "yanked": False}], "1.1.6", "a"), None),
    ("followed", ([{"vers": "1.1.6", "cksum": "a", "yanked": False}], "1.1.66", "a"),
     "1.1.66 is no release crates.io's index lists"),
    ("followed", ([{"vers": "1.1.6", "cksum": "a", "yanked": True}], "1.1.6", "a"), "1.1.6 is yanked"),
    ("followed", ([{"vers": "1.1.6", "cksum": "b", "yanked": False}], "1.1.6", "a"),
     "1.1.6's .crate has the checksum b, not the a ci/adopted.tsv records"),
    # Only a path in backticks under src/ is a kept file named.
    ("attributed", ("`src/fs/at.rs` and src/io/dup.rs and `README.md`, `src/backend/libc/fs/syscalls.rs`",),
     {"src/fs/at.rs", "src/backend/libc/fs/syscalls.rs"}),
    # A crate's ATTRIBUTION.md names the kept files of every upstream it
    # adopts from: one not named, and one named that none keeps, are said.
    ("unattributed", ({"rug": {"src/float/big.rs": "1"}, "gmp-mpfr-sys": {"src/mpfr.rs": "2"}},
                      {"src/float/big.rs", "src/mpfr.rs"}), ([], [])),
    ("unattributed", ({"rug": {"src/float/big.rs": "1"}, "gmp-mpfr-sys": {"src/mpfr.rs": "2"}},
                      {"src/float/big.rs", "src/gmp.rs"}), ([("gmp-mpfr-sys", "src/mpfr.rs")], ["src/gmp.rs"])),
    ("index_path", ("rustix",), "ru/st/rustix"),
    ("index_path", ("Cc",), "2/cc"),
    ("index_path", ("syn",), "3/s/syn"),
    ("version_key", ("1.2.3-rc.1",), None),
    ("version_key", ("1.2.3+build",), (1, 2, 3)),
]


def selftest():
    """Every case in FIXED answered as it says, or a FAIL line for each."""
    functions = {
        "newer": lambda *args: [entry["vers"] for entry in newer(*args)],
        "changed": changed,
        "followed": followed,
        "attributed": attributed,
        "unattributed": unattributed,
        "index_path": index_path,
        "version_key": version_key,
    }
    wrong = 0
    for name, args, expected in FIXED:
        got = functions[name](*args)
        if got != expected:
            wrong += 1
            print(f"FAIL\tadopted.py's own case {name}{args!r} gave {got!r}, not {expected!r}")
    return wrong == 0


def fetch(url):
    request = urllib.request.Request(url, headers={"User-Agent": AGENT})
    with urllib.request.urlopen(request, timeout=TIMEOUT) as response:
        return response.read()


def unattributed(kept_files, named):
    """What an adopting crate's ATTRIBUTION.md and the files it keeps
    disagree on: `kept_files` each upstream's kept paths, `named` the paths
    the ATTRIBUTION.md names. A crate may adopt from more than one upstream;
    its ATTRIBUTION.md names the files of them all. The kept files it does
    not name, as (upstream, path), and the paths it names that no upstream
    keeps, both sorted."""
    missing = sorted((upstream, name) for upstream, files in kept_files.items()
                     for name in files if name not in named)
    every = {name for files in kept_files.values() for name in files}
    return missing, sorted(named - every)


def check(root):
    kept_by_directory = {}
    for directory, upstream, base, follows, checksum in registry(root):
        if not os.path.isdir(os.path.join(root, directory)):
            print(f"FAIL\t{directory} is in ci/adopted.tsv and not in the tree")
            continue
        if version_key(base) is None or version_key(follows) is None:
            print(f"FAIL\t{directory}: {base} or {follows} is no release of {upstream}'s")
            continue
        if version_key(follows) < version_key(base):
            print(f"FAIL\t{directory} follows {upstream} {follows}, before the {base} it was taken from")
        if not SHA256.fullmatch(checksum):
            print(f"FAIL\t{directory}: {checksum!r} is no SHA-256 of {upstream} {follows}'s .crate")
        sums = os.path.join(root, "ci/adopted", f"{upstream}.sha256")
        if not os.path.isfile(sums):
            print(f"FAIL\tci/adopted/{upstream}.sha256 is missing: the files {directory} keeps of {upstream}")
            continue
        files = kept(sums)
        kept_by_directory.setdefault(directory, {})[upstream] = files
        print(f"NOTE\t{directory}: {len(files)} file(s) of {upstream} {follows} kept, taken from {base}")
    for directory, kept_files in kept_by_directory.items():
        attribution = os.path.join(root, directory, "ATTRIBUTION.md")
        if not os.path.isfile(attribution):
            print(f"FAIL\t{directory}/ATTRIBUTION.md is missing: where its code comes from")
            continue
        named = attributed(open(attribution, encoding="utf-8").read())
        missing, extra = unattributed(kept_files, named)
        for upstream, name in missing:
            print(f"FAIL\t{upstream}'s {name} is kept and {directory}/ATTRIBUTION.md does not name it")
        for name in extra:
            print(f"FAIL\t{directory}/ATTRIBUTION.md names {name}, which no file of ci/adopted/ for {directory} keeps")


def watch(root):
    for directory, upstream, _base, follows, checksum in registry(root):
        files = kept(os.path.join(root, "ci/adopted", f"{upstream}.sha256"))
        raw = fetch(f"{INDEX}/{index_path(upstream)}").decode("utf-8")
        entries = [json.loads(line) for line in raw.splitlines() if line.strip()]
        wrong = followed(entries, follows, checksum)
        if wrong:
            print(f"FAIL\t{directory} follows {upstream} {follows}, and {wrong}")
            continue
        releases = newer(entries, follows)
        if not releases:
            print(f"NOTE\t{upstream} {follows}, which {directory} follows, is its newest release")
            continue
        for entry in releases:
            version = entry["vers"]
            data = fetch(f"{DOWNLOAD}/{upstream}/{upstream}-{version}.crate")
            if hashlib.sha256(data).hexdigest() != entry["cksum"]:
                raise ValueError(f"{upstream}-{version}.crate is not the file crates.io's index has the checksum of")
            touched = changed(files, crate_files(data))
            if touched:
                print(
                    f"FAIL\t{upstream} {version} changes {len(touched)} file(s) {directory} follows "
                    f"({', '.join(touched)}): read them for what {directory} has to take over, then follow "
                    f"{version} (ci/adopted.tsv, adopted.py record)"
                )
            else:
                print(f"NOTE\t{upstream} {version} changes no file {directory} follows")


def lock(root):
    print("version = 4")
    for _directory, upstream, _base, follows, checksum in registry(root):
        print()
        print("[[package]]")
        print(f'name = "{upstream}"')
        print(f'version = "{follows}"')
        print('source = "registry+https://github.com/rust-lang/crates.io-index"')
        print(f'checksum = "{checksum}"')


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
    files, release = kept(sums), crate_files(data)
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
        if len(argv) == 3 and argv[1] in ("check", "watch", "lock"):
            {"check": check, "watch": watch, "lock": lock}[argv[1]](argv[2])
            return 0
        if len(argv) == 4 and argv[1] == "record":
            return record(argv[2], argv[3])
    except Exception as error:
        # A truncated download, an index line without a field, an archive
        # laid out otherwise: whatever it is, what was checked could not be,
        # and the stage fails rather than reading no FAIL line as a pass.
        print(f"adopted.py: {type(error).__name__}: {error}", file=sys.stderr)
        return 2
    print("usage: adopted.py check|watch|lock <root> | adopted.py record <root> <crate>.crate", file=sys.stderr)
    return 3


if __name__ == "__main__":
    sys.exit(main(sys.argv))
