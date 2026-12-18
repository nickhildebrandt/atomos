"""The crates under forks/, held to what their authors published (decision
0112).

A fork is another's crate kept as the .crate file crates.io serves unpacked
it, but for a change recorded beside it: ci/forks.tsv names each, with the
checksum of that .crate; ci/forks/<crate>.sha256 is every published file's
SHA-256; ci/forks/<crate>.diff is the change, as diff -u writes it.

  forks.py check <root>   every fork is the published crate but for its
                          recorded change, and both workspaces use it: a
                          line FAIL or NOTE, a tab, what was found
  forks.py lock <root>    a Cargo.lock of the published crates the forks
                          stand for, for cargo audit to read: a path source
                          hides a fork's own name and version from it
  forks.py record <root> <crate>-<version>.crate
                          ci/forks/<crate>.sha256 written from the .crate,
                          once its SHA-256 is the checksum ci/forks.tsv names

Undoing the change must give back every published file to the byte; a file
more or less, or a change other than the recorded one, fails.
"""

import hashlib
import os
import re
import subprocess
import sys
import tarfile
import tomllib

HUNK = re.compile(r"@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")


def registry(root):
    """ci/forks.tsv's rows: directory, crate, version, checksum, purpose."""
    rows = []
    for line in open(os.path.join(root, "ci/forks.tsv"), encoding="utf-8"):
        line = line.rstrip("\n")
        if not line or line.startswith("#"):
            continue
        fields = line.split("\t")
        if len(fields) != 5:
            raise ValueError(f"ci/forks.tsv: {line!r} has {len(fields)} fields, not 5")
        rows.append(fields)
    return rows


def published(path):
    """A .sha256 file: each published file's path and its SHA-256."""
    files = {}
    for line in open(path, encoding="utf-8"):
        digest, name = line.rstrip("\n").split("  ", 1)
        files[name] = digest
    return files


def lines_of(text):
    """`text` split after each newline and nowhere else, as diff -u splits
    it: a form feed or a line separator of Unicode's stays inside a line."""
    parts = text.split("\n")
    return [part + "\n" for part in parts[:-1]] + ([parts[-1]] if parts[-1] else [])


def hunks(path):
    """A diff -u file: for each file it changes, its hunks in order, each the
    line the change begins at in the changed file and the hunk's lines, their
    first character kept. A hunk is read for as many lines as its header
    counts, so that a line of it that looks like a header is still its own."""
    lines = lines_of(open(path, encoding="utf-8").read())
    changes, name, at = {}, None, 0
    while at < len(lines):
        if lines[at].startswith("--- ") and at + 1 < len(lines) and lines[at + 1].startswith("+++ "):
            name = lines[at + 1][4:].rstrip("\n").split("\t")[0].removeprefix("b/")
            if name in changes:
                raise ValueError(f"{path}: {name} is changed twice")
            changes[name] = []
            at += 2
            continue
        match = HUNK.fullmatch(lines[at].rstrip("\n").split(" @@", 1)[0] + " @@")
        if not match or name is None:
            raise ValueError(f"{path}: line {at + 1} is neither a file's header nor a hunk's")
        old = int(match.group(2) or "1")
        new = int(match.group(4) or "1")
        start, body = int(match.group(3)), []
        at += 1
        while old > 0 or new > 0:
            if at >= len(lines):
                raise ValueError(f"{path}: a hunk ends before the lines its header counts")
            kind = lines[at][:1]
            if kind == "\\":
                raise ValueError(f"{path}: a file without a last newline is not recorded")
            if kind not in " -+":
                raise ValueError(f"{path}: line {at + 1} is no line of a hunk")
            old -= kind in " -"
            new -= kind in " +"
            if old < 0 or new < 0:
                raise ValueError(f"{path}: a hunk holds more lines than its header counts")
            body.append(lines[at])
            at += 1
        changes[name].append((start, body))
    return changes


def undone(data, changes):
    """`data`, the changed file, with `changes` undone: the published file,
    or None where the file does not hold the change."""
    try:
        lines = lines_of(data.decode("utf-8"))
    except UnicodeDecodeError:
        return None
    # The last hunk first, so that the lines of the earlier ones stay put.
    for start, body in reversed(changes):
        changed = [line[1:] for line in body if line[0] in " +"]
        original = [line[1:] for line in body if line[0] in " -"]
        # A hunk that adds nothing names the line after which it took lines
        # away; one that does, its own first line.
        at = start - 1 if changed else start
        if lines[at:at + len(changed)] != changed:
            return None
        lines[at:at + len(changed)] = original
    return "".join(lines).encode("utf-8")


def as_git_sees(root, directory):
    """Every path under `directory` as the gates see the tree -- tracked or
    untracked, never ignored -- by its path inside it: a file a fork's own
    .gitignore keeps out of `git add` is missing here as it would be from a
    commit, and what a build in it leaves is not counted."""
    listed = subprocess.run(
        ["git", "-C", root, "ls-files", "--cached", "--others", "--exclude-standard", "-z", "--", directory],
        capture_output=True, check=True).stdout.decode("utf-8")
    return {os.path.relpath(path, directory) for path in listed.split("\0")
            if path and os.path.lexists(os.path.join(root, path))}


def crate_files(path):
    """A .crate file's files, by their paths inside the crate, and their
    SHA-256; ValueError for anything but a directory or a regular file."""
    files = {}
    with tarfile.open(path, "r:gz") as archive:
        for member in archive.getmembers():
            if member.isdir():
                continue
            if not member.isfile():
                raise ValueError(f"{path}: {member.name} is no regular file")
            inside = member.name.split("/", 1)[1]
            files[inside] = hashlib.sha256(archive.extractfile(member).read()).hexdigest()
    return files


def cached(crate, version):
    """The .crate file of `crate` `version` in cargo's cache, or None."""
    cache = os.path.join(os.environ.get("CARGO_HOME", os.path.expanduser("~/.cargo")), "registry", "cache")
    if os.path.isdir(cache):
        for index in sorted(os.listdir(cache)):
            path = os.path.join(cache, index, f"{crate}-{version}.crate")
            if os.path.isfile(path):
                return path
    return None


def digest(path):
    return hashlib.sha256(open(path, "rb").read()).hexdigest()


def patched(manifest, crate, path):
    """Whether `manifest`'s [patch.crates-io] puts `crate` at `path`."""
    with open(manifest, "rb") as source:
        patch = tomllib.load(source).get("patch", {}).get("crates-io", {})
    entry = patch.get(crate)
    return isinstance(entry, dict) and entry.get("path") == path


def check(root):
    rows = registry(root)
    known = {row[0] for row in rows}
    for directory in sorted(known):
        if os.path.dirname(directory) != "forks":
            print(f"FAIL\tci/forks.tsv names {directory}, which is not a directory of forks/")
    # Nothing under forks/ goes unheld: the checks of atomos code leave it out.
    for entry in sorted({path.split("/", 1)[0] for path in as_git_sees(root, "forks")}):
        if f"forks/{entry}" not in known:
            print(f"FAIL\tforks/{entry} is no fork ci/forks.tsv records")
    for row in rows:
        found = examined(root, *row[:4])
        for finding in found:
            print(f"FAIL\t{finding}")
        if not found:
            directory, crate, version = row[:3]
            print(f"NOTE\t{directory}: {crate} {version} as published, but for the change "
                  f"ci/forks/{crate}.diff records, and both workspaces patched to it")
    print(f"NOTE\t{len(rows)} fork(s) held to what was published")


def examined(root, directory, crate, version, checksum):
    """What is wrong with the fork in `directory` of `crate` `version`: an
    empty list where it is the published crate but for its recorded change,
    and both workspaces patch the crate to it. Where cargo's cache holds the
    .crate, it is held to `checksum` and the list of its files to it."""
    found = []
    crate_file = cached(crate, version)
    if crate_file is None:
        print(f"NOTE\t{crate}-{version}.crate is not in cargo's cache here: ci/forks/{crate}.sha256 "
              f"is taken as forks.py record wrote it")
    elif digest(crate_file) != checksum:
        found.append(f"{crate_file} is not the .crate of checksum {checksum} that ci/forks.tsv names")
    elif crate_files(crate_file) != published(os.path.join(root, f"ci/forks/{crate}.sha256")):
        found.append(f"ci/forks/{crate}.sha256 is not the list of the files of {crate}-{version}.crate")
    fork = os.path.join(root, directory)
    files = published(os.path.join(root, f"ci/forks/{crate}.sha256"))
    changes = hunks(os.path.join(root, f"ci/forks/{crate}.diff"))
    for name in sorted(set(changes) - set(files)):
        found.append(f"ci/forks/{crate}.diff changes {name}, which {crate} {version} does not publish")
    present = as_git_sees(root, directory)
    for name in sorted(present):
        if os.path.islink(os.path.join(fork, name)):
            found.append(f"{directory}/{name} is a link; {crate} {version} publishes files alone")
    for name in sorted(set(files) - present):
        found.append(f"{directory}/{name} is missing: {crate} {version} publishes it")
    for name in sorted(present - set(files)):
        found.append(f"{directory}/{name} is no file {crate} {version} publishes")
    for name in sorted(name for name in set(files) & present if not os.path.islink(os.path.join(fork, name))):
        data = open(os.path.join(fork, name), "rb").read()
        if name in changes:
            data = undone(data, changes[name])
            if data is None:
                found.append(f"{directory}/{name} does not hold the change ci/forks/{crate}.diff records")
                continue
        if hashlib.sha256(data).hexdigest() != files[name]:
            what = ", with its recorded change undone," if name in changes else ""
            found.append(f"{directory}/{name}{what} is not the file {crate} {version} publishes")
    try:
        with open(os.path.join(fork, "Cargo.toml"), "rb") as source:
            said = tomllib.load(source).get("package", {})
        if (said.get("name"), said.get("version")) != (crate, version):
            found.append(f"{directory}/Cargo.toml is {said.get('name')} {said.get('version')}, "
                         f"not {crate} {version}")
    except (OSError, tomllib.TOMLDecodeError) as error:
        found.append(f"{directory}/Cargo.toml cannot be read: {error}")
    for manifest, path in (("Cargo.toml", directory), ("fuzz/Cargo.toml", f"../{directory}")):
        if not patched(os.path.join(root, manifest), crate, path):
            found.append(f"{manifest} does not patch {crate} to {path}")
    return found


def record(root, crate_file):
    """Writes ci/forks/<crate>.sha256 from the .crate file `crate_file`, once
    its SHA-256 is the checksum ci/forks.tsv names: how an update begins."""
    name = os.path.basename(crate_file).removesuffix(".crate")
    rows = [row for row in registry(root) if f"{row[1]}-{row[2]}" == name]
    if not rows:
        print(f"forks.py: ci/forks.tsv names no {name}", file=sys.stderr)
        return 1
    _directory, crate, _version, checksum, _purpose = rows[0]
    if digest(crate_file) != checksum:
        print(f"forks.py: {crate_file} is not the .crate of checksum {checksum}", file=sys.stderr)
        return 1
    with open(os.path.join(root, f"ci/forks/{crate}.sha256"), "w", encoding="utf-8") as out:
        for inside, sha in sorted(crate_files(crate_file).items()):
            out.write(f"{sha}  {inside}\n")
    return 0


def lock(root):
    print("version = 4")
    for _directory, crate, version, checksum, _purpose in registry(root):
        print()
        print("[[package]]")
        print(f'name = "{crate}"')
        print(f'version = "{version}"')
        print('source = "registry+https://github.com/rust-lang/crates.io-index"')
        print(f'checksum = "{checksum}"')


def main(argv):
    if len(argv) == 3 and argv[1] in ("check", "lock"):
        {"check": check, "lock": lock}[argv[1]](argv[2])
        return 0
    if len(argv) == 4 and argv[1] == "record":
        return record(argv[2], argv[3])
    print("usage: forks.py check|lock <root> | forks.py record <root> <crate>.crate", file=sys.stderr)
    return 3


if __name__ == "__main__":
    sys.exit(main(sys.argv))
