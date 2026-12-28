#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""The revision a checkout is, as every build of atomos states it (decision
0068): the commit `HEAD` names, the time it was committed at UTC to the
second, and `-dirty` after the commit unless the working tree is shown,
byte for byte, to be that commit.

    ci/revision.py <checkout>    the statement, two lines a build reads:
                                 ATOMOS_COMMIT=<40 hex digits>[-dirty]
                                 ATOMOS_COMMIT_DATE=<YYYY-MM-DDTHH:MM:SSZ>
    ci/revision.py witness <checkout> <directory>
                                 a second checkout of the same revision at
                                 <directory>, for a second build to be
                                 compared with the first (ci/package-check.sh)
    ci/revision.py check         the fixed cases and breakers, each on a
                                 repository of its own made for it

**Development tooling, and Git's own reading.** A build path runs no
external command (CONTRIBUTING.md 3), so the build of atomos-version reads
the statement alone; the tooling that starts a build -- the CI's driver and
its `release programs`, the release scripts -- computes it here with Git itself,
which reads every format of its own (reftable, every index version, packs),
and states it. Where ATOMOS_COMMIT or ATOMOS_COMMIT_DATE is already set and
says anything else, the statement is refused (exit 1): the tooling vouches
for what it computed, never for what it was handed.

**Git reads the repository and nothing of the machine's.** Every `GIT_*`
variable is taken out of its environment -- a `GIT_DIR` or `GIT_INDEX_FILE`
left by a hook would have it read another repository or index -- and with
`GIT_CONFIG_GLOBAL=/dev/null` and `GIT_CONFIG_NOSYSTEM=1` it reads the
repository's own configuration alone, so the answer does not depend on whose
machine it ran on. Of that configuration the keys that would run a program or
read outside the repository are pinned: `core.fsmonitor` (a hook Git runs),
`core.untrackedCache` (a record believed instead of a walk, which
`git ls-files` of Git 2.47 does not read; pinned so that no later Git's is
believed),
`core.excludesFile` (ignore rules outside the repository), and
`core.ignoreCase`, by which Git matches paths otherwise than byte for byte. No command run here runs a filter, a hook, a pager or a signature's
program: the files are hashed with `--no-filters`, and the commit's time is
read with `--no-show-signature`. Git's rule of ownership (CVE-2022-24765)
stands: another user's checkout is not read, and no `safe.directory` of a
user's configuration excepts one.

**Only a working tree of its own repository is stated.** The checkout
named must be the top of the working tree Git finds there: a source tree
unpacked inside another checkout -- a release's archive in a home directory
kept in Git, which ignores it -- would otherwise be stated as that other
repository's commit, clean. Such a tree has no revision to state.

**Clean** is every one of these, and anything else is dirty:

1. The index is the commit, by object names (`git diff-index --cached`),
   which also names an entry added with intent to add.
2. Every entry is in the working tree as the index names it, reached
   through no link: a regular file or a link as its mode says -- a
   submodule's directory is neither, and a pipe or a device is never
   opened -- the owner's
   executable bit as its mode says, and its raw bytes -- or a link's target
   -- hashing to its object name through `git hash-object --no-filters`,
   the files named as arguments, byte for byte: never one a line, which
   Git's reading of lines would cut at a line break and trim of a
   carriage return at the end.
   No time, size or inode the index records is believed, nor a mark of
   skip-worktree or assume-unchanged, so neither
   `core.checkStat`, `core.trustctime`, `core.fileMode`, `core.symlinks`,
   a racy write, nor any conversion (`core.autocrlf`, `core.eol`, the
   attributes `text`, `eol`, `ident`, `working-tree-encoding`) can have a
   differing tree read clean.
3. Nothing is in the working tree that the index does not track and that
   the repository's own `.gitignore` files and `info/exclude` do not ignore.

That is stricter than `git status`, which the weakening keys above blind;
the `docbuild` stage holds the two to each other on the pipeline's own
checkout, where nothing weakens Git's.

**A witness is the same revision, or none.** `witness` clones the
repository beside it, checks the commit out, and gives it every tracked
file and every file nobody added that nothing ignores whose bytes, kind or
executable bit differ from the commit's -- copied from the working tree, so
that no filter or external diff of the repository's runs. Its statement is
then held to the first's: a tree that differs from its commit in its index
alone -- a change staged and undone in the working tree, a file taken out of
the index and kept -- has no working tree a second checkout could be given,
and the witness is refused, saying so, rather than built as another
revision whose bytes would differ from the first's.

Exit 0: stated, or the witness made. 1: an ATOMOS_COMMIT or
ATOMOS_COMMIT_DATE already set says otherwise, the witness is not the same
revision, or a check failed (`check`). 2: no statement can be made here --
no Git, no working tree of a SHA-1 repository of its own, another user's,
`HEAD` naming no commit.
"""

import datetime
import filecmp
import os
import shutil
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

COMMIT = "ATOMOS_COMMIT"
DATE = "ATOMOS_COMMIT_DATE"

# How the commit's time is stated: at UTC to the second, RFC 3339 with `Z`,
# the form atomos-revision takes and no other.
TIME = "%Y-%m-%dT%H:%M:%SZ"

# The configuration every command runs with, over the repository's own.
PINS = (
    "-c", "core.fsmonitor=false",
    "-c", "core.untrackedCache=false",
    "-c", "core.excludesFile=/dev/null",
    "-c", "core.ignoreCase=false",
)

# What one command of Git may take: the whole statement of this
# repository's 3,590 files takes 0.18 s with them in the page cache
# (2026-12-20); a slow disk, a cold cache, a hundred times that.
WITHIN = 60

# How many bytes of names one `git hash-object` is given as its arguments,
# well inside the kernel's limit on a command line.
ARGUMENTS = 128 * 1024

# An index entry's modes: an executable file, and a link. A submodule's
# entry names a commit, which no file of the working tree hashes to.
EXECUTABLE, LINK = "100755", "120000"


class Unstated(Exception):
    """No statement can be made of this checkout."""


class Unrepeatable(Exception):
    """A second checkout cannot be the revision the first is."""


def environment():
    """Git's environment: the caller's without a `GIT_*` variable, and no
    configuration but the repository's own."""
    scrubbed = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
    scrubbed.update(
        GIT_CONFIG_GLOBAL="/dev/null",
        GIT_CONFIG_NOSYSTEM="1",
        GIT_OPTIONAL_LOCKS="0",
        LC_ALL="C",
    )
    return scrubbed


def git(directory, *arguments, data=None, check=True):
    """Git's standard output, run in `directory` with the pins."""
    try:
        done = subprocess.run(
            ["git", "-C", os.fsdecode(directory), *PINS, *arguments],
            input=data,
            stdin=None if data is not None else subprocess.DEVNULL,
            env=environment(),
            capture_output=True,
            check=False,
            timeout=WITHIN,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise Unstated(f"git {arguments[0]} could not be run: {error}") from error
    if check and done.returncode != 0:
        said = done.stderr.decode(errors="replace").strip()
        raise Unstated(f"git {arguments[0]} failed: {said}")
    return done


def shown(path):
    """A path as a reason names it."""
    return repr(os.fsdecode(path))


def entries(top):
    """The index's entries, `(mode, object, path)`. A conflict's entries are
    not at stage 0, and the index is then not the commit, which is said
    first; a mark of skip-worktree or assume-unchanged is not believed,
    since every file is hashed."""
    found = []
    for record in git(top, "ls-files", "--stage", "-z").stdout.split(b"\0"):
        if not record:
            continue
        head, path = record.split(b"\t", 1)
        mode, name, _ = head.decode().split(" ")
        found.append((mode, name, path))
    return found


def hashed(top, files):
    """The object name of each of `files`, paths from `top`, hashed as
    their bytes are, in the order given: named as arguments, in groups that
    fit a command line."""
    groups, size = [[]], 0
    for path in files:
        if groups[-1] and size + len(path) > ARGUMENTS:
            groups.append([])
            size = 0
        groups[-1].append(path)
        size += len(path) + 1
    said = []
    for group in filter(None, groups):
        answer = git(top, "hash-object", "--no-filters", "--", *group).stdout.split()
        # One name a file: an answer of another count is no answer.
        said.extend(name for _, name in zip(group, answer, strict=True))
    return said


def linked_parent(top, path, unlinked):
    """Whether a directory on the way to `path` is a link; `unlinked`
    remembers those that are not."""
    parent = os.path.dirname(path)
    while parent and parent not in unlinked:
        if os.path.islink(os.path.join(top, parent)):
            return True
        unlinked.add(parent)
        parent = os.path.dirname(parent)
    return False


def differing(top, found):
    """Why the working tree is not the index, entry by entry, or None."""
    files, names, unlinked = [], [], set()
    for mode, name, path in found:
        full = os.path.join(top, path)
        if linked_parent(top, path, unlinked):
            return f"{shown(path)} is reached through a link"
        try:
            status = os.lstat(full)
        except FileNotFoundError:
            return f"{shown(path)} is gone"
        if mode == LINK:
            if not stat.S_ISLNK(status.st_mode):
                return f"{shown(path)} is no link"
            target = os.readlink(full)
            target = git(top, "hash-object", "--no-filters", "--stdin", data=target).stdout
            if target.decode().strip() != name:
                return f"{shown(path)} links elsewhere"
            continue
        if not stat.S_ISREG(status.st_mode):
            return f"{shown(path)} is no regular file"
        if bool(status.st_mode & stat.S_IXUSR) != (mode == EXECUTABLE):
            return f"{shown(path)} has another mode"
        files.append(path)
        names.append(name)
    for path, name, said in zip(files, names, hashed(top, files), strict=True):
        if said.decode() != name:
            return f"{shown(path)} is changed"
    return None


def reason(top, commit):
    """Why the checkout at `top` is not `commit`, or None."""
    indexed = git(top, "diff-index", "--cached", "--quiet", "--ignore-submodules=none", commit,
                  "--", check=False)
    if indexed.returncode == 1:
        return "the index is not the commit"
    if indexed.returncode != 0:
        raise Unstated(f"git diff-index failed: {indexed.stderr.decode(errors='replace').strip()}")
    why = differing(top, entries(top))
    if why:
        return why
    other = git(top, "ls-files", "--others", "--exclude-standard", "--directory",
                "--no-empty-directory", "-z").stdout.split(b"\0")[0]
    if other:
        return f"{shown(other)} is in no commit, and the repository does not ignore it"
    return None


def revision(checkout):
    """`(commit, time, reason)` of the checkout: the commit `HEAD` names, its
    committer's time at UTC to the second -- `YYYY-MM-DDTHH:MM:SSZ`, RFC 3339
    -- and why the tree is not it, or None."""
    top = git(checkout, "rev-parse", "--show-toplevel").stdout.rstrip(b"\n")
    if os.path.realpath(top) != os.path.realpath(os.fsencode(checkout)):
        raise Unstated(
            f"{checkout} is not the working tree of a repository of its own: Git finds "
            f"{os.fsdecode(top)!r} above it, whose commit it is not"
        )
    form = git(top, "rev-parse", "--show-object-format").stdout.decode().strip()
    if form != "sha1":
        raise Unstated(f"the repository names its objects by {form}; a build states a SHA-1 commit")
    commit = git(top, "rev-parse", "--verify", "--end-of-options", "HEAD^{commit}").stdout
    commit = commit.decode().strip()
    seconds = git(top, "show", "-s", "--no-show-signature", "--format=%ct", commit, "--").stdout
    time = datetime.datetime.fromtimestamp(int(seconds), datetime.UTC).strftime(TIME)
    return commit, time, reason(top, commit)


def statement(checkout):
    """The two lines a build reads, and the exit code: 1 where a value
    already set says otherwise."""
    commit, time, why = revision(checkout)
    said = {COMMIT: commit + ("-dirty" if why else ""), DATE: time}
    if why:
        print(f"revision.py: {said[COMMIT]}: {why}", file=sys.stderr)
    differs = [
        f"{key} is set to {os.environ[key]!r}, and the checkout is {value}"
        for key, value in said.items()
        if key in os.environ and os.environ[key] != value
    ]
    for line in differs:
        print(f"revision.py: {line}: a build states the revision computed here, and no other "
              "(decision 0068)", file=sys.stderr)
    return [f"{key}={value}" for key, value in said.items()], 1 if differs else 0


def listed(top, *arguments):
    """The paths `git ls-files` names with `arguments`."""
    return [path for path in git(top, "ls-files", "-z", *arguments).stdout.split(b"\0") if path]


def alike(first, second):
    """Whether two paths hold the same: a link of the same target, or a
    regular file of the same bytes and the same owner's executable bit."""
    if not os.path.lexists(second):
        return False
    one, other = os.lstat(first), os.lstat(second)
    if stat.S_ISLNK(one.st_mode) or stat.S_ISLNK(other.st_mode):
        return stat.S_ISLNK(one.st_mode) == stat.S_ISLNK(other.st_mode) and os.readlink(
            first) == os.readlink(second)
    return (stat.S_ISREG(one.st_mode) and stat.S_ISREG(other.st_mode)
            and bool(one.st_mode & stat.S_IXUSR) == bool(other.st_mode & stat.S_IXUSR)
            and filecmp.cmp(first, second, shallow=False))


def taken_away(path):
    """`path` taken away, whatever it is."""
    if os.path.isdir(path) and not os.path.islink(path):
        shutil.rmtree(path)
    elif os.path.lexists(path):
        os.remove(path)


def witness(checkout, directory):
    """A second checkout of the revision `checkout` is, made at `directory`,
    and the revision both are; Unrepeatable where the second is not stated
    as the first is."""
    first = revision(checkout)
    top = os.fsencode(os.path.realpath(checkout))
    target = os.fsencode(os.path.abspath(directory))
    git(top, "clone", "--quiet", "--shared", "--no-checkout", "--", top, target)
    git(target, "checkout", "--quiet", "--detach", first[0])
    carried = listed(top) + listed(top, "--others", "--exclude-standard")
    for path in dict.fromkeys(carried + listed(target)):
        source, destination = os.path.join(top, path), os.path.join(target, path)
        if not os.path.lexists(source):
            taken_away(destination)
            continue
        if alike(source, destination):
            continue
        status = os.lstat(source)
        if not (stat.S_ISREG(status.st_mode) or stat.S_ISLNK(status.st_mode)):
            raise Unrepeatable(f"{shown(path)} is neither a file nor a link, and is not carried")
        taken_away(destination)
        os.makedirs(os.path.dirname(destination), exist_ok=True)
        if stat.S_ISLNK(status.st_mode):
            os.symlink(os.readlink(source), destination)
        else:
            shutil.copy2(source, destination)
    second = revision(target)
    said = [f"{commit}{'-dirty' if why else ''} of {time}" for commit, time, why in (first, second)]
    if said[0] != said[1]:
        raise Unrepeatable(
            f"the checkout is {said[0]} ({first[2] or 'clean'}), and a second checkout given its "
            f"working tree is {said[1]}: it differs from its commit in its index alone, which no "
            "second checkout is given; commit, stage or undo the change"
        )
    return said[0]


# ---------------------------------------------------------------------------
# The fixed cases and breakers: each a repository of its own, made for it by
# Git in a directory that goes when the case ends.
# ---------------------------------------------------------------------------

# A commit's time: 2026-12-13 23:30:07 at UTC-5, the 14th at UTC, and as
# it is stated.
COMMITTED = "2026-12-13T23:30:07-05:00"
COMMITTED_UTC = "2026-12-14T04:30:07Z"

# A file's time long past, so that no entry is racily clean.
PAST = 1_600_000_000


def made(directory, *arguments, data=None, environ=None):
    """Git run to make a case: no configuration of the machine's, and a
    fixed author and time."""
    environ = dict(environment(), **(environ or {}))
    environ.update(
        GIT_AUTHOR_NAME="atomos", GIT_AUTHOR_EMAIL="", GIT_AUTHOR_DATE=COMMITTED,
        GIT_COMMITTER_NAME="atomos", GIT_COMMITTER_EMAIL="", GIT_COMMITTER_DATE=COMMITTED,
    )
    done = subprocess.run(["git", "-C", str(directory), *arguments], input=data,
                          stdin=None if data is not None else subprocess.DEVNULL, env=environ,
                          capture_output=True, check=False, timeout=WITHIN)
    if done.returncode != 0:
        raise RuntimeError(f"git {' '.join(arguments)}: {done.stderr.decode(errors='replace')}")
    return done.stdout


def written(path, data, mode=0o644):
    """A file of the case, its times long past."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    path.chmod(mode)
    os.utime(path, (PAST, PAST))


def repository(root, name="repository", form=()):
    """A repository with three files -- one plain, one executable, one in a
    directory -- and a link, committed."""
    top = root / name
    made(root, "init", "--quiet", "--initial-branch=main", *form, str(top))
    written(top / "plain.txt", b"plain\n")
    written(top / "run.sh", b"#!/bin/sh\n", 0o755)
    written(top / "directory" / "inner.txt", b"inner\n")
    (top / "link").symlink_to("plain.txt")
    made(top, "add", "--all")
    made(top, "commit", "--quiet", "--message=first")
    return top


def committed(top, message="next"):
    """Everything in the working tree committed."""
    made(top, "add", "--all")
    made(top, "commit", "--quiet", f"--message={message}")


def checked_out_again(top, *paths):
    """`paths` removed and checked out by Git, through whatever the
    configuration and the attributes convert."""
    for path in paths:
        (top / path).unlink()
    made(top, "checkout", "--", *paths)


def status_sees(top):
    """Whether `git status` sees anything, with no configuration but the
    repository's own, as the `docbuild` stage asks it."""
    return bool(made(top, "-c", "core.excludesFile=/dev/null", "status", "--porcelain"))


def changed_in_place(path, data):
    """`path` given other bytes of the same length, its times kept."""
    status = os.stat(path)
    with open(path, "r+b") as file:
        file.write(data)
    os.utime(path, ns=(status.st_atime_ns, status.st_mtime_ns))


def nothing(_top):
    """No change."""


def untracked(top):
    """A file nobody added."""
    written(top / "new.rs", b"fn main() {}\n")


def ignored(top):
    """A file the repository's own .gitignore ignores, and an empty
    directory."""
    written(top / ".gitignore", b"*.log\n")
    committed(top)
    written(top / "build.log", b"log\n")
    (top / "empty").mkdir()


def excluded(top):
    """A file the repository's own info/exclude ignores."""
    (top / ".git" / "info").mkdir(exist_ok=True)
    (top / ".git" / "info" / "exclude").write_bytes(b"notes.txt\n")
    written(top / "notes.txt", b"mine\n")


def excludes_configured(top):
    """The repository's own configuration naming an excludes file that
    ignores everything, and a file nobody added."""
    written(top.parent / "everything", b"*\n")
    made(top, "config", "core.excludesFile", str(top.parent / "everything"))
    untracked(top)


def edited(top):
    """A tracked file's bytes changed."""
    (top / "plain.txt").write_bytes(b"edited\n")


def staged(top):
    """A change staged, the working tree the index."""
    (top / "plain.txt").write_bytes(b"staged\n")
    made(top, "add", "plain.txt")


def removed(top):
    """A tracked file gone."""
    (top / "plain.txt").unlink()


def file_mode(top):
    """core.fileMode off, and the executable bit set on a plain file."""
    made(top, "config", "core.fileMode", "false")
    (top / "plain.txt").chmod(0o755)


def symlinks(top):
    """core.symlinks off, and the link checked out as a file holding its
    target."""
    made(top, "config", "core.symlinks", "false")
    checked_out_again(top, "link")


def autocrlf(top):
    """core.autocrlf on, and a file checked out with carriage returns."""
    made(top, "config", "core.autocrlf", "true")
    checked_out_again(top, "plain.txt")


def eol_attribute(top):
    """The attributes `text eol=crlf`, and a file checked out by them."""
    written(top / ".gitattributes", b"*.txt text eol=crlf\n")
    committed(top)
    checked_out_again(top, "plain.txt")


def ident(top):
    """The attribute `ident`, and a file checked out with its `$Id$`
    expanded."""
    written(top / ".gitattributes", b"plain.txt ident\n")
    written(top / "plain.txt", b"$Id$\n")
    committed(top)
    checked_out_again(top, "plain.txt")


def encoding(top):
    """The attribute `working-tree-encoding`, and a file checked out in
    UTF-16."""
    written(top / ".gitattributes", b"plain.txt working-tree-encoding=UTF-16\n")
    committed(top)
    checked_out_again(top, "plain.txt")


def stat_kept(top):
    """core.checkStat minimal and core.trustctime off, and one byte changed
    with the size and the times kept: a racy write as Git's record sees it."""
    made(top, "config", "core.checkStat", "minimal")
    made(top, "config", "core.trustctime", "false")
    made(top, "status", "--porcelain")
    changed_in_place(top / "plain.txt", b"Plain\n")


def unchanged_marked(top):
    """An entry marked assume-unchanged, and its file changed."""
    made(top, "update-index", "--assume-unchanged", "plain.txt")
    (top / "plain.txt").write_bytes(b"edited\n")


def unchanged_marked_alone(top):
    """An entry marked assume-unchanged, its file as committed."""
    made(top, "update-index", "--assume-unchanged", "plain.txt")


def skip_worktree(top):
    """An entry marked skip-worktree, and its file changed."""
    made(top, "update-index", "--skip-worktree", "plain.txt")
    (top / "plain.txt").write_bytes(b"edited\n")


def ignore_case(top):
    """core.ignoreCase on, and a file beside a tracked one, named as it is
    in another case."""
    made(top, "config", "core.ignoreCase", "true")
    written(top / "PLAIN.txt", b"other\n")


def intent_to_add(top):
    """A file added with intent to add."""
    written(top / "new.rs", b"fn main() {}\n")
    made(top, "add", "--intent-to-add", "new.rs")


def conflict(top):
    """A merge stopped by a conflict."""
    made(top, "checkout", "--quiet", "-b", "side")
    (top / "plain.txt").write_bytes(b"side\n")
    committed(top, "side")
    made(top, "checkout", "--quiet", "main")
    (top / "plain.txt").write_bytes(b"main\n")
    committed(top, "main")
    environ = dict(environment(), GIT_COMMITTER_NAME="atomos", GIT_COMMITTER_EMAIL="",
                   GIT_AUTHOR_NAME="atomos", GIT_AUTHOR_EMAIL="")
    subprocess.run(["git", "-C", str(top), "merge", "--quiet", "side"], env=environ,
                   stdin=subprocess.DEVNULL, capture_output=True, check=False, timeout=WITHIN)


def submodule(top):
    """A submodule's entry, committed, and its directory checked out."""
    head = made(top, "rev-parse", "HEAD").decode().strip()
    made(top, "update-index", "--add", "--cacheinfo", f"160000,{head},module")
    made(top, "commit", "--quiet", "--message=module")
    made(top.parent, "clone", "--quiet", str(top), str(top / "module"))


def kind_changed(top):
    """A tracked file replaced by a pipe, and an executable one by a
    directory: each with the owner's executable bit its entry's mode says."""
    (top / "plain.txt").unlink()
    os.mkfifo(top / "plain.txt", 0o644)
    (top / "run.sh").unlink()
    (top / "run.sh").mkdir(0o755)


def line_break(top):
    """Files named with a line break and with a carriage return at the end,
    committed beside files named as they are without it, of the same bytes;
    nothing changed."""
    for name in ("two\nlines", "two", "returned\r", "returned"):
        written(top / name, b"x\n")
    committed(top)


def line_break_edited(top):
    """As `line_break`, and the files named with the line break and the
    carriage return edited: a reading of names by lines would hash the
    others in their stead."""
    line_break(top)
    for name in ("two\nlines", "returned\r"):
        (top / name).write_bytes(b"y\n")


def carriage_return_edited(top):
    """A file whose name ends in a carriage return beside one named without
    it, of the same bytes, committed; then the first edited: a line's
    reading trims the return and hashes the other."""
    for name in ("returned\r", "returned"):
        written(top / name, b"x\n")
    committed(top)
    (top / "returned\r").write_bytes(b"y\n")


def through_a_link(top):
    """A tracked directory replaced by a link to a copy of it, the link and
    the copy ignored."""
    (top / "directory").rename(top / "copy")
    (top / "directory").symlink_to("copy")
    written(top / ".gitignore", b"/copy/\n/directory\n")
    made(top, "add", ".gitignore")
    made(top, "commit", "--quiet", "--message=ignored")


def link_turned(top):
    """A link pointing elsewhere."""
    (top / "link").unlink()
    (top / "link").symlink_to("run.sh")


def link_replaced(top):
    """A link replaced by a file holding its target."""
    (top / "link").unlink()
    written(top / "link", b"plain.txt")


def programs_named(top):
    """A clean filter, a file system monitor and a signature's program, each
    a program the repository's configuration names, which writes a mark
    where it runs; and `HEAD` a signed commit."""
    mark = top.parent / "ran"
    program = top.parent / "program.sh"
    written(program, f"#!/bin/sh\ntouch '{mark}'\ncat\n".encode(), 0o755)
    made(top, "config", "filter.mark.clean", str(program))
    made(top, "config", "core.fsmonitor", str(program))
    made(top, "config", "gpg.program", str(program))
    made(top, "config", "log.showSignature", "true")
    written(top / ".gitattributes", b"* filter=mark\n")
    committed(top)
    head = made(top, "cat-file", "commit", "HEAD")
    headers, message = head.split(b"\n\n", 1)
    signature = (b"gpgsig -----BEGIN PGP SIGNATURE-----\n \n "
                 b"-----END PGP SIGNATURE-----")
    signed = made(top, "hash-object", "-t", "commit", "-w", "--stdin",
                  data=headers + b"\n" + signature + b"\n\n" + message)
    made(top, "update-ref", "HEAD", signed.decode().strip())
    if mark.exists():
        mark.unlink()
    os.utime(top / "plain.txt")


# Each case: its name, what it does to the repository, whether the tree is
# then dirty, and whether `git status` itself sees nothing there -- a
# weakness of Git's comparison the statement must not share.
CASES = (
    ("a commit checked out", nothing, False, False),
    ("a file nobody added", untracked, True, False),
    ("an ignored file and an empty directory", ignored, False, False),
    ("a file info/exclude ignores", excluded, False, False),
    ("core.excludesFile of the repository's and a file nobody added", excludes_configured,
     True, False),
    ("a file changed", edited, True, False),
    ("a change staged", staged, True, False),
    ("a file removed", removed, True, False),
    ("core.fileMode off and a mode changed", file_mode, True, True),
    ("core.symlinks off and a link written as a file", symlinks, True, True),
    ("core.autocrlf on", autocrlf, True, True),
    ("the attribute eol", eol_attribute, True, True),
    ("the attribute ident", ident, True, True),
    ("the attribute working-tree-encoding", encoding, True, True),
    ("core.checkStat minimal, core.trustctime off and a racy write", stat_kept, True, True),
    ("an entry assumed unchanged and changed", unchanged_marked, True, True),
    ("an entry assumed unchanged and not changed", unchanged_marked_alone, False, False),
    ("an entry skip-worktree and changed", skip_worktree, True, True),
    ("core.ignoreCase on and a file of another case", ignore_case, True, False),
    ("an entry to be added", intent_to_add, True, False),
    ("a conflict", conflict, True, False),
    ("a submodule", submodule, True, False),
    ("a file turned a directory, and one a pipe", kind_changed, True, False),
    ("names with a line break and a carriage return", line_break, False, False),
    ("names with a line break and a carriage return, edited", line_break_edited, True, False),
    ("a name ending in a carriage return, edited", carriage_return_edited, True, False),
    ("a tracked path reached through a link", through_a_link, True, False),
    ("a link turned", link_turned, True, False),
    ("a link replaced by its target", link_replaced, True, False),
    ("programs the configuration names, and a signed commit", programs_named, False, False),
)


def case_failures(root, name, change, dirty, blind):
    """What one case finds wrong."""
    top = repository(root)
    change(top)
    wrong = []
    commit, time, why = revision(top)
    if commit != made(top, "rev-parse", "HEAD").decode().strip() or time != COMMITTED_UTC:
        wrong.append(f"{name}: stated {commit} of {time}, not HEAD of {COMMITTED_UTC}")
    if bool(why) != dirty:
        wrong.append(f"{name}: {'clean' if not why else 'dirty (' + why + ')'}, "
                     f"not {'dirty' if dirty else 'clean'}")
    if blind and status_sees(top):
        wrong.append(f"{name}: git status sees it, so the case breaks nothing of Git's")
    if (root / "ran").exists():
        wrong.append(f"{name}: a program the repository's configuration names was run")
    return wrong


def environment_failures(root):
    """What the caller's environment, a user's configuration and the forms
    of a repository may not change, and what is refused."""
    wrong = []
    top = repository(root)
    other = repository(root, "other")
    edited(other)
    expected = revision(top)
    home = root / "home"
    written(home / ".gitconfig", b"[core]\n\texcludesFile = ~/ignore\n")
    written(home / "ignore", b"*\n")
    saved = dict(os.environ)
    try:
        os.environ.update(GIT_DIR=str(other / ".git"), GIT_INDEX_FILE=str(other / ".git" / "index"),
                          GIT_WORK_TREE=str(other), HOME=str(home), XDG_CONFIG_HOME=str(home))
        if revision(top) != expected:
            wrong.append("the caller's GIT_DIR, GIT_INDEX_FILE or GIT_WORK_TREE was read")
        untracked(top)
        if not revision(top)[2]:
            wrong.append("a user's core.excludesFile hid a file nobody added")
    finally:
        os.environ.clear()
        os.environ.update(saved)
    worktree = root / "worktree"
    made(top, "worktree", "add", "--quiet", "--detach", str(worktree))
    if revision(worktree)[2] or revision(worktree)[0] != expected[0]:
        wrong.append(f"a linked worktree of the commit is not it: {revision(worktree)}")
    untracked(worktree)
    if not revision(worktree)[2]:
        wrong.append("a linked worktree with a file nobody added is clean")
    reftable = repository(root, "reftable", ("--ref-format=reftable",))
    if revision(reftable)[2]:
        wrong.append("a repository of reftable references is not read as Git writes it")
    # A source tree unpacked inside a checkout that ignores everything, as
    # a home directory kept in Git may.
    home = repository(root, "home")
    (home / ".git" / "info").mkdir(exist_ok=True)
    (home / ".git" / "info" / "exclude").write_bytes(b"*\n")
    written(home / "src" / "atomos" / "Cargo.toml", b"[workspace]\n")
    (root / "nothing").mkdir()
    for place, why in (
        (repository(root, "sha256", ("--object-format=sha256",)), "a SHA-256 repository"),
        (root / "nothing", "no repository"),
        (home / "src" / "atomos", "a tree unpacked inside another checkout"),
        (top / "directory", "a directory of a checkout, not its top"),
    ):
        try:
            said = revision(place)
            wrong.append(f"{why} is stated: {said}")
        except Unstated:
            pass
    return wrong


def statement_failures(root):
    """A value already set that differs is refused; the same is taken."""
    wrong = []
    top = repository(root)
    # Without what the caller states, as the pipeline that runs this does.
    unstated = {key: value for key, value in environment().items() if key not in (COMMIT, DATE)}
    head = made(top, "rev-parse", "HEAD").decode().strip()
    for stated, code in (
        ({}, 0),
        ({COMMIT: head, DATE: COMMITTED_UTC}, 0),
        ({COMMIT: head + "-dirty"}, 1),
        ({DATE: "2026-12-14T04:30:08Z"}, 1),
        # The commit's day alone is not its time.
        ({COMMIT: head, DATE: "2026-12-14"}, 1),
        ({COMMIT: "0" * 40, DATE: COMMITTED_UTC}, 1),
    ):
        done = subprocess.run([sys.executable, "-I", __file__, str(top)],
                              env=dict(unstated, **stated), stdin=subprocess.DEVNULL,
                              capture_output=True, check=False, timeout=WITHIN)
        said = done.stdout.decode()
        lines = f"{COMMIT}={head}\n{DATE}={COMMITTED_UTC}\n"
        if done.returncode != code or (code == 0 and said != lines) or (code and said):
            wrong.append(f"stated {stated}: exit {done.returncode} and {said!r}")
    done = subprocess.run([sys.executable, "-I", __file__, str(root / "nowhere")],
                          env=unstated, stdin=subprocess.DEVNULL, capture_output=True,
                          check=False, timeout=WITHIN)
    if done.returncode != 2 or done.stdout:
        wrong.append(f"no checkout: exit {done.returncode} and {done.stdout!r}")
    return wrong


def witness_failures(root):
    """A witness is the revision its checkout is: clean of a clean one,
    dirty of one with each kind of change alone -- a file's bytes, a file
    removed, a mode, a link, a file nobody added -- so that each is carried;
    refused for a tree dirty in its index alone."""
    wrong = []
    for name, change, refused in (
        ("a commit checked out, and ignored files beside it", ignored, False),
        ("a file changed alone", edited, False),
        ("a file removed alone", lambda top: (top / "directory" / "inner.txt").unlink(), False),
        ("a mode changed alone", lambda top: (top / "run.sh").chmod(0o644), False),
        ("a link turned alone", link_turned, False),
        ("a file nobody added alone", untracked, False),
        ("a change staged and undone in the working tree", lambda top: (
            staged(top), (top / "plain.txt").write_bytes(b"plain\n")), True),
        ("a file taken out of the index and kept", lambda top: made(
            top, "rm", "--quiet", "--cached", "plain.txt"), True),
    ):
        top = repository(root, name.replace(" ", "-").replace(",", ""))
        change(top)
        place = root / f"witness-{top.name}"
        try:
            said = witness(top, place)
            commit, time, why = revision(top)
            expected = f"{commit}{'-dirty' if why else ''} of {time}"
            if refused or said != expected or revision(place)[0] != commit:
                wrong.append(f"witness of {name}: {said}, the checkout {expected}")
        except Unrepeatable as error:
            if not refused:
                wrong.append(f"witness of {name} refused: {error}")
    return wrong


def breakers():
    """Every case, each in a directory of its own."""
    wrong = []
    runs = [(case[0], lambda root, case=case: case_failures(root, *case)) for case in CASES]
    runs += [("the environment", environment_failures), ("the statement", statement_failures),
             ("the witness", witness_failures)]
    for name, run in runs:
        with tempfile.TemporaryDirectory(prefix="atomos-revision-") as directory:
            try:
                wrong.extend(run(Path(directory)))
            except (RuntimeError, Unstated, OSError, ValueError, subprocess.SubprocessError) as error:
                wrong.append(f"{name}: the case could not be made or read: {error}")
    return wrong


def main(arguments):
    """The command line."""
    if arguments == ["check"]:
        wrong = breakers()
        for line in wrong:
            print(f"FAIL\trevision.py: {line}")
        if not wrong:
            print(f"NOTE\tthe revision's {len(CASES)} cases and its environment, its forms and "
                  "its refusals hold")
        return 1 if wrong else 0
    if len(arguments) == 3 and arguments[0] == "witness":
        try:
            print(f"revision.py: the witness at {arguments[2]} is {witness(*arguments[1:])}",
                  file=sys.stderr)
        except (Unstated, ValueError) as error:
            print(f"revision.py: no revision is stated: {error}", file=sys.stderr)
            return 2
        except (Unrepeatable, OSError) as error:
            print(f"revision.py: no witness is made: {error}", file=sys.stderr)
            return 1
        return 0
    if len(arguments) != 1 or arguments[0].startswith("-"):
        print("usage: revision.py <checkout> | witness <checkout> <directory> | check",
              file=sys.stderr)
        return 2
    try:
        lines, code = statement(arguments[0])
    except (Unstated, ValueError) as error:
        print(f"revision.py: no revision is stated: {error}", file=sys.stderr)
        return 2
    if code == 0:
        print("\n".join(lines))
    return code


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
