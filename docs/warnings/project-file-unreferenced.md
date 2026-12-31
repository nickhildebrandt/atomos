# project-file-unreferenced

**A file in the project's directory is read by nothing.** · Category: the
run · Kind: [information](README.md#four-kinds) -- said as a note, never
acknowledged: it says what a version of the project leaves out, and warns
of nothing.

## What it says

`atomos validate` of every machine of a project -- the project's directory
or its file named, or nothing named in its directory -- lists each file of
the project's directory that nothing the build reads is, and each source
the build reads from outside the project, once, after the summaries:

```text
note[project-file-unreferenced]: nothing the build reads is notes.txt: a version of the project holds what the build reads alone, and leaves it out; the build reads /etc/passwd from outside the project: a version of the project holds what is inside it alone, and leaves it out
```

What the build reads is the project's file and its machines' files, the
lock list, every file a variable reads, every source a machine copies,
every file a test lays and every file a test's request carries, and what
the check reads beside them: every security document of a copy or a
workload and every dashboard of a service or a workload
([the project store](../../manual/src/concepts/the-project-store.md)).
The replica, the admission register, the brake's records, the vault and
the keys beside the project's file are never a version's and are not
listed, nor is a Git repository a person keeps over the directory, nor the
files Git reads from it -- `.gitignore`, which
`atomos init` writes so that the keys are ignored, `.gitattributes` and
`.gitmodules`. A README and a licence file (`README`, `LICENSE`, `LICENCE`,
`COPYING`, with or without an ending) are never called unread either, and
a settings file beside the project (`<machine>.settings.yaml`) is named
with how it is used: read only when a build is given it by `--settings`.
Where a version of the project cannot be taken at all -- a
source in the place of the replica, the admission register, the brake's
records, the vault or the keys, or in a Git repository -- the note says
that instead, with why. A copied link that leads out of the
project never gets this far: the check refuses it, naming the link and
its target, since a version holds a link inside the project alone.

## Why it is said

A version of the project holds exactly what the build reads (decision
0375): there is no ignore file to get wrong, and nothing else is taken.
A file nothing reads stays in the directory and out of every version, so
another administrator never sees it; said here, it is left out with a
word rather than silently.

## What to do

Nothing, where the file is yours alone -- notes, a draft. Where the build
was to read it, name it where it belongs: a copy's `from`, a test's file,
a variable's `file`. Where a source from outside the project is to travel
with it, move it into the project's directory and name it there.
