---
type: explanation
area: security
---

# The project store

A project's history is a series of versions, and each version is the files
the build reads, as they were when it was taken. The project store keeps
those files as **objects**, each named by a digest of its bytes, so that a
version is one name and nobody can change a file of it without changing
that name. This page explains what a version holds, how it is named, how it
is taken from the project's directory and how it is written back into one.

The objects, the snapshot and checkout are built as a library, with the
note `validate` says of the files nothing reads (decision 0375). Taking a
version on `atomos publish` and the `version` entry that names it come with
publishing (roadmap M9.16), the history views with roadmap M9.42, and sync
between administrators with roadmap M9.40.

## A version holds exactly what the build reads

There is no ignore file. A version holds what the build reads, and nothing
else:

- the project's file and each machine's file;
- the lock list, where the project keeps one;
- every file a variable reads (`file:`);
- every source a machine copies (`files`), a whole directory where the copy
  is `recursive`, its dot files only where `dot_files` says so;
- every file a test lays (`tests.files`) and every file a test's request
  carries (`tests.body`), a step's among a test's `steps` too;
- every file the check reads beside them: a copy's and a workload's
  security documents (`security_documents`) and a service's and a
  workload's dashboards (`dashboards`).

Each is read by the same reader the build copies its sources with, so the
version and the build never disagree about what a source is. A link the
build copies as a link is held as a link; one it follows -- a tree's root
named through a link, a variable's file, a document or a dashboard -- is
held, and so is what it leads to. A configuration names files of the
project alone: a source outside the project's directory -- an absolute
path, a `..` that climbs out, or a link that leads out -- is refused where
the configuration names it, so every source is part of a version.

A link the build copies as a link must lead inside the project, followed
as the kernel follows it, through every link on the way: `atomos validate`
refuses one that leads out, naming the link and its target, so a project
that builds always has a version. Copy what it leads to into the project
and link to it there.

Five places beside the project's file are never part of a version: the
replica, `atomos.project.store`, the admission register,
`atomos.project.register`, the brake's records, the vault and the keys. A source that reaches into one is refused, so a secret never enters
a version by accident.

`atomos validate` of every machine of a project lists the files of the
project's directory that nothing reads, once, as a note:

```text
note[project-file-unreferenced]: nothing the build reads is notes.txt: a version of the project holds what the build reads alone, and leaves it out
```

A Git repository you keep over the directory yourself is not listed, nor
are the files Git reads from it: `.gitignore`, `.gitattributes` and
`.gitmodules`. (`atomos init` writes a `.gitignore` so that Git ignores the
keys.) atomos never reads the repository, and a source that reaches into
one is refused, like a source in the vault.

## Objects and their names

A version is made of two kinds of object:

- a **blob**, a file's bytes or a link's target;
- a **tree**, a directory's entries: for each, its name, its mode and the
  digest of the object it is.

The modes are `file`, `executable`, `directory` and `link`. A file is
executable where Git records it executable -- or, for a file Git does not
record, where its owner may execute it, the one bit Git would record -- and
it becomes `0755` in the image; any other file becomes `0644`. A version
therefore changes nothing an image is built from.

A tree is written one way only: a line for each entry, ordered by the
names' bytes.

```text
directory sha512:9b71...e4 etc
executable sha512:3e1a...07 install
file sha512:0c5f...9d motd
link sha512:51d2...a8 shared
```

An object's **name** is `sha512:` and the SHA-512 of its bytes, framed
under its kind's domain, `atomos-store blob` or `atomos-store tree`. One
tree has one name. A blob whose bytes happen to be a tree's lines is still
another object than that tree. The name carries its algorithm, so a later
one can stand beside it.

{{#diagram the-project-store}}

The objects lie in the replica's `objects/` directory, each under its own
name. An object is written once: whole, to a file of its own, synced, and
linked into place. A write the power cuts short leaves nothing under the
name, and nothing is ever written over. Every read checks the bytes
against the name, so a damaged object is refused, never used.

## Checkout

A checkout writes a version into a working directory. Each path is in one
of three states:

- **as the version has it**: left as it is;
- **as the version it was taken from has it**: nobody changed it, so it is
  replaced, or taken away where the new version has none;
- **neither**: you changed it.

One path you changed and the checkout writes nothing at all. It names
every such path, so that you can keep your change, move it aside or undo
it, and then check out again. Files neither version names are yours and
stay as they are, and so does a file both versions have alike, whatever
you did with it. A directory is taken away only where everything in it was
the old version's.

A checkout is planned whole before anything is written, every object it
needs read and checked first: a refusal never leaves the directory half one
version and half the other. A file the new version changes is replaced in
one rename, never deleted first, so a checkout cut short -- the disk full,
the power gone -- leaves each file as one version or the other has it, and
running it again finishes it. What the new version no longer has, or has as
another kind -- a directory where a file was -- is taken away first; a
checkout cut short there has left nothing of it, or a part of a directory,
and running it again finishes that too, taking away the links it had made
for a moment under names of its own. It never writes through a link, and
it refuses a version that names the replica, the register, the brake's
records, the vault, the keys or a Git repository, or holds a link leading
out of the project.

## Related

- [The project ledger](the-project-ledger.md)
- [Trust and keys](trust-and-keys.md)
