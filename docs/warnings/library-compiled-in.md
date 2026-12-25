# library-compiled-in

**A binary carries a C library of its own.** · Category: security · Kind:
[operational](README.md#four-kinds) -- recorded and shown, never
acknowledged: what a binary of the finished image was built with is its
provider's, and the build says what it found rather than refusing it.

## What it says

A program or a library of the finished image's root carries the texts only
a C library's own code holds -- zlib's copyright line, bzip2's internal
error, SQLite's file header, libpng's version line and the like -- and
neither needs that library (`DT_NEEDED`) nor loads it (its dlopen notes):
a copy of the library compiled into it. The warning names the binary, the
library, and the files that are the library as a shared object where the
image carries it so too.

## Why it warns

atomos links every library once, shared by whatever needs it
(D-20261223-2358): a security update of a shared library reaches every
program that loads it, and a copy compiled into a program waits for that
program's own update. The audit refuses what the files of an image show
for certain -- a program linked statically, another C library's loader, a
second file of a library's name -- but a copy compiled in shows only by
its texts, which cannot prove it there, let alone absent. So the build
says what it found (D-20261223-0423-2) and refuses nothing: Chromium keeps
the libraries it bundles by the owner's decision (D-20261224-0138-4), and
a package's build is its distribution's.

## What to do

Nothing for a binary whose provider decides how it is built. For a
program of your own, link the library dynamically: the shared object its
`-dev` package or its recipe installs, found by `pkg-config`.
