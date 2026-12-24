# makeshift-in-a-named-package

**A package the project names carries makeshifts.** · Category: security
· Kind: [operational](README.md#four-kinds) -- recorded and shown, never
acknowledged: the package is the person's own, and the build says what it
found rather than refusing it.

## What it says

A package the project names under `packages:`, or one that only such a
package brings in, ships files that are makeshifts -- most often scripts
whose first line is `#!`, outside the directories of the commands a person
types: git's helpers under `/usr/lib/git-core`, Node.js's and npm's under
`/usr/share/nodejs`, cargo's under `/usr/share/cargo`. The warning is said
once a package: the package, how many makeshifts it carries, and each one's
path and kind.

A package is the person's own only where nothing atomos itself needs it:
not of Debian's root (`Essential: yes` or Priority `required`), not
installed by a step of atomos's own, by its name or a name it provides,
not needed -- by `Pre-Depends` or `Depends` -- by any package that the
project's names do not bring in, and only for its paths that no package of
atomos's ships too. Which packages these are is worked out from the
configuration and dpkg's database before the package tooling takes the
database out, never from what a file says. Naming a package atomos needs
does not make it the person's: its makeshifts still refuse the build, as
every one of atomos's does.

## Why it warns

atomos ships no makeshift of its own, and none of a package it installs
that it has not listed with the roadmap rows that remove it and the day it
goes (the owner's hard rule of 2026-12-23, [CONTRIBUTING
§3](../../CONTRIBUTING.md)): a script is a program no test of atomos's
reads. A developer's tools the project asked for by name are the person's
own, as a service the project declares is
([`makeshift-in-a-declared-service`](makeshift-in-a-declared-service.md)),
so the build names what they carry instead of refusing the image.

## What to do

Nothing, where the package is what the project means to install: the
warning says what the image carries. Where a package is named only for a
program of it, look for a package that ships the program without the rest,
or leave the package out.
