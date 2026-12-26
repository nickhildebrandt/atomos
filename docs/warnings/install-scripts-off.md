# install-scripts-off

**Packages of the project's lock have install scripts, which stay off.** ·
Category: the run · Kind: [information](README.md#four-kinds) -- said as a
note, never acknowledged: nothing runs that the note is about.

## What it says

A project's command builds with the packages its ecosystem's own lock pins
-- an npm project's `package-lock.json` -- and atomos fetches each of them
before the command runs without a network ([decision
0326](../decisions/0326-a-project-s-build-time-commands.md), point 21).
Some of them run a script when they are installed: npm's lock marks each
`hasInstallScript`, for a `preinstall`, `install` or `postinstall` script
or a `binding.gyp` that node-gyp compiles. The note names every such
package once, by its name in the registry, whatever versions of it the
lock holds.

## Why it is said

Every script is off: the command's environment sets npm's
`ignore-scripts`, so none of these runs. Most such scripts are optional --
a notice, a download of a prebuilt binary that cannot reach a network --
and the package works without them; npm's mark also names packages whose
only script is the native build they ship prebuilt. A native module that
node-gyp compiles from its sources does not work without it, and the
command that loads it fails there. The note says which packages those can
be, so that a failure of the command points at its cause.

npm's switch reaches further than the packages' scripts: it also skips
the project's own `prepare` and `postinstall` during `npm ci`, and the
`pre` and `post` scripts around `npm run <name>` -- the script named itself
still runs. A project that needs one of those names it in its command
(`npm run prebuild && npm run build`).

Allowing a script is a change of what runs, and so a held finding of its
own: the project's command allows one package at a time by its name, so
that a new dependency's script never runs on a consent given for another.
An allowed script runs inside the command's own sandbox, without a
network, its bytes held to the same rules as everything the command lays
(decision 0326, points 13, 14 and 18). It is never an installation program
atomos runs.

## What to do

Nothing where the project builds. Where its command fails loading one of
the packages named, allow that one package's script in the command, with
the reason -- or replace the package by one that needs none.
