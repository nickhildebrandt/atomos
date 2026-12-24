# makeshift-in-a-declared-service

**A service the project declares runs a makeshift.** · Category: security
· Kind: [operational](README.md#four-kinds) -- recorded and shown, never
acknowledged: the service is the person's own, and the build says what it
found rather than refusing it.

## What it says

A unit of a service the project declares (`services:`) -- the one the build
writes at `/etc/systemd/system/<name>.service` -- starts a command through a
shell or another interpreter, runs a command past the unit's confinement
with the prefix `+`, `!` or `!!`, starts a script, or holds a command line
the audit cannot read, and the warning names the unit's file and its lines.

## Why it warns

atomos ships no such start of its own, and no package's start it has not
listed with the roadmap rows that remove it and the day it goes (the
owner's hard rule of 2026-12-23, [CONTRIBUTING
§3](../../CONTRIBUTING.md)): a shell line hides what is run
from every reader of the unit, a script is a program no test of atomos's
reads, and a prefix lifts the confinement the unit says it has. A service
the project declares is the person's own, so the build names it instead of
refusing it.

## What to do

Start the program itself, with its arguments, as the service's command, and
give it what it needs through the unit's own settings -- its user, its
directories, its credentials -- rather than through a shell around it. A
script the service starts is the person's own where only the project's
services start it. In a directory of commands (`/usr/local/bin`,
`/usr/local/sbin` and the system's own), the build reads a script only where
something starts it, so one nothing starts is not read there. Anywhere else
-- `/usr/local/libexec`, `/opt` -- the build reads every script, and one
there is the person's only where the project also lays it (`files:`); laid
there and started by nothing, it is a script as any other, and the build is
refused. Started by a unit of atomos's too, it is atomos's wherever it lies,
and the build is refused.
