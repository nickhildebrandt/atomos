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

atomos ships no such start of its own, and no start of a package it needs
that it has not listed with the roadmap rows that remove it and the day it goes (the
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
script the service starts belongs in `/usr/local/bin`, where the build
finds it only through the service.
