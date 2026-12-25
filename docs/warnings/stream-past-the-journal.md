# stream-past-the-journal

**A service of a package the project adds logs past the journal.** ·
Category: reliability · Kind: [operational](README.md#four-kinds) --
recorded and shown, never acknowledged: the package is the person's own
choice, and the build says what it found rather than refusing it.

## What it says

A service unit of a package that only the project's `packages` brings --
the package itself, or one it depends on that no module of atomos and no
part of Debian's base brings as well -- sends its standard output or its
standard error where no journal reads it: nowhere (`null`), to a file of
its own, or to a terminal or a connection its standard input is not. The
warning names the unit's file, the stream, where it leads, the lines that
lead it there -- each `key=value in file`, the unit's own, a drop-in's or
the manager's `DefaultStandardOutput=` -- what is lost, and the drop-in
that sends the stream to the journal.

## Why it warns

Everything an atomos machine runs logs to the journal ([CONTRIBUTING
§12d](../../CONTRIBUTING.md), STD-DIAG-04): a service whose errors go
nowhere fails without a word in the machine's logs, its monitoring or
`journalctl -u <unit>`. A unit of atomos's own, or of a package a module
of atomos's installs, is refused, and the module that installs the
package mends it with a drop-in of its own. A package the person adds is
the person's choice: the build tells it, every build, and repairs nothing
behind their back. A package both the project and a module bring is
atomos's, and refused.

## What to do

Send the stream to the journal with a drop-in over the unit -- for a unit
of the machine's manager, `/etc/systemd/system/<unit>.d/journal.conf`,
for a person's `/etc/systemd/user/<unit>.d/journal.conf` -- holding

```ini
[Service]
StandardError=journal
```

with `StandardOutput=journal` where the output is the stream named. The
project's `files` writes no file in a directory systemd reads units from
(a unit is written by atomos's unit builder alone), so today the way
through the configuration is to run the program as a service the project
declares (`services`), whose unit atomos writes and sends to the journal;
or to leave the package out where its service is not needed.
