# waits-for-the-build

**A check waits for a command's value the build runs.** · Category: the
run · Kind: [information](README.md#four-kinds) -- said as a note, never
acknowledged: it says what the command could not judge, and warns of
nothing.

## What it says

A variable filled by a `command` is run by whoever builds an image --
`atomos build`, `atomos test`, `atomos install`, `atomos publish` -- and by
no other command (R139-7). `atomos validate`, `atomos diff`, `atomos doc`
and the editor read the configuration with a stand-in in its place, which
names the variable, and say the variable as a command's value not run
here. Where a check refuses what stands at such a place -- a port that
reads no number, a name that is no name -- the refusal is not the
configuration's: it is said once, at its line, with the check that waits:

```text
note[waits-for-the-build]: a value holds `${release}`, a command's value, not run here: what it is checked by waits for the build, which runs the command -- gw.atomos.yaml:7:11: services.web.port: invalid type: string "<release: a command's value, not run here>", expected a port -- the value `${release}` put in here
```

A check that refuses only what stands at such a place goes on to the
next: the machine's other checks are made, and a refusal one of them finds
fails the command as always. Where the machine's file cannot be read at
all for such a value -- a field whose type the stand-in is not, a number,
a list -- what is checked of what was read waits with it, and the command
says so of the machine instead of its summary; it fails only where
something else refuses. Each other machine of the project is judged by
what it is told of the others: it waits with that file only where it is
told a fact of it, and its own refusals are said all the same. A refusal
that waits is never said as a refusal of another machine's file
([another-machine-refused](another-machine-refused.md)). Where a report of
the findings is asked for (`--report sarif=<file>`), each is written as a
note at its line, as it is said.

The project's own checks are made of its file whatever its machines' files
hold: each workload's dashboards and its security documents. Those that
read the machines' files too are made by no command while one of them
waits -- the workloads' findings and their observation plan. Where a
check waited, an acknowledgement no finding answered is not refused
either: the waiting check may raise its finding. One would be held to a
single machine's checks only where its finding is told apart by the
machine it is raised of, and no finding is: its subject names a pool, a
network or an account, whatever machine is named alike. `atomos
validate` says each such check by name, in a summary of its own, *The
project's checks not made*.

## Why it is said

In a project several administrators share, a `command:` one of them
writes would otherwise run with another's rights on that person's
computer at their next `validate`, `diff` or keystroke in an editor. So a
reading that builds nothing runs nothing, and a check whose verdict
depends on a value nobody has is not judged on a stand-in: refusing would
refuse a correct file, and passing would pass one the build refuses.
Saying it keeps both apart from the checks that were made.

## What to do

Nothing, where the value the command prints is right for the field. A
machine's check that waited is made by `atomos build`, which runs the
command and reads the machine again with what it prints. The project's
checks *The project's checks not made* names are made by no build:
`atomos validate` makes them, and every check besides, once each value
they wait for is written as a literal or read from a file (`value:` or
`file:`), which every command reads.
