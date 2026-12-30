# 0028 — One way of speaking: the route, the summary, one switch, nobody there

**Date:** 2026-10-10 · **Status:** superseded in part; accepted (the owner's
order of 2026-10-10; supersedes
[0023](0023-the-command-line-shows-and-says.md) for progress and verbosity —
its completion scripts stand); since 2026-10-19 the drawing, the colours and
the widths are written here rather than taken from `indicatif` and `console`
(Q-205): `atomos-output`'s board, a few lines put back in place with three
of the terminal's controls, and a step that moves bytes says them in words,
with no bar (Q-221) · **Paragraphs:** §4, §5, §6b · **Supersedes in part:**
[0023](0023-the-command-line-shows-and-says.md) (progress and verbosity) ·
**Superseded in part by:** [0125](0125-atomos-syscall.md) · **Amended by:**
[0133](0133-the-installer-lays-out-the-disk-s-own-sectors.md);
[0156](0156-simplification-audit-first-measured-cuts.md); the owner's
decision of 2026-12-27 (D-20261227-1953-2), roadmap M0.553

**Amended 2026-12-28 (D-20261227-1953-2; roadmap M0.553, the block
ownevents):** the log is received by `atomos-output` as atomos's own events
(`atomos_journal::event`), handed to it by the command line
(`atomos_cli::events`) so that the display links no part of the product
([0200](0200-the-ci-in-rust.md)), no longer through `tracing-subscriber`'s
registry, which no crate of atomos's takes any more. The one switch is as
below: without it the errors and the newest line on the running step,
each its message alone; with it every line, laid out, the catalogue's name
of its message before it (decision 0256 as amended 2026-12-28). The log
has no warning of its own: the build side's events take none, and a
warning of atomos's is the configuration's catalogue's (decision 0042).
The text below stays as the record of 2026-10-10.

> **Superseded in part 2026-12-20** by [decision 0125](0125-atomos-syscall.md)
> (the owner's A-2 of 2026-12-18; marked by reconciliation R-51): the
> kernel's interface is reached through `atomos-syscall` -- rustix 1.1.6
> adopted and trimmed, every `unsafe` of it in its `raw` module -- and no
> longer through the `rustix` crate this record names; what it says of the
> calls themselves stands.

## Context

The owner set four rules as fixed parts of the contract (CONTRIBUTING §6b): one
way of showing progress for every atomos tool, from a crate of its own; one
switch for detail and no levels; one crate for everything interactive; and every
command runnable without a person, checked before its first step. And asked for
the output itself to be reworked: the route worked out first and its length
shown, *step 3 of 41*; one line per running step with its activity indicator;
a finished step on a line of its own with a check mark; names that say
precisely what happens; a framed summary; no emoji; and with `--verbose`
everything, laid out.

0023 had a spinner for the part of the build it was in and a bar over the
steps, `-q` and `-v` to `-vvv`, and `ATOMOS_LOG` for a filter — levels, which the
rule now forbids, and a display that knew the plan's steps but not the rest of
the build.

## Decision

**Two crates of their own, both leaves.**

- **`atomos-output`** shows. A command makes an `Output`, adds its steps to a
  `Route`, plans it — which prints the title and how many steps there are —
  and walks it: `begin`, `end` (done or cached), `fail`, `bytes` for a step that
  moves them. A running step is one line with its indicator, its place
  `[ 9/41]`, its name and its time, and under it, once it logs anything, a dim
  line `╰─` with what it is doing now — of its own, so that a long one never
  pushes the time off the step's line (the owner, after the first look); under
  the running steps, a bar over the whole route with *Step 9 of 41*. Every line
  is the terminal's full width, times and frame at its right edge; a hundred
  columns where there is no terminal. A step that ends is
  printed above as a line of its own: a green check mark, its place, its name,
  and at the end of the line its time or `cached`. A failed one says `failed
  after 18.2 s` in the same place, and the error follows. Steps a command runs
  before it can know the rest — reading the configuration is how a build learns
  its plan — are held and printed with their places once the route is planned,
  so the reader sees one route numbered from one. The summary is a `Summary`:
  sections of rows, framed, its columns lined up, the last column wrapping on a
  terminal. Status goes to standard error and the summary to standard output.
  Where standard error is not a terminal nothing is drawn: each finished step
  is a line and nothing is redrawn into a log.
- **`atomos-tui`** asks: a secret with the echo off, read into a buffer that is
  wiped, and a confirmation typed out in full. On the terminal only, on
  standard error. The installer's screens go here when they come.

Both on the libraries the ecosystem uses for exactly this: **`indicatif`** for
the drawing and **`console`** for widths, colour and whether a stream is a
terminal (console-rs's pair, the one most Rust command lines draw with), and
**`tracing-subscriber`**'s registry for receiving the log. `atomos-tui` rests on
`rustix` for the terminal's echo, `secrecy` and `zeroize` (since
[0156](0156-simplification-audit-first-measured-cuts.md), `atomos-cryptography`'s
`SecretBox` in place of `secrecy`). *Alternative:*
drawing with `\r` ourselves — a terminal library's worth of edge cases; or
`ratatui` now, which is the installer's when it comes and more than a prompt
needs.

**The engine says every stage before the first.** `build::prepare` makes the
material and derives the plan, and `Prepared::stages` names everything a build
goes through: the sandbox check, the base image, the archive's signed release,
its package indexes, the rescue shell, each step of the plan, the kernel, the
test fitting, the audit, the inventory, the packing, the boot image, and each
file. `Progress` hears each begin and end by its place; a stage that began and
did not end is the one a build failed in. *(Amended 2026-12-24,
D-20261224-1352: the boot image carries no rescue shell any more, and the
stage that fetched it is gone.)* The command puts its own steps
around them — reading, binding, checks, cache, material before; keeping the
material, the record and putting the files in place after.

**Steps are named as what they do.** Every module's step summary is an
imperative with its object, and its particulars after a colon: `Install
packages: busybox, tcpdump, vim`, `Configure firewall (nftables): deny by
default, 6 openings, 1 forwarding route`, `Set hostname: gw01`. The summary is
for people and never part of a key, so renaming one costs no cache.

**One switch.** `-v`/`--verbose`, the same on every command, a switch rather
than a count. Without it: the steps, warnings and errors, and the summary. With
it: every line every part of atomos logs, between the steps, laid out in
columns — seconds since the command began, how loud, which part, what. Either
way the newest line logged while a step runs is what that step shows it is
doing, so a package step says which package it is unpacking. `-q`, `-vv` and
`ATOMOS_LOG` are gone.

**Nobody there.** `-y`/`--yes`, the same on every command: every confirmation
counts as given and every answer comes from an argument, a file or standard
input. A command checks before its first step that it can run that way:
`write-image` onto a device with no terminal and no `--yes` is refused then
(`atomos installer write` since [decision 0133](0133-the-installer-lays-out-the-disk-s-own-sectors.md));
a vault command under `--yes` refuses a standard input that is a terminal,
naming the answers it would read from it. Without a terminal, a command behaves
as under `--yes` but gives no confirmation of its own accord.

**What the sandbox's programs print** is still read rather than let through:
into the log line by line, the last thirty lines into the error when one fails,
and now the newest of them on the running step's line.

## What checks it

The `contract` stage refuses a print macro or a write to standard output or
error in any crate but the two output crates and the daemons inside an image,
with one line excepted by its exact text: the sandbox's notice to the build that
started it. And it refuses a terminal library in any other crate's manifest. A
test asks every command, read from `atomos --help` and each command's own,
whether it takes `--verbose` and `--yes`, and refuses `-vv` and `-q`; another
runs every command with `--yes`, standard input closed and in a process group of
its own, and fails one that does not end. The route, the held steps, a failure
before and after the plan, the frame, the wrapping and the log's layout are unit
tests of `atomos-output`; the stages before the first are the engine's.

## Later

**2026-10-17.** The bar over the whole route is gone: the owner, "not
needed". Each running step's place, `[14/31]`, already says how far the route
is; what was left of the bar was a second clock under the first. A step that
moves bytes keeps its own bar on its line.

**2026-12-13.** Nothing a command says is cut (the owner's rule, after
stage 3 found a build's report cutting a file's path where its column
ended). A cell wraps at its spaces and never inside a word. A column before
the last is as wide as its widest cell, or, where that would crowd the last,
its fair share at most -- a third of the room, and no more than leaves the
last a third -- and never wider for one long word. A cell with a word wider than its
column -- a path, most often -- is set on lines of its own between the cells
before it and those after it, from the frame's left edge across its whole
width, where it has the most room there is; a word wider than even that runs
past the frame's right edge, whole, the edge after it. No line inside the
frame is empty, and within a cell words are one space apart, so that two
spaces are always the gap between columns. A claim's outcome said on a
terminal wraps under itself rather than ending in `…`. What is still cut is
what is drawn in place and drawn again: a running step's name and what it is
doing now, on the lines under the route -- the step's own line, once it ends,
says its name whole.

**2026-12-28** (block outcomewords, for the coordinator's intake; clarity
round 6, O12). A step ends in one of four ways, each with its word, from
`atomos-output`'s one vocabulary (`StepOutcome`): done -- the check mark
and its time; cached; failed -- `failed after` its time, the route stopping
there; and, new, **no answer** -- `no answer after` its time, in the colour
of a warning, for a step that asked another and got nothing it could use
while the command goes on without it and says so in its answer
(`Route::ask`). "Failed" and the colour of a failure stand only where the
command fails: `atomos dns why`'s ask of a machine that does not answer
drew `failed after 8.1 s` in red over a run that answered and exited 0.
The timeline and the build record keep their own words, `ran`, `cached`,
`unanswered`, `failed`, mapped from the same type. A check's outcome line
says its word beside its mark wherever the mark alone does not name it
(docs/cli/standard.md, "Outcomes", CLI-045 to CLI-048).

**2026-12-28.** "Crowd" is measured in lines (the coordinator's ruling on
the review of 04-outputforms, finding 3): the columns before the last keep
their widest cells wherever the table then takes fewer lines than with the
room shared, so that a table whose cells fit is one line a row (clarity
round 17, A17-4) -- a long word of the last column is then set on lines of
its own in its row alone. Where sharing takes fewer lines, the room is
shared as 2026-12-13 says: by need, no column more than a third of it, and
all of them no more than leaves the last a third. And a command a summary
tells a person to run -- its `Next` section's, a check's remedy -- is a
block of its own under the line that says what it does, laid out as it is
and never wrapped (the same review, finding 2): a command is there to be
copied, and one longer than the terminal runs past its edge whole.

**2026-12-30** (block longsteps, for the coordinator's intake; the
coordinator's ruling of 2026-12-28 between 04-outputforms' item 4 and
the draft of CLI-126, roadmap M3.375). Where nothing is drawn, a step is
still one line, written as it ends, and a step that ends within thirty
seconds is nothing more -- but a step that still runs after thirty
seconds writes one line, its place, its name and how long it has run:
`[23/50] Build OpenZFS 2.4.5 ...  still running after 30.0 s`, with no
mark, for it has not finished; the next at a minute, two, four and eight,
then every ten minutes after the eighth (18, 28, ...). So a log of a
healthy run is as short as it was, and one that hangs names the step that
hangs: a build from an empty cache wrote no line for the seven minutes of
OpenZFS (clarity rounds 49 and 50). No line at a step's start. The bounds
count from the step's start, never from its last logged line, and are
kept by the clock that draws a running step on a terminal -- the board's,
whose one thread runs only while a step runs -- so a step that logs
nothing under `--verbose` is said all the same, and no second timer
stands beside it. A step that ends at a bound writes its end alone; a
clock that turns late -- the process stopped, or starved of the
processor -- says the time it reads once; while a question has the
terminal nothing is said, and a step that ran past a bound meanwhile is
said once it is answered. A step begun before its route is known is said
by the place it has then, `[1]`, and by its place on the route once it is
planned. The line goes to standard error like a finished step's, under
`--json` too; a standard error its reader closed stops nothing.
