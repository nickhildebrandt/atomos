# 0023 — What the command line shows, and how much it says

**Date:** 2026-10-06 · **Status:** superseded in part; progress and verbosity
superseded by [0028](0028-one-way-of-speaking.md) (2026-10-10); the completion
scripts stand, but for Nushell's, dropped with `clap_complete_nushell` (Q-205,
2026-10-19), and elvish's and PowerShell's, dropped by the coordinator's
ruling of 2026-12-29 (D-20261229-2137-3); its `tracing` replaced by atomos's
own events on 2026-12-28 · **Paragraphs:** §4, §6 · **Superseded in part by:**
[0028](0028-one-way-of-speaking.md) · **Amended by:** the owner's decision of
2026-12-27 (D-20261227-1953-2), roadmap M0.553; the coordinator's ruling of
2026-12-29 (D-20261229-2137-3), roadmap M3.220 · **Amends:**
[0112](0112-atomos-s-own-smithay-fork.md) and
[0149](0149-the-event-loop-adopted-from-calloop.md) (2026-12-28: the refusal
of tracing's `log` feature ends with tracing in the members)

**Amended 2026-12-29 (the coordinator's ruling of 2026-12-29 21:37,
D-20261229-2137-3; written 2027-01-01 by climovefields, roadmap M3.220):**
atomos writes its command-line completion for bash, zsh and fish, each run
in its shell by a test; the Elvish and PowerShell scripts are no longer
written. No test ran them and no package laid them, while the manual told
people to install them. `completion elvish` and `completion powershell` are
refused as any word that names no shell, with no former name kept
([0082](0082-no-compatibility-before-1-0.md)). The list of shells below
stays as the record of 2026-10-06.

**Amended 2026-12-28 (the owner's decision of 2026-12-27,
D-20261227-1953-2; roadmap M0.553, the block ownevents):** `tracing` and
`tracing-subscriber` are no longer what the build says about itself through.
The owner: "das ist ja alles dann am Ende auch nur doppelt" -- atomos has its
own library of entries, `atomos-journal`, and two would say the same twice.
What the engine, the modules and the registry client say is an entry of
`atomos-journal` at a priority of syslog's, an instance of a message of the
journal's one catalogue ([0256](0256-one-standard-of-logging-and-diagnosis.md)
as amended 2026-12-28), said by `atomos_journal::event!` and timed by
`atomos_journal::span!` to whoever listens -- the command's
display, `atomos-output`, for the process, bound to the events by the
command line (`atomos_cli::events`) so that the display links no part of
the product ([0200](0200-the-ci-in-rust.md)), and a test's capture,
`atomos_testkit::heard`, for its thread -- and to nobody where nobody listens
(`atomos_journal::event`). The levels of verbosity are 0028's one switch,
unchanged; what `tracing`'s `trace` level said is said at `debug`, the
journal's least urgent priority. Both crates are refused to every member
(`deny.toml`); `tracing` stays beneath the manual's toolchain alone. The
text below stays as the record of 2026-10-06.

## Context

The owner asked for a modern command line: the plan shown as progress while a
build runs, a verbosity that goes down to deep logging, and completion for every
common shell — on maintained, widely used libraries. A build that says nothing
for a minute is a build somebody interrupts; one that cannot be made to say what
it did is one nobody can debug; and a command line nobody can tab through is one
people mistype.

## Decision

**Three libraries, each the one its corner of the ecosystem uses:**

- **`indicatif`** draws the progress: a spinner with the part of the build it is
  in, and in the steps a bar with the one running. It is console-rs's, the
  progress library `cargo`'s neighbours and most Rust command lines use, and it
  draws only on a terminal: on a pipe or in CI it is hidden, because a log full
  of redrawn bars is noise. *Alternative:* drawing the lines ourselves with
  `\r` — a terminal library's worth of edge cases (width, resizing, Unicode,
  `NO_COLOR`) to own. *To drop it:* the `Progress` the engine reports to stays;
  only its one drawing in `atomos-cli` goes.
- **`tracing`** carries what the build says about itself, and
  **`tracing-subscriber`** writes it: nothing but errors with `-q`, warnings by
  default, and with `-v`, `-vv`, `-vvv` what each part took, then every key,
  command and request, then everything. `ATOMOS_LOG` takes a filter of its own —
  `atomos_oci=trace` — for the part somebody is looking into. It is the
  structured logging the Rust ecosystem settled on, maintained by the Tokio
  project; the engine and the registry client depend on `tracing` alone, which
  is a facade, and only the binary chooses how it is written. *Alternative:*
  `log` and `env_logger`, which carry a line and no fields, and no spans to time
  a part with. *To drop it:* every event is a line in the crate that has it.
- **`clap_complete`** writes the completion scripts — bash, zsh, fish, elvish,
  PowerShell — and **`clap_complete_nushell`** the one for Nushell, both from the
  clap project whose parser the command line already is, so a completion can
  never offer an option the parser does not take. *Alternative:* scripts by hand,
  one per shell, drifting from the commands with every change. *To drop them:*
  one subcommand.

**What the programs in the sandbox print is read, not let through.** apt says
hundreds of lines per package step, and drawn through the bars they are noise to
a person watching and gone for a person debugging. So it goes to the log line
by line at `-vv`, and its last thirty lines into the error when a program fails
— where the person who needs them is.

**Progress is not the log.** The engine reports a fixed set of moments — the
part it is in, the plan, each step beginning and ending — through a `Progress`
its caller hands it (`atomos_engine::progress`), which a test records and the
command line draws. The log is everything else, at the level asked for, and
goes above the bars rather than through them.

**What a command answers is not the log either.** The report, the plan and the
warnings about what a build made are said at every level, `-q` included; the
log is what a person asks more or less of.

**The sandbox has two voices.** Its programs speak on its standard output —
both of their streams, in the order they said them — into the log at `-vv`, and
their last thirty lines into the error when one fails. The sandbox itself speaks
on its standard error: a notice, logged as a warning, or why it failed, which
becomes part of the build's error rather than of the programs' last lines.

## What checks it

Tests that a build reports every step it plans, in order, ending from the cache
or run; that every shell gets a script naming the commands; that `-q` silences
and `-v` speaks; that a filter `ATOMOS_LOG` cannot read is an error rather
than a silent default, and one set to nothing no filter; that a failing
program's last lines come in the order it said them, from both its outputs;
and that a build waiting for the package cache says so as a warning.
