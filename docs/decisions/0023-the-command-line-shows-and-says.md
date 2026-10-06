# 0023 — What the command line shows, and how much it says

**Date:** 2026-10-06
**Status:** accepted (the owner's order of 2026-10-06)
**Paragraphs:** §4, §6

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

## What checks it

Tests that a build reports every step it plans, in order, ending from the cache
or run; that every shell gets a script naming the commands; that `-q` silences
and `-v` speaks; and that a filter `ATOMOS_LOG` cannot read is an error rather
than a silent default.
