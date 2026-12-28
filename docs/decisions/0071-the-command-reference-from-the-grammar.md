# 0071 -- The command reference from the grammar

**Date:** 2026-12-13 · **Status:** amended; accepted 2026-12-13, by the
builder, as the implementation of roadmap M14.6; amended 2026-12-24: the
grammar is the model of `atomos-arguments` (roadmap M3.219); amended
2026-12-28: no manual pages (roadmap M14.64) · **Paragraphs:**
§4, §5d rule 4, §8a · **Amended by:**
[0285](0285-the-command-line-standard.md); 2026-12-24, the owner's
decision of 2026-12-23 06:59 (D-20261223-0659-4), built by roadmap M3.219;
2026-12-28, the owner's decision of 2026-12-27 19:12 (D-20261227-1912-7),
built by roadmap M14.64

> **Amended 2026-12-28** (the owner's decision of 2026-12-27 19:12,
> D-20261227-1912-7: "there are no manual pages; --help is the only help in
> the terminal"; built by roadmap M14.64): the program writes no manual
> page. `atomos __manual`, `atomos_cli::man`, `clap_mangen`, `roff` and
> `atomos_version::DAY`, which dated the pages, are gone, and with them
> the `mandoc` and `groff` oracle. `check` asks of every command that is
> not hidden its page of the manual's command reference, and of each of
> its arguments and options that the page names it; a page reads on at the
> command it is under. What follows of the manual pages is the record of
> its day.

> **Amended 2026-12-24** (the owner's decision of 2026-12-23 06:59,
> D-20261223-0659-4; built by roadmap M3.219): the grammar is the model of
> `atomos-arguments` -- `static` commands, flags and operands -- read by
> the rules of GNU's getopt_long, and the help, the completion, the surface
> file and the manual's reference are written from that model. `atomos-cli`
> moves onto it with roadmap M3.220 (25-climove); until then its grammar is
> still declared to clap, as the amendment of 2026-12-22 describes.

> **Amended 2026-12-22** ([decision 0285](0285-the-command-line-standard.md)):
> the grammar is `atomos_cli::command_line` -- `atomos_cli::command_line::arguments`,
> `atomos_cli::command_line::command()`, `atomos_cli::command_line::documented`
> -- and the library holds the program's whole run, not the grammar alone:
> `main` parses and hands over to `atomos_cli::program::run`. The paths
> below are the ones of their day.

## Context

The commands `atomos` takes were documented by hand in `docs/cli.md`, which
drifts as any prose does, and had no manual page. The grammar itself -- each
command, argument and option with its help -- is clap's, declared in
`atomos-cli`'s binary, where nothing else can read it.

## Decision

**The grammar moves into `atomos-cli`'s library, `atomos_cli::arguments`,
and `atomos_cli::command()` gives it whole; the binary parses with it,
`atomos-xtask` writes from it one page of the manual for `atomos` and for
each of its commands, and the program writes one manual page for each,
`atomos __manual <directory>`.** `atomos_cli::documented` is the one list of
the commands both are written for: every command that is not hidden, with
every operand shown, where `--help` leaves out the operands its usage line
names already.

- **The split** (§5d rule 4, extended): `atomos-cli` keeps its binary and
  gains a library of the grammar alone -- the types clap derives and the
  values they name. Nothing the program does moves; the library uses
  `clap`, and of the rest only what a value's parser needs -- the
  configuration's reader of a size, for `--cache-size`.
- **The manual's pages** (`reference/commands/<command>.md`) are generated
  in the preprocessor (decision 0070): synopsis, description, arguments
  and options as a definition list with their values and defaults, the
  commands beneath, and where to look next. They are never written to the
  source tree, so they cannot be edited by hand or go stale.
- **The manual pages** (`atomos(1)`, `atomos-<command>(1)`) are written by
  **`clap_mangen`**, with **`roff`** for the sections it does not write:
  EXIT STATUS on `atomos(1)` and SEE ALSO on every page, in
  `atomos_cli::man`. **`atomos __manual <directory>`**, a command hidden
  from people as `__sandbox` is, writes them -- the one generator, which
  the Debian package is made with (decision 0069; why the program and not
  the task runner, decision 0070). The footer names the program's version,
  and the date is the day of the commit it was built from
  (`atomos_version::DAY`, decision 0068), so that the pages of one build are
  the same bytes on any machine and any day, whatever `TZ`, the locale or
  `SOURCE_DATE_EPOCH` say; a program that does not know its commit refuses
  to write them rather than date them by the clock.
- **Completeness**: `check` asks of every command that is not hidden a page
  and a manual page, and of each of its arguments and options -- `--long`,
  `-s`, `<VALUE>` -- that both name it. A test does the same on the real
  grammar.
- **The oracle**: a test runs `mandoc -T lint -W warning` and `groff -K
  utf8 -man -ww` on every page -- UTF-8, as man-db reads Debian's pages; it
  is `#[ignore]` with its reason and run by the mechanism and affected
  stages, as every oracle is (§10), and needs `mandoc`
  (`ci/host-setup.sh`). Its first run found clap_mangen's space before an
  argument's possible values -- a line break, an empty line, a line break
  -- which mandoc reads as two paragraph macros skipped; the writer turns
  it into one `.sp`.

## Alternatives

- **`cargo xtask manual man`**, this decision's first form: the pages
  written by the task runner, dated by `SOURCE_DATE_EPOCH`. The package
  would then hold pages of a grammar compiled beside the one it packages,
  and making it would compile mdBook; superseded the same day by the
  package's own entry point (decision 0070).
- **`help2man`**: reads `--help` output, loses the structure, and is an
  external command in a build (§3).
- **Hand-written roff**: drifts as `docs/cli.md` did.

## Consequences

- `docs/cli.md` stays the builders' until the backfill rewrites it for the
  manual; its transcripts stay checked until then, by `tests/documented.rs`
  since [0087](0087-the-documentation-explains-the-principles.md).
- A new option needs its help text to be a sentence a user can read: it is
  printed in three places now.
