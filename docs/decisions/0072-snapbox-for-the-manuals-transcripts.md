# 0072 -- `snapbox` for the manual's transcripts

**Date:** 2026-12-13 · **Status:** amended; accepted 2026-12-13, by the
builder, as the implementation of roadmap M14.9; replaces the design's
`trycmd` · **Paragraphs:** §4, §8a, §10, §11 · **Amended by:**
[0087](0087-the-documentation-explains-the-principles.md) (2026-12-14): what
is printed is held by `atomos_testkit::transcript`, `[..]` one field of a
line, and the brain's transcripts by the same rule in `tests/documented.rs`;
snapbox runs the commands -- and on 2026-12-20 (below, "Later"):
`atomos_testkit::run` runs them, and snapbox is gone; Q-516 (2026-12-17)
and Q-586 (2026-12-18): stage 3 on the build VM, the releases on
`atomos-build4`, no longer on the test laptop (noted 2026-12-24); roadmap
M14.57 (2026-12-29, below): a whole duration one field

## Context

A transcript in the manual -- a command and what it prints -- is evidence
only while it is true. `ci/run-all.sh` checked the brain's transcripts with
`verify_transcript`: `atomos validate` alone, run from the repository's
root, each shown line looked for in what came out. The manual needs more:
each command run in the project the page shows, the exit status held, and
what changes from run to run -- a path, a time -- written as such.

The design named `trycmd`, whose format the manual's blocks follow: `$ `
before a command, `? failed` or `? <status>` after it, `[..]` for what
changes within a line, `...` on a line of its own for lines left out.

## Decision

**`snapbox` 1.2, a development dependency of `atomos-cli` with its `cmd`
and `diff` features alone, runs the manual's transcripts: in
`crates/atomos-cli/tests/manual.rs` in stage 2, and in
`tests/acceptance/manual.rs` in stage 3.**

- **One reader of a page**, `tests/common/manual.rs`, decides what a block
  is for both: pulldown-cmark with the extensions mdBook 0.5 renders the
  manual with -- `atomos-xtask`'s tests hold mdBook's own parser to that
  list, page by page -- so that a block indented in a list item, fenced
  with tildes, or under a comment and a blank line is the block mdBook
  renders. The xtask's page check reads no block: two readers had read the
  same page two ways (an indented transcript ran nothing and passed).
- **Every block is run or read.** A block is fenced `console`, `yaml` or
  `text`; another language, `yml`, a fence that names none or an indented
  block is refused, since nothing would check it. A `yaml` block is one
  `{{#include}}` of a listing's file, read as `atomos validate` reads it,
  and `yaml refused <field>` is refused at that field
  (`atomos_config::error::Error::field`). A transcript shows at least one
  command after `$ `.
- **Where a transcript runs is where its reader is.** The project is made
  as the reader makes it: `atomos init` in a directory of the listing's
  project's name, the passphrase typed twice, then the listing's files
  written over what init wrote, the project's file keeping the
  administrator and the recovery key init wrote after its own lines. A
  listing that shows either is refused, as is a listing's name that is not
  plain names under `manual/listings/`, and a link inside a listing. The
  listing is the page's `listing:` or a `<!-- listing: ... -->` just above
  the block. Each command runs as the reader runs it, its standard error
  into its standard output, under `Timeout::Start`, with `HOME` and the
  login the reader's, no administrator key or cache of the person running
  the tests, and nothing on standard input.
- The status is held as the page says it; what is printed is matched by
  `snapbox::Assert`, wildcards and all, and every block that fails is
  named with its page and line, all of them in one run.
- **A block fenced ```` ```console,ignore ````** is not run here: it builds,
  boots or asks a person, and `<!-- stage 3: <why not here> -->` is above
  it. Its commands are `atomos`, `mkdir` and `cd`, and its output is shown,
  `...` where the page leaves it out. The stage-2 test prints each by name:
  never a silent count (§10).
- **Stage 3 follows every page that has one**, every transcript of it in
  the page's order, each command as the page writes it -- no flag added:
  `atomos` installed in a directory with the programs it puts into images
  beside it, as the Debian package lays them out, the cache every
  acceptance test shares where the reader's would be
  (`$XDG_CACHE_HOME/atomos`), the passphrase typed for `atomos init` and
  nothing on any other command's standard input, so that one that asks
  for what the page does not say fails. Before each block, where the reader
  has a project, the listing the block names is written over it -- what the
  prose around the block has the reader write.
- The brain's transcripts stay with `verify_transcript` until the backfill
  moves `docs/cli.md` and the pages that show one into the manual; the
  manual is left out of that walk.

## Why not `trycmd`

`trycmd` 1.2 depends on `humantime` 2, which RUSTSEC-2026-0542 marks
unmaintained with no patched version; `cargo deny` refuses it (§11), and an
exception for a crate nobody maintains is not one to take for a test
format. `snapbox` is the library `trycmd` is built on, by the same
maintainers, MIT or Apache-2.0: the matching, the wildcards and the diff
are the same code. What `trycmd` adds -- reading the Markdown and running
the binary -- is a reader of a page here, which also knows what `trycmd`
cannot: the project a block runs in, made as its reader makes it, and the
stage 3 marker.

## Alternatives

- **`verify_transcript` widened**: bash comparing lines by substring, with
  no exit status, no wildcards and no project to run in.
- **`insta`'s snapshot files**: keep the expected output beside the test,
  not in the page the reader reads, so the page could still drift.

## Consequences

- `ci/affected.py` finds `manual/` in the tests' sources, so a change to a
  page runs them again in stage 2.
- `atomos-config`'s `documented.rs` reads the module pages of `docs/` alone;
  the manual's configurations are read with its transcripts, by the same
  reader.
- A page that adds a step stage 3 cannot follow -- a command other than
  the three, an `atomos` that asks what the page does not say -- fails in
  stage 3, on the test laptop; the stage-2 test refuses the first kind
  already. *Amended 2026-12-24* (recordsconform): stage 3's tests run on
  the build VM since 2026-12-17 (Q-516), and the releases are built on the
  release VM, `atomos-build4`, since 2026-12-18 (Q-586); the test laptop
  runs the hardware tests, not this one, so such a page fails on a build
  VM.
- *Amended 2026-12-29* (block buildtranscript, roadmap M14.57,
  REQ-DOCS-272): `[..]` stands for a whole duration too, as
  `atomos_output::duration` writes it -- `3 min 07 s` one field, as
  `0.4 s` is --, read by that function's own forms, by the rule decision
  0087 gave the transcripts.

## Later

**2026-12-20.** snapbox is replaced by a runner of atomos's own,
`atomos_testkit::run` -- a `Run` over `std::process::Command` with the
words of that type and of snapbox's `cmd`: arguments, environment and
directory, `stdin` typed through a pipe of its own, `stderr_to_stdout`,
and `timeout`, which takes a `Timeout` category rather than a duration
(CONTRIBUTING.md §5d rule 35). The owner's decision of that day: what was
left of snapbox here was that one helper, and it brought five crates for
it; its diff, which nothing read any more since the output is held by
`atomos_testkit::transcript` (0087), went with it. The runner holds only
what the tests use, and does better what they need: the deadline bounds
the whole run, reading included -- the program is started in a process
group of its own, and at the deadline the whole group is killed and the run
is an error that says what ran, the deadline and what it had said, where
snapbox killed the program alone, returned its killed status as though it
had ended, and kept reading a pipe a child of it still held. A program
that ends without reading all its input is no failure of the run's. The
format stays trycmd's, read by atomos's own code already: the page's
transcripts by `tests/common/transcript.rs`, the output by
`atomos_testkit::transcript`. The decision keeps its name, which says what
was decided on 2026-12-13.
