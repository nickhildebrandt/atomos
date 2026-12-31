# 0441 -- The atomos Shell's crates.io dependencies

**Date:** 2026-12-29 · **Status:** accepted, the record of the
coordinator's ruling 3 of 2026-12-29 06:00 ("for each, what the Shell needs
it for, licence, maintainers, last release, size, and what it would cost to
do without. One that std or a crate already in the lock does goes."),
written by the Shell's block K1, which applied the ruling's rule crate by
crate; what it recommends beyond the rule (Decision 3) is the
coordinator's to take or leave · **Stands beside:** D-20261223-0532
(the Shell GPL-2.0-only), as D-20261230-0011-4 amends it (the Shell links
atomos's shared parts, offered under MIT beside Apache-2.0), D-20261223-0659 (its
`unsafe` gathered in its own sys crate), D-20261227-1953 (the foreign Rust
libraries a shipped program links: harfrust, jiff, libc, memchr, serde and
skrifa stay, the rest goes), the coordinator's ruling 5 of 2026-12-29
("nix and std only") · **Paragraphs:** CONTRIBUTING §4 (C-DEPS-1), §11
("The atomos Shell's licence boundary") · roadmap M24.47

## Context

fish 4.10.0, adopted as the atomos Shell (roadmap M24.47), declared sixteen
crates of crates.io beside its own sub-crates. Its licence, GPL-2.0-only,
takes in no Apache-2.0 code, so it can link none of atomos's own crates --
neither those that replace foreign libraries elsewhere nor the test kit --
and what it links from crates.io needs an alternative its licence joins
(§11). The owner's decision D-20261227-1953 keeps six foreign libraries for
the programs atomos ships and takes the rest out, for atomos's own
implementation of each technique; the Shell cannot link that
implementation, and whatever it writes in place of a crate is the Shell's
own code under its own licence. The coordinator's ruling 3 asks of each
crate: what it is for, its licence, maintainers, last release, size and
the cost of doing without, and takes out every one whose work the standard
library or a crate already in the lock does.

What was measured on 2026-12-29: each crate's licence, repository,
authors as its manifest lists them, and the lines of Rust it carries, by
`cargo metadata --locked` over the lock on a build VM; where the Shell uses
it, by its sources. Each crate's owners, newest releases and RustSec
advisories were read the same day from crates.io's API
(`https://crates.io/api/v1/crates/<name>` and its owners) and
`https://rustsec.org/packages/<name>.html` by the coordinator's reader:
the ten have one to five owners each; `lru` (0.18.5 locked, 0.19.3 the
newest) and `rand` (0.10.4 locked, 0.10.5) stand a release behind; every
advisory published against `lru`, `nix` or `rand` is fixed in the version
the lock holds; the rest have none. Each row of `ci/dependencies.tsv` says
its crate's.

## Decision

1. **Six go, done in K1**: what std or a crate in the lock does.

   | Crate | What the Shell used it for | In its place |
   | --- | --- | --- |
   | `assert_matches` | 37 assertions of a value's shape in tests (11 files) | `assert!(matches!(..))`, std |
   | `itertools` | sorting and collecting the universal variables' names | `collect` and `sort_by_key`, std |
   | `log` | the PCRE2 binding's one message when JIT compilation fails | nothing: the expression runs interpreted, as PCRE2 falls back |
   | `once_cell` | lazily made values in `env_dispatch` | `std::sync::LazyLock` |
   | `serial_test` | 59 tests that share the process's state, one at a time | a test lock of the Shell's own, `tests::prelude::serial` over a `std::sync::Mutex` |
   | `strum_macros` | the names of the highlighting roles, `fish_indent --pygments`'s | a `match` of the 30 names, `HighlightRole::name` |

2. **Ten stay, each judged in `ci/dependencies.tsv`** (C-DEPS-1):

   | Crate | Licence | Lines | What the Shell needs it for | Doing without |
   | --- | --- | --- | --- | --- |
   | `lru` 0.18 | MIT | 3,387 | the least-recently-used caches of the autoloaded functions, of the wait handles of reaped jobs, and of the history's items while it is saved | an LRU of the Shell's own over std's `HashMap` and a list of slots, about 150 lines with tests; `indexmap`, in the lock, moves an entry to the end in linear time, too slow for the 256 Ki items the history keeps while it is saved |
   | `macro_rules_attribute` 0.2 | Apache-2.0 OR MIT OR Zlib | 906, and `pastey` beneath it | one derive of the syntax tree's node types in `ast.rs` by a `macro_rules!` macro | calling the macro on each type in place of the attribute: one file, a day, no crate beneath |
   | `nix` 0.31 | MIT | 49,521 | the safe calls of the system in 55 files: processes, signals, terminals, descriptors, users | the same calls written as `unsafe` over `libc` in `atomos-aosh-sys` -- hundreds of sites, the very code ruling 6 keeps small; ruling 5 names it |
   | `num-traits` 0.2 | MIT OR Apache-2.0 | 8,209 | integer powers in `math`, and the generic integer reader `wcstoi` over every width | a small trait of the Shell's own, written for the eight integer types by a macro, and std's `pow`: about 80 lines; in the lock already, beneath other crates |
   | `pkg-config` 0.3 | MIT OR Apache-2.0 | 1,539 | the build script finding `libpcre2-32`; built into no program | asking `pkg-config` by `std::process::Command`: 40 lines; in the lock already |
   | `rand` 0.10 | MIT OR Apache-2.0 | 10,502, and `rand_core` | `random`'s numbers, seeded or not, and the names of temporary files | a generator of the Shell's own over `getrandom(2)` by `nix`; `random SEED`'s sequence would change from fish's; in the lock already |
   | `unicode-segmentation` 1 | MIT OR Apache-2.0 | 9,686 | `printf`'s precision and width counted in grapheme clusters | a copy of UAX #29's tables and rules, regenerated with each Unicode release |
   | `unicode-width` 0.2 | MIT OR Apache-2.0 | 24,038 | a string's columns as `printf` pads it and as the Shell's text measures a decoded string (`decoded_width`) | the Shell's own `atomos-aosh-widecharwidth`, if its widths equal it for every scalar value; block M8 measures that |
   | `widestring` 1 | MIT OR Apache-2.0 | 15,095 | the UTF-32 string types beneath `atomos-aosh-widestring`, the Shell's text everywhere | those types of the Shell's own: a port of thousands of lines touching every file |
   | `xterm-color` 1 | MIT OR Apache-2.0 | 370 | reading the terminal's answer to the background colour query (OSC 11) | a reader of the `rgb:` form of the Shell's own: about 60 lines with tests |

   Each stays under ruling 3 -- neither std nor a crate of the lock does
   its work, or (`num-traits`, `pkg-config`, `rand`) it is itself in the
   lock -- and each licence has an alternative GPL-2.0-only takes in
   (§11, `JOINS_SHELL`).
3. **Recommended beyond ruling 3, for D-20261227-1953**: `xterm-color`,
   `macro_rules_attribute` and `num-traits` cost a day or less each to do
   without, and go in the blocks that own the files that use them
   (`xterm-color` M6, M3 and M4; `macro_rules_attribute` M4; `num-traits`
   M1 and U3); `lru` is the coordinator's to weigh, a cost of two days.
   `unicode-width` follows M8's measurement. `nix`, `widestring`,
   `unicode-segmentation`, `rand` and `pkg-config` stay: their work would
   be a copy written again under the Shell's licence, or (`nix`) `unsafe`
   the Shell keeps out of its code by them.
4. **The boundary holds what stays**: the licence rule refuses any crate
   the Shell links with no alternative its licence joins, and any edge
   between a crate of the Shell and one of atomos (§11).

## Alternatives

- **Keep all sixteen**: six crates whose work std does stay in the
  graph of a shipped program, against ruling 3.
- **Take every crate out, as D-20261227-1953 does for atomos's
  programs**: the Shell writes its own system calls in `unsafe` (nix),
  its own UTF-32 strings (widestring) and Unicode's segmentation tables
  -- weeks of work that would be a second copy of what these crates are,
  under GPL-2.0-only, outside the one implementation atomos keeps; and
  the `unsafe` it adds is what D-20261223-0659 gathers and ruling 6
  decides site by site.

## Consequences

- The Shell's graph loses six crates and 48 lines of the lock; `itertools`,
  `log` and `once_cell` stay in the lock beneath atomos's own crates.
- Each kept crate's row in `ci/dependencies.tsv` cites this record, which
  decides it (C-DEPS-1); the three recommended out carry `replace M24.47`,
  `unicode-width` `watch` until M8's measurement.
- To reverse: put a crate back in the root manifest and the Shell's, and
  its row.

## Amended 2026-12-29: `xterm-color` gone

(Block M6, lane aoshm6; Decision 3's recommendation, the Shell's lead's
yes of 2026-12-29.) The Shell reads the terminal's answer to its
background colour query (OSC 11) with a reader of its own,
`crates/atomos-aosh/src/input/colour.rs`: the `rgb:` form of the X
Window System's colour names, xterm's `rgba:` form and the `#` forms, and
the CIE L* lightness the theme is chosen by, about 240 lines with their
tests. No crate of the Shell declares `xterm-color`; its row left
`ci/dependencies.tsv` and the lock, and nine of the ten crates of
Decision 2 stay.

## Amended 2026-12-30: the Shell links atomos's shared parts

(The owner's answer to dr11-1, D-20261230-0011 (a), -2 and -4; the
coordinator's -3; carried by 00-sharedlicence, written by the Shell's lead
at the line's move onto it.) The Shell builds on atomos's own parts like
every other program -- atomos-syscall, atomos-syscall-process and any other
it needs --, and a licence is never again a reason to build a thing twice.
A part the Shell links is offered under MIT beside Apache-2.0, its every
file's origin read first (CONTRIBUTING §11, "A shared part offered under
MIT as well"); the `deps` stage holds it permissive in its whole graph
(REQ-DEP-286). So the Context's "it can link none of atomos's own crates"
and Decision 4's "any edge between a crate of the Shell and one of atomos"
no longer hold: the boundary refuses an edge from a crate of atomos's to
one of the Shell's, and from the Shell to a crate of atomos's that is not a
shared part. Of Decision 2's crates, `nix` goes with the Shell's own
system-call layer (D-20261230-0011), `rand` before atomos-syscall-process's
`random::fill`, `unicode-width` before atomos-terminal-text's columns; the
Shell's crates that copy an atomos part -- `atomos-aosh-tempfile`,
`atomos-aosh-wgetopt`, `atomos-aosh-widecharwidth` -- and its version line
written beside atomos-version go in the blocks that carry them (03-aoshu1,
03-aoshm8 and 03-aoshi1).

## Amended 2026-12-31: `unicode-width` gone

(Block M8, lane aoshm8b; the coordinator's ruling of 2026-12-29 18:41:
no third width table.) The Shell measures a decoded text
(`atomos_aosh_widestring::decoded_width`) and `printf`'s fields and
precision by atomos-terminal-text's one width,
`atomos_terminal_text::width`, a shared part. No crate of the Shell
declares `unicode-width`; its row left `ci/dependencies.tsv` and the
lock, and eight of the ten crates of Decision 2 stay. Decision 3's
measurement for every scalar value was not made: the ruling put
atomos-terminal-text (Unicode 18.0) in place of the Shell's own table,
and `unicode-width` 0.2.3 (an older Unicode) was compared with it by
cases only, the tests of `printf` and of `decoded_width`. In those cases
the Shell now counts as atomos-terminal-text does: a control character
takes no column (`unicode-width` counted one), so that `printf` pads a
text with control characters more and its precision keeps more of it
(`%.3s` of `a<TAB>bcd` writes `a<TAB>bc`, fish 4.10.0 `a<TAB>b`; a
text's newlines no longer count against its precision); and a sequence
of characters drawn as one -- a flag of two regional indicators, an
emoji family joined by ZERO WIDTH JOINERs -- takes its characters'
columns summed (four, eight) where `unicode-width` counted two, so that
`printf` pads such text less and its precision keeps less of it. Scalar
values whose widths differ between the two Unicode versions are not
listed. The Shell's own table, `atomos-aosh-widecharwidth`, stays only
for `$fish_ambiguous_width` and `$fish_emoji_width`, which need a
character's class atomos-terminal-text does not say yet: the
coordinator's ruling of 2026-12-31 (03:2x, through the Shell's lead)
keeps both variables, queues that class as 03-widthclass, and the table
goes once it lands.

## Amended 2026-12-31: GNU's library code keeps the Library GPL

(The coordinator's ruling of 2026-12-31, 16:4x, to the Shell's lead, under
D-20261223-0532; carried by 00-shelllgpl.) `atomos-aosh-wgetopt` follows
fish's `wgetopt`, a Rust rewrite of GNU getopt whose notice it keeps word
for word: "Copyright (C) 1989, 90, 91, 92, 93, 94 Free Software Foundation,
Inc. This file is part of the GNU C Library", under the GNU Library General
Public License, version 2 or any later version. The crate keeps that
licence -- its manifest says `LGPL-2.0-or-later`, and the licence's text is
`LICENSES/LGPL-2.0-or-later.txt`, Debian's copy -- and does not take that
licence's section 3, its one-way change to the GPL. By that same section
the GPL, version 2, takes the crate in, as the Free Software Foundation's
list of GPL-compatible licences says of the Library GPL, so the Shell's
program is conveyed under GPL-2.0-only as before.

So the `deps` stage's licence rule admits one licence for a crate of the
Shell's beside GPL-2.0-only: a weak copyleft licence of its table that the
GPL, version 2, takes in, which the manifest of a library of the Shell's,
never a program's crate, states for code it adopts under it, an upstream
its origin declares being under that same licence, with its
`ATTRIBUTION.md` beside the manifest -- so wgetopt's record declares GNU
getopt's code as its upstream under `LGPL-2.0-or-later` (CONTRIBUTING §11,
"The atomos Shell's licence boundary"). Any other licence on a crate of the
Shell's stays a finding, an atomos crate under the Library GPL is one too,
and such a crate of the Shell's needs no exception in `deny.toml`, the
Library GPL, version 2 (`-only`, `-or-later`), being on its list.
