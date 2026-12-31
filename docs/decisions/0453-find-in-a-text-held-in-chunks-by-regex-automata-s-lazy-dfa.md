# 0453 -- Find in a text held in chunks by regex-automata's lazy DFA

**Date:** 2026-12-30 · **Status:** accepted, the record of the
coordinator's ruling C4 (2026-12-26 22:58, reconfirmed by the
architecture round coretech-r80 on 2026-12-30: one engine for the
terminal and the editor, regex-automata, never the `regex` crate a second
time), written by the block searchleaf on D-20261224-1340 (fast search,
decided); amended 2026-12-31 by the coordinator's ruling: the query
read and run through atomos-patterns · **Cites:**
[0437](0437-tools-that-are-not-shipped-may-use-what-large-projects-use.md),
[0205](0205-the-central-search-s-names-index.md) · **Paragraphs:**
CONTRIBUTING §4, §5 · roadmap M22.770 · rules R23.4, R23.19

## Context

The Console searches its history and the Text Editor its documents; each
holds its text in chunks -- the Console a ring of lines, the Editor a
rope -- and neither has the whole text in one slice. A search that wants
one slice copies the whole text at every keystroke: tens of megabytes for
a long history, more than the budget of a keystroke. Both searches are to
be one, so that a query finds the same in both (R23.4).

`regex`, the Rust project's regular expressions, searches one contiguous
slice alone; decision 0437 keeps it to the tools not shipped and
`ci/deny-shipped.toml` refuses it to every shipped program but beneath
`tss-esapi`. Beneath `regex` lies `regex-automata`, the same authors'
engines, and among them the lazy DFA (`hybrid`), whose state is stepped
one byte at a time: a search can walk it over any chunks, forward and in
reverse, without a copy.

## Decision

1. **One leaf crate, `atomos-find`, is the one search over a text held in
   chunks**: a literal or a regular expression, its case sensitive,
   insensitive or smart (sensitive once a capital letter is written), the
   next match after an offset and the one before it, wrapping round the
   text or stopping at its end, every match of a span, and the count capped
   at 1000 ("n of m", "1000+" beyond). Each new query cancels the last; a
   cancelled search visits no chunk more. Results are ranges of the
   caller's offsets, a match across a chunk's border one match.
2. **Its engine is `regex-automata`'s lazy DFA** (feature `hybrid`): a
   forward automaton finds a match's end, a reverse one its start, both
   stepped over the caller's chunks through one cursor trait, the state
   cache bounded (2 MiB each, the automaton 10 MiB, `regex`'s own
   defaults) and never given up -- a search that cannot finish within the
   cache clears it and goes on, and an automaton that still gives up is
   said, never taken for no match.
3. **`regex-syntax` parses the query** as a direct dependency, `regex`'s
   own parser and the one `regex-automata` compiles from: its syntax tree
   decides smart case by the capital letters written in literals and
   classes, never by a class's name such as `\S`, and gives the span a
   malformed query is refused at.
4. **A literal waits for its rarest character with `memchr`**
   (D-20261227-1953 keeps it, decision 0205 takes it for search's speed),
   each place verified by the anchored automaton: the first match over a
   million lines within 50 ms of processor time (R23.19; 16.8 ms and
   18.7 ms, down and up, the least of nine on atomos-build8, 2026-12-30).
   **Expressions carry no budget** (the coordinator, 2026-12-30 21:10):
   the lazy DFA steps each byte, and the first match of an expression
   over the same million lines (49.9 MB) took 125 to 155 ms of
   processor time -- `the needle in the haystack`, `needle.*haystack`,
   `ne+dle\s+in`, `NEEDLE` caseless, each the least of nine, on the same
   machine loaded with 2.2 a core -- about 330 to 400 MB a second; a
   prefilter from the expression's literals would be the way to one.
5. **`regex` stays refused in a shipped program** (0437); `regex-automata`
   and `regex-syntax` are not, and ship in the programs that search. Its
   `meta` engine is the reference of the property tests alone; the fuzz
   target holds two cuttings of one text to each other.

## Alternatives

- **`regex`'s `meta::Regex`**: searches one slice; a chunked text copied
  whole at each search. Declined.
- **`regex-automata`'s PikeVM or a backtracker over chunks**: neither
  walks chunks, and both are slower by an order of magnitude on a long
  text. Declined.
- **`regex-cursor`**, a crate of a Helix maintainer over the same lazy
  DFA: a further foreign crate for the walk this one does in some 800
  lines.
  Declined.
- **`aho-corasick` as a literal's prefilter**: a further foreign crate;
  `memchr` on the rarest character meets the budget. Declined.
- **An automaton of atomos's own**: determinisation, a bounded cache,
  reverse automata and look-around, some 4,000 lines and its fuzzing, for
  what the ruling takes from the engine beneath `regex`. Declined.

## Consequences

- `ci/dependencies.tsv` judges `regex-automata` 0.4 and `regex-syntax` 0.8
  by this record and 0437; both were in the lock beneath `regex` before.
- A Unicode word boundary (`\b`, `\B`) is refused with its reason: the
  lazy DFA gives up on it at the first byte past ASCII. Whole-word search
  is the callers' filter, not this crate's; the ASCII boundary
  `(?-u:\b)` is searched.
- The Unicode tables are `regex-syntax`'s, not `atomos-matching`'s:
  smart case and case folding follow the version it carries.
- The Console's ring, the Editor's rope, whole-word filtering, replace,
  the map, the search bars and the highlight are their crates', each a
  caller of this one.

## Amended 2026-12-31: on atomos-patterns

The coordinator's ruling of 2026-12-31: "atomos-patterns, and
atomos-find builds on it: one reading of a pattern, one set of dialects
and errors." Points 2, 3 and 5 hold as written of the engine and the
parser, and are now atomos-patterns' parts ([decision 0425 as
amended](0425-atomos-patterns-one-matcher-on-the-regex-stack-s-program-form.md)):

- **The query is read by atomos-patterns' dialect `query`**: the literal
  escaped or the expression parsed, smart case decided over the syntax
  tree, the span of a malformed query, the Unicode word boundary refused;
  its errors are that dialect's, which find gives as its own. A literal's
  characters in the forms of their case come from the same reading.
- **The lazy DFAs are atomos-patterns' second runner, `held`**, for a
  person's own text in memory alone; find steps them over its chunks as
  before. The ruling left the runner to a measurement
  ([0587](../measurements/0587-the-stepped-runner-against-the-fast-one-on-what-people-search.md)):
  the stepped runner answered a screen within a frame but read a text
  whole slower than find does today -- 3.9 to 4.5 times its time for a
  word, which find waits for by memchr, and 1.035 times it for
  alternatives -- so the hybrid stays find's runner, moved into
  atomos-patterns.
- **find links atomos-patterns, memchr and thiserror, and not
  regex-automata or regex-syntax**: a test of its manifest holds it.
  regex-automata's `meta` engine stays the reference of its property
  tests, a development dependency, in no build of find.
