# 0425 -- atomos-patterns: one matcher, on the regex stack's program form, its runners and literal set atomos's own

**Date:** 2026-12-27 · **Status:** accepted: the matcher, its four parts
and its dependencies on regex-automata and regex-syntax by the brief
02-idspattern (roadmap M5.254), on the owner's decision D-20261227-0958
(Suricata replaced by a detection engine of atomos's own); the runners'
lazy automaton atomos's own in place of regex-automata's hybrid one, which
the brief named, ruled by the coordinator 2026-12-28 on two conditions:
that it is measured against the hybrid on the same rules and traffic, in
time and in memory a flow, and that the differential test over the corpus
proves its answers equal to the hybrid's · **Paragraphs:** §4, §5

## Context

Suricata is replaced by a detection engine of atomos's own, wholly in Rust
(Nick, 2026-12-27 09:58). Its rules find thousands of byte strings in one
pass (`content`) and confirm with regular expressions (`pcre`); the reverse
proxy's inspection reads the Core Rule Set's `@rx` patterns, and the
schemas their `pattern` keywords. The study ownids measured the matchers a
detection engine needs against Hyperscan 5.4.2 on ET Open's two literal
sets over bigFlows, and wrote down the semantics each dialect means.
Three matchers for three users would be three things for one (the core
technologies, priority 0, 2026-12-26).

Two properties no crate of crates.io has together decide the form:

- **Resumable across a stream's segments.** A rule's pattern is matched
  over a TCP stream that arrives in segments; a match may begin in one and
  end in the next, and the matcher may not hold the segments.
- **Bounded time on hostile input, granted by the caller.** A packet's
  inspection has a budget; the matcher spends steps the caller grants and
  says where it stopped, never runs past them.

regex-automata's hybrid (lazy) DFA has a fixed cache and a give-up, but its
states are numbers of one cache and their sets of NFA states private: a
stream's state cannot outlive the cache, nor be handed to another runner at
the position it gave up at.

## Decision

`atomos-patterns` is the one matcher of inspection and validation, a leaf
crate with no input or output and no `unsafe`:

1. **One program form: regex-syntax's HIR, compiled to regex-automata's
   Thompson NFA.** Every dialect reader produces the HIR; the NFA is
   compiled once with a size limit, byte-based (`utf8(false)`), so a
   pattern means bytes as PCRE's non-UTF mode does. Both crates are the
   Rust project's own (rust-lang/regex), the parser and compiler `regex`
   itself is built on.
2. **The runners are atomos's own, over that NFA.** A lazy DFA whose state
   is its set of NFA states, in a cache of a fixed size the caller sets;
   when the cache fills and emptying it no longer pays, the run is handed at
   that byte to a Pike machine over the same NFA. Both charge steps per NFA
   state visited (`Steps`) and stop with the position when one is refused.
   A stream's state is its NFA states, so a stream resumes in any cache.
   Captures come from a Pike machine with slots. Leftmost-first priority
   and PCRE's greediness are the NFA's order.
3. **The multi-literal set is atomos's own**: a double-array Aho-Corasick
   automaton in daachorse's form (bases joined by XOR, one array of slots),
   over ASCII-folded keys, each case-sensitive literal confirmed against
   its exact bytes, behind a start filter of the first four folded bytes.
   It reports every occurrence with its end, or each literal once per scan,
   and resumes across segments.
4. **Dialect readers.** PCRE as Suricata's `pcre` and CRS's `@rx` write it,
   with its flags; ECMA-262's Unicode mode from `atomos-ecmascript-pattern`
   when that crate moves here. A construct that needs backtracking
   (back-references, look-around, atomic groups, possessive repetition,
   conditionals, recursion, backtracking verbs) is refused by its name;
   carrying them is the backtracking block's (05-idsbacktrack).

### The dependencies

- **regex-syntax 0.8.** What it does: parses no dialect here; its HIR is
  the program form every reader produces, with its class arithmetic
  (folding, negation, union). Why this one: the HIR the NFA compiler reads,
  the Rust project's own, with no dependency. The alternative: an own HIR
  and compiler, a second implementation of regex's. Dropping it costs a
  program form of our own and its compiler, some thousands of lines.
- **regex-automata 0.4** (features `nfa-thompson`, `syntax`, `std`; the
  Pike machine of `nfa-pikevm` in the tests alone, as the reference the
  runners are held to). What it does: compiles the HIR to a Thompson NFA
  with a size limit and byte classes. Why this one: the NFA `regex` runs
  on, tested by its own suites; its hybrid DFA is not taken (Context). The
  alternative: aho-corasick and regex as a whole, which can neither resume
  nor bound a search by steps. Dropping it costs an NFA compiler of our
  own.

Both are already in the workspace's lock (through `regex`),
so the crate brings no package into the graph. The regex stack is adopted
as atomos's own by 43-commandssearch (roadmap M24.36); this crate moves to
that copy with it, so that the workspace never holds two.

## Consequences

- The IDS, the reverse proxy's inspection and the schema patterns match by
  one crate, tested once: the runners against regex-automata's Pike
  machine by properties (leftmost, earliest, resumed equal to whole, steps
  never past the grant, groups), the literal set against a naive search,
  and a fuzz target for the PCRE reader and the literal set.
- The literal set's speed is measured against Hyperscan in the study's
  comparison lab, never gated (REQ-PATTERN-7): on 2026-12-27 it took 0.72
  to 0.82 times Hyperscan's processor time on both sets, five rounds on two
  build VMs, and built the full set of 43,056 in about a quarter of a
  second (Hyperscan: 0.9 s), in some 9 MB (Hyperscan: 5.4 MB).
- A search's steps are bounded before it starts: `Program::bound` is a
  constant per byte of the compiled program (REQ-PATTERN-8), which a
  budget of inspection is built from, and `Program::groups_bound` the same
  for a search for a match's groups, whose every copy of a run's groups is
  charged a step for each of their offsets; the cost campaign
  (`tests/cost.rs`) measures a step's time at the worst bytes it finds,
  for both.
- The coordinator's two conditions on the own lazy automaton were met in
  the comparison lab on 2026-12-28, over ET Open's 7,947 patterns the
  reader reads and 4,000 flow directions of bigFlows (31,788,000 pairs),
  each program's NFA run by both: the answers were equal to the hybrid's
  in every pair, leftmost and earliest, and a stream's equal to the whole
  search; in time the own automaton took 1.40 times the hybrid's with one
  cache shared by every flow, and 0.53 times it where each flow keeps its
  state, which the hybrid can only do with a cache of its own a flow; in
  memory a flow keeps 531.5 KiB between segments over every pattern
  against the hybrid's 16,977.9 KiB a cache. The same run's differential
  against PCRE2 found no difference but the documented end at a `$`.
- A pattern's end assertion `$` means PCRE2's: the end, or before a final
  line feed. In the NFA that is exact only where nothing follows it; `$`
  with something after it is refused, and so is a multiline `^` that may
  match at the very end (docs/specification/patterns.md).

## Alternatives

- **Hyperscan or Vectorscan through a binding**: C++, `unsafe`, and
  x86-only or a fork; the safe Rust form took less time on both of the
  study's literal sets (Consequences).
- **regex-automata's hybrid DFA as the runner**: no resumption across
  segments and no hand-over at a position (Context).
- **daachorse as a crate**: its automaton does not resume across
  segments nor keep a case per literal; its form is taken, in some
  hundred lines of our own.
- **A backtracking engine for every pattern**: unbounded time on hostile
  input; backtracking stays with the patterns that need it (05-idsbacktrack).
