# Specification: patterns

The requirements of atomos's one matcher of inspection and validation --
`atomos-patterns` (roadmap M5.254): the literal set an inspector's
prefilter finds a rule's fast patterns with, the regular expressions read
from their dialects into one program and run in bounded time, and the
search of each over a stream's segments -- each once, with a stable
identifier that is never reused (decision 0259: the test strategy's
specification, a page per area). A test names the requirement it verifies
in the first line of its doc comment, as `Verifies: REQ-PATTERN-<n>`. The
matcher reads patterns and texts from outside the machine -- rules,
requests, traffic -- and decides what the intrusion detection engine and
the reverse proxy's inspection see, so its requirements are major.

## What a PCRE pattern means

The PCRE reader reads a pattern as PCRE2 10.x does in its 8-bit mode
without UTF, with the C locale's tables and the line feed as the newline
(`pcre2pattern`, `pcre2api`), so that a rule of Suricata or of the Core
Rule Set matches here where it matches there:

- `$` outside multiline mode, and `\Z`, hold at the end of the subject and
  before a line feed that is its last byte; with dollar-end-only
  (Suricata's `E`) `$` holds at the end alone. The program form has no
  assertion of the second place, so where nothing that takes a byte may
  follow, `$` is read as the end, or a final line feed and the end: a
  match exists exactly where PCRE2 finds one, and one that ends before a
  final line feed is reported ending after it, with every group that holds
  the `$`. Where more of the pattern may follow, the pattern is refused
  (`end-before-more`).
- `^` in multiline mode holds at the start and after a line feed that is
  not the subject's last byte; where what follows it may take no byte, the
  pattern is refused (`line-start-at-end`).
- `\s` is the tab, the line feed, the vertical tab, the form feed, the
  carriage return and the space; `\h` is the tab, the space and 0xA0; `\v`
  is the line feed to the carriage return and 0x85.
- Case, `\w`, `\d`, word boundaries and the POSIX classes are ASCII's
  alone; in caseless mode `[:lower:]` and `[:upper:]` are `[:alpha:]`, as
  PCRE2 reads them, before a `^` negates them.
- A byte at or above 0x80 is itself, never part of a character.
- A counted repetition is written out in the program, so its count is
  bounded by the program's size (`Limits::program`, one mebibyte unless
  the caller says otherwise) as well as by PCRE2's own 65,535; a pattern
  past it is refused when it is compiled, never cut short.
- A quantifier after a quantifier is refused, as PCRE2 refuses it; a
  quantifier after `\E`, an empty `\Q\E` or a comment repeats the item
  before them, and after `\Q...\E` its last byte.
- What a linear automaton cannot run -- a back-reference, a lookaround, a
  possessive quantifier, an atomic group, a subroutine or recursion, a
  conditional, `\G`, `\K`, `\R`, `\X`, a backtracking verb -- is refused by
  its name, which says it needs backtracking, so that a caller counts what
  it does not carry.

| ID | Requirement | Source | Status | Quality | Level | Verified by |
| --- | --- | --- | --- | --- | --- | --- |
| REQ-PATTERN-1 | The literal set shall report every occurrence of each of its literals in a text, each with the offset where it ends, exactly as a comparison at every offset finds them -- a literal of its own case byte for byte, a literal insensitive to case in either case of each ASCII letter. | M5.254 | in force | functional.correctness | major | test: partition, property; analysis: fuzz target `find_literals` |
| REQ-PATTERN-2 | When a text is scanned as a stream, segment by segment, the literal set shall report the occurrences a scan of the whole text reports, a literal that spans segments among them, with their ends counted from the stream's start. | M5.254 | in force | functional.correctness | major | test: partition, property |
| REQ-PATTERN-3 | The bounded engine shall end a search where the leftmost-first match of the pattern ends -- the match a backtracking engine of the pattern's dialect finds first -- or say there is none, without backtracking; where a match ends at a `$` or `\Z` before a final line feed, it shall say the match ends after that line feed, as "What a PCRE pattern means" states. | M5.254 | in force | functional.correctness | major | test: partition, property, differential |
| REQ-PATTERN-4 | The bounded engine shall take no step of a search that its caller did not grant, and if a step is refused, then it shall say the search unfinished at the offset reached, never matched or unmatched. | M5.254 | in force | security.resistance | major | test: boundary, property |
| REQ-PATTERN-5 | When a regular expression's search goes on over a stream, segment by segment, the bounded engine shall decide what a search of the whole text decides, whichever cache of the program each segment runs in. | M5.254 | in force | functional.correctness | major | test: partition, property |
| REQ-PATTERN-6 | The PCRE reader shall give each construct of a pattern the meaning PCRE2's 8-bit mode without UTF gives it -- `$` and `\Z` before a final line feed, `\s` with the vertical tab, ASCII's case, every byte itself --, and if a construct needs backtracking or the pattern is malformed, then it shall refuse the pattern, naming the construct and its offset. | M5.254 | in force | functional.correctness | major | test: partition, syntax, property; analysis: fuzz target `read_pcre_pattern` |
| REQ-PATTERN-7 | The literal set shall find the fast patterns of ET Open's enabled rules in a capture's payloads in no more processor time than Hyperscan 5.4.2, the reference Suricata uses, on the same core, measured in the comparison lab. | M5.254 | in force | performance.time-behaviour | major | analysis: the comparison lab's measurement of the literal set against Hyperscan (2026-12-27, bigFlows ten times, one core, five rounds on two build VMs: 0.72 to 0.82 times Hyperscan's processor time on both sets, equal hits) |
| REQ-PATTERN-8 | The bounded engine shall take no more steps over a text, or over a stream's segment, than the program's bound for its length says -- a constant per byte of the compiled program, known before any search -- whichever runner the search ends in, and no more steps in a search for a match's groups than the program's bound for groups says, each copy of a run's groups charged a step for each of their offsets. | M5.254 | in force | security.resistance | major | test: property; analysis: fuzz target `read_pcre_pattern` |
| REQ-PATTERN-9 | Each cache of a program's lazy automaton shall take no more bytes than the program's bound for a cache, counting every state's transitions, its automaton states and its record by their lengths and the space of a run by its capacity, or than its sixteen fewest states and the space of a run where they take more, whatever text it is run over; the vectors and the index the states are held in may hold up to as much again beyond the states' lengths. | M5.254 | in force | security.resistance | major | test: boundary |
