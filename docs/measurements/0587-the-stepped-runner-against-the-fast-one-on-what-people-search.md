# 0587 -- The stepped runner against the fast one on what people search

**Date:** 2026-12-31
**Question:** The coordinator's ruling of 2026-12-31 puts find on
atomos-patterns -- one reading of a pattern, one set of dialects and
errors -- and leaves which runner find walks a person's text with to a
measurement: atomos-patterns' stepped runner (its own lazy automaton,
every step granted, [decision 0425](../decisions/0425-atomos-patterns-one-matcher-on-the-regex-stack-s-program-form.md))
against find's hybrid one (regex-automata's lazy DFA, [decision
0453](../decisions/0453-find-in-a-text-held-in-chunks-by-regex-automata-s-lazy-dfa.md)),
on what people search: a console's history of 100,000 lines, a text of
10 MB, a plain word, a word without case, a pattern of alternatives. If
the stepped runner answers within one frame's time for what is on the
screen and is no slower than today's search for the rest, find takes it
and the hybrid goes; if not, the hybrid becomes a second module of
atomos-patterns, for a person's own text in memory alone.
**Answer:** **The stepped runner answers a screen within a frame -- 0.016
to 0.028 ms against 16.7 ms at 60 Hz -- but is slower than today's
search for the rest, in every one of the six cases:** read whole, it
took 3.9 to 4.5 times find's time for a word, with or without case
(7.99 against 1.80 to 2.05 ms over the history, 16.76 against 4.02 to
4.14 ms over the document), where find waits for the word's rarest
character by memchr, and 1.035 times it for the alternatives, where both
read every byte (7.99 against 7.72 ms, 16.77 against 16.21 ms); runner
against runner, it took 1.034 to 1.041 times the fast one's time in
every case, and as much again in two earlier runs on two machines. So
the ruling's second branch: the hybrid is atomos-patterns' second
runner, `held`, for a person's own text in memory alone, never a stream
nor a foreign pattern, and decision 0425 is amended to say so with these
figures.

## The input

Both texts are made by the test in each run, the same every time (the
workspace's seeded stream, seed `0x0587`):

- **The history:** 100,000 lines of a console's words -- a build's, a
  test run's, a log's (`Compiling`, `error`, `src/main.rs`, `GET`,
  `/api/v1`, `200` and 26 more) -- one to sixteen words a line, 4,990,810
  bytes.
- **The document:** lines of the 150 most frequent words of English
  prose, one to fourteen words a line, to 10 MB: 10,485,621 bytes,
  296,569 lines.

The last line of each is `found: the needle in the haystack`, the only
place any query matches. The queries, as a person types them:

| Case | Typed | Read as |
| --- | --- | --- |
| a plain word | `needle` | a literal, case sensitive |
| a word without case | `needle` | a literal, case insensitive (Unicode's simple folding) |
| alternatives | `needle\|thimble\|bodkin` | an expression, case sensitive |

Each is read once by `atomos_patterns::query::read`, so that every runner
runs the one expression.

## The method

`crates/atomos-find/tests/runners.rs`,
`the_stepped_runner_and_the_fast_one_read_what_people_search`, an
ignored measurement. Each figure is the least processor time of nine
runs of the one thread that searches (`atomos_testkit::budget::held::thread_time`,
the thread's own CPU clock), each run a query typed anew: its program or
its finder made, then

- **whole**: the first match from the text's start, which is the last
  line's -- every byte read;
- **screen**: every match of the text's last 200 lines (10,319 bytes of
  the history, 6,783 of the document), as a view highlights them.

Three searches each:

- **stepped**: atomos-patterns' `Program` (`Program::leftmost` from each
  match's end), its limits find's own (an automaton of 10 MiB, a cache of
  2 MiB), over the text as one slice -- the most it can be given: it walks
  no chunks, and it finds a match's end alone, not its start;
- **fast**: find over the text in blocks of 64 KiB, as a terminal's ring
  keeps them, with the query read as an expression, so that the lazy DFA
  reads every byte -- the runner alone;
- **find**: find as the Console searches today: a word read as a literal,
  which waits for its rarest character by memchr and verifies each place
  by the anchored DFA.

The three answers are held equal in each case (the test asserts them).

```text
cargo test --release --locked -p atomos-find --test runners -- --ignored --nocapture
```

run by `vm-run.sh` on the build VMs, in the release profile (`opt-level
= 3`, fat LTO, one codegen unit).

## The hardware

atomos-build19 and atomos-build14, Azure Standard_D64ads_v7: 64 vCPUs of
an AMD EPYC 9V45, 251 GiB, Debian 13, Linux 6.12.122+deb13-amd64. Shared
build machines: the load is said beside each run.

## The raw numbers

The figures of the answer, atomos-build19, 2026-12-31 18:11, 1.02 load a
core at the start and 0.71 at the end, the test as committed, in ms:

| Text | Query | whole: stepped | fast | find | screen: stepped | fast | find |
| --- | --- | --- | --- | --- | --- | --- | --- |
| history | a plain word | 8.047 | 7.727 | 1.801 | 0.022 | 0.024 | 0.034 |
| history | a word without case | 7.991 | 7.720 | 2.052 | 0.025 | 0.027 | 0.037 |
| history | alternatives | 7.990 | 7.716 | 7.718 | 0.028 | 0.030 | 0.030 |
| document | a plain word | 16.759 | 16.204 | 4.023 | 0.016 | 0.019 | 0.034 |
| document | a word without case | 16.763 | 16.218 | 4.141 | 0.019 | 0.021 | 0.037 |
| document | alternatives | 16.774 | 16.214 | 16.214 | 0.023 | 0.026 | 0.026 |

Two runs before it, of a first draft of the test (texts of seed
`0x0453`, one word fewer a line at the most: the history 4,983,169 bytes
with a screen of 9,670, the document 10,485,624 bytes with a screen of
7,271): the first with find's own hybrid in find, before it moved, the
second with it moved to atomos-patterns as it stands.

atomos-build14, 17:51, 0.56 to 0.92 load a core:

| Text | Query | whole: stepped | fast | find | screen: stepped | fast | find |
| --- | --- | --- | --- | --- | --- | --- | --- |
| history | a plain word | 8.922 | 8.343 | 1.925 | 0.024 | 0.025 | 0.037 |
| history | a word without case | 8.714 | 8.398 | 2.384 | 0.026 | 0.029 | 0.041 |
| history | alternatives | 8.930 | 8.558 | 8.550 | 0.029 | 0.033 | 0.042 |
| document | a plain word | 18.857 | 18.011 | 4.418 | 0.025 | 0.021 | 0.037 |
| document | a word without case | 18.586 | 17.977 | 4.731 | 0.023 | 0.024 | 0.041 |
| document | alternatives | 18.749 | 17.653 | 17.716 | 0.026 | 0.030 | 0.031 |

atomos-build19, 18:02, 0.64 to 1.16 load a core:

| Text | Query | whole: stepped | fast | find | screen: stepped | fast | find |
| --- | --- | --- | --- | --- | --- | --- | --- |
| history | a plain word | 8.243 | 7.739 | 1.831 | 0.022 | 0.023 | 0.034 |
| history | a word without case | 8.041 | 7.724 | 2.137 | 0.024 | 0.026 | 0.040 |
| history | alternatives | 8.579 | 8.077 | 8.140 | 0.027 | 0.031 | 0.031 |
| document | a plain word | 18.013 | 17.338 | 4.293 | 0.018 | 0.021 | 0.035 |
| document | a word without case | 17.029 | 16.293 | 5.467 | 0.021 | 0.024 | 0.049 |
| document | alternatives | 16.944 | 16.297 | 16.935 | 0.024 | 0.028 | 0.036 |

In all eighteen rows the stepped runner read the whole text slower than
the fast one (1.034 to 1.069 times), and in every row of a word it took
3.1 to 4.6 times find's time; for the alternatives it took 1.000 to 1.058
times find's, never less. Within a screen, every search of every run
took under 0.05 ms.

## The conclusion

- **On the screen, either runner answers within a frame**, by some
  three hundred times: a screen's text is too short for the runner to
  matter.
- **For the rest, the stepped runner is slower than today's search.**
  Where find waits for a literal's rarest character, the difference is
  memchr's, which the stepped runner has no way to take: it walks every
  byte, as the fast runner does when it is asked to, a few per cent
  slower still. Where both walk every byte, the stepped runner is a few
  per cent slower than the hybrid in every run -- small, and never in its
  favour; the ruling asks for no slower.
- **The stepped runner could not yet be find's anyway** without new
  parts: it reads one slice and gives a match's end; find walks chunks
  both ways and needs a match's start, the one before an offset, and an
  anchored try at a literal's candidate.
- So, by the ruling: atomos-patterns keeps both runners -- the stepped
  one for streams and foreign patterns, whose every step its caller
  grants, and the fast one, `atomos_patterns::held`, built from a
  person's own query (`atomos_patterns::query`) alone and run over a text
  of their own in memory. find links atomos-patterns and not
  regex-automata (a test of its manifest holds it). Decision 0425 is
  amended so, with these figures, and its dependency row names both uses.
- To check again when the stepped runner gains a literal's wait or a
  reverse program, or when regex-automata's hybrid moves to the adopted
  regex stack (roadmap M24.36): the same test, the same command.
