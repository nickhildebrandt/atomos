# 0505 -- The terminal emulator's throughput on the study corpus

**Date:** 2026-12-28
**Question:** REQ-TERMINAL-7 asks the terminal's emulator
(`atomos-terminal-emulator`, VTE 0.80.1's parser and handlers translated,
roadmap M22.722) to take at least 120 MiB/s of what a program writes, on
the mixture the study rustterminal measured terminals with. Does the
translation, its time and memory bounded per byte, reach it?
**Answer:** **Yes**: a median of 172 to 176 MiB/s over three runs of five
rounds on a build VM at a load of about 0.45 a core, the slowest round 147
MiB/s, on the study's corpus as its generator counts a line's columns (by
characters; review of termemulator1, finding 4). The first measurement,
whose generator counted a word's bytes and so put about a quarter fewer
words on a UTF-8 line, gave 157 to 168 MiB/s at 0.6 a core.
On build VMs loaded to two and three a core by other blocks' builds the
same test gave a median of 70 MiB/s before the two changes below and 126
MiB/s after: the load of the machine weighs as much as the emulator.

## The input

The study's corpus (the scratch prototype's `gen-corpus.py`): lines of about
120 columns, half plain ASCII as a build log writes, a third with SGR
colours around each word as `ls --color` and a compiler write, the rest
UTF-8 with accents, Greek and Cyrillic, wide CJK characters, two emoji and
a combining accent; at the end OSC 2 sets the title to `DONE`, the mark the
study's harnesses waited for. The test writes the same mixture from a fixed
sequence of numbers of its own (xorshift64\*, seed 20261224), so that the
corpus is the same on every machine without Python, and counts a line's
columns by its characters as the study's generator does (Python's `len`):
500,000 lines, 77.4 MiB -- the study's own draw of the same lines is
81,155,268 bytes, 77.4 MiB (its docstring's "about 60 MiB" is not what it
writes). The test `a_line_holds_the_study_s_columns_counted_by_characters`
holds every line to the generator's rule.
It is fed in chunks of 8 KiB, as VTE reads its PTY, to a terminal of 120
columns and 40 rows keeping 10,000 rows of history; the title read at the
end shows every byte was taken.

## The hardware

A build VM: AMD EPYC 9V45, 64 processors, 251 GiB of memory, Linux
6.12.122 (Debian 13's cloud kernel), rustc 1.101.0. Its load over one
minute was 25 and 31 at the starts of the runs, 0.45 a core at the start
of the job and 0.46 at its end. The first measurement ran on another build
VM of the same kind, its load 41 and 39 (0.51 to 0.59 a core).

## The command lines

```sh
cargo test --locked --release -p atomos-terminal-emulator --test measurement -- --ignored --nocapture
```

run three times in a row through `~/tcc/atomos-coordination/vm-run.sh`,
`cat /proc/loadavg` before each.

## The raw numbers

Each run prints the median, least and most of its five rounds:

| Run | Corpus | Load (1 min) | Median | Least | Most |
| --- | --- | --- | --- | --- | --- |
| 1 | 77.4 MiB | 24.62 | 174 MiB/s | 173 MiB/s | 174 MiB/s |
| 2 | 77.4 MiB | 31.38 | 176 MiB/s | 175 MiB/s | 176 MiB/s |
| 3 | 77.4 MiB | 31.38 | 172 MiB/s | 147 MiB/s | 174 MiB/s |

The first measurement, on the corpus whose lines were counted by bytes:

| Run | Corpus | Load (1 min) | Median | Least | Most |
| --- | --- | --- | --- | --- | --- |
| 1 | 75.1 MiB | 40.98 | 157 MiB/s | 153 MiB/s | 167 MiB/s |
| 2 | 75.1 MiB | 38.98 | 168 MiB/s | 152 MiB/s | 174 MiB/s |
| 3 | 75.1 MiB | 38.98 | 158 MiB/s | 153 MiB/s | 176 MiB/s |

Before, on loaded VMs (load 2 to 3.2 a core), the medians were 101 MiB/s
with the handlers still empty, then 70 MiB/s with them; a split of the
cost on one of them (a scratch test, not kept) read 120 to 216 MiB/s for
the decoder and parser alone over every byte, 146 to 276 MiB/s for the
emulator on the corpus with its escapes taken out, and 70 to 122 MiB/s
with them. Two changes followed, both keeping VTE's effect cell for cell:
the first graphic character after a control function joins the run of
single-width characters rather than taking `insert_char` alone (VTE calls
`GRAPHIC` for it, then starts the run), and a run is written with one
lookup of its row, VTE's `cleanup_fragments` called only where a wide
character is cut. After them, on a VM at 2 a core: 126 MiB/s median (113
to 136).

## The conclusion

The emulator meets REQ-TERMINAL-7's 120 MiB/s on a machine not loaded by
others, with a fifth to spare at the slowest round and nearly half at the
median. The SGR lines cost
about half the throughput, each escape passing the parser character by
character as VTE's does; a further gain would come from a fast path for
the parameters of CSI, which VTE has not either. The test stays a
measurement run by hand (CONTRIBUTING §7, rule 33): run it again when the
parser, the handlers or the screen change, on a VM whose load is under one
a core.
