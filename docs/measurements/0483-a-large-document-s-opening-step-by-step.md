# 0483 -- A large document's opening, step by step

**Date:** 2026-12-28
**Question:** The Text Editor's window test
`a_document_one_character_below_the_large_size_is_highlighted` failed in a
coverage run on `atomos-build21` (train K, "the document opening did not
happen within 30s, Answer's bound"), and alone and uninstrumented the three
tests of the large size took 33.6 s together on `atomos-build13`. Where does
opening 1, 5 and 10 MiB of prose, of many short lines and of Rust source
spend its time -- the read, the decoding, the move into the buffer, the
language's guess, the weighing, the session, the first picture, the
highlighting --, which of it is the Text Editor's own and which GTK's, how
does GNOME Text Editor compare, and why do the tests take as long as they
do?
**Answer:** **The opening is short; GTK's background work after it is
not, and the tests waited for it.** In the shipped build a page shows 10
MiB of prose 0.31 s after it is asked to open it (the first frame with the
text), of Rust 0.43 s, of lines of four characters 1.5 s. Then
GtkTextView lays out every line of the whole text in the background, 6.9 s
of a processor for 10 MiB of prose and 16.7 s for 10 MiB of lines of four
characters, and GtkSourceView highlights the whole of a highlighted text
(1.2 s for 5 MiB of Rust beside the layout): the layout holds the window
2 to 10 ms a turn of its loop at most, the highlighting 36 ms, and it is
where the time goes.
The window tests waited for it after every opening (the wait's drain), and
a test that let go of its page still held the destroyed window, whose
document then went on being highlighted in the closing drain: 7 to 10 s
of a processor a test idle, 31 to 42 s under a load of 98 to 428 on 64
processors, 17 of 18 runs past the 30 s bound at the opening's wait.
Three of the opening's own steps held the loop far beyond a frame, and
are mended: the weighing's walk over the lines (563 ms at the read's end
for 10 MiB of short lines, 302 ms for 5 MiB) is gone, the lines counted as
the text is moved in (6.6 ms at the read's end now); a large text was
given its language and a context engine made for it and dropped again (54
ms for 10 MiB of Rust; 5.5 ms now); and a step of the move is bounded by
8,192 lines as well as a quarter mebibyte (a step of 52,429 short lines
took 23 to 34 ms). The bound does not cost the layout after it -- the
same instructions within 0.2 % for 1 MiB of short lines, the
background's turns of the loop within their spread from round to round
at every size --, and makes the whole opening of
10 MiB of short lines 0.33 s longer, in steps that each leave a frame its
turn. Where a highlighted document is given its language, GtkSourceView's
`set_language` holds the read's end 7 ms for 1 MiB of Rust and 16 ms for
5 MiB, the one step of the end that grows with the text. The tests wait for
the opening and let go of their window before the closing drain:
0.95 to 1.9 s a test idle, and 4.1 to 22.7 s under the same load, eighteen of
eighteen green. **Not answered:** the opening's own wait running out ("the
document opening did not happen within 30s"), which happened in six gate
runs of 2026-12-26 and -27, did not happen here, before or after; what
caused it is not known (below). GNOME Text Editor 48.3 takes about twice
the processor time to the same rest after opening the same files.

---

## Input and hardware

- **Hardware:** the Azure build VMs, AMD EPYC 9V45, 64 vCPUs, shared with
  the project's other lanes (each line of the logs carries its load
  average): `atomos-build15` (the trees side by side, GNOME Text Editor
  beside the atomos one, the tests idle), `atomos-build20` (the first
  round), `atomos-build7` (the tests under load; the first tree after
  idle), `atomos-build10` (instructions counted), `atomos-build16` (the
  tests' phases).
- **Software:** Debian 13's GTK 4.18.6, GLib 2.84.4, GtkSourceView 5.16.0,
  Pango 1.56.3; rustc 1.101.0; Valgrind 3.24.0; the window tests' headless
  display (Weston 14.0.2's headless backend, GTK's Cairo renderer). GNOME
  Text Editor 48.3-3 from Debian 13 (`gnome-text-editor`, with
  `libeditorconfig0` and `libspelling-1-2`), unpacked from its packages
  into the block's `target/` and run from there -- nothing installed on
  the host.
- **Trees:** *before*, the Text Editor at `8e9f68344f`, its test binary
  built with this measurement's test (sha256 `c5928366a4bb5fa2...`);
  *after*, the tree block largedocument hands over, with its first
  review's fixes (the weight carried in the read's result, a read with
  escapes weighed, U+0000 escaped); *without the bound*, the same tree with
  `document::SLICE_LINES` set to 2^40 lines, a bound never reached.
  *The first tree after*, the block's tree before that review, is named
  where a figure is its.
- **Builds:** the shipped one, `cargo test --release` (the release
  profile: fat LTO, one codegen unit, x86-64-v3); the tests' own, the
  development profile (`opt-level` 0, `debug = "line-tables-only"`); the
  coverage build, `cargo llvm-cov show-env`.
- **Input:** three kinds of text of 1, 5 and 10 MiB, made by the
  measurement's own generators (`crates/atomos-text-editor/tests/window/large_files.rs`):
  `prose`, lines of words of about 80 characters in a `.txt` (13,329 lines
  a mebibyte); `short`, lines of four characters (`0000` to `zzzz` in base
  36) in a `.txt` (209,716 lines a mebibyte); `rust`, documented functions
  in a `.rs` (37,855 lines a mebibyte), highlighted below the large size.
  10 MiB of prose and of Rust is the large size itself, `document::LARGE`,
  and opens in the large-file mode; 10 MiB of short lines is one
  character less, its last line end being the buffer's own. For the
  comparison with GNOME Text Editor, the same two kinds made by `awk` in
  the run's script.

## Method

The window test `the_opening_of_a_document_is_measured_step_by_step`
(ignored) opens each case `ATOMOS_MEASURE_0483` names, `<kind>:<MiB>`, as a
person opens a file -- `Windows::open` into a window of 800 by 600 whose
pages show the overview map -- one case a process, and prints one line
beginning `0483`:

- `bytes_ms`: the file's bytes read by GIO alone, beforehand;
- `loader_ms`: from the opening to the first step of its text into the
  document -- GtkSourceView's loader reading 8 KiB a step on GIO's
  threads, detecting the encoding, decoding, and writing into the buffer
  no view shows (R12.6);
- `move_ms` and `steps`: the move into the document, first step to last;
- `end_ms`: from the move's last step to the document's being idle -- the
  language guessed and given, the weighing, the draft's and the
  session's timers armed;
- `open_ms` and `longest_dispatch_ms`: the whole opening, to the window
  tests' condition of an opened document, and the longest one turn of
  the main loop took meanwhile;
- `frame_ms`: from the opening to the end of the first frame drawn after
  it, the text shown;
- `background_ms`, `background_longest_ms` and `background_turns`: what
  the main loop had left to do after that until nothing was --
  GtkTextView's layout of the whole text, GtkSourceView's highlighting of
  it --, its longest turn, and how many turns it took (the tree after
  alone);
- `highlight_ms`: the whole text's highlighting on a document of its own
  without a view (`ensure_highlight`), where it has a language and is not
  large;
- `guess_ms`, `language_ms` and `highlighting_on_ms`: the three steps of
  the read's end that give a highlighted document its language, each
  timed apart on the document opened once its background is done, its
  language and highlighting taken off beforehand -- GtkSourceView's guess
  from the file's name and content type (`guess_language`, as the read
  guesses), the language set (`set_language`), the highlighting turned on
  (`set_highlight_syntax`) (the tree after alone);
- `rss_open_kib`, `rss_background_kib`: the resident memory each added.

Spell checking is not ported (the port record, section 11.6 item 91), so
it has no step. The draft and the session are a timer each, armed at the
read's end (`Session::queue_draft`, `Session::queue_write`): the arming is
inside `end_ms`, their writes run when the timers fire, later, and are
not measured apart.

The cost of the move's bound by lines to the layout after it is counted
twice where the clock is no judge: by the background's turns of the loop
in the shipped build, and by the instructions the whole test process ran
under Callgrind (`total_ir`, Valgrind's count, which neither the host's
load nor its clock changes but by the work they shift), for 1 MiB of
short lines in the test build, the tree after beside the tree without
the bound, two rounds.

The tests' own time: the three large-size tests run one a process, three
rounds, in the development build and the coverage build, idle and beside
two busy loops a processor (128) at the tests' own niceness, 19, as the
gates run every test; before and after. Their phases were stamped once by
a probe of the lane's (`PROBE` lines, the development build, the tree
before).

GNOME Text Editor beside the atomos one: both started as programs on one
Weston headless display, `--standalone --ignore-session <file>`, each in
a session bus of its own (`dbus-run-session`) with fresh XDG directories,
GSettings in memory; the process's processor time read from
`/proc/<pid>/stat` every 20 ms until it had not changed for 2 s: when it
settled, and its processor time to then (start-up included). Three rounds,
the tree after.

## Command

Built once a tree on the VM, one case a process:

```
cargo test --locked --release -p atomos-text-editor --test window --no-run
ATOMOS_MEASURE_0483=<kind>:<MiB> <binary> --ignored --exact the_opening_of_a_document_is_measured_step_by_step --nocapture
```

each as `bash -c <script>` from the root of a checkout of the block's tree
on the VM (the scripts under Raw numbers), the tree without the bound
copied beside the block and built into its own target directory.
The instructions:

```
ATOMOS_MEASURE_0483=short:1 valgrind --tool=callgrind --trace-children=yes \
  --trace-children-skip='*weston*,*dbus*,*Xwayland*,*glib-compile*' <binary> \
  --ignored --exact the_opening_of_a_document_is_measured_step_by_step --nocapture
```

the test's own process being the one of the most instructions (the
harness starts the test binary again on its display).

## Results

### The tests' phases (development build, the tree before)

`atomos-build16`, load 60 to 92: from the call to open to the document's
being idle 0.39 to 0.95 s; the drain after it -- every dispatch of
GtkTextView's validation, and for the highlighted document GtkSourceView's
analysis -- 5.9 to 9.1 s, 4,426 to 7,633 turns of the loop, the longest
42 ms (the highlighted one) and 8 ms (the large-file mode); the closing a
millisecond. Each test 7.1 to 10.5 s; the three in one process 19.6 s.

### Before and after, the shipped build

`atomos-build15`, five rounds each; medians with their range where it is
wide, milliseconds. The rows before are the first side-by-side run's
(load 21 to 225, beside the first tree after); the rows after the run of
the tree after (load 11 to 64, beside the tree without the bound).

| Case | Tree | loader | move (steps) | end | open | longest turn | first frame | background | background's longest turn |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| prose 1 | before | 23 | 30 (4) | 12.8 | 66 | 14.7 | 90 | 718 | 7.3 |
| prose 1 | after | 24 | 28 (4) | 7.7 | 61 | 15.0 | 83 | 694 | 7.1 |
| prose 5 | before | 91 | 87 (20) | 14.7 | 193 | 14.8 | 196 | 2,258 | 7.6 |
| prose 5 | after | 87 | 88 (20) | 8.0 | 180 | 10.1 | 184 | 2,168 | 8.9 |
| prose 10 | before | 145 | 161 (40) | 8.5 | 319 | 9.4 | 328 | 7,562 | 9.9 |
| prose 10 | after | 129 | 164 (40) | 8.3 | 301 | 8.5 | 310 | 6,941 | 9.6 |
| short 1 | before | 60 | 57 (4) | 70.4 [61-128] | 191 | 70.4 | 193 | 1,609 | 2.8 |
| short 1 | after | 49 | 71 (26) | 5.4 | 127 | 8.1 | 130 | 1,396 | 1.8 |
| short 5 | before | 200 | 328 (20) | 302 [259-560] | 830 | 303 | 832 | 8,149 | 2.9 |
| short 5 | after | 195 | 320 (128) | 6.0 | 527 | 9.6 | 529 | 8,410 | 3.7 |
| short 10 | before | 327 | 604 (40) | 563 [504-1,098] | 1,526 | 563 | 1,529 | 15,453 | 3.6 |
| short 10 | after | 571 | 883 (256) | 6.6 | 1,461 | 13.4 [7.5-23.6] | 1,463 | 16,676 [15,052-25,353] | 4.7 |
| rust 1 | before | 67 | 34 (4) | 26.0 | 128 | 26.0 | 159 | 1,334 | 36.6 |
| rust 1 | after | 39 | 33 (5) | 13.4 | 80 | 13.5 | 108 | 980 | 35.6 |
| rust 5 | before | 157 | 155 (20) | 48.9 | 417 | 49.0 | 455 | 5,260 | 38.4 |
| rust 5 | after | 105 | 125 (24) | 17.7 | 247 | 17.7 | 276 | 3,824 | 36.4 |
| rust 10 | before | 179 | 297 (40) | 54.0 | 548 | 54.0 | 567 | 9,354 | 8.6 |
| rust 10 | after | 171 | 247 (47) | 5.5 | 423 | 8.9 | 435 | 8,728 | 9.2 |

The whole text's highlighting without a view: 1 MiB of Rust 232 ms
(217 to 337), 5 MiB 1,207 ms (1,202 to 1,662). The bytes read by GIO
alone: 3 to 5 ms a mebibyte. The read's end of 10 MiB of short lines took
6.1 to 9.8 ms in the five rounds; the longest turn of its opening, 7.5 to
23.6 ms, is no step of the read's end, which these figures bound, nor of
the move, whose turns the bound keeps to 8 to 9 ms where the host is
quiet (the first tree after: 8.5 ms in all five rounds).

The first tree after held the same in its own two runs (`atomos-build20`,
three rounds, load 5 to 24, before it bounded the move's steps by lines;
`atomos-build15` beside the rows before): the read's end at 5.7 to 12 ms
for every size of short lines, 4.9 to 8 ms for 10 MiB of Rust, 22.9 and
27.4 ms for 1 and 5 MiB of Rust, while the move's steps of short lines
took 23 to 25 ms each without the bound.

### The read's end of a highlighted document, split

The tree after, the same five rounds; medians with their range,
milliseconds.

| Case | the read's end | guess | `set_language` | highlighting on |
| --- | --- | --- | --- | --- |
| rust 1 | 13.4 | 0.18 (0.15 to 0.20) | 7.2 (7.0 to 12.8) | 0.03 |
| rust 5 | 17.7 | 0.16 (0.16 to 0.17) | 16.0 (15.3 to 19.8) | 0.04 |

The language's guess and the highlighting's switch cost nothing; giving
the language is most of the read's end, and grows with the text: 7 ms at
1 MiB, 16 ms at 5 MiB. At 5 MiB and beyond it is the one step of the
opening that holds the loop past a frame, GtkSourceView's (below).

### The move's bound by lines against the layout

The tree after and the tree without the bound, the same five rounds side
by side; medians with their range, milliseconds.

| Case | Tree | move (steps) | end | open | longest turn | background | background's turns |
| --- | --- | --- | --- | --- | --- | --- | --- |
| short 1 | after | 71 (26) | 5.4 | 127 | 8.1 | 1,396 | 4,422 (4,394 to 4,453) |
| short 1 | without the bound | 49 (4) | 11.0 | 115 | 24.6 | 1,454 | 4,434 (4,414 to 4,466) |
| short 5 | after | 320 (128) | 6.0 | 527 | 9.6 | 8,410 | 22,285 (22,095 to 22,498) |
| short 5 | without the bound | 308 (20) | 12.0 | 497 | 25.7 | 7,676 | 22,174 (22,129 to 22,475) |
| short 10 | after | 883 (256) | 6.6 | 1,461 | 13.4 | 16,676 | 44,537 (44,297 to 45,822) |
| short 10 | without the bound | 652 (40) | 12.2 | 1,132 | 27.0 | 16,122 | 44,457 (44,213 to 45,601) |
| rust 5 | after | 125 (24) | 17.7 | 247 | 17.7 | 3,824 | 4,275 (4,234 to 4,333) |
| rust 5 | without the bound | 120 (20) | 21.4 | 236 | 21.7 | 5,102 | 4,448 (4,240 to 4,501) |
| rust 10 | after | 247 (47) | 5.5 | 423 | 8.9 | 8,728 | 16,466 (16,398 to 16,751) |
| rust 10 | without the bound | 241 (40) | 9.2 | 424 | 10.3 | 8,541 | 16,439 (16,359 to 16,552) |

Under Callgrind, 1 MiB of short lines, the whole test process: 27.72 and
27.80 billion instructions with the bound, 27.68 and 27.85 billion
without, the bound's share +0.15 % in one round and -0.20 % in the other;
the background's turns 11,198 and 10,495 against 11,212 and 10,496. The
four runs of 5 MiB under Callgrind ended unfinished -- the test harness's
own deadline for a test binary's tests, 15 minutes (`Timeout::Scenario`),
stopped them -- and count nothing.

The background's turns are no count of work alone: at 5 and 10 MiB they
spread 1 to 4 % from round to round of a case, where its time spread far
more, and at 1 MiB some rounds took half or twice the others' turns
(prose 361 against about 650, Rust 867 against 1,672). The bound moves
them less than that spread at every size, and the instructions by less
than their own spread from round to round: **the bound does not cost the layout.** The first tree after's 21.8
s against 15.5 s for the background of 10 MiB of short lines was the
host's load (its range, 14.0 to 31.2 s, held the before's). What the bound
does cost is the move's own time: more steps, each followed by its frame,
0.33 s longer for the whole opening of 10 MiB of short lines (1.46 s
against 1.13 s), 0.03 s for 5 MiB; what it buys is a loop that answers
within 8 to 14 ms of a step rather than 23 to 34 ms, as the brief's rule
asks -- no main-loop work longer than a frame. The bound stays.

### The tests' time

The three large-size tests, one a process, three rounds (`atomos-build7`
under load, the tree before and the tree after; idle, the tree after):

| Load | Build | Before | After |
| --- | --- | --- | --- |
| idle (59 to 67) | development | 7.1 to 10.5 s (`atomos-build16`) | 0.97 to 1.87 s (`atomos-build15`) |
| idle (59 to 67) | coverage | -- | 0.95 to 1.82 s (`atomos-build15`) |
| 128 busy loops (98 to 428) | development | 31.5 to 41.5 s; 8 of 9 red at the opening's wait | 4.1 to 16.4 s, 9 of 9 green |
| 128 busy loops (98 to 428) | coverage | 32.7 to 37.2 s; 9 of 9 red at the opening's wait | 5.1 to 22.7 s, 9 of 9 green |

The load was the busy loops and other lanes' work beside them (98 at the
start, 428 at its highest). Before, every red was the wait for the opening
at `window.rs:821` -- its condition and then its drain, the views' layout
and the highlighting of the whole text, under one 30 s bound. The first
tree after held the same in two runs under the busy loops: 1.9 to 8.2 s,
18 of 18 green (`atomos-build7`, load 132 to 182, the tree before
weighed 17.4 to 31.9 s there, 2 of 18 red at the drain's bound), and 2.2
to 8.2 s, 18 of 18 green (`atomos-build16`, load 82 to 136).

**The opening's own wait running out** ("the document opening did not
happen within 30s", in six gate runs of 2026-12-26 and -27, under loads
their captures do not record) was not reproduced, before or after: the
opening is 0.06 to 1.5 s of the shipped build's processor, and a whole
test after took 22.7 s at most under the heaviest load here. Its cause is
not known. One part of the opening grows with a scheduler's delay rather
than with processor time: the loader's 1,280 round trips between two
threads for 10 MiB, GtkSourceView's (below); that it is the cause is a
guess this measurement did not prove. The tests' wait for the opening now
says, where it runs out, where the read was: how often the loader told
its progress, the fraction of the bytes read, the steps of the text moved
in, whether the document was busy, its characters, the wait's time and
the load average -- so that the next red names its cause in its first
capture.

### GNOME Text Editor beside the atomos one

`atomos-build15`, three rounds, load 7 to 47; medians, the processor time
to rest after the start (start-up included) and the resident memory then.
The atomos Text Editor is the tree after.

| File | GNOME Text Editor 48.3 | atomos Text Editor |
| --- | --- | --- |
| Rust 1 MiB | 1.97 s, 81 MiB | 0.99 s, 80 MiB |
| Rust 5 MiB | 10.69 s, 143 MiB | 4.19 s, 141 MiB |
| Rust 10 MiB | 18.98 s, 220 MiB | 9.33 s, 144 MiB |
| short lines 1 MiB | 3.43 s, 109 MiB | 1.77 s, 106 MiB |
| short lines 5 MiB | 15.85 s, 283 MiB | 8.38 s, 280 MiB |
| short lines 10 MiB | 31.23 s, 500 MiB | 15.60 s, 497 MiB |

GNOME's settles at about twice the processor time. It writes the text
into the page as it reads, 8 KiB a step at `G_PRIORITY_LOW`, where
measurement 0418 found its views laying out what was read at every step;
this measurement does not split its time further. GNOME Text Editor
51.0's large-file mode, which the port replaced, turns the highlighting off
from 1 MiB (`IS_LARGE_FILE`; the port record, section 2.3), where the
atomos one highlights Rust below 10 MiB (measurement 0202); 48.3's was not
read for it. The first tree after, without the bound, measured the same in
its own run (Rust 10 MiB 19.03 s against 8.97 s).

### GtkSourceView's loader and U+0000

GtkSourceView 5.16's loader reads the file `a\0b\nc\n` (the bytes) as
`a\00\00\00\00\00` -- every byte after the U+0000 written as the escape
`\00`, the characters after it lost, and said only as a conversion
fallback (the window test
`a_file_read_in_an_encoding_named_reads_u_0000_as_the_loader_s_escape_and_says_so`,
its first version). GTK's buffer refuses a text holding U+0000. The
editor's own read in an encoding a person names wrote no step that held
one -- up to a quarter mebibyte lost, its characters counted all the same
-- and now writes U+0000 as the loader's `\00` and keeps every character
after it.

## Conclusion

The atomos Text Editor's own steps of an opening are now under a frame at
every size and shape measured, but where a language is given: there the
read's end holds the loop 7 ms at 1 MiB and 16 ms at 5 MiB, nearly all of
it GtkSourceView's `set_language`. What remains is GTK's:

- **GtkTextView's layout of the whole text** in the background after the
  opening, a turn of the loop at a time: 6.9 s of a processor for 10 MiB
  of prose, 8.7 s of Rust, 16.7 s of lines of four characters -- 10 to 57
  microseconds a line, the more the longer the line --, whatever the view
  shows. The own UI library's text view lays out what is seen alone
  (queue/04-uiediting3, its addendum of this measurement).
- **GtkSourceView's highlighting** of the whole of a highlighted text, in
  turns of 35 to 38 ms -- two frames -- (1.2 s for 5 MiB of Rust beside
  the layout), and its giving of a language at the read's end, 7 to 16
  ms (uisource3, its addenda).
- **GtkSourceView's loader**, 8 KiB a step on GIO's threads, a round trip
  between two threads each step: 1,280 for 10 MiB, 0.13 s for prose,
  0.31 to 0.71 s for short lines; and its read of U+0000, which loses
  what follows it (uisource5, its addenda).

The window tests' bound stays 30 s and holds: the opening is waited for,
not GTK's background layout after it, which no test of the opening
asserts, and a test lets go of its window before the closing drain, as a
window a person closes lets go of its pages. The tests hold the opening's
work by count, not by the clock: its steps (one a slice, one a slice's
lines for short lines), and no language given to a large text. The
opening's wait that ran out in the gates is still unexplained; its next
failure says where the read was.

## Raw numbers

The logs, not in the repository, each named by its size and SHA-256
digest in [logs.tsv](0483-a-large-document-s-opening-step-by-step/logs.tsv):
`probe1-test-phases.log` (the tests' phases), `before.log` and
`after.log` (the first rounds), `final.log` (the first side-by-side run:
the rows before), `final2.log` (the tree after and the tree without the
bound, GNOME Text Editor beside the tree after; `final2-stopped.log` its
first start, stopped), `callgrind.log` (the instructions), `upstream.log`
(GNOME Text Editor beside the first tree after), `loaded5.log` and
`idle2.log` (the tests' time, the tree before and the tree after),
`loaded.log`, `loaded3.log`, `loaded4.log` and `idle.log` (the first tree
after; `loaded2.log` its first version of the tests). The scripts,
[scripts/](0483-a-large-document-s-opening-step-by-step/scripts/), are the
lab's as they ran, with the paths made the repository's.
