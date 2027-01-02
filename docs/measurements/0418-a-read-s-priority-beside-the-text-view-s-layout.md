# 0418 -- A read's priority beside the text view's layout

**Date:** 2026-12-26
**Question:** The Text Editor's window test
`a_document_of_the_large_size_opens_in_the_large_file_mode_and_says_why`
(and before it, twice, `a_document_one_character_below_the_large_size_is_highlighted`)
failed in coverage runs with "the document opening did not happen within
30s, Answer's bound", the last on `atomos-build13` while the run itself kept
the load at 82 to 102 on 64 processors. Where does opening a document of 10 MiB spend its time --
reading, the encoding's detection, filling the buffer, layout,
highlighting --, in the shipped build and the instrumented one, idle and
loaded, and is it the product or the test?
**Answer:** **The product, and the layout.** Opening 10 MiB of C in a page
took 4.5 s in the shipped build (the median of ten), as long in the
unoptimised and the instrumented builds, all of it on the main thread;
reading the same file into a document without a page takes 0.12 s. 90 % of
the process's instructions (Callgrind, the read at priority 0) went below
`pango_layout_get_extents`, for GtkTextView's validation of the lines --
the views' background layout of the whole text --, almost half of them
HarfBuzz's shaping. GtkSourceView's loader
reads 8 KiB a step on a thread of GIO's, and its steps were dispatched at
`G_PRIORITY_LOW` (300), after GtkTextView's validation
(`GTK_TEXT_VIEW_PRIORITY_VALIDATE`, 125): every step waited until the views
had laid out all that was read before it, and on a loaded machine waited
for that layout's turns on a processor it shared -- 13.1 to 18.1 s with 100
busy threads beside it, 15.8 to 38.1 s with other lanes' work on top, past
the test's bound. Dispatched between GDK's frames (`GDK_PRIORITY_REDRAW`,
120) and the validation -- at 124, `document::READ_PRIORITY` -- the page
opens in 3.6 s idle and in 0.6 to 5.1 s under the same loads, its frames as
before. The coverage build's failure itself was not met again in 123
rounds under the coverage stage's load; the shipped build met it under 100
busy threads with other lanes' work on top (38.1 s at load 100 to 211), and
the instrumented build spends its time in the same
libraries. The bound of 30 s stays, and the test is unchanged. A new rule of
the desktop's rulebook, R12.6, says where such a read goes, and a window
test that fails at the former priority holds it.

**After the review** (the coordinator's decision of 2026-12-26 on the
review of block largefilewindow): the views no longer lay out what is read
as it comes in. Every read writes into a buffer no view shows, and its
text is moved into the document once the read has ended, a quarter
mebibyte a step at the same priority; until then the page shows the text
it held before and the read's progress. The page now opens 10 MiB of C in
0.31 s (the median of five; 3.6 s with the priority alone, 4.5 s before),
the read itself ending after 0.14 s, and its longest dispatch is 12 to 16
ms in the large-file mode. A read in an encoding named, which read the
file at the default priority, converted it on the main thread and wrote it
in one step, now goes the same way: 0.24 s, its longest dispatch 13 to 22
ms.

The runs' logs are not in the repository: the build machines' own lines in
them name the measuring account's home folder. The commands and the trees
they ran on are named below.

---

## Input and hardware

- **Hardware:** the Azure build VMs, AMD EPYC 9V45, 64 vCPUs:
  `atomos-build10` (builds, views), `atomos-build11` (priorities,
  instruction counts), `atomos-build18` (priorities under load),
  `atomos-build12` (before and after: the shipped build, and the coverage
  build beside the coverage stage's test run), `atomos-build15` and
  `atomos-build20` (before and after under four workers of the coverage
  stage's test programs). The VMs are shared by the project's lanes; each
  line of the logs carries the load average it ran at, given here as a
  range.
- **Software:** Debian 13's GTK 4.18.6, GLib 2.84.4, GtkSourceView 5.16.0,
  Pango 1.56.3, HarfBuzz 10.2.0; rustc 1.101.0; the window tests' headless
  display (`GSK_RENDERER=cairo`). Builds: the release profile (shipped),
  the development profile, and the coverage build as the coverage stage
  makes it (`cargo llvm-cov show-env`, `-runtime-counter-relocation`, the
  counters in continuous mode).
- **Input:** the test's own document, `c_text(10 MiB)` -- lines of 64
  characters of C, 163,840 lines --, at the large size (`at`, the large-file
  mode) and one character below it (`below`, highlighted), opened as the
  test opens it: `Windows::open` into a window of 800 by 600 whose pages
  show the overview map; after the review also at the large size in an
  encoding named, UTF-8 (`converted`).

## Method

The window test `the_opening_of_a_large_document_is_measured` (ignored;
`crates/atomos-text-editor/tests/window/large_files.rs`) opens the case
`ATOMOS_MEASURE_0418` names -- `at`, `below`, `converted` (after the
review), or `document`, the large size read into a document without a
page -- and turns the main loop itself until
the window tests' condition of an opened document holds, printing one line
beginning `0418`:

- `open_ms`, from `Windows::open` to the condition;
- `processor_ms` and `run_queue_ms`, the main thread's time on a processor
  and waiting for one (`/proc/thread-self/schedstat`);
- `dispatches`, `dispatching_ms` and `waiting_ms`, the loop's dispatching
  iterations, the time of those that waited for nothing, and the time it
  waited in `poll` with the dispatch it woke for; after the review also
  `longest_dispatch_ms`, the longest of those that waited for nothing: the
  longest time the window could not answer;
- `frames` and `longest_frame_gap_ms`, the window's frames
  (`GdkFrameClock::after-paint`) and the longest time without one from the
  opening's start to its end; after the review also
  `longest_frame_gaps_at_ms`, the three longest such times with where each
  began (the runs of the table after the review printed each of 50 ms or
  more in its place, `frame_gaps_of_50_ms_at_ms`), and `moved_from_ms`,
  when the read's text began to move into the document;
- `notifications`, the document's progress notifications: one a step of
  the loader, and the read's start and end.

The runs below were made with the same steps as a probe of the lane's
(`probe_large_open`, its lines `PROBE ...`), which also stamped the
document's `loading`, `busy`, `language` and `large-file` notifications and
read the variants of the page without its map and of the loader's priority
from switches of its own; the committed test keeps what the conclusion
rests on. The priorities were set by those switches in the product's
`loaded_by`, not committed. The before and after tables are the committed
test's to make again; the variants -- the priorities, the page without its
map, Callgrind -- are made again by changing `READ_PRIORITY` or the map's
setting in a tree of one's own. The probe counted a dispatch only where
the loop waited for nothing, so its counts below leave out the dispatches
that ended a wait in `poll`. Where the instructions go was counted once by
Callgrind; `perf` was refused to the lane's user on the VMs
(`perf_event_paranoid` 2, even for user space alone).

## Command

Built once a tree and run one case a process:

```
cargo test --locked --release -p atomos-text-editor --test window --no-run
ATOMOS_MEASURE_0418=<case> <binary> --ignored --exact the_opening_of_a_large_document_is_measured --nocapture
```

on the build VM from a checkout of each tree; the coverage build with the
coverage stage's environment
(`eval "$(cargo llvm-cov show-env --sh)"`, `-C
llvm-args=-runtime-counter-relocation` added to
`__CARGO_LLVM_COV_RUSTC_WRAPPER_RUSTFLAGS`, `LLVM_PROFILE_FILE` with `%c`).
Before and after: two trees, `git archive` of develop at 9a4eb681d9 with the
tests added and the same with the change, built side by side; in every
round before, then after, so that each pair meets the same load. The loads:

- **100 busy threads**: 100 shell loops of `:` beside the runs;
- **the coverage stage's test run**: `cargo test --locked --workspace
  --tests --no-fail-fast` in the coverage build, as the coverage stage
  runs it;
- **four workers of the coverage stage's test programs**: the 1,108 test
  programs `cargo test --workspace --tests --no-run
  --message-format=json` lists for the coverage build, each run in its
  package's directory as cargo runs it, by four workers at once, each in
  its own shuffled order, over and over;
- **Callgrind**: `valgrind --tool=callgrind --trace-children=yes <binary>
  ...`, then `callgrind_annotate --inclusive=yes`.

## Results

### Where the time goes (idle)

| Variant | open | main thread | loop dispatches |
| --- | --- | --- | --- |
| release, `at` | 4.18 to 5.45 s | on a processor as long; run queue 4 to 16 ms | 8,541 to 8,781 |
| development build, `at` | 4.21 to 4.30 s | as long | 8,539 to 8,548 |
| coverage build, `at` | 4.06 to 4.08 s | as long | 8,512 to 8,516 |
| release, no page (`document`) | 0.12 s | 0.11 s | 16 to 20 without a wait; 0.10 s of the 0.12 waiting in `poll` for the loader's thread |
| release, page without the map | 4.16 to 4.57 s | as long | 8,536 to 8,586 |
| release, page with the map | 3.97 to 4.00 s | as long | 8,503 to 8,505 |

Three rounds each, two for the views, on `atomos-build10` (load 9 to 60;
the release build's third round at 74 to 116 took 5.4 and 8.1 s). The
instrumented build is no slower: the work is GTK's, Pango's and
HarfBuzz's, not the program's. The loop is never held long -- no dispatch
of 30 ms or more but one of 50 to 62 ms at the read's end where the
document keeps its language (`below`), and the longest gap between frames
35 to 41 ms -- but it is never idle either: 1,280 steps of the loader among
about 7,200 other dispatches, the views' layout's.

Callgrind, the shipped build, the read at priority 0 (146 billion
instructions in the test's process, which held the window): 89.7 % below `pango_layout_get_extents`, called from
GtkTextView's line validation; 44.6 % below `pango_shape_item`, 39 % in
`hb_shape`. Painting (pixman, libpng) under 2 %.

### The read's priority

`atomos-build11` (two rounds) and `atomos-build18` (three or four), the
shipped build, the page with the map; medians with their range.

| Load | Priority | `at` | `below` | longest frame gap |
| --- | --- | --- | --- | --- |
| idle (load 14 to 31) | `G_PRIORITY_LOW` | 4.02 s | 4.30 s [4.09-4.51] | 37 ms |
| idle | 124 | 2.96 s [2.86-3.06] | 4.18 s [3.77-4.58] | 39 ms |
| idle | 0 | 2.76 s [2.56-2.96] | 2.67 s [2.67-2.67] | 39 ms |
| other lanes' (load 8 to 118) | `G_PRIORITY_LOW` | 5.27 s [4.03-6.83] | 6.67 s [4.05-7.27] | 46 ms |
| other lanes' | 124 | 2.87 s [1.99-3.24] | 2.58 s [1.75-3.24] | 48 ms |
| 100 busy threads (load 70 to 121) | `G_PRIORITY_LOW` | 17.0 s [15.9-18.1] | 14.8 s [13.1-16.4] | 120 ms |
| 100 busy threads | 124 | 2.21 s [0.98-3.45] | 2.39 s [1.02-3.76] | 76 ms |
| 100 busy threads and other lanes' (load 100 to 211) | `G_PRIORITY_LOW` | 29.4 s [16.4-38.1] | 28.4 s [15.8-37.5] | 217 ms |
| the same | 124 | 1.99 s [0.63-5.12] | 1.65 s [1.34-2.03] | 110 ms |

At `G_PRIORITY_LOW` the read waits for the layout of all it read, and on a
loaded machine for the layout's turns on the processor: the open stretched
past the test's 30 s. At 124 a step that is ready goes before any layout;
the layout fills only the time a step spends on its thread, so the read is
shortened most where the processor is scarce. Idle, two rounds scatter as
far as the difference: `below` at 124 was no faster than at
`G_PRIORITY_LOW` there, and ten rounds of each (below) are what the
conclusion takes. Priority 0 was faster idle, by keeping the layout out of
more of the gaps, but it ties a ready step with the person's input (GDK's
events are dispatched at `G_PRIORITY_DEFAULT`) and goes before the frames;
124 keeps both first, and the gap between frames did not grow.

### Before and after

The tree before (develop at 9a4eb681d9, `G_PRIORITY_LOW`) and after
(`READ_PRIORITY`, 124), built side by side.

**The shipped build, opening time** (`atomos-build12`, ten rounds, load 8
to 27):

| | `at` | `below` | longest frame gap |
| --- | --- | --- | --- |
| before | 4.51 s [4.33-5.11] | 4.64 s [4.40-5.42] | 40 ms |
| after | 3.60 s [3.42-4.16] | 3.66 s [3.28-3.98] | 41 ms |

**The coverage build beside the coverage stage's test run**
(`atomos-build12`, 50 rounds, load 6 to 131): the test passed 50 times of
50 before and after; the opening took 4.41 s [4.04-7.83] before and 2.87 s
[0.35-4.56] after.

**The coverage build under four workers of the coverage stage's test
programs** (`atomos-build15`, 50 rounds, load 36 to 405, median 108): the
test passed 50 times of 50 before and after; the whole test -- the opening,
then the layout of the whole text before its assertions -- took 9.67 s
[4.33-39.98] before and 10.18 s [6.75-20.98] after. The opening itself
(`atomos-build20`, 30 rounds, the same load, which came to 16 to 142
there, median 47): 5.04 s [4.09-8.35] before, 2.31 s [0.35-3.10] after,
the longest frame gap 48 and 46 ms.

The test's failure was not met again in these rounds of the coverage
build: there the opening's main thread waited for a processor 1.8 s at
most (`run_queue_ms`), where the busy threads made it wait 4.3 to 28.3 s at
`G_PRIORITY_LOW`. The failure of 2026-12-26 needed the processors as full
as the busy threads keep them; under them, with other lanes' work on top
(load 100 to 211), the shipped build met it (38.1 s), and the instrumented build spends its time in the same libraries.

**The order of the read and the layout**, the window test
`a_file_is_read_before_its_view_lays_out_what_was_read` (an idle of
GtkTextView's validation priority, always ready, beside a read of 64 KiB):
before, the read never ended -- red at the Answer bound, 30.3 s
(`atomos-build12`), and again under the four workers (`atomos-build15`,
load 54); after, green in 0.37 s both times, and in 0.27 s in the
development build alone.

### After the review: the text moved in once read

The tree of the review's fix (`Document::scratch`, `Document::moved_in`,
`SLICE`), the shipped build, `atomos-build12`, five rounds, load 17 to 27;
medians with their range.

| Case | open | read ended (`moved_from_ms`) | longest dispatch | longest frame gap |
| --- | --- | --- | --- | --- |
| `document` (no page) | 0.21 s [0.20-0.24] | 0.11 s | 10 to 12 ms | -- |
| `at` | 0.31 s [0.29-0.36] | 0.14 s | 12 to 16 ms | 108 to 154 ms |
| `below` | 0.33 s [0.32-0.40] | 0.13 s | 51 to 58 ms | 151 to 194 ms |
| `converted` | 0.24 s [0.23-0.35] | 0.10 s | 13 to 22 ms | 102 to 182 ms |

Against the priority alone (the table before, `atomos-build12`, ten
rounds): `at` 3.60 s, `below` 3.66 s. The read into a buffer no view shows
takes as long as a document's without a page; the move and the weighing
take the rest. Without a page the opening takes 0.21 s where it took 0.12:
the text is written twice, once by the loader and once by the move.

The step of the move was measured at two sizes, the same tree otherwise,
five rounds each (`atomos-build12`): at a mebibyte (load 89 to 133) `at`
opened in 0.29 to 0.48 s, its longest dispatch 20 to 32 ms -- 20 ms in its
two fastest rounds --, beyond a frame of 60 Hz; at a quarter mebibyte
(load 30 to 90) in 0.29 to 0.52 s, 12 to 13 ms in four rounds of five and
20 ms in one, and 12 to 16 ms in the table above. `SLICE` is the quarter.

The longest dispatch of `below`, 51 to 58 ms, is the read's end where the
document keeps its language -- before the review 50 to 62 ms there too
(the first table) --: the move's steps are under 16 ms. The longest time
without a frame grew from about 40 ms to 100 to 190 ms; each such gap
begins after the move's first steps and runs to the opening's end. No frame
was asked for there: a frame asked goes before the next step (GDK's frames
at `GDK_PRIORITY_REDRAW`, the move at 124), and no dispatch took more than
22 ms but the end of `below`; the text beyond the first screen changes
nothing on it until the views lay it out after the move. Before the review
the views redrew as the text came in.

The order test holds the read before the layout in an encoding named too,
and a new window test holds the move to steps between which a stand-in of
a frame runs (`a_read_moves_its_text_in_steps_between_which_the_window_is_drawn`;
the read in an encoding named wrote its whole text in one step before).

## Conclusion

The bound was right and the test was right: a person opening a 10 MiB file
waited 4.5 s for a read of 0.12 s, and on a busy machine up to 38 s. The
read now goes after the frames and before the background layout
(`document::READ_PRIORITY`, `GTK_TEXT_VIEW_PRIORITY_VALIDATE` less one, a
greater number than `GDK_PRIORITY_REDRAW` by a check at compile time; the
desktop's rule R12.6), and the window test that proves the order fails at
the former priority.

What remained was the layout that fills the time a step spends on its
thread: 3.6 s idle for 10 MiB where the read alone takes 0.12 s. The
review asked for it, and the coordinator decided it (2026-12-26): the text
is shown once the read has ended, one way for fast and slow sources, no
time constant; until then the progress is, and the window answers; a read
that fails or is cancelled leaves what the window held before. The page now
opens 10 MiB in 0.31 s, a read in an encoding named the same way.

Still open: the largest file the editor reads, `document::LARGEST` (400 MB),
was measured by measurement 0202 read into a document without a page, the
cost this measurement found the read's alone; it is to be measured again
read into a page, its text moved in once read (roadmap M12.111). And the
read's end where the document keeps its language holds the loop 51 to 58
ms at 10 MiB, beyond a frame. The own interface library's text view lays
out what is seen alone (the coordinator, 2026-12-26): the background
layout of the whole text this measurement met goes with GTK's.

## Raw numbers

The logs were kept with the lane's progress (not in the repository,
above): `idle-3builds.log`, `views-perf.log`, `callgrind.log`,
`priorities.log`, `prio-hide.log`, `proof.log`, `proof2.log`,
`proof3.log`; after the review `fix1-check.log`, `fix1-check2.log` (the
two step sizes) and `fix1-check3.log` (the table after the review).
