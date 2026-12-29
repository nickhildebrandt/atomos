# Porting VTE 0.80.1: the terminal's emulator

The porting specification of the terminal's emulator
([the playbook](../porting.md), step 0.2), and the record of where the
port departs from VTE. The emulator is `atomos-terminal-emulator`: GNOME's
terminal library VTE 0.80.1 (the release tarball `vte-0.80.1.tar.xz`,
SHA-256 `0cdbd0e983afd9d22e065e323a743160072bf64b453e00b15edbe6f2dcdda46c`),
adopted and translated into Rust file by file -- its parser of control
functions, the handlers of the sequences, its modes and its screen -- as
the owner decided on 2026-12-24: VTE is ported to Rust and adapted, faster,
more stable and safer, and what runs in a terminal goes on when the
application crashes (D-20261224-1333); the terminal's core and the daemon
that holds its sessions are free of GLib and the toolkit as far as that
makes sense (D-20261224-1340, whose first half, the window on GTK, decision
[0393](../../decisions/0393-atomos-s-own-user-interface-library-replaces-gtk-libadwaita-and-glib.md)
overtakes). The study rustterminal planned it. This page covers its first
part, roadmap row M22.722 (the block termemulator1); its requirements are
the specification's [terminal page](../../specification/terminal.md),
REQ-TERMINAL-1 to REQ-TERMINAL-8.

The crate's `ATTRIBUTION.md` names each of VTE's files the crate follows,
file by file, each unit of VTE's `src/` it did not take and why, VTE's
test programs and the tests that port them, and VTE's notices. Each file
of the crate names the files of VTE it comes from in its header. Where the
code departs from this page, the code is right and this page is the record
of what was planned.

## 1. Map: VTE's files to the crate's modules

| VTE 0.80.1 | Module | What it holds |
|---|---|---|
| `src/parser.hh`, `src/parser.cc` | `parser` | the state machine, the sequence and the reading of its parameters; the command of a sequence from its kind, intermediates and final |
| `src/parser-seq.py` | `parser::commands` | the commands and which sequence codes for which, generated |
| `src/parser-arg.hh` | `parser::argument` | a parameter, packed as VTE packs it |
| `src/parser-string.hh` | `parser::string` | a control string, bounded |
| `src/parser-glue.hh` (`StringTokeniser`) | `parser::tokeniser` | a control string split at `;` and `:` |
| `src/parser-glue.hh` (`SequenceBuilder`, `ReplyBuilder`), `src/parser-reply.hh` | `parser::builder` | the sequences the terminal answers with |
| `src/parser-charset.hh`, `src/parser-charset-tables.hh` | `parser::charset` | the character sets an escape sequence designates |
| `src/parser-osc.hh` | `parser::osc` | the operating system commands by number |
| `src/parser-sgr.hh`, `src/parser-decsgr.hh` | `parser::sgr` | the renditions of SGR and DECSGR by number |
| `src/modes.hh`, `src/modes.py` | `modes`, `modes::table` | the modes the terminal keeps, and their table, generated |
| `src/cell.hh`, `src/attr.hh`, `src/color-triple.hh` | `cell` | a cell and its attributes, in VTE's 20 bytes |
| `src/vteunistr.cc` | `cluster` | a cell's characters after its first |
| `src/vterowdata.cc`, `src/vterowdata.hh` | `row` | a row of cells |
| `src/ring.cc`, `src/ring.hh` | `ring` | the writable rows of a screen and the hyperlinks' pool |
| `src/tabstops.hh` | `tabstops` | the tab stops |
| `src/utf8.cc`, `src/utf8.hh` | `utf8` | the UTF-8 decoder |
| `src/color.hh`, `src/osc-colors.cc`, `src/osc-colors.hh`, `src/vtetypes.cc` | `colour` | the colours control functions set and report |
| `src/color-parser.cc` | `colour::parse` | the reader of a colour's text |
| `src/color-names.hh` | `colour::names` | the X11 colour names, generated from X.Org's `rgb.txt` |
| `src/termprops.hh`, `src/uuid.cc`, `src/vte/vteglobals.h` | `termprops` | the terminal's properties (OSC 666) |
| `src/vte.cc`, `src/vteinternal.hh` | `terminal`, `terminal::screen` | the terminal, the feeding of bytes, `insert_char`, `set_size`, `reset`, and the screen's methods the handlers call |
| `src/vteseq.cc`, `src/sgr.hh` | `terminal::cursor`, `edit`, `settings`, `reports`, `window`, `osc`, `dispatch` | the handler of every sequence, by what it does |

## 2. What the emulator reads, exactly

Every byte a program writes to its terminal, fed in by the caller
(`Terminal::feed`); the emulator reads no device.

- **UTF-8**, decoded by Bjoern Hoehrmann's automaton with VTE's states
  that reject a byte to be read again (`utf8.cc`); legacy encodings
  through ICU are not read (VTE's `icu-decoder.cc`), UTF-8 being VTE's
  default and atomos's only encoding.
- **Control functions** of ECMA-48 and DEC's terminals, as VTE's parser
  reads them: the state machine of `parser.hh:349` (`enum State`) and its
  `feed` (`parser.hh:392`), after Paul Williams' diagram of DEC's parser;
  the command of each sequence by the table `sequences` of
  `parser-seq.py:250`, and the modes by `modes` of `modes.py:149`, both
  carried byte for byte as `data/vte/parser-seq.py` and
  `data/vte/modes.py` and generated into the crate's tables by
  `atomos_conformance::terminal_tables` (REQ-TERMINAL-5).
- **VTE's bounds**, each kept (REQ-TERMINAL-2): 32 parameters
  (`VTE_PARSER_ARG_MAX`, `parser.hh:41`); a parameter's value at most
  65535 (`parser-arg.hh:95`); a control string of at most 4096 code
  points (`VTE_SEQ_STRING_MAX_CAPACITY`, `parser-string.hh:38`); a window
  of at most 511 columns and 511 rows asked for (`emit_resize_window`,
  `vteseq.cc:214`); a hyperlink's URI of at most 2083 bytes and its id of
  at most 250 (`vtedefines.hh:101` and `:119`); a title stack of 8
  (`vtedefines.hh:127`); 256 terminal properties (`vtedefines.hh:144`).
  Beyond VTE, each byte is processed in time and memory bounded by a
  constant, where VTE bounds a round of processing by time
  (`VTE_MAX_PROCESS_TIME`, `vte.cc:11033`).
- **The replies** a program asks for (REQ-TERMINAL-3): device attributes
  (`DA1`, `vteseq.cc:3038`), status reports (`DSR_ECMA` and `DSR_DEC`,
  `vteseq.cc:6201` and `:6269`), a mode's state (`DECRQM_ECMA` and
  `DECRQM_DEC`, `vteseq.cc:4582` and `:4620`), a setting (`DECRQSS`,
  `vteseq.cc:4706`), colours (`osc-colors.cc`) and the window's
  reports (`XTERM_WM`, `vteseq.cc:9923`), whose title reports answer an
  empty title, never the one a program set (`vteseq.cc:10059` and
  `:10072`).

## 3. Windows and dialogs

None: the emulator draws nothing. The terminal's view draws what it holds,
and the Console's window is its own port ([`console.md`](console.md)).

## 4. Settings

None: no settings schema. The caller gives the size and the number of
rows a screen keeps (`Terminal::new`).

## 5. Command line

None: a library.

## 6. Tests

VTE's test programs of the parts taken are ported as the crate's tests,
case by case, each named in `ATTRIBUTION.md`: `parser-test.cc` (30 tests),
`modes-test.cc` (2), `tabstops-test.cc` (7), `termprops-test.cc` (13),
`utf8-test.cc` (2), `color-test.cc` (5) and the reading and writing of a
UUID of `uuid-test.cc` (2 of 8; the crate makes no UUID). Beside them:

- a screen-state test of each handler, through `Terminal::feed` and the
  public getters, its cases from VTE's behaviour and the boundary values
  of its parameters (REQ-TERMINAL-4);
- property tests: no input panics or leaves the cursor off the screen
  (REQ-TERMINAL-2, REQ-TERMINAL-4);
- the generated tables held to their sources byte for byte
  (REQ-TERMINAL-5, `atomos_conformance::terminal_tables`);
- five fuzz targets in `fuzz/targets/`, each with its seeds in
  `fuzz/corpus/<target>/`:
  - `drive_terminal_parser`: the parser, against the sequence builder
    (REQ-TERMINAL-1, REQ-TERMINAL-2);
  - `drive_terminal`: the whole emulator, its cursor, rows and replies
    bounded, every reply 7-bit ASCII (REQ-TERMINAL-2, REQ-TERMINAL-3,
    REQ-TERMINAL-4);
  - `drive_utf8_decoder`: VTE's UTF-8 decoder (REQ-TERMINAL-1,
    REQ-TERMINAL-2);
  - `read_terminal_colour`: the colour syntax of xterm and XParseColor
    (REQ-TERMINAL-2, REQ-TERMINAL-4);
  - `read_terminal_property`: the terminal properties of OSC 666
    (REQ-TERMINAL-2, REQ-TERMINAL-4);
- the measurement of throughput on the study rustterminal's corpus,
  `tests/measurement.rs`, run by hand in release (REQ-TERMINAL-7).

## 7. Translations

None: the emulator says nothing to a person; it has no message catalogue.

## 8. Dropped, and why

- **The widget and its drawing** (`widget.cc`, `vtegtk.cc` but its
  properties, `drawing-*.cc`, `fonts-pangocairo.cc`, `minifont.cc`): the
  view is atomos's own, on its own user interface library (decision 0393).
- **The PTY and the processes** (`pty.cc`, `spawn.cc`, `reaper.cc`,
  `systemd.cc`): the terminal's daemon holds them, so that a session
  outlives its window (D-20261224-1333).
- **Legacy encodings through ICU**: UTF-8 alone.
- **VTE's width table** (`unicode-width.hh`): the widths are
  `atomos-terminal-text`'s one table, which every program of atomos is
  measured by too (REQ-TERMINAL-6).
- **GLib and GObject, the public C interface, the debug printing**: no
  GLib, no toolkit (D-20261224-1340); the emulator queues its events for
  the caller instead of emitting signals.

## 9. Departures from VTE 0.80.1

One row a departure.

| # | Departure | VTE 0.80.1 | Here | Why |
|---|---|---|---|---|
| 1 | The licence | LGPL-3.0-or-later | GPL-3.0-or-later; VTE's code conveyed under the GPL with none of the LGPL's additional permissions, as the LGPL's section 2(b) and the GPL's section 7 allow (`ATTRIBUTION.md`, "Licence") | CONTRIBUTING §11, "The atomos Desktop's licence boundary": a port of GNOME is GPL-3.0-or-later, the `deps` stage refuses a member licensed anything but Apache-2.0 or GPL-3.0-or-later, and `LICENSES/` holds no text of the LGPL, version 3. The brief asked for LGPL-3.0-or-later; the coordinator's ruling of 2026-12-28 takes GPL-3.0-or-later and amends the brief. What links the emulator is conveyed under the GPL: in this block the fuzz targets' package alone (`Apache-2.0 AND GPL-3.0-or-later`), and once built the terminal's daemon and its view, programs of the Console. The `deps` stage computes each program that links it as conveyed under the GPL and refuses one that does not declare so (licence rule 3 of `atomos_ci::deps::licences`); a library under Apache-2.0 may link it, its own files staying Apache-2.0, as the owner's D-20261224-1329-2 decided (decision 0103, amendment of 2026-12-24). |
| 2 | The colour reader | `color-parser.cc`, with code VTE copied from GTK and from Pango (Tk) | translated from `color-parser.cc` (`colour::parse`) | conveyed under the GPL, VTE's reader can be taken as it is, and gives VTE's colours for every text. The brief asked for one written new. |
| 3 | The rows a screen keeps | the ring's writable rows, and the history beyond them in a compressed, encrypted stream (`ring.cc`, `vtestream.cc`) | the writable rows alone; a row leaving them is counted and dropped | the scrollback's store is the second part of the port (termemulator2, block B3) |
| 4 | Finding a hyperlink's index, and collecting the pool | a linear search over the pool (`Ring::get_hyperlink_idx_no_update_current`, `ring.cc:203`), and a sweep of every writable cell at each OSC 8, two before a new hyperlink (`hyperlink_gc`) | a hash map for a known hyperlink, the free indices kept lowest first, and the pool collected once the hyperlinks given since the last collection reach the cells that collection swept, or on VTE's period | time bounded per byte (REQ-TERMINAL-2): an OSC 8 that ends a hyperlink sweeps nothing, and a sweep costs at most a cell for each new hyperlink read since the last one; a new hyperlink takes the lowest free index, as in VTE, but an index is freed at the next collection rather than at once, and a full pool refuses a new hyperlink until then |
| 5 | A resize | the rows rewrapped to the new width (`Ring::rewrap`, `ring.cc:1182`) | no rewrap | the reflow is the second part of the port (B3) |
| 6 | A hyperlink's text no longer used | wiped, its bytes overwritten (`Ring::hyperlink_gc`, `ring.cc:161`) | cleared and dropped | the daemon's process is not dumpable, so no other process reads its memory (the study rustterminal); the wipe would guard nothing more |
| 7 | A property's data in base64 | GLib's `g_base64_decode_step` and `g_base64_encode` (`termprops.hh:283` to `:330`) | `atomos_cryptography`'s base64, on OpenSSL | no GLib (D-20261224-1340); atomos's one base64 (Q-205) |
| 8 | The sequences VTE leaves undone | compiled out of the library (`_VTE_NOQ`, `parser.hh:210` to `:213`) | parsed and dispatched to empty arms that keep VTE's comments | one dispatch for every command of the table, and the tests and the fuzz target reach every sequence |
| 9 | Mode 2026, synchronised output | not known | kept, the view reading it to hold its frames while it is set | an addition (`data/added-modes.tsv`, after contour's specification; REQ-TERMINAL-8) |
| 10 | Mode 2027, grapheme clustering | not known | kept; while it is set, a cell holds one extended grapheme cluster | an addition (`data/added-modes.tsv`, after contour's specification; REQ-TERMINAL-6, REQ-TERMINAL-8) |
| 11 | The kitty keyboard protocol | not known | `CSI > u`, `CSI < u`, `CSI = u` and `CSI ? u`: its flags pushed, popped, set and reported | an addition (`data/added-sequences.tsv`, after kitty's documentation; REQ-TERMINAL-8) |
| 12 | OSC 133's `D` | ignored (`vteseq.cc:1917`) | the exit status of the command it ends, read | an addition (REQ-TERMINAL-8): the result and the duration of a command (D-20261224-1340) |
| 13 | What the library is | a GTK widget with its PTY, on GLib | no view, no PTY, no GLib and no toolkit: bytes in, the screens, replies and events out | D-20261224-1340: the core and the daemon free of them; the daemon holds the PTY, the view draws |

### Further departures in the handlers and the screen

| # | Departure | VTE 0.80.1 | Here | Why |
|---|---|---|---|---|
| 14 | DECFRA's fill character | refuses marks of no width and spacing marks (category Mc) | refuses marks of no width alone | no table of the workspace tells category Mc; a spacing mark fills like any character |
| 15 | DECFRA in PC-TERM's data | read through ICU's converter | UTF-8 alone | no PC-TERM data syntax (ICU) in the emulator |
| 16 | `copy_rect` of a cell claiming no column | loops on it, and reads past a row's end for a wide character's cells | takes it as one column; cells past a row's end copied empty | time bounded per byte; no read past a row (REQ-TERMINAL-2) |
| 17 | The bell | `m_bell_pending`, its rate limited by a timer | one `Event::Bell` queued, two never in a row | no timers in the emulator; the view rings and limits |
| 18 | DECRQCRA | a checksum in VTE's own tests only; a release answers `0000` | `0000`, as a release | a checksum of a one-cell rectangle tells a program the cell's character, which REQ-TERMINAL-3 forbids |
| 19 | XTREPORTSGR | answered in VTE's tests only | not answered, as a release | as VTE's release |
| 20 | XTWINOPS 4, a size in pixels | divides the width by the cell's height and the height by its width (`vteseq.cc`) | each by its own | a defect of VTE's fixed |
| 21 | SGR's report of a direct underline colour | read with the 4, 5, 5 layout, stored 4, 5, 4, so never reported | reported (`58:2::r:g:b`) | a defect of VTE's fixed |
| 22 | The window's size in pixels | the cell's size scaled and unscaled | the one cell size the view sets (`Terminal::set_cell_size`) | the emulator has no scale |
| 23 | The kitty stack | not known | a stack of 8 a screen, the oldest dropped when full; flags beyond the five defined dropped; a pop to empty resets the flags | an addition: kitty's documentation names no depth, so a fixed bound (REQ-TERMINAL-2) |
| 24 | Mode 1004, focus reports | sends the focus at once when set | not sent; the view, which knows the focus, sends it | the emulator knows no focus |
| 25 | Effects on the view | the hover of a hyperlink, the scrollbar, the cursor's blinking, the bidirectional lines' drawing redone | none: the damage, the changes and the modes tell the view | no view in the emulator |
| 26 | Margins on a screen of too few rows | assertions | a bad screen or slot ignored; the loop that fills the screen's rows stops when the ring stops growing | no panic, time bounded (REQ-TERMINAL-2) |
| 27 | OSC 111 | resets the default foreground (a defect) | resets the default background | VTE's master fixes it so |
| 28 | OSC 133's `L` | loops for ever where the cursor cannot move down | at most a screen's rows of steps | time bounded per byte |
| 29 | OSC 133's `D` exit status | ignored, in master as well | kept in `vte.shell.postexec`, digits only, 64 bits | an addition (departure 12) |
| 30 | A title popped equal to the one shown | the property marked changed | not marked; `changes.title` set | a property changed only when its value does |
| 31 | `reply_termprop_query` | answers in VTE's test mode only | OSC 666's query answered with an empty `OSC 666 ST` once, as a release | as VTE's release |
| 32 | Tab stops past a narrowed screen's width | kept, found by a search without an end | cleared | every search the emulator makes ends at a margin; no stale stop after widening |
| 33 | A tab width of 0 | divides by zero | no stops set | no panic |
| 34 | The terminal's least width | `VTE_MIN_GRID_WIDTH`, 2, the widget's | 2 columns, by `Terminal::new` and `Terminal::resize` | as VTE, for the API rather than the widget |
| 35 | A property of data, its padding | GLib reads `=` anywhere, and groups after it | `=` only at the end | atomos's one base64 reader |
| 36 | URIs | GLib's `g_uri_parse`, always counted as changed | atomos's RFC 3986 reader; compared by their text | the workspace's one URI reader, `atomos-uri`; no GLib |
| 37 | 256 terminal properties | defined, never checked | enforced | a bound VTE names (REQ-TERMINAL-2) |
| 38 | The colour names | Pango's table | X.Org's `rgb.txt` 1.1.1, generated | the names of the X11 colour database, the same list, held to its source (REQ-TERMINAL-5) |
| 39 | The builder's escape introducer | writes 0xC2 0x1B for a C1 written as C0 (a defect) | ESC | a defect of VTE's fixed |
| 40 | The first graphic character after a control | `GRAPHIC`'s `insert_char`, then the run | joins the run of single-width characters when it is one | the same cells; one row lookup a run (REQ-TERMINAL-7) |
| 41 | Checks no input reaches | kept: a row looked up just after it was made, an empty destination of DECCRA, a ring filled up to a place past its end, an index of a screen or a charset other than 0 and 1 | left out, or folded into the line before, each saying why | no line kept that no test can run (CONTRIBUTING.md's coverage rule); the same answer for every input |

## 10. Not in this block

The second part of the port (termemulator2, block B3): the scrollback's
store, the reflow of rows on a resize, bidirectional text (`bidi.cc`,
`ringview.cc`), selection and search (`regex.cc`).

## 11. Improvement list

**F** marks a defect fixed or a change no person sees; **D** a change a
person sees, which the block's brief decided under the owner's
D-20261224-1333 (adapted: faster, more stable, safer).

- **F1** -- A hyperlink's index found by a map and the pool's free
  indices, not by a linear search over a pool of up to a million entries,
  and the pool collected once enough new hyperlinks were read, not at
  every OSC 8 (departure 4).
- **F2** -- Every byte processed in time and memory bounded by a constant,
  not a round bounded by time alone (REQ-TERMINAL-2).
- **F3** -- Every sequence parsed and dispatched, the no-ops included,
  so that the fuzz target and the tests reach them (departure 8).
- **D1** -- Mode 2026, synchronised output (departure 9).
- **D2** -- Mode 2027, grapheme clustering (departure 10).
- **D3** -- The kitty keyboard protocol's flags (departure 11).
- **D4** -- OSC 133's `D` with the command's exit status (departure 12).
