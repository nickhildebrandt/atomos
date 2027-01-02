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
part, roadmap row M22.722 (the block termemulator1), and of its second
part the history, the rows that leave the screen frozen into VTE's streams
and read back (the block termfreeze); its requirements are the
specification's [terminal page](../../specification/terminal.md),
REQ-TERMINAL-1 to REQ-TERMINAL-9, REQ-TERMINAL-18 and REQ-TERMINAL-21.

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
| `src/ring.cc`, `src/ring.hh` | `ring` | the rows of a screen, writable or frozen into its history's streams, and the hyperlinks' pool |
| `src/ringview.cc`, `src/ringview.hh` | `ringview` | the rows a view shows, laid out with the rows of their paragraphs around them (block termbidi) |
| `src/bidi.cc`, `src/bidi.hh`, `src/bidiarrays.hh` | `bidi` | each shown row's bidirectional layout on atomos-text's one algorithm, its letters' joining forms and the mirrored characters (block termbidi) |
| `src/vtestream-file.h`, `src/vtestream-base.h`, `src/vtestream.h` | `stream` | the history's streams, in blocks kept in memory |
| `src/tabstops.hh` | `tabstops` | the tab stops |
| `src/utf8.cc`, `src/utf8.hh` | `utf8` | the UTF-8 decoder |
| `src/color.hh`, `src/osc-colors.cc`, `src/osc-colors.hh`, `src/vtetypes.cc` | `colour` | the colours control functions set and report |
| `src/color-parser.cc` | `colour::parse` | the reader of a colour's text |
| `src/color-names.hh` | `colour::names` | the X11 colour names, generated from X.Org's `rgb.txt` |
| `src/termprops.hh`, `src/uuid.cc`, `src/vte/vteglobals.h` | `termprops` | the terminal's properties (OSC 666) |
| `src/vte.cc` (the ring view set up, the arrow keys swapped) | `terminal::bidi` | the view's layout of the terminal's rows, and whether Left and Right are swapped (block termbidi) |
| `src/vte.cc`, `src/vteinternal.hh` | `terminal`, `terminal::screen`, `terminal::shown` | the terminal, the feeding of bytes, `insert_char`, `set_size`, `reset`, the screen's methods the handlers call, and the colours as drawn |
| `src/vteseq.cc`, `src/sgr.hh` | `terminal::cursor`, `edit`, `settings`, `reports`, `window`, `osc`, `dispatch` | the handler of every sequence, by what it does |

The module `terminal::shown` follows `src/vte.cc`'s `determine_colors` and
`rgb_from_index`: a row as a view in another process draws it, its colours
resolved as VTE resolves them for drawing. The module `shown` follows no
file of VTE: it is atomos's own, the row as shown, the damage as a scroll
and rows, and their one encoding (roadmap M22.856; departures 48 to 50).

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

None: no settings schema. The caller gives the size, within its bounds
(`Size`, departure 51), and the number of rows a screen keeps
(`Terminal::new`).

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
- the history (REQ-TERMINAL-18): each attribute, colour, character kind,
  hyperlink, wrap and bidirectional flag frozen and read back, as read
  and as thawed to be written (`src/ring.rs`); a row's bytes in the
  streams as VTE's `freeze_row` writes them, followed by hand; properties
  that any row frozen reads back as written, and that a ring's rows read
  the same frozen or writable, the oracle a ring large enough to keep
  every row writable under the same appending, writing, inserting,
  removing, shrinking, resizing and dropping of its history; a history no
  freezing wrote read as no row, each way it can fail; the stream held to
  VTE's `test_stream`, assertion by assertion (`src/stream.rs`); and, the
  whole terminal, rows far above the screen read back with their text,
  attributes and hyperlinks, the history's bound, and a property that any
  lines written read back from the history (`tests/history.rs`);
- the bidirectional text (block termbidi, `tests/bidi.rs`; REQ-TERMINAL-19,
  REQ-TERMINAL-20, REQ-TEXT-3): VTE's own worked example of
  `implicit_paragraph`, each paragraph direction and mode, the context
  rows, the bound of 500 rows, box drawing mirrored, the joining forms
  and the swapped arrow keys; every case of Unicode's
  `BidiCharacterTest.txt` whose characters take a cell each (91,586 of
  91,707) through the emulator; and a property that the visual order of a
  row is a permutation of its logical order that maps back to it,
  whatever the rows, modes, sizes and view. VTE has no test program of
  `bidi.cc` to port;
- eight fuzz targets in `fuzz/targets/`, each with its seeds in
  `fuzz/corpus/<target>/`:
  - `drive_terminal_parser`: the parser, against the sequence builder
    (REQ-TERMINAL-1, REQ-TERMINAL-2);
  - `drive_terminal`: the whole emulator, its cursor, rows and replies
    bounded, every reply 7-bit ASCII, a view that draws only the damage
    holding every row as shown, and what it holds within
    `HeldBytes::bound` of its cells and the bytes fed (REQ-TERMINAL-2,
    REQ-TERMINAL-3, REQ-TERMINAL-4, REQ-TERMINAL-14 to REQ-TERMINAL-16,
    REQ-TERMINAL-21);
  - `drive_terminal_operations`: the whole emulator driven as its
    daemon drives it, what a program writes between resizes, resets,
    changes of the history's length and of hyperlinks, and the end of
    the output: the cursor on the screen's rows, its column no further
    than the widest the screen has been (a narrower screen leaves it until
    the next character, as VTE's `set_size` does without rewrapping), the
    replies bounded after every call, what it holds within
    `HeldBytes::bound` of the largest the screen has been and the bytes
    fed, and its rows right after a resize within `HeldBytes::rows_bound`
    of the new size (REQ-TERMINAL-2, REQ-TERMINAL-3, REQ-TERMINAL-4,
    REQ-TERMINAL-21);
  - `drive_utf8_decoder`: VTE's UTF-8 decoder (REQ-TERMINAL-1,
    REQ-TERMINAL-2);
  - `read_terminal_colour`: the colour syntax of xterm and XParseColor
    (REQ-TERMINAL-2, REQ-TERMINAL-4);
  - `read_terminal_property`: the terminal properties of OSC 666
    (REQ-TERMINAL-2, REQ-TERMINAL-4);
  - `read_terminal_history`: a history read back from any bytes, its
    rows read and thawed, each a row or none, bounded by the bytes
    (REQ-TERMINAL-2, REQ-TERMINAL-18);
  - `read_terminal_shown`: the one encoding of the screen as shown -- a
    row, a damage, a hyperlink's URI and the cursor -- read or refused at
    a byte, and an item read written again as its bytes (REQ-TERMINAL-16);
- the parser held to VTE's own (D-20261224-1340; the study rustterminal,
  section 6): the oracle tests of `tests/parser.rs`, module `parser_cat`,
  build VTE 0.80.1's developers' program `parser-cat` from VTE's own files
  (`tests/fixtures/parser-cat/`, each held to the release by
  `tests/sources.rs`), and write what the crate's parser reads as `parser-cat --plain --codepoints`
  writes it; the two writings are compared for every known sequence, for
  the parser's bounds and edges and for any bytes a property draws, with
  parser-cat built as VTE builds it and as VTE's library parses, and
  differ only where a departure below says so (REQ-TERMINAL-1,
  REQ-TERMINAL-2). VTE's command tables are carried as its generator
  writes them (`generated/`, with its `make-fixtures.sh`), so that no test
  runs Python. The mechanism stage runs them (`ci/oracles.tsv`);
- the measurement of throughput on the study rustterminal's corpus,
  `tests/measurement.rs`, run by hand in release: the whole emulator
  (REQ-TERMINAL-7), and the parser alone beside VTE's parser timed by
  `parser-cat --quiet --benchmark` on the same corpus (REQ-TERMINAL-9,
  measurement 0511) -- which the parser does not meet yet: it reads 0.72
  of what VTE's parser reads as VTE's build makes it (roadmap M22.736).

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
| 3 | The rows a screen keeps | the ring's writable rows, and the history beyond them in three streams in an unlinked temporary file, each block compressed with LZ4 and encrypted with AES-256-GCM (`ring.cc`, `vtestream-file.h`); a ring of the alternate screen has no streams | the writable rows, and the history in VTE's three streams, their blocks kept in the memory of the process that holds the emulator, neither compressed nor encrypted; a row's record and an attribute change written in a fixed byte order, little-endian; every ring has its streams, the alternate screen's rows never leaving its writable part | nothing goes to disk, and a key in the same memory would protect nothing: no other process reads the daemon's memory (the study rustterminal, section 3.4); the blocks' compression and their bound in bytes are the rest of the port's second part |
| 4 | Finding a hyperlink's index, and collecting the pool | a linear search over the pool (`Ring::get_hyperlink_idx_no_update_current`, `ring.cc:203`), and a sweep of every writable cell at each OSC 8, two before a new hyperlink (`hyperlink_gc`) | a hash map for a known hyperlink, the free indices kept lowest first, and the pool collected once the bytes of the hyperlinks given since the last collection reach the cells that collection swept -- so once their count does at the latest -- or on VTE's period | time bounded per byte (REQ-TERMINAL-2): an OSC 8 that ends a hyperlink sweeps nothing, and a sweep costs at most a cell for each byte of new hyperlinks read since the last one; memory bounded (REQ-TERMINAL-21): the texts no cell names stay within a byte a cell, where a count alone let twice the cells' worth of texts of 2,334 bytes live (codequality-r21-2); a new hyperlink takes the lowest free index, as in VTE, but an index is freed at the next collection rather than at once, and a full pool refuses a new hyperlink until then, counted in `HeldBytes::hyperlinks_refused` |
| 5 | A resize | the rows rewrapped to the new width (`Ring::rewrap`, `ring.cc:1182`) | no rewrap | the reflow is the second part of the port (B3) |
| 6 | A hyperlink's text, held and no longer used | one `GString` a slot, found by a search of the pool; a freed one wiped, its bytes overwritten, its room kept (`Ring::hyperlink_gc`, `ring.cc:161`) | one shared text a hyperlink (`Arc<str>`), which its slot and the map that finds it both hold; a freed one dropped, its memory given back, and the pool's slots and map shrunk once their room passes twice what they hold | memory bounded (REQ-TERMINAL-21): the map's key was a second copy of each text (codequality-r21-2); the daemon's process is not dumpable, so no other process reads its memory (the study rustterminal), and the wipe would guard nothing more |
| 7 | A property's data in base64 | GLib's `g_base64_decode_step` and `g_base64_encode` (`termprops.hh:283` to `:330`) | `atomos_cryptography`'s base64, on OpenSSL | no GLib (D-20261224-1340); atomos's one base64 (Q-205) |
| 8 | The sequences VTE leaves undone | compiled out of the library (`_VTE_NOQ`, `parser.hh:210` to `:213`) | parsed and dispatched to empty arms that keep VTE's comments | one dispatch for every command of the table, and the tests and the fuzz target reach every sequence |
| 9 | Mode 2026, synchronised output | not known | kept, the view reading it to hold its frames while it is set | an addition (`data/added-modes.tsv`, after contour's specification; REQ-TERMINAL-8) |
| 10 | Withdrawn: mode 2027, grapheme clustering | not known | not known either: DECRQM answers it not recognised, and a cell holds a character and its combining marks alone, each code point of its own width | the terminal counts one character at a time, as terminals do (D-20270101-2317); the addition kept until 2027-01-02 went with its table of clusters beyond a character's marks and its link to the segmenter |
| 11 | The kitty keyboard protocol | not known | `CSI > u`, `CSI < u`, `CSI = u` and `CSI ? u`: its flags pushed, popped, set and reported | an addition (`data/added-sequences.tsv`, after kitty's documentation; REQ-TERMINAL-8) |
| 12 | OSC 133's `D` | ignored (`vteseq.cc:1917`) | the exit status of the command it ends, read | an addition (REQ-TERMINAL-8): the result and the duration of a command (D-20261224-1340) |
| 13 | What the library is | a GTK widget with its PTY, on GLib | no view, no PTY, no GLib and no toolkit: bytes in, the screens, replies and events out | D-20261224-1340: the core and the daemon free of them; the daemon holds the PTY, the view draws |

At the parser's level, held to VTE's own parser-cat by the oracle tests of
`tests/parser.rs` (section 6), two departures show, and no other:

- 11: the kitty keyboard protocol's `CSI > u`, `CSI < u` and `CSI = u`
  code for functions VTE's tables lack, which parser-cat writes as
  sequences it does not know, and `CSI ? u` codes for
  `DECRQUPSS_OR_KITTY_KEYBOARD_QUERY`, which VTE names `DECRQUPSS`;
- 8: against parser-cat built as VTE's library parses -- without
  `PARSER_INCLUDE_NOP`, which VTE's build gives parser-cat alone -- each
  sequence the library leaves out codes for no function there, and for
  its own here.

Every other sequence, every bound and every edge the tests feed -- and any
bytes their property draws -- is read as VTE reads it: its kind, its
function, its parameters and their separators, its parameter character,
intermediates and final, an OSC's string, in order. What parser-cat does not
write is not compared by them: a device control string's data, which
terminator ended a string, and whether a DCS was dispatched before its end
(`set_dispatch_unripe`); VTE's parser-test, ported case by case, holds
those.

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
| 42 | The last attributes' hyperlink, read back when a frozen row is thawed to be written | found by `get_hyperlink_idx`, which makes it the current hyperlink and releases the one being written (`ring.cc:547`) | found without making it the current one (`get_hyperlink_idx_no_update_current`) | the hyperlink a program is writing stays held: with VTE's, a collection may free it while new cells are still written with its index, which another hyperlink then takes, so that a cell would name another's link |
| 43 | A history no freezing wrote | asserted: a read partly held, a hyperlink longer than its bound, a truncation or an advance past a stream's ends abort the process | a row its streams cannot give back reads as none, and thawed to be written it is what could be read of it, taken off the streams; a move past a stream's ends is kept to them; a fragment bit, which VTE never writes, is taken for none | no input panics (REQ-TERMINAL-2); the fuzz target `read_terminal_history` reads any bytes as a history |
| 44 | A hyperlink of a frozen row asked for | given an index of the pool, and hovered if asked (`Ring::get_hyperlink_at_position`, `ring.cc:692`) | its `id;uri` alone (`Ring::hyperlink_at`); the hovered index is set by `Ring::set_hyperlink_hover` | a question takes nothing of the pool; which hyperlink is hovered is the view's to say |
| 46 | A screen made taller over the history | its rows stay frozen; `find_row_data` thaws each to be read as it is asked for, into the one row cached (`Ring::index`) | the ring thaws the rows the screen takes in, and the row above them, when it is told of more visible rows (`Ring::set_visible_rows`) | the emulator reads the screen's rows without changing the ring, as the writable rows: a screenful and one row stay writable, as VTE keeps them on every row it appends |
| 47 | A bound lowered within the history | the dropped rows' bytes stay in the streams until the tails next advance, at most 255 rows later (`Ring::resize`, `discard_one_row`) | the streams let go of them at once (`Ring::resize`) | a holder lowers the bound to free memory: an idle terminal would keep every dropped row's text in the daemon's memory |
| 48 | The damage | rows as a range of absolute rows; a scroll at the screen's bottom draws everything again (`scroll_text_up`'s `invalidate_all`); the cursor's old and new rows drawn again when it moves (`process_incoming`), and its row when its colour changes (`set_color`) | how far the screen's rows scrolled up and the set of rows drawn anew, from the screen's top and bounded by its rows, following the screen's top (`shown::Damage`); the cursor, no part of a shown row, told by `Changes::cursor` alone, its showing (DECTCEM), its colours the view set and a resize among it, and given as `shown::ShownCursor`; every row drawn anew when DECRC, SCORC or mode 1048 restore another reverse video, and when hyperlinks are turned on, as VTE does only when they are turned off or DECSCNM is set | the view draws in another process: a line feed at the bottom is one scroll and one row, not a screen (REQ-TERMINAL-15; codequality-r21-4) |
| 49 | The colours as drawn | resolved in the widget when it draws (`determine_colors`) | resolved by `Terminal::shown_row` as `determine_colors` and `rgb_from_index` resolve them: the screen's reverse video, a legacy colour as the palette's, the bold colour for bold text in the default foreground, `bold-is-bright` off (VTE's default; atomos has no setting for it, as GNOME's Console has none), faint text's foreground of the palette at two thirds, the cell's reverse video, a direct colour widened as VTE widens it, the underline's colour not set as the foreground as drawn; invisible left to the view as an attribute; selection and the cursor's cell are the view's; a cell of more than one column given as many columns as its continuations and the row give it, each continuation of its head's look, as VTE draws a head over the cells it covers | a view in another process holds no palette (REQ-TERMINAL-14) |
| 50 | A hyperlink a view names | a cell's index into the pool, given again to another hyperlink after a collection | each index of the pool given with a serial number, and a shown cell naming `HyperlinkId` -- the serial number, the screen and the index -- which no other hyperlink gets; its URI by `Terminal::hyperlink` | an id a view keeps may outlive the index (REQ-TERMINAL-14) |
| 51 | A terminal's size | whatever the widget is given, up to its own bounds | at least VTE's 2 columns and 1 row; refused past 65,534 columns, 2,560 rows or 2,764,800 cells, said with the bound and its reason (`Size::new`, `SizeRefused`) | memory and work bounded (REQ-TERMINAL-21, C-DEPTH-1's form): the cells are twice those of an 8K screen at the smallest cell (7,680 by 4,320 pixels at X.Org's 4 by 6 font), the rows twice those of such a screen stood on end, whose square bounds the row moves of one IL, DL, SU or SD; before, a size of 0xfffe by 0xfffe came from the view unchecked, and a three-byte `ESC # 8` filled 86 GB (codequality-r21-2; archreview-r192 R192-5) |
| 52 | The writable part after a resize | only ever grows (`Ring::ensure_writable_room`, `ring.cc`) | shrunk back to its least room for the new rows, a screenful and two rows more rounded up to a power of two of at least 32, its oldest rows frozen into the history; where the resize left a screen's cursor above its top (the paragraph it edits kept whole), the rows from the cursor's on stay writable, counted beyond the screenful (`HeldBytes::rows_kept_beyond`) | memory bounded (REQ-TERMINAL-21): one tall screen held its rows for the terminal's life, outside the history's budget (codequality-r21-2); the rows of the line being edited stay writable rather than frozen and thawed again at its next write (review termheld finding 1) |
| 53 | A narrower screen's rows | kept whole, drawn to the edge, rewrapped on the normal screen | cut at the new edge, a wide character cut in half mended, the room beyond given back, and the cursor and the saved cursor of each screen brought within the edge, their wrap pending forgotten, as xterm cuts and brings them (a cursor left beyond the edge would write its rows out to it again: EL fills the row up to the cursor before any clamp) | memory bounded by the screen the terminal has, not the widest it had (REQ-TERMINAL-21); 06-termrewrap, the port's second part, replaces the cut on the normal screen: it reflows the rows to the new edge (the review of termheld, finding 4, option (a)) |
| 54 | The table of a character and its marks | one table for the process, never freed; past 100,000 clusters a mark is dropped for the process's life (`vteunistr.cc`) | a table each terminal, freed with it, emptied by RIS; full, the clusters no cell of either screen or of the row read from the history names, and none a named one extends, are collected, once as many marks were asked since the last collection as it swept cells; a mark dropped is counted (`HeldBytes::marks_refused`) | a session outlives its application (D-20261224-1333), so a bound for its life is one no reset reaches (archreview-r192 R192-5: 100,001 pairs, then `q` and two marks showed `q` alone); time bounded per byte (REQ-TERMINAL-2) |
| 55 | DECSC and DECRC and the hyperlink | the rendition saved and restored with the hyperlink's index (`save_cursor`, `restore_cursor`) | the index not saved; DECRC keeps the hyperlink being written | the index saved could name another hyperlink, or one while hyperlinks are off, by the time it is restored (archreview-r192 R192-5 item 7); the hyperlink is no rendition, and OSC 8 alone opens and ends it |
| 56 | What a terminal holds | not counted | one account, `Terminal::held_bytes`, of every store a program's output grows and what a full store refused, held to `HeldBytes::bound` of the screen's cells and the bytes fed by the fuzz targets | an addition (REQ-TERMINAL-21): the study rustterminal's Q6 (a), a fixed bound per terminal; the daemon's budget (06-termhistory) is set on the account with the history's blocks added |

### The bidirectional text (block termbidi)

Numbered from 57, after the rows of the blocks laid before it (termfreeze
42 to 47, termshown 48 to 50, termheld 51 to 56).

| # | Departure | VTE 0.80.1 | Here | Why |
|---|---|---|---|---|
| 57 | The bidirectional algorithm | fribidi, on its own tables of Unicode (`bidi.cc`, `fribidi_get_par_embedding_levels_ex`, `fribidi_reorder_line`) | unicode-bidi on `atomos_text::bidirectional::Properties`, through `SingleParagraph`: a paragraph is its rows up to a hard line end, a separator in a cell splitting none | decision 0397 §3 and REQ-TEXT-3: one algorithm on the one source the user interface runs it on, of the tree's Unicode 18.0; no second implementation |
| 58 | Arabic shaping | each Arabic letter replaced by the presentation form fribidi shapes it to (`fribidi_shape_arabic`), Arabic's letters alone, ligatures left out | each visual cell given the joining form of its character -- isolated, initial, medial or final -- by `atomos_text::joining` from `Joining_Type` of the tree's version, for every joining script; the view's shaper draws that form of the character, as a cell apart | no table of presentation forms of the emulator's own (the brief: joining from `icu_properties`, no table of its own); Syriac, N'Ko, Mongolian, Adlam and the other joining scripts, which have no presentation forms, join too; no ligature across cells, as in VTE |
| 59 | Right- and left-joining at a left-to-right level | fribidi swaps which side `Right_Joining` and `Left_Joining` join on at an even embedding level, so that Arabic an override sets left to right joins toward its neighbours on screen | the types read in logical order, as the Unicode Standard (section 9.2) defines them and HarfBuzz reads them; a letter at a level of the other direction than its script's -- Arabic under an override to left to right -- takes no form, as VTE's left-to-right shortcut gives it none | Mongolian and Phags-pa, set left to right, join as their text runs, in a paragraph of no right-to-left text too; a form for an overridden letter would join it on the side its glyph does not connect on |
| 60 | The letters joined in an explicit row | Arabic letters (class AL) alone, read from the right (`explicit_line_shape`) | the letters of every script: a word of right-to-left letters (class R and AL) read from the right, one of left-to-right letters (class L) from the left | a program that orders N'Ko, Adlam or Mongolian itself sees them joined as Arabic is |
| 61 | `enable-bidi` and `enable-shaping` | properties of the widget, on by default | not taken: the layout and the joining are always on | GNOME's terminals leave both on, and the desktop has no setting GNOME lacks |
| 62 | When the layout is worked out | a mark of being out of date set by every change, the rows copied, the memory kept until the widget pauses the view | laid out anew at each `Terminal::update_ring_view`, the rows read where the ring holds them, the memory the view's | the view decides when it draws, and one path lays out; no copy of the rows |
| 63 | A row of cells that breaks the rows' rule, a fragment first | an assertion (`g_assert`) | the fragment shown as a cell of its own | no input panics (REQ-TERMINAL-2): every column is shown once |

## 10. Not in this block

The rest of the port's second part (block B3): the compression of the
history's blocks and their bound in bytes, the reflow of rows on a resize
(`Ring::rewrap`), selection and search (`regex.cc`) with the writing out of
the rows' text (`Ring::write_contents`, which reads the history whole as
they do), and the table of OSC 133's commands. The bidirectional text
(`bidi.cc`, `ringview.cc`) is block termbidi's, built.

The comparison with VTE has its open parts too (roadmap M22.731, M22.736):

- the screens held to VTE's: by the coordinator's ruling of 2026-12-29,
  VTE's screens recorded once on a build VM by a program of ours driving
  VTE 0.80.1 built from its own release, and carried as fixtures held by
  their digests, that program named beside them -- with them vttest's
  captures, which read the screen;
- esctest's captures, which need its source carried by digest, as
  parser-cat's is, and a pseudo-terminal whose other end is the emulator;
- the throughput as a gate: the rates are on the wall clock, which
  CONTRIBUTING §5d rule 45 makes measurements, run by hand; a cpu-gate of
  `ci/budgets.tsv` needs the emulator optimised in the test builds the
  budgets stage runs;
- time per byte as a fuzz invariant, which needs a count of the work the
  emulator does (06-termwork); memory per byte is one since termheld:
  `drive_terminal` and `drive_terminal_operations` hold
  `Terminal::held_bytes` to `HeldBytes::bound` (REQ-TERMINAL-21);
- the parser at VTE's own build's speed (REQ-TERMINAL-9, not met: 0.72 of
  VTE's at `-O3`, measurement 0511), M22.736.

The terminal's daemon that holds the emulator (roadmap M22.857) stands
in its first part, `atomos-terminald` (terminald): it reads what a
program writes one slice of 4 KiB a turn of its loop and feeds each to
the emulator, answers the program's questions while no view is attached
with the emulator's own answers -- `Terminal::take_replies`, nothing
else ever reaching the program's input --, lets what a view would be
told go until one attaches, and keeps a finished program's last screen
for a day. A view's attach and protocol, its unit, its start by
atomos-console-host and its budgets are its later parts
(06-terminald2 to 06-terminald5).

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
- **F4** -- The hyperlink a program is writing stays held when a frozen
  row is thawed to be written, so that no cell written after names
  another's link (departure 42).
- **D1** -- Mode 2026, synchronised output (departure 9).
- **D2** -- Withdrawn: mode 2027, grapheme clustering (departure 10;
  D-20270101-2317).
- **D3** -- The kitty keyboard protocol's flags (departure 11).
- **D4** -- OSC 133's `D` with the command's exit status (departure 12).
