# Attribution

| Upstream | Source | Version | Follows | Licence |
| --- | --- | --- | --- | --- |
| vte | git+https://gitlab.gnome.org/GNOME/vte | 0.80.1 | 0.80.1 | LGPL-3.0-or-later |

This crate, the terminal's emulator of the atomos Desktop, is GNOME's
terminal library **VTE 0.80.1** (<https://gitlab.gnome.org/GNOME/vte>,
the release tarball `vte-0.80.1.tar.xz` of SHA-256
`0cdbd0e983afd9d22e065e323a743160072bf64b453e00b15edbe6f2dcdda46c`)
translated into Rust file by file: its parser of control functions and the
tables it is generated from, its handlers of the sequences, its modes, its
screen and the rows it is made of, as the owner decided on 2026-12-24
(D-20261224-1333: VTE ported to Rust and adapted, faster, more stable,
safer; D-20261224-1340: the terminal's core and the daemon that holds its
sessions free of GLib and the toolkit); roadmap row M22.722 is this first
part. It is atomos code: held to every rule of atomos's own, not offered
back, and not kept compatible with
VTE's interface. Its upstream is watched all the same, as decision 0125
watches adopted code (`cargo xtask adopted`): a later release of VTE is a
dated work item, to be read for what changed in the files named below. The
crate's origin is declared in its manifest's
`[package.metadata.atomos.origin]`, the upstream files it follows are
hashed in `ci/adopted/vte.sha256` and VTE's units in `ci/adopted/vte.units`,
and stage 1's conformance rule C-ORIGIN-1 holds the three equal. What was
changed against VTE, and why, is the port's page,
[`docs/desktop/ports/terminal.md`](../../docs/desktop/ports/terminal.md).

## Licence

VTE is licensed LGPL-3.0-or-later. Its authors are those its files name,
its `AUTHORS` pointing to the history; the files followed name, in their
headers, each line with the files that carry it:

    Copyright (C) 2001,2002,2003,2009,2010 Red Hat, Inc.
        (vte/vteglobals.h)
    Copyright (C) 2001-2004 Red Hat, Inc.
        (vtedefines.hh, vteinternal.hh)
    Copyright (C) 2001-2004,2009,2010 Red Hat, Inc.
        (vte.cc, vtegtk.cc)
    Copyright (C) 2002 Red Hat, Inc.
        (cell.hh, vterowdata.hh)
    Copyright (C) 2002,2009 Red Hat, Inc.
        (vterowdata.cc)
    Copyright (C) 2002,2009,2010 Red Hat, Inc.
        (ring.cc, ring.hh)
    Copyright (C) 2008 Red Hat, Inc.
        (vteunistr.cc)
    Copyright © 2001-2004 Red Hat, Inc.
        (vteseq.cc)
    Copyright © 2008, 2009, 2010, 2015, 2022, 2023 Christian Persch
        (vtegtk.cc)
    Copyright © 2008, 2009, 2010, 2020 Christian Persch
        (vte.cc)
    Copyright © 2008-2009 Bjoern Hoehrmann
        (utf8.cc, utf8.hh)
    Copyright © 2008-2018 Christian Persch
        (vteseq.cc)
    Copyright © 2008-2018, 2024 Christian Persch
        (sgr.hh)
    Copyright © 2013-2015 Red Hat, Inc.
        (uuid.cc, uuid.hh)
    Copyright © 2015 Christian Persch
        (vtetypes.cc)
    Copyright © 2015 David Herrmann
        (parser-arg.hh, parser-seq.py, parser.cc, parser.hh, vteseq.cc)
    Copyright © 2017, 2018 Christian Persch
        (parser-glue.hh, parser.cc)
    Copyright © 2018 Christian Persch
        (color-triple.hh, modes.hh, parser-arg.hh, parser-charset-tables.hh, parser-charset.hh, parser-decsgr.hh, parser-osc.hh, parser-reply.hh, parser-sgr.hh, parser-string.hh, parser.hh, tabstops.hh)
    Copyright © 2018, 2019 Christian Persch
        (attr.hh, cell.hh)
    Copyright © 2018, 2019, 2020 Christian Persch
        (parser-seq.py)
    Copyright © 2018, 2020 Christian Persch
        (modes.py)
    Copyright © 2018–2019 Egmont Koblinger
        (bidi.cc, bidi.hh, ringview.cc, ringview.hh)
    Copyright © 2021, 2022, 2023 Christian Persch
        (termprops.hh)
    Copyright © 2022 Christian Persch
        (uuid.cc)
    Copyright © 2022, 2023 Christian Persch
        (uuid.hh)
    Copyright © 2023 Christian Hergert
        (bidiarrays.hh)
    Copyright © 2023 Christian Persch
        (color-parser.cc, color.hh)
    Copyright © 2024 Tau Gärtli
        (osc-colors.cc, osc-colors.hh)
    Copyright © Egmont Koblinger
        (sgr.hh)

and their notice, word for word from the header of `vteseq.cc`:

    This library is free software: you can redistribute it and/or modify
    it under the terms of the GNU Lesser General Public License as published
    by the Free Software Foundation, either version 3 of the License, or
    (at your option) any later version.

    This library is distributed in the hope that it will be useful,
    but WITHOUT ANY WARRANTY; without even the implied warranty of
    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
    GNU Lesser General Public License for more details.

    You should have received a copy of the GNU Lesser General Public License
    along with this library.  If not, see <https://www.gnu.org/licenses/>.

The e-mail addresses of these lines are left out; the names and years
are kept.

The LGPL, version 3, is the GPL, version 3, with additional permissions;
section 7 of the GPL lets whoever conveys a copy remove them, and the
LGPL's section 2(b) names a modified version conveyed under the GPL with
none of them: this crate conveys VTE's code, changed, under the
GPL-3.0-or-later alone, the licence of the atomos Desktop's ports of GNOME
(CONTRIBUTING §11, "The atomos Desktop's licence boundary"; decision 0103),
and every program that links it is conveyed under the GPL too. The
licence's text is in `LICENSES/GPL-3.0-or-later.txt`. The port was first
planned under the LGPL-3.0-or-later; the repository holds no member
under it and no text of it, and the port's page records the departure.

Parts of VTE's files come from others, under licences the GPL takes in;
their notices go with the code that follows them:

- `src/utf8.rs`, from VTE's `utf8.cc` and `utf8.hh`: Bjoern Hoehrmann's
  UTF-8 decoder, under the MIT licence (the e-mail address of its
  copyright line is left out):

      Copyright © 2008-2009 Bjoern Hoehrmann

      Permission is hereby granted, free of charge, to any person
      obtaining a copy of this software and associated documentation
      files (the "Software"), to deal in the Software without
      restriction, including without limitation the rights to use,
      copy, modify, merge, publish, distribute, sublicense, and/or
      sell copies of the Software, and to permit persons to whom
      the Software is furnished to do so, subject to the following
      conditions:

      The above copyright notice and this permission notice shall be
      included in all copies or substantial portions of the Software.

      THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
      EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES
      OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND
      NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT
      HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY,
      WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING
      FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR
      OTHER DEALINGS IN THE SOFTWARE.

- `src/colour/parse.rs`, from VTE's `color-parser.cc`, which copied code
  from GTK's `gdk/gdkrgba.c` (LGPL-2.1-or-later there, taken by VTE under
  the LGPL-3.0-or-later) and from Pango's `pango-color.c`, which took it
  from Tk. VTE's file says:

      The code below was copied from gtk+, there under LGPL2+; used and modified
      here and distributed under LGPL3+.

      Below is the copyright notice from gtk+/gdk/gdkrgba.c:

      Copyright (C) 1995-1997 Peter Mattis, Spencer Kimball and Josh MacDonald

      This library is free software; you can redistribute it and/or
      modify it under the terms of the GNU Lesser General Public
      License as published by the Free Software Foundation; either
      version 3 of the License, or (at your option) any later version.

      This library is distributed in the hope that it will be useful,
      but WITHOUT ANY WARRANTY; without even the implied warranty of
      MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
      Lesser General Public License for more details.

      You should have received a copy of the GNU Lesser General Public
      License along with this library. If not, see <http://www.gnu.org/licenses/>.

      Modified by the GTK+ Team and others 1997-2000.  See the AUTHORS
      file for a list of people on the GTK+ Team.  See the ChangeLog
      files for a list of changes.  These files are distributed with
      GTK+ at ftp://ftp.gtk.org/pub/gtk/.

      ---

      The code below was copied from pango. Below is the copyright notice from
      pango/pango-color.c for the below functions:

      The following routines come from Tk, via the Win32
      port of GDK. The licensing terms on these (longer than the functions) is:

      This software is copyrighted by the Regents of the University of
      California, Sun Microsystems, Inc., and other parties.  The following
      terms apply to all files associated with the software unless explicitly
      disclaimed in individual files.

      The authors hereby grant permission to use, copy, modify, distribute,
      and license this software and its documentation for any purpose, provided
      that existing copyright notices are retained in all copies and that this
      notice is included verbatim in any distributions. No written agreement,
      license, or royalty fee is required for any of the authorized uses.
      Modifications to this software may be copyrighted by their authors
      and need not follow the licensing terms described here, provided that
      the new terms are clearly indicated on the first page of each file where
      they apply.

      IN NO EVENT SHALL THE AUTHORS OR DISTRIBUTORS BE LIABLE TO ANY PARTY
      FOR DIRECT, INDIRECT, SPECIAL, INCIDENTAL, OR CONSEQUENTIAL DAMAGES
      ARISING OUT OF THE USE OF THIS SOFTWARE, ITS DOCUMENTATION, OR ANY
      DERIVATIVES THEREOF, EVEN IF THE AUTHORS HAVE BEEN ADVISED OF THE
      POSSIBILITY OF SUCH DAMAGE.

      THE AUTHORS AND DISTRIBUTORS SPECIFICALLY DISCLAIM ANY WARRANTIES,
      INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY,
      FITNESS FOR A PARTICULAR PURPOSE, AND NON-INFRINGEMENT.  THIS SOFTWARE
      IS PROVIDED ON AN "AS IS" BASIS, AND THE AUTHORS AND DISTRIBUTORS HAVE
      NO OBLIGATION TO PROVIDE MAINTENANCE, SUPPORT, UPDATES, ENHANCEMENTS, OR
      MODIFICATIONS.

      GOVERNMENT USE: If you are acquiring this software on behalf of the
      U.S. government, the Government shall have only "Restricted Rights"
      in the software and related documentation as defined in the Federal
      Acquisition Regulations (FARs) in Clause 52.227.19 (c) (2).  If you
      are acquiring the software on behalf of the Department of Defense, the
      software shall be classified as "Commercial Computer Software" and the
      Government shall have only "Restricted Rights" as defined in Clause
      252.227-7013 (c) (1) of DFARs.  Notwithstanding the foregoing, the
      authors grant the U.S. Government and others acting in its behalf
      permission to use and distribute the software in accordance with the
      terms specified in this license.

  The new terms of `src/colour/parse.rs`, the GPL-3.0-or-later, are
  indicated on its first lines, as the Tk notice asks.

- `data/x11/rgb.txt`, X.Org's, and `src/colour/names.rs`, generated from
  it, under X.Org's notice, word for word from rgb 1.1.1's `COPYING`:

      Copyright 1985, 1989, 1998  The Open Group

      Permission to use, copy, modify, distribute, and sell this software and its
      documentation for any purpose is hereby granted without fee, provided that
      the above copyright notice appear in all copies and that both that
      copyright notice and this permission notice appear in supporting
      documentation.

      The above copyright notice and this permission notice shall be included
      in all copies or substantial portions of the Software.

      THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS
      OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
      MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT.
      IN NO EVENT SHALL THE OPEN GROUP BE LIABLE FOR ANY CLAIM, DAMAGES OR
      OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE,
      ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR
      OTHER DEALINGS IN THE SOFTWARE.

      Except as contained in this notice, the name of The Open Group shall
      not be used in advertising or otherwise to promote the sale, use or
      other dealings in this Software without prior written authorization
      from The Open Group.

      Copyright (c) 1994, 2008, Oracle and/or its affiliates.

      Permission is hereby granted, free of charge, to any person obtaining a
      copy of this software and associated documentation files (the "Software"),
      to deal in the Software without restriction, including without limitation
      the rights to use, copy, modify, merge, publish, distribute, sublicense,
      and/or sell copies of the Software, and to permit persons to whom the
      Software is furnished to do so, subject to the following conditions:

      The above copyright notice and this permission notice (including the next
      paragraph) shall be included in all copies or substantial portions of the
      Software.

      THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
      IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
      FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT.  IN NO EVENT SHALL
      THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
      LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING
      FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER
      DEALINGS IN THE SOFTWARE.

## What atomos changed

VTE's code was translated, function by function and in VTE's order of
effects, from C++ into Rust: the parser's state machine (`parser.hh`,
`parser.cc`) and its parameters, strings and character sets; the handler
of every sequence VTE carries out (`vteseq.cc`), its own comments that
explain behaviour taken along, shortened; the screen's methods the
handlers call and the feeding of bytes (`vte.cc`, `vteinternal.hh`); the
cell, the row and the ring of rows (`cell.hh`, `vterowdata.cc`,
`ring.cc`), the rows that leave the screen frozen into the ring's streams
and thawed back, the streams kept in the memory of the process that holds
the emulator (`vtestream-file.h`); the modes, the tab stops, the UTF-8
decoder, the colours and their reader, and the terminal's properties.
Each file of `src/` names the files of VTE it comes from in its header,
and the list below says the same file by file.

Left out: the widget and everything it draws with (GTK, cairo, Pango,
GSK, the fonts and the minifont), the pseudo-terminal and the processes
it starts, the clipboard, the keyboard's and the mouse's input, the
accessibility, the legacy encodings through ICU, VTE's own width table,
the public C interface and GObject, the debug printing, and VTE's tools
and scripts, and the history's file, its compression and its cipher --
each unit of VTE's `src/` with its reason under [Not taken](#not-taken).
Left to the rest of the port's second part: the compression of the
history's blocks and their bound in bytes, the reflow of rows on a resize
(`Ring::rewrap`), the selection and search (`regex.cc`) with the writing
out of the rows' text (`Ring::write_contents`). The bidirectional layout
of the rows a view shows (`bidi.cc`, `ringview.cc`) is roadmap M22.722's,
on atomos-text's one algorithm in fribidi's place.

Each line of `## Files` below says what its file changed against VTE's
and why, by the numbers of the departures the port's page lists
(section 9 of [`docs/desktop/ports/terminal.md`](../../docs/desktop/ports/terminal.md)),
which records each with VTE's behaviour and the reason. Beyond them: the
protected attribute is not kept, so DECSED, DECSEL and DECSERA erase
every cell (`src/terminal/edit.rs`); and checks no input reaches are left
out or folded into the line before, each saying why (departure 41).

### Data carried

- `data/vte/parser-seq.py` and `data/vte/modes.py`: VTE's `src/parser-seq.py`
  and `src/modes.py`, byte for byte (their SHA-256 are in
  `ci/adopted/vte.sha256`), under VTE's licence. They are the sources the
  crate's tables of commands and of modes are generated from, as VTE
  generates its own (`atomos_conformance::terminal_tables`).
- `data/x11/rgb.txt`: X.Org's `rgb.txt` of rgb 1.1.1, byte for byte (the
  release tarball `rgb-1.1.1.tar.xz` of SHA-256
  `c80ff280a02f56c30fadc2dfa210fc6979c4ab968afa315278cb97768b64ecab`, the
  file of SHA-256
  `f8e3a7bea17acc0b91e6285c5d32001db27d84c4461c655afdbce9dbeb4fb6f0`),
  which VTE's `color-names.hh` is made from, under its own licence (below).
- `data/added-modes.tsv` and `data/added-sequences.tsv`: atomos's own, the
  modes and sequences carried out beyond VTE 0.80.1 -- mode 2026
  (synchronised output), after contour's specification, and the kitty
  keyboard protocol's `CSI > u`, `CSI < u`, `CSI = u` and `CSI ? u`, after
  kitty's documentation of it. No text of either specification is
  carried.
- `tests/fixtures/parser-cat/`: the 22 files of VTE's `src/` its
  developers' program `parser-cat` is built from -- `parser-cat.cc`, the
  parser, its tables' headers, the UTF-8 decoder and their glue -- byte for
  byte, each held to its SHA-256 in `sources.tsv` beside them, under the
  licence and notice each carries in its header: VTE's LGPL-3.0-or-later,
  `parser-cat.cc` the GPL-3.0-or-later (Copyright © 2017, 2018 Christian
  Persch), `utf8.cc` and `utf8.hh` Bjoern Hoehrmann's MIT licence; and in
  `generated/` the command tables VTE's own generator,
  `data/vte/parser-seq.py`, writes of them as VTE's build does, under its
  notice, written by `generated/make-fixtures.sh`. The oracle tests of
  `tests/parser.rs` build `parser-cat` from them, as VTE builds it and as
  VTE's library parses, and hold the crate's parser to both; no file of
  them is followed or ships.

## Changes taken

The changes of VTE the code's comments cite, each by its issue at
<https://gitlab.gnome.org/GNOME/vte/-/issues>, as VTE 0.80.1's own
comments cite them, with the files that carry them out; each is in VTE
0.80.1, the version followed.

- `vte` issue 23 -> `src/terminal/dispatch.rs`, `src/terminal/reports.rs` -- XTPUSHCOLORS, XTPOPCOLORS, XTREPORTCOLORS, XTPUSHSGR and XTPOPSGR left undone, and XTREPORTSGR answered by VTE's debug build under test alone
- `vte` issue 48 -> `src/terminal/settings.rs`, `tests/settings.rs` -- CSI s read as DECSLRM while DECLRMM is set and as SCOSC while it is reset; SCOSC and SCORC kept as DECSC and DECRC
- `vte` issue 65 -> `src/terminal/reports.rs` -- a reply to an OSC ended with BEL ended with BEL too
- `vte` issue 1972 -> `src/terminal/settings.rs`, `tests/settings.rs` -- the colours of SGR 38, 48 and 58 read in ITU-T T.416's colon forms and the de facto semicolon forms
- `vte` issue 2036 -> `src/terminal/settings.rs`, `tests/settings.rs` -- the ring extended to hold the whole screen once margins restrict it
- `vte` issue 2108 -> `src/terminal/cursor.rs` -- the cursor set back one column where a graphic character, not a function, moved it just beyond a right margin
- `vte` issue 2125 -> `src/terminal/osc.rs` -- a terminal property's change told with the other changes, not at once
- `vte` issue 2219 -> `src/terminal/mod.rs`, `tests/terminal.rs` -- a row a wrap makes not filled with the background colour, only one an explicit function scrolls in
- `vte` issue 2460 -> `src/terminal/settings.rs`, `tests/settings.rs` -- with vte issue 1972, the forms the colours of SGR 38, 48 and 58 are read in
- `vte` issue 2526 -> `src/terminal/cursor.rs` -- the cursor's moves, the backward tab and the carriage return stopped at the margins as xterm stops them where DEC STD 070 differs
- `vte` issue 2640 -> `src/terminal/settings.rs`, `tests/settings.rs` -- an underline style of SGR 4 out of range skips the run
- `vte` issue 2677 -> `src/terminal/cursor.rs`, `src/terminal/screen.rs` -- whether a graphic character, not a function, advanced the cursor kept, deciding the wrap at a right margin that is not the screen's edge
- `vte` issue 2681 -> `src/terminal/osc.rs` -- OSC 133 ; L moves the cursor down to the start of a paragraph, just after a hard wrap
- `vte` issue 2724 -> `src/terminal/reports.rs` -- DA1 and DA2 report the level 61, the level 65 under test alone
- `vte` issue 2783 -> `src/terminal/edit.rs` -- DEC's rectangles clamped to the scrolling region in origin mode, and a rectangle's cells rewritten whole as a rectangle and only those not erased as a stream
- `vte` issue 2786 -> `src/terminal/window.rs` -- a resize of the window asked for with more than 511 columns or rows ignored
- `vte` issue 2843 -> `src/terminal/cursor.rs`, `tests/cursor.rs` -- SUB writes U+2426 SYMBOL FOR SUBSTITUTE FORM TWO, where VTE wrote U+FFFD before

## Upstream tests

VTE's test programs of the parts taken, each with the tests that port it
(§5d rule 47, "It brings its tests").

- `vte:src/parser-test.cc` `test_seq_arg` -> `src/parser/argument.rs`
- `vte:src/parser-test.cc` `test_seq_string` -> `src/parser/string.rs`
- `vte:src/parser-test.cc` `test_seq_glue_arg` -> `tests/parser.rs`
- `vte:src/parser-test.cc` `test_seq_glue_bignum` -> `tests/parser.rs`
- `vte:src/parser-test.cc` `test_seq_glue_uchar` -> `tests/parser.rs`
- `vte:src/parser-test.cc` `test_seq_glue_string` -> `tests/parser.rs`
- `vte:src/parser-test.cc` `test_seq_glue_string_tokeniser` -> `src/parser/tokeniser.rs`
- `vte:src/parser-test.cc` `test_seq_glue_sequence_builder` -> `src/parser/builder.rs`
- `vte:src/parser-test.cc` `test_seq_glue_reply_builder` -> `src/parser/builder.rs` `each_kind_of_reply_is_written_in_its_form` -- empty in VTE ("Nothing to test here; ReplyBuilder is just a constructor for SequenceBuilder"); the replies' forms are held here
- `vte:src/parser-test.cc` `test_seq_control` -> `tests/parser.rs`
- `vte:src/parser-test.cc` `test_seq_esc_invalid` -> `tests/parser.rs`
- `vte:src/parser-test.cc` `test_seq_esc_charset_94` -> `src/parser/charset.rs`
- `vte:src/parser-test.cc` `test_seq_esc_charset_96` -> `src/parser/charset.rs`
- `vte:src/parser-test.cc` `test_seq_esc_charset_94_n` -> `src/parser/charset.rs`
- `vte:src/parser-test.cc` `test_seq_esc_charset_96_n` -> `src/parser/charset.rs`
- `vte:src/parser-test.cc` `test_seq_esc_charset_control` -> `src/parser/charset.rs`
- `vte:src/parser-test.cc` `test_seq_esc_charset_other` -> `src/parser/charset.rs`
- `vte:src/parser-test.cc` `test_seq_esc_nF` -> `tests/parser.rs`
- `vte:src/parser-test.cc` `test_seq_esc_Fpes` -> `tests/parser.rs`
- `vte:src/parser-test.cc` `test_seq_esc_known` -> `tests/parser.rs`
- `vte:src/parser-test.cc` `test_seq_csi` -> `tests/parser.rs`
- `vte:src/parser-test.cc` `test_seq_csi_known` -> `tests/parser.rs`
- `vte:src/parser-test.cc` `test_seq_csi_param` -> `tests/parser.rs`
- `vte:src/parser-test.cc` `test_seq_csi_clear` -> `tests/parser.rs`
- `vte:src/parser-test.cc` `test_seq_csi_max` -> `tests/parser.rs`
- `vte:src/parser-test.cc` `test_seq_sci` -> `tests/parser.rs`
- `vte:src/parser-test.cc` `test_seq_sci_known` -> `tests/parser.rs`
- `vte:src/parser-test.cc` `test_seq_dcs` -> `tests/parser.rs`
- `vte:src/parser-test.cc` `test_seq_dcs_known` -> `tests/parser.rs`
- `vte:src/parser-test.cc` `test_seq_osc` -> `tests/parser.rs`
- `vte:src/modes-test.cc` `test_modes_ecma` -> `src/modes/mod.rs`
- `vte:src/modes-test.cc` `test_modes_private` -> `src/modes/mod.rs`
- `vte:src/tabstops-test.cc` `test_tabstops_default` -> `src/tabstops.rs`
- `vte:src/tabstops-test.cc` `test_tabstops_get_set` -> `src/tabstops.rs`
- `vte:src/tabstops-test.cc` `test_tabstops_clear` -> `src/tabstops.rs`
- `vte:src/tabstops-test.cc` `test_tabstops_reset` -> `src/tabstops.rs`
- `vte:src/tabstops-test.cc` `test_tabstops_resize` -> `src/tabstops.rs`
- `vte:src/tabstops-test.cc` `test_tabstops_previous` -> `src/tabstops.rs`
- `vte:src/tabstops-test.cc` `test_tabstops_next` -> `src/tabstops.rs`
- `vte:src/termprops-test.cc` `test_termprops_names` -> `src/termprops.rs`
- `vte:src/termprops-test.cc` `test_termprops_register` -> `src/termprops.rs`
- `vte:src/termprops-test.cc` `test_termprops_valueless` -> `src/termprops.rs`
- `vte:src/termprops-test.cc` `test_termprops_bool` -> `src/termprops.rs`
- `vte:src/termprops-test.cc` `test_termprops_int` -> `src/termprops.rs`
- `vte:src/termprops-test.cc` `test_termprops_uint` -> `src/termprops.rs`
- `vte:src/termprops-test.cc` `test_termprops_double` -> `src/termprops.rs`
- `vte:src/termprops-test.cc` `test_termprops_rgb` -> `src/termprops.rs`
- `vte:src/termprops-test.cc` `test_termprops_rgba` -> `src/termprops.rs`
- `vte:src/termprops-test.cc` `test_termprops_string` -> `src/termprops.rs`
- `vte:src/termprops-test.cc` `test_termprops_data` -> `src/termprops.rs`
- `vte:src/termprops-test.cc` `test_termprops_uuid` -> `src/termprops.rs`
- `vte:src/termprops-test.cc` `test_termprops_uri` -> `src/termprops.rs`
- `vte:src/vtestream-file.h` `test_fakes` -- not ported: it tests the fake cipher and compression of the boa's unit tests, which the stream, in memory with neither, does not have
- `vte:src/vtestream-file.h` `test_snake` -- not ported: the snake maps blocks onto a file, which the stream does not have
- `vte:src/vtestream-file.h` `test_boa` -- not ported: the boa compresses and encrypts blocks, which the stream does neither of
- `vte:src/vtestream-file.h` `test_stream` -> `src/stream.rs` `the_stream_appends_truncates_advances_and_resets_as_vte_s_tests_say` -- each assertion of the stream, in its order; those of the snake and the boa beneath it have no counterpart
- `vte:src/utf8-test.cc` `test_utf8_decoder_decode` -> `src/utf8.rs`
- `vte:src/utf8-test.cc` `test_utf8_decoder_replacement` -> `src/utf8.rs`
- `vte:src/uuid-test.cc` `test_uuid_equal` -- not ported: the crate compares no UUIDs, it reads one and writes it back
- `vte:src/uuid-test.cc` `test_uuid_string` -> `src/termprops.rs`
- `vte:src/uuid-test.cc` `test_uuid_random` -- not ported: the crate makes no UUID
- `vte:src/uuid-test.cc` `test_uuid_namespace` -- not ported: the crate makes no UUID of a namespace
- `vte:src/uuid-test.cc` `test_uuid_generate_v3` -- not ported: the crate makes no UUID
- `vte:src/uuid-test.cc` `test_uuid_generate_v4` -- not ported: the crate makes no UUID
- `vte:src/uuid-test.cc` `test_uuid_generate_v5` -- not ported: the crate makes no UUID
- `vte:src/uuid-test.cc` `test_uuid_to_string` -> `src/termprops.rs`
- `vte:src/color-test.cc` `test_color_parse_css` -> `src/colour/parse.rs`
- `vte:src/color-test.cc` `test_color_parse_x11` -> `src/colour/parse.rs`
- `vte:src/color-test.cc` `test_color_parse_named` -> `src/colour/parse.rs` `every_name_of_rgb_txt_reads_as_its_colour` -- every name of rgb.txt rather than VTE's `color-names-tests.hh` made from it
- `vte:src/color-test.cc` `test_color_parse_nothing` -> `src/colour/parse.rs`
- `vte:src/color-test.cc` `test_color_to_string` -> `src/colour/mod.rs`
- `vte:src/color-names-tests.hh` -> `src/colour/parse.rs` `every_name_of_rgb_txt_reads_as_its_colour` -- the cases of `test_color_parse_named`, read as every name of rgb.txt
- `vte:src/minifont-test.cc` -- not ported: minifont.cc was not taken
- `vte:src/pastify-test.cc` -- not ported: pastify.cc was not taken
- `vte:src/refptr-test.cc` -- not ported: refptr.hh was not taken
- `vte:src/unicode-width-test.cc` -- not ported: unicode-width.hh was not taken; atomos-terminal-text's tests hold the widths
- `vte` documentation examples: 0 -- VTE's sources are C and C++ and carry no documentation example that runs; `src/lib.rs`'s example here is atomos's own

## Names

VTE's types, constants and functions the crate renames, as most read;
beyond them VTE's names are written in Rust's case (`DECSLRM_OR_SCOSC` as
`decslrm_or_scosc`), `color` is written `colour` and the prefixes `vte_`,
`m_` and `_vte_` are dropped, and many of the crate's items name in their
documentation the item of VTE they translate.

- `vte:src/bidi.hh` `BidiRow::vis_get_shaped_char` -> `src/bidi.rs` `BidiRow::vis_form`
- `vte:src/bidi.hh` `BidiRunner` -> `src/bidi.rs` `Paragraph`
- `vte:src/bidi.hh` `vte_bidi_get_mirror_char` -> `src/bidi.rs` `mirror`
- `vte:src/cell.hh` `VteCell` -> `src/cell.rs` `Cell`
- `vte:src/cell.hh` `VteCellAttr` -> `src/cell.rs` `Attributes`
- `vte:src/vteunistr.cc` `VTE_UNISTR_START` -> `src/cluster.rs` `CLUSTER_START`
- `vte:src/ring.hh` `RowRecord` -> `src/ring.rs` `Record`
- `vte:src/ring.hh` `CellAttrChange` -> `src/ring.rs` `Change`
- `vte:src/ring.hh` `Ring::get_writable_index` -> `src/ring.rs` `Ring::writable_index`
- `vte:src/ring.cc` `Ring::get_hyperlink_at_position` -> `src/ring.rs` `Ring::hyperlink_at`
- `vte:src/vtedefines.hh` `VTE_HYPERLINK_IDX_TARGET_IN_STREAM` -> `src/ring.rs` `HYPERLINK_IN_HISTORY`
- `vte:src/osc-colors.hh` `OSCColorIndex` -> `src/colour/mod.rs` `OscColourIndex`
- `vte:src/parser-arg.hh` `vte_seq_arg_t` -> `src/parser/argument.rs` `Argument`
- `vte:src/parser.hh` `vte_seq_t` -> `src/parser/mod.rs` `Sequence`
- `vte:src/parser-string.hh` `vte_seq_string_t` -> `src/parser/string.rs` `ControlString`
- `vte:src/parser-glue.hh` `StringTokeniser` -> `src/parser/tokeniser.rs` `Tokeniser`
- `vte:src/ringview.hh` `RingView::get_bidirow` -> `src/ringview.rs` `RingView::row`
- `vte:src/vtedefines.hh` `VTE_RINGVIEW_PARAGRAPH_LENGTH_MAX` -> `src/ringview.rs` `PARAGRAPH_LENGTH_MAX`
- `vte:src/vterowdata.hh` `VteRowData` -> `src/row.rs` `Row`
- `vte:src/vtestream-file.h` `VteFileStream` -> `src/stream.rs` `Stream`
- `vte:src/tabstops.hh` `Tabstops::get_next` -> `src/tabstops.rs` `Tabstops::next`
- `vte:src/vte.cc` `Terminal::process_incoming` -> `src/terminal/mod.rs` `Terminal::feed`
- `vte:src/vte.cc` `Terminal::set_size` -> `src/terminal/mod.rs` `Terminal::resize`
- `vte:src/sgr.hh` `collect_sgr_color` -> `src/terminal/settings.rs` `collect_sgr_colour`
- `vte:src/vte.cc` `Terminal::determine_colors` -> `src/terminal/shown.rs` `State::shown_style`
- `vte:src/vte.cc` `Terminal::rgb_from_index` -> `src/terminal/shown.rs` `State::drawn_colour`
- `vte:src/termprops.hh` `TermpropType` -> `src/termprops.rs` `Kind`
- `vte:src/termprops.hh` `TermpropFlags` -> `src/termprops.rs` `Flags`
- `vte:src/termprops.hh` `TermpropInfo` -> `src/termprops.rs` `Info`
- `vte:src/termprops.hh` `TermpropValue` -> `src/termprops.rs` `Value`
- `vte:src/vtedefines.hh` `VTE_MAX_TERMPROP_NUM` -> `src/termprops.rs` `MAX_PROPERTIES`

## Not taken

What of VTE's `src/` the crate did not take, a unit each, and why
(CONTRIBUTING §5d rule 47; the units are `ci/adopted/vte.units`).

- `vte:src/app/` -- VTE's test application, a GTK window around the widget; the emulator has no window
- `vte:src/box-drawing.hh` -- the bitmaps the view draws box-drawing characters from; the emulator draws nothing
- `vte:src/buffer.h` -- GLib's byte array under another name; the crate holds its bytes in Rust's own types
- `vte:src/cairo-glue.hh` -- C++ glue for cairo, which the view draws with; no drawing here
- `vte:src/caps.hh` -- the control functions' introducers as C strings; the replies are written by the builders of parser-reply.hh
- `vte:src/check-doc-syntax.sh` -- a check of VTE's gtk-doc markup; the crate's documentation is rustdoc, held by atomos's own checks
- `vte:src/chunk.cc` -- the chunks VTE reads its PTY into; the emulator is fed bytes and reads no PTY
- `vte:src/chunk.hh` -- the declarations of chunk.cc; no PTY here
- `vte:src/clipboard-gtk.cc` -- the GTK clipboard; the emulator has no clipboard
- `vte:src/clipboard-gtk.hh` -- the declarations of clipboard-gtk.cc; no clipboard here
- `vte:src/color-names-tests.hh` -- the cases of VTE's test of colour names; ported as a test that reads every name of rgb.txt (see Upstream tests), no code follows it
- `vte:src/color-palette.hh` -- the precedence of a palette colour's sources (an escape's, the widget's, the default); the emulator keeps the colours control functions set and the view chooses what it draws
- `vte:src/color-parser.hh` -- the declarations of color-parser.cc, whose code was taken
- `vte:src/color-test.cc` -- a test program; its cases are ported as the crate's tests (see Upstream tests), no code follows it
- `vte:src/cxx-utils.hh` -- C++ helpers (a clamp, a sized array); Rust's own `clamp` and types stand in for them
- `vte:src/debug.cc` -- VTE's debug printing, `_vte_debug_print`, dropped: atomos's diagnostics go through its own channels
- `vte:src/debug.h` -- the declarations of debug.cc; dropped
- `vte:src/decoder-cat.cc` -- a program that runs VTE's decoders over a file, for VTE's developers; not a part of the library
- `vte:src/decset` -- a shell script that sets DEC private modes by hand; a tool, not code of the library
- `vte:src/drawing-cairo.cc` -- the view's drawing with cairo; the emulator draws nothing
- `vte:src/drawing-cairo.hh` -- the declarations of drawing-cairo.cc; no drawing here
- `vte:src/drawing-context.cc` -- the view's drawing context; no drawing here
- `vte:src/drawing-context.hh` -- the declarations of drawing-context.cc; no drawing here
- `vte:src/drawing-gsk.cc` -- the view's drawing with GSK; no drawing here
- `vte:src/drawing-gsk.hh` -- the declarations of drawing-gsk.cc; no drawing here
- `vte:src/dumpkeys.c` -- a program that prints what keys send, for VTE's developers; not a part of the library
- `vte:src/fonts-pangocairo.cc` -- fonts through Pango and cairo, the view's; no drawing here
- `vte:src/fonts-pangocairo.hh` -- the declarations of fonts-pangocairo.cc; no drawing here
- `vte:src/fwd.hh` -- C++ forward declarations; Rust needs none
- `vte:src/gdkarrayimpl.c` -- GDK's generic array, which VTE copied; Rust's own vectors stand in for it
- `vte:src/glib-glue.cc` -- C++ glue for GLib; the crate links no GLib
- `vte:src/glib-glue.hh` -- the declarations of glib-glue.cc; no GLib here
- `vte:src/gobject-glue.hh` -- C++ glue for GObject; no GObject here
- `vte:src/graphene-glue.hh` -- C++ glue for graphene, the view's geometry; no drawing here
- `vte:src/gtk-glue.hh` -- C++ glue for GTK; no toolkit here
- `vte:src/icu-converter.cc` -- conversion of legacy encodings through ICU; the emulator reads UTF-8 alone, as VTE does by default
- `vte:src/icu-converter.hh` -- the declarations of icu-converter.cc; UTF-8 alone
- `vte:src/icu-decoder.cc` -- the decoder of legacy encodings through ICU; UTF-8 alone
- `vte:src/icu-decoder.hh` -- the declarations of icu-decoder.cc; UTF-8 alone
- `vte:src/icu-glue.cc` -- C++ glue for ICU; UTF-8 alone
- `vte:src/icu-glue.hh` -- the declarations of icu-glue.cc; UTF-8 alone
- `vte:src/keymap.cc` -- what a key sends to the program; the input side, the view's and the daemon's, the second part of the port (B3)
- `vte:src/keymap.h` -- the declarations of keymap.cc; the second part of the port (B3)
- `vte:src/libc-glue.hh` -- C++ glue for the C library (errno, descriptors); the crate calls no C library
- `vte:src/marshal.list` -- GObject's signal marshallers; no GObject here, the emulator queues its events
- `vte:src/meson.build` -- VTE's build; the crate is built by Cargo, and its tables are generated by atomos_conformance::terminal_tables
- `vte:src/mev.c` -- a program that prints mouse events, for VTE's developers; not a part of the library
- `vte:src/minifont-coverage.py` -- a script that lists what minifont.cc draws; no drawing here
- `vte:src/minifont-test.cc` -- a test program of minifont.cc, which was not taken
- `vte:src/minifont.cc` -- the view's drawing of box-drawing and block characters; no drawing here
- `vte:src/minifont.hh` -- the declarations of minifont.cc; no drawing here
- `vte:src/missing.cc` -- C library functions some systems lack; the crate calls no C library
- `vte:src/missing.hh` -- the declarations of missing.cc; no C library here
- `vte:src/modes-test.cc` -- a test program; its cases are ported as the crate's tests (see Upstream tests), no code follows it
- `vte:src/osc` -- a shell script that sends operating system commands by hand; a tool, not code of the library
- `vte:src/pango-glue.hh` -- C++ glue for Pango; no drawing here
- `vte:src/parser-cat.cc` -- a program that prints the sequences the parser reads from a file, for VTE's developers; not a part of the library, carried byte for byte as the oracle the parser's tests build (`tests/fixtures/parser-cat/`, above)
- `vte:src/parser-test.cc` -- a test program; its cases are ported as the crate's tests (see Upstream tests), no code follows it
- `vte:src/pastify-test.cc` -- a test program of pastify.cc, which was not taken
- `vte:src/pastify.cc` -- the escaping of pasted text; the paste is the view's
- `vte:src/pastify.hh` -- the declarations of pastify.cc; the view's
- `vte:src/pcre2-glue.hh` -- C++ glue for PCRE2, which search uses; search comes with the second part of the port (B3)
- `vte:src/pty.cc` -- the pseudo-terminal; the emulator reads no PTY, the terminal's daemon holds it
- `vte:src/pty.hh` -- the declarations of pty.cc; no PTY here
- `vte:src/reaper.cc` -- the reaping of child processes; the daemon's, no process here
- `vte:src/reaper.hh` -- the declarations of reaper.cc; no process here
- `vte:src/rect.hh` -- points and rectangles in pixels, the view's geometry; no drawing here
- `vte:src/reflect.c` -- a program that reads a widget's text through accessibility, for VTE's developers; not a part of the library
- `vte:src/refptr-test.cc` -- a test program of refptr.hh, which was not taken
- `vte:src/refptr.hh` -- reference-counted GObject pointers; no GObject here
- `vte:src/regex.cc` -- regular expressions for search and matching; the second part of the port (B3)
- `vte:src/regex.hh` -- the declarations of regex.cc; the second part of the port (B3)
- `vte:src/scheduler.cc` -- the widget's frame scheduler; no widget here
- `vte:src/scheduler.h` -- the declarations of scheduler.cc; no widget here
- `vte:src/slowcat.c` -- a program that writes a file slowly, for VTE's developers; not a part of the library
- `vte:src/spawn.cc` -- the starting of the program in the terminal; the daemon's, no process here
- `vte:src/spawn.hh` -- the declarations of spawn.cc; no process here
- `vte:src/std-glue.hh` -- C++ glue for the standard library; Rust's own
- `vte:src/systemd.cc` -- the systemd scope a spawned program is put in; the daemon's, no process here
- `vte:src/systemd.hh` -- the declarations of systemd.cc; no process here
- `vte:src/tabstops-test.cc` -- a test program; its cases are ported as the crate's tests (see Upstream tests), no code follows it
- `vte:src/termprops-test.cc` -- a test program; its cases are ported as the crate's tests (see Upstream tests), no code follows it
- `vte:src/test-vte-urlencode-cwd.sh` -- a test of vte.sh's encoding of the working directory; the shell integration script was not taken
- `vte:src/unicode-width-generate.py` -- the generator of VTE's width table; the widths are atomos-terminal-text's one table
- `vte:src/unicode-width-test.cc` -- a test program of unicode-width.hh, which was not taken; atomos-terminal-text's tests hold the widths
- `vte:src/unicode-width.hh` -- VTE's width table; the widths are atomos-terminal-text's one table, generated from the Unicode Character Database
- `vte:src/urlencode.cc` -- the encoding of the working directory for vte.sh; the shell integration script was not taken
- `vte:src/utf8-test.cc` -- a test program; its cases are ported as the crate's tests (see Upstream tests), no code follows it
- `vte:src/uuid-test.cc` -- a test program; the cases of reading and writing a UUID are ported as the crate's tests, those of making one are not (see Upstream tests); no code follows it
- `vte:src/vte-glue.hh` -- C++ glue for VTE's own public types; no public C interface here
- `vte:src/vte-gtk4.gresource.xml` -- the widget's GTK 4 resources; no widget here
- `vte:src/vte-spawn-.scope.conf` -- the systemd scope's settings for a spawned program; the daemon's, no process here
- `vte:src/vte.csh.in` -- the shell integration script for csh; a script a shell sources, not code of the library
- `vte:src/vte.gresource.xml` -- the widget's GTK 3 resources; no widget here
- `vte:src/vte.sh.in` -- the shell integration script for bash and zsh; a script a shell sources, not code of the library
- `vte:src/vte/meson.build` -- the build of VTE's public headers; no public C interface here
- `vte:src/vte/vte.h` -- the public C header that includes the others; no public C interface here
- `vte:src/vte/vtedeprecated.h` -- the deprecated public C interface; no public C interface here
- `vte:src/vte/vteenums.h` -- the public C enums; the crate's own Rust types stand in for those it needs
- `vte:src/vte/vtemacros.h` -- the public C interface's macros; no public C interface here
- `vte:src/vte/vtepty.h` -- the public PTY object's interface; no PTY here
- `vte:src/vte/vteregex.h` -- the public regex object's interface; the second part of the port (B3)
- `vte:src/vte/vteterminal.h` -- the public widget's interface; no widget here
- `vte:src/vte/vtetypebuiltins.h` -- the public GObject enum types; no GObject here
- `vte:src/vte/vteuuid.h` -- the public UUID object's interface; the crate reads a UUID in its termprops alone
- `vte:src/vte/vteversion.h.in` -- the public version macros; no public C interface here
- `vte:src/vteaccess-gtk4.cc` -- the widget's accessibility (GTK 4); no widget here
- `vte:src/vteaccess-gtk4.h` -- the declarations of vteaccess-gtk4.cc; no widget here
- `vte:src/vteaccess.cc` -- the widget's accessibility (GTK 3); no widget here
- `vte:src/vteaccess.h` -- the declarations of vteaccess.cc; no widget here
- `vte:src/vtegtk.hh` -- the declarations of the GTK widget; no widget here
- `vte:src/vtepty.cc` -- the public PTY object; no PTY here
- `vte:src/vteptyinternal.hh` -- the declarations of vtepty.cc; no PTY here
- `vte:src/vteregex.cc` -- the public regex object; search is the second part of the port (B3)
- `vte:src/vteregexinternal.hh` -- the declarations of vteregex.cc; the second part of the port (B3)
- `vte:src/vtespawn.cc` -- the spawning of a child (from GLib's gspawn); the daemon's, no process here
- `vte:src/vtespawn.hh` -- the declarations of vtespawn.cc; no process here
- `vte:src/vtestream.cc` -- only includes `vtestream-base.h` and `vtestream-file.h`, which `src/stream.rs` follows; it holds no code of its own
- `vte:src/vtetypebuiltins.cc.template` -- the template of the GObject enum types; no GObject here
- `vte:src/vtetypebuiltins.h.template` -- the template of the GObject enum types' declarations; no GObject here
- `vte:src/vtetypes.hh` -- the declarations of vtetypes.cc, of which the colour's reading was taken with the file
- `vte:src/vteunistr.h` -- the C declarations of vteunistr.cc, whose code was taken
- `vte:src/vteutils.cc` -- temporary files for the history's stream; the history stays in the memory of the process that holds the emulator, in no file (the study rustterminal, section 3.4)
- `vte:src/vteutils.h` -- the declarations of vteutils.cc; the history is kept in no file
- `vte:src/vteuuid.cc` -- the public UUID object; the crate reads a UUID in its termprops alone, after uuid.cc
- `vte:src/vteuuidinternal.hh` -- the declarations of vteuuid.cc; no public C interface here
- `vte:src/widget.cc` -- the GTK widget; no widget here
- `vte:src/widget.hh` -- the declarations of the GTK widget; no widget here
- `vte:src/window` -- a shell script that sends window functions by hand; a tool, not code of the library
- `vte:src/xticker.c` -- a program that writes a ticker into the title bar, for VTE's developers; not a part of the library

## Files

Each file of `src/` against the files of VTE it follows, what changed and
why; the files of VTE are hashed in `ci/adopted/vte.sha256`.

- `vte:src/bidi.cc` -> `src/bidi.rs` -- the bidirectional layout of a row translated from C++ into Rust, the paragraph resolved by unicode-bidi on `atomos_text::bidirectional::Properties` in fribidi's place, each visual cell given its letter's joining form by `atomos_text::joining` in place of an Arabic presentation form, the letters of every script joined in an explicit row, the joining types read in logical order and a letter an override sets against its script's direction given no form, and a fragment first in a row shown as a cell of its own: one algorithm on the one source the user interface runs it on (decision 0397, REQ-TEXT-3; departure 57), no table of presentation forms of the emulator's own and every joining script joined (departures 58 and 60), Mongolian and Phags-pa joined as their text runs (departure 59), and no input panics (REQ-TERMINAL-2; departure 63 of the port's page)
- `vte:src/bidi.hh` -> `src/bidi.rs` -- `BidiRow` translated from C++ into Rust, its four arrays one of visual cells and one of logical columns, empty for the trivial mapping: the crate is atomos's Rust code, held to atomos's rules (D-20261224-1333)
- `vte:src/bidiarrays.hh` -> `src/bidi.rs` -- the growing arrays of characters and indices fribidi is handed, as Rust's own vectors of the paragraph's text and its cells: the crate is atomos's Rust code, held to atomos's rules (D-20261224-1333)
- `vte:src/attr.hh` -> `src/cell.rs` -- the attributes' bits translated from C++ into Rust, as constants and methods: the crate is atomos's Rust code, held to atomos's rules (D-20261224-1333)
- `vte:src/cell.hh` -> `src/cell.rs` -- the cell translated from C++ into Rust, packed into VTE's 20 bytes as VTE packs it: the crate is atomos's Rust code, held to atomos's rules (D-20261224-1333), its cells as small as VTE's
- `vte:src/color-triple.hh` -> `src/cell.rs` -- the three colours of a cell translated from C++ into Rust, packed as VTE packs them: the crate is atomos's Rust code, held to atomos's rules (D-20261224-1333)
- `vte:src/vtedefines.hh` -> `src/cell.rs` -- the definitions of the default colours' indices, the palette's size and `VTE_RGB_COLOR` alone, as Rust constants and functions: each definition of the file is taken by the crate's file that uses it
- `vte:src/vteunistr.cc` -> `src/cluster.rs` -- translated from C++ into Rust, a table of clusters each terminal, freed with it, in place of VTE's one table for the process, never freed, emptied by RIS, and once full collected of the clusters no cell names, the marks then refused counted: a terminal's clusters take memory only while the terminal lives, and a session that outlives its application keeps joining marks (departure 54 of the port's page)
- `vte:src/color.hh` -> `src/colour/mod.rs` -- the colour types translated from C++ into Rust: the crate is atomos's Rust code, held to atomos's rules (D-20261224-1333)
- `vte:src/osc-colors.cc` -> `src/colour/mod.rs` -- the colours of OSC 4, 10 to 19 and 104 to 119, read and reported, translated from C++ into Rust, a colour's name looked up in X.Org's `rgb.txt` 1.1.1 in place of Pango's table: the crate links no Pango (D-20261224-1340), and the names are the X11 colour database's, held to their source (departure 38 of the port's page)
- `vte:src/osc-colors.hh` -> `src/colour/mod.rs` -- its declarations translated from C++ into Rust: the crate is atomos's Rust code, held to atomos's rules (D-20261224-1333)
- `vte:src/vtetypes.cc` -> `src/colour/mod.rs` -- `vte::color::rgb::parse` alone, translated from C++ into Rust: the rest of the file is the grid's and the view's coordinates and GDK's colour, which the emulator, drawing nothing, has no use for
- `vte:src/color-names.hh` -> `src/colour/names.rs` -- generated anew from X.Org's `rgb.txt` 1.1.1 (`data/x11/rgb.txt`) by `atomos_conformance::terminal_tables`, as VTE makes its table from the same file: the names are the X11 colour database's, held to their source byte for byte (REQ-TERMINAL-5; departure 38 of the port's page)
- `vte:src/color-parser.cc` -> `src/colour/parse.rs` -- translated from C++ into Rust whole, the parts VTE copied from GTK and from Pango (Tk) among it, where a reader written new was first planned: conveyed under the GPL, VTE's reader can be taken as it is, and gives VTE's colours for every text (departure 2 of the port's page)
- own -> `src/lib.rs` -- the crate's root: its modules and its documentation
- `vte:src/modes.hh` -> `src/modes/mod.rs` -- the modes' sets, their saved copies and their numbers translated from C++ into Rust: the crate is atomos's Rust code, held to atomos's rules (D-20261224-1333)
- `vte:src/modes.py` -> `src/modes/table.rs` -- generated from VTE's `src/modes.py` (`data/vte/modes.py`, byte for byte) and `data/added-modes.tsv` by `atomos_conformance::terminal_tables`, as VTE generates `modes-ecma.hh` and `modes-dec.hh`, with mode 2026 added: the table is held to VTE's list byte for byte (REQ-TERMINAL-5), and the mode is an addition (departure 9 of the port's page)
- `vte:src/parser-arg.hh` -> `src/parser/argument.rs` -- a parameter translated from C++ into Rust, packed as VTE packs it: the crate is atomos's Rust code, held to atomos's rules (D-20261224-1333)
- `vte:src/parser-glue.hh` -> `src/parser/builder.rs` -- `SequenceBuilder` and `ReplyBuilder` alone, translated from C++ into Rust, one builder in place of VTE's two for UTF-8 and UTF-32, and an escape sequence's introducer asked as C1 written ESC: a Rust string is both encodings, and VTE's UTF-8 builder writes the bytes 0xC2 0x1B there, no character at all (departure 39 of the port's page); not-forwarded: the port is not offered back to VTE, as this record's head says
- `vte:src/parser-reply.hh` -> `src/parser/builder.rs` -- the replies' kinds and forms translated from C++ into Rust: the crate is atomos's Rust code, held to atomos's rules (D-20261224-1333)
- `vte:src/parser-charset-tables.hh` -> `src/parser/charset.rs` -- the character sets' tables translated from C++ into Rust: the crate is atomos's Rust code, held to atomos's rules (D-20261224-1333)
- `vte:src/parser-charset.hh` -> `src/parser/charset.rs` -- the character sets translated from C++ into Rust: the crate is atomos's Rust code, held to atomos's rules (D-20261224-1333)
- `vte:src/parser.cc` -> `src/parser/charset.rs` -- `parse_host_escape` and `parse_charset_*` alone, translated from C++ into Rust: the rest of the file is followed by `src/parser/mod.rs`
- `vte:src/parser-seq.py` -> `src/parser/commands.rs` -- generated from VTE's `src/parser-seq.py` (`data/vte/parser-seq.py`, byte for byte) and `data/added-sequences.tsv` by `atomos_conformance::terminal_tables`, as VTE generates `parser-cmd.hh`, `parser-c01.hh`, `parser-esc.hh`, `parser-csi.hh`, `parser-dcs.hh` and `parser-sci.hh`, the sequences VTE compiles out as no-ops kept and marked, and the kitty keyboard protocol's added: the tables are held to VTE's list byte for byte (REQ-TERMINAL-5), every command reaches one dispatch (departure 8), and the protocol is an addition (departure 11 of the port's page)
- `vte:src/parser.cc` -> `src/parser/mod.rs` -- the parsing of a sequence's command from its kind, intermediates and final translated from C++ into Rust, the sequences VTE compiles out kept: every sequence is parsed and dispatched, which the tests and the fuzz target reach (departure 8 of the port's page)
- `vte:src/parser.hh` -> `src/parser/mod.rs` -- the state machine, the sequence and its parameters' readers translated from C++ into Rust: the crate is atomos's Rust code, held to atomos's rules (D-20261224-1333)
- `vte:src/parser-osc.hh` -> `src/parser/osc.rs` -- the operating system commands' numbers translated from C++ into Rust: the crate is atomos's Rust code, held to atomos's rules (D-20261224-1333)
- `vte:src/parser-decsgr.hh` -> `src/parser/sgr.rs` -- the renditions of DECSGR VTE carries out translated from C++ into Rust, those it leaves undone not kept: neither VTE nor the emulator carries them out
- `vte:src/parser-sgr.hh` -> `src/parser/sgr.rs` -- the renditions of SGR VTE carries out translated from C++ into Rust, those it leaves undone not kept: neither VTE nor the emulator carries them out
- `vte:src/parser-string.hh` -> `src/parser/string.rs` -- a control string translated from C++ into Rust, bounded as VTE bounds it: the crate is atomos's Rust code, held to atomos's rules (D-20261224-1333)
- `vte:src/parser-glue.hh` -> `src/parser/tokeniser.rs` -- `StringTokeniser` alone, translated from C++ into Rust: the builders of the file are followed by `src/parser/builder.rs`
- own -> `src/ring.proptest-regressions` -- the cases proptest shrank the ring's properties to, run first on every run
- `vte:src/cell.hh` -> `src/ring.rs` -- `VteStreamCellAttr` alone, as the attributes an attribute change of the history writes, in a fixed byte order: the history is read back by this crate alone, the same on every machine (departure 3 of the port's page)
- `vte:src/ring.cc` -> `src/ring.rs` -- the ring translated from C++ into Rust but its rewrap and its writing out (`rewrap`, `write_contents`), its history's streams in memory, the writable part shrunk back on a resize, its oldest rows frozen, a known hyperlink found by a hash map that shares the pool's one copy of its text, the pool collected once enough bytes of new hyperlinks were read, a hyperlink's text no longer used dropped without wiping, its memory given back, each index given with a serial number, the last attributes' hyperlink read back without making it the current one, a history no freezing wrote read as no row, a hyperlink of the history asked for giving its `id;uri` alone, the rows a taller screen takes in thawed at once, and a lowered bound's dropped rows let go of at once: the history is kept in no file and the rewrap is the port's second part (departures 3 and 5), time is bounded per byte (REQ-TERMINAL-2; departure 4), no other process reads the daemon's memory (departure 6), what a terminal holds is bounded (REQ-TERMINAL-21; departures 6 and 52), the hyperlink being written stays held (departure 42), no input panics (departure 43), a question gives no index (departure 44), the screen's rows are read without changing the ring (departure 46), memory is freed when the bound is lowered (departure 47), and a shown hyperlink's id is never given to another (departure 50 of the port's page); not-forwarded: the port is not offered back to VTE, as this record's head says
- `vte:src/ring.hh` -> `src/ring.rs` -- its declarations translated from C++ into Rust, a row's record and an attribute change written in a fixed byte order, little-endian: the history is read back by this crate alone, the same on every machine (departure 3 of the port's page)
- `vte:src/vtedefines.hh` -> `src/ring.rs` -- the definitions `VTE_HYPERLINK_COUNT_MAX`, `VTE_HYPERLINK_IDX_TARGET_IN_STREAM`, `VTE_HYPERLINK_ID_LENGTH_MAX`, `VTE_HYPERLINK_URI_LENGTH_MAX` and `VTE_HYPERLINK_TOTAL_LENGTH_MAX` alone, as Rust constants and functions: each definition of the file is taken by the crate's file that uses it
- `vte:src/ringview.cc` -> `src/ringview.rs` -- the rows a view shows and their context translated from C++ into Rust, the rows read where the ring holds them instead of copied, laid out anew at each update instead of kept with a mark of being out of date: the view decides when it draws, and one path lays out (departure 62 of the port's page)
- `vte:src/ringview.hh` -> `src/ringview.rs` -- `RingView`'s declarations translated from C++ into Rust, without its pause and its settings of BiDi and shaping, both always on: GNOME's terminals leave them on (departure 61 of the port's page)
- `vte:src/vtedefines.hh` -> `src/ringview.rs` -- the definitions `VTE_RINGVIEW_PARAGRAPH_LENGTH_MAX` alone, as Rust constants and functions: each definition of the file is taken by the crate's file that uses it
- `vte:src/vterowdata.cc` -> `src/row.rs` -- a row of cells translated from C++ into Rust: the crate is atomos's Rust code, held to atomos's rules (D-20261224-1333)
- `vte:src/vterowdata.hh` -> `src/row.rs` -- its declarations translated from C++ into Rust: the crate is atomos's Rust code, held to atomos's rules (D-20261224-1333)
- `vte:src/vtestream-base.h` -> `src/stream.rs` -- the stream's interface translated from C++ into Rust as the methods of its one kind of stream, with no class: the history has one kind of stream, kept in memory
- `vte:src/vtestream-file.h` -> `src/stream.rs` -- the file stream's buffering translated from C++ into Rust over blocks kept in memory in place of the snake's file and the boa's compression and cipher, a truncation dropping the blocks past it, and a reset, a truncation or an advance past the stream's ends kept to them: the history stays in the memory of the daemon, which no other process reads, and its blocks' compression is the port's second part (the study rustterminal, section 3.4; departure 3), and no input reaches an assertion (departure 43 of the port's page)
- `vte:src/vtestream.h` -> `src/stream.rs` -- its declarations translated from C++ into Rust: the crate is atomos's Rust code, held to atomos's rules (D-20261224-1333)
- own -> `src/shown/damage.rs` -- the damage as a scroll and a set of rows, following the screen's top (departure 48 of the port's page)
- own -> `src/shown/encoding.rs` -- the one encoding of a shown row, a damage and a hyperlink's URI, and its reading (REQ-TERMINAL-16)
- own -> `src/shown/mod.rs` -- the row as shown, its cells, styles and hyperlinks' ids (departure 50 of the port's page)
- `vte:src/tabstops.hh` -> `src/tabstops.rs` -- the tab stops translated from C++ into Rust, a narrowed screen's stops ended at its width and a tab width of 0 setting no stops: every search the emulator makes ends at a margin, no stale stop is found after widening, and no input divides by zero (departures 32 and 33 of the port's page)
- `vte:src/vtedefines.hh` -> `src/tabstops.rs` -- the definitions `VTE_TAB_WIDTH` alone, as Rust constants and functions: each definition of the file is taken by the crate's file that uses it
- `vte:src/vte.cc` -> `src/terminal/bidi.rs` -- the ring view set up for the rows drawn and the arrow keys swapped under `VTE_BIDI_SWAP_ARROW_KEYS`, translated from C++ into Rust, both always on where VTE has `enable-bidi` to turn them off: GNOME's terminals leave it on (departure 61 of the port's page)
- `vte:src/vteseq.cc` -> `src/terminal/cursor.rs` -- the handlers that move the cursor and set tab stops, and the C0 controls, translated from C++ into Rust, the bell queued as one event in place of a bell rate-limited by a timer: the emulator has no timers, and the view rings and limits the bell (departure 17 of the port's page)
- `vte:src/vteseq.cc` -> `src/terminal/dispatch.rs` -- the dispatch of each command to its handler, generated once in the order of `parser-seq.py` from it and the file's comments, every command VTE compiles out kept as an empty arm with VTE's comment: one dispatch for every command of the table, which the tests and the fuzz target reach (departure 8 of the port's page)
- `vte:src/vteseq.cc` -> `src/terminal/edit.rs` -- the handlers that insert, delete, erase, scroll and repeat, and DEC's rectangles, translated from C++ into Rust, DECFRA's fill refusing marks of no width alone and read as UTF-8 alone, and `copy_rect` taking a cell that claims no column as one column and copying the cells past a row's end empty: no table of the workspace tells category Mc, the emulator reads no PC-TERM data syntax (departures 14 and 15), and time is bounded per byte with no read past a row (REQ-TERMINAL-2; departure 16 of the port's page)
- own -> `src/terminal/held.rs` -- what a terminal holds, counted store by store in one account, and the bound the fuzz targets hold it to: VTE counts none of it (REQ-TERMINAL-21; departure 56 of the port's page)
- `vte:src/vte.cc` -> `src/terminal/mod.rs` -- `Terminal`, the feeding of bytes, `insert_char`, `set_size` and `reset` translated from C++ into Rust, without the widget, the PTY, the drawing and GLib, each byte processed in time bounded by a constant, a resize without a rewrap, a narrower screen's rows cut at its edge, the table of clusters emptied by RIS, the first graphic character after a control joining the run of single-width ones, the cursor's move, showing and resize told without damage, and every row drawn anew when hyperlinks are turned on as when they are turned off: the daemon holds the PTY and the view draws (D-20261224-1340; departure 13), time is bounded per byte where VTE bounds a round by time (REQ-TERMINAL-2), the reflow is the port's second part (departure 5), a run takes one row lookup (REQ-TERMINAL-7; departure 40), what a terminal holds is bounded (REQ-TERMINAL-21; departures 53 and 54), and the cursor is no part of a shown row (departure 48 of the port's page)
- `vte:src/vtedefines.hh` -> `src/terminal/mod.rs` -- the definitions `VTE_CELL_BBOX_SLACK` and `VTE_SCROLLBACK_INIT` alone, as Rust constants and functions: each definition of the file is taken by the crate's file that uses it
- `vte:src/vteinternal.hh` -> `src/terminal/mod.rs` -- the terminal's fields translated from C++ into Rust, without those of the widget, the PTY and the drawing: the daemon holds the PTY and the view draws (D-20261224-1340; departure 13 of the port's page)
- `vte:src/vte.cc` -> `src/terminal/osc.rs` -- the palette's methods, `set_color`, `reset_color` and their kin, translated from C++ into Rust, a cursor's colour told as a change of the cursor: the crate is atomos's Rust code, held to atomos's rules (D-20261224-1333), and the cursor is no part of a shown row (departure 48 of the port's page)
- `vte:src/vtedefines.hh` -> `src/terminal/osc.rs` -- the definitions `VTE_DEFAULT_FG` alone, as Rust constants and functions: each definition of the file is taken by the crate's file that uses it
- `vte:src/vteseq.cc` -> `src/terminal/osc.rs` -- the OSC handler translated from C++ into Rust, OSC 111 resetting the default background, OSC 133's `D` keeping the command's exit status in `vte.shell.postexec`, OSC 133's `L` taking at most a screen's rows of steps, and OSC 666's query answered once with an empty statement: VTE 0.80.1 resets the default foreground there, a defect (departure 27), the exit status is an addition (departures 12 and 29), time is bounded per byte (departure 28), and a release of VTE answers so (departure 31 of the port's page); not-needed: VTE's master fixes OSC 111 so
- `vte:src/sgr.hh` -> `src/terminal/reports.rs` -- the colour forms DECRQSS reports SGR in translated from C++ into Rust, a direct decoration colour read in the 4, 5, 4 layout it is stored in: VTE reads it as 4, 5, 5 bits and so never reports it (departure 21 of the port's page); not-forwarded: the port is not offered back to VTE, as this record's head says
- `vte:src/vte.cc` -> `src/terminal/reports.rs` -- `send` and `reply`, the replies' writing, translated from C++ into Rust, a reply queued for the caller in place of written to the PTY: the daemon holds the PTY (D-20261224-1340)
- `vte:src/vtedefines.hh` -> `src/terminal/reports.rs` -- the definitions `VTE_DIM_COLOR` and `VTE_RGB_COLOR_GET_COMPONENT` alone, as Rust constants and functions: each definition of the file is taken by the crate's file that uses it
- `vte:src/vteseq.cc` -> `src/terminal/reports.rs` -- the reports' handlers, DA, DSR, DECRQM, DECRQSS and XTVERSION, translated from C++ into Rust, answering as VTE's release build answers (level 61, DECRQCRA's `0000`, no XTREPORTSGR): a reply never carries text a program wrote (REQ-TERMINAL-3; departures 18 and 19 of the port's page)
- `vte:src/vte.cc` -> `src/terminal/screen.rs` -- the screen's methods the handlers call translated from C++ into Rust, rows and columns signed as VTE's `long`, a scroll at the screen's top noted as a scroll, not as every row, and every row drawn anew when the cursor's restoring restores another reverse video: VTE's arithmetic reads the same, a view in another process draws one row for a line feed, and the reverse video is part of each shown row (departure 48 of the port's page)
- `vte:src/vteinternal.hh` -> `src/terminal/screen.rs` -- the screen and the scrolling region translated from C++ into Rust: the crate is atomos's Rust code, held to atomos's rules (D-20261224-1333)
- `vte:src/sgr.hh` -> `src/terminal/settings.rs` -- `collect_sgr_color`, the colours of SGR 38, 48 and 58, translated from C++ into Rust: the crate is atomos's Rust code, held to atomos's rules (D-20261224-1333)
- `vte:src/vteseq.cc` -> `src/terminal/settings.rs` -- the handlers that set modes, margins, character sets and renditions, save and restore the cursor, and reset, translated from C++ into Rust, mode 1004's focus not sent when it is set, and margins on a screen of too few rows ignored where VTE asserts: the emulator knows no focus and the view sends it (departure 24), and no input panics and the filling of the screen's rows stops (REQ-TERMINAL-2; departure 26 of the port's page)
- `vte:src/vte.cc` -> `src/terminal/shown.rs` -- `determine_colors` and `rgb_from_index` translated from C++ into Rust, the colours resolved when a row is shown rather than drawn, without the selection, the cursor's cell and the search's highlight, a colour the view unset drawn in its fallback: a view in another process draws them and holds no palette (departure 49 of the port's page)
- `vte:src/vtedefines.hh` -> `src/terminal/size.rs` -- the definitions `VTE_MIN_GRID_WIDTH`, `VTE_COLUMNS` and `VTE_ROWS` alone, as Rust constants, with a size of at least the least width and refused past a bound of cells and rows: VTE's least width holds for the API (departure 34), and a size past the bound is refused (REQ-TERMINAL-21; departure 51 of the port's page)
- `vte:src/vtedefines.hh` -> `src/terminal/window.rs` -- the definitions `VTE_WINDOW_TITLE_STACK_MAX_DEPTH`, `VTE_MIN_GRID_WIDTH` and `VTE_MIN_GRID_HEIGHT` alone, as Rust constants and functions: each definition of the file is taken by the crate's file that uses it
- `vte:src/vteseq.cc` -> `src/terminal/window.rs` -- the window's handlers and the title stack translated from C++ into Rust, XTWINOPS 4's width divided by the cell's width and its height by the cell's height, the size in pixels from the one cell size the view sets, a title popped equal to the one shown not marking the property changed, and the kitty keyboard protocol's flags added, a stack of 8 a screen: VTE divides each by the other's (departure 20), the emulator has no scale (departure 22), a property changes only when its value does (departure 30), and the protocol is an addition with a fixed bound (departures 11 and 23 of the port's page); not-forwarded: the port is not offered back to VTE, as this record's head says
- `vte:src/termprops.hh` -> `src/termprops.rs` -- the properties' types and values translated from C++ into Rust, a property's data in base64 read and written by `atomos_cryptography`'s base64 with `=` only at the end, a URI read by `atomos-uri` and compared by its text, and the 256 properties enforced: no GLib (D-20261224-1340), the workspace's one base64 and one URI reader (departures 7, 35 and 36), and a bound VTE names but never checks (departure 37 of the port's page)
- `vte:src/uuid.cc` -> `src/termprops.rs` -- the reading of a UUID alone, translated from C++ into Rust: the emulator reads a UUID and writes it back, and makes none
- `vte:src/uuid.hh` -> `src/termprops.rs` -- the declarations of that reading alone, translated from C++ into Rust: the emulator makes no UUID
- `vte:src/vte.cc` -> `src/termprops.rs` -- `emit_pending_signals`'s properties alone, translated from C++ into Rust, as changes the caller takes in place of signals: no GObject, the emulator queuing its events (D-20261224-1340)
- `vte:src/vte/vteglobals.h` -> `src/termprops.rs` -- the built-in properties' names, `VTE_TERMPROP_*`, alone, as Rust constants: the rest of the header is VTE's public C interface, which is not taken
- `vte:src/vtedefines.hh` -> `src/termprops.rs` -- the definitions `VTE_MAX_TERMPROP_NUM` alone, as Rust constants and functions: each definition of the file is taken by the crate's file that uses it
- `vte:src/vtegtk.cc` -> `src/termprops.rs` -- the built-in properties, `vte_install_termprop` and `vte_install_termprop_alias` alone, translated from C++ into Rust: the rest of the file is the GTK widget, which the emulator is not (departure 13 of the port's page)
- `vte:src/vteinternal.hh` -> `src/termprops.rs` -- `reset_termprop` alone, translated from C++ into Rust: the crate is atomos's Rust code, held to atomos's rules (D-20261224-1333)
- `vte:src/vteseq.cc` -> `src/termprops.rs` -- `parse_termprop` and `set_termprop_uri` alone, translated from C++ into Rust, a URI read by `atomos-uri` in place of GLib's `g_uri_parse`: the workspace's one URI reader, and no GLib (D-20261224-1340; departure 36 of the port's page)
- `vte:src/utf8.cc` -> `src/utf8.rs` -- Bjoern Hoehrmann's decoder with VTE's rejecting states translated from C++ into Rust: the crate is atomos's Rust code, held to atomos's rules (D-20261224-1333)
- `vte:src/utf8.hh` -> `src/utf8.rs` -- its declarations translated from C++ into Rust: the crate is atomos's Rust code, held to atomos's rules (D-20261224-1333)
