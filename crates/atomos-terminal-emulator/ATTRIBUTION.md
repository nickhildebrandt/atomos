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
sessions free of GLib and the toolkit) and as the study rustterminal
planned; roadmap row M22.722 is this first part. It is atomos code: held to
every rule of atomos's own, not offered back, and not kept compatible with
VTE's interface. Its upstream is watched all the same, as decision 0125
watches adopted code (`cargo xtask adopted`): a later release of VTE is a
dated work item, to be read for what changed in the files named below. The
crate's origin is declared in its manifest's
`[package.metadata.atomos.origin]`, the upstream files it follows are
hashed in `ci/adopted/vte.sha256` and VTE's units in `ci/adopted/vte.units`,
and stage 1's conformance rule C-ORIGIN-1 holds the three equal. What was
changed against VTE, and why, is the port's page,
[`docs/desktop/ports/terminal.md`](../../docs/desktop/ports/terminal.md).

## What was taken

VTE's code was translated, function by function and in VTE's order of
effects, from C++ into Rust: the parser's state machine (`parser.hh`,
`parser.cc`) and its parameters, strings and character sets; the handler
of every sequence VTE carries out (`vteseq.cc`), its own comments that
explain behaviour taken along, shortened; the screen's methods the
handlers call and the feeding of bytes (`vte.cc`, `vteinternal.hh`); the
cell, the row and the ring of rows (`cell.hh`, `vterowdata.cc`,
`ring.cc`); the modes, the tab stops, the UTF-8 decoder, the colours and
their reader, and the terminal's properties. Each file of `src/` names
the files of VTE it comes from in its header, and the list below says the
same file by file.

Left out: the widget and everything it draws with (GTK, cairo, Pango,
GSK, the fonts and the minifont), the pseudo-terminal and the processes
it starts, the clipboard, the keyboard's and the mouse's input, the
accessibility, the legacy encodings through ICU, VTE's own width table,
the public C interface and GObject, the debug printing, and VTE's tools
and scripts -- each unit of VTE's `src/` with its reason under
[Not taken](#not-taken). Left to the second part of the port (the block
termemulator2): the scrollback's store (`vtestream.cc`), the reflow of
rows on a resize, the bidirectional text (`bidi.cc`, `ringview.cc`), the
selection and search (`regex.cc`).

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
  modes and sequences carried out beyond VTE 0.80.1 -- modes 2026
  (synchronised output) and 2027 (grapheme clustering), after contour's
  specifications, and the kitty keyboard protocol's `CSI > u`, `CSI < u`,
  `CSI = u` and `CSI ? u`, after kitty's documentation of it. No text of
  either specification is carried.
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

## Upstream tests

VTE's test programs of the parts taken, each with the tests that port it
(§5d rule 47, "It brings its tests"). VTE's sources carry no documentation
example that runs.

- `parser-test.cc`, 30 tests:
  - `test_seq_arg`: `src/parser/argument.rs`
  - `test_seq_string`: `src/parser/string.rs`
  - `test_seq_glue_arg`: `tests/parser.rs`
  - `test_seq_glue_bignum`: `tests/parser.rs`
  - `test_seq_glue_uchar`: `tests/parser.rs`
  - `test_seq_glue_string`: `tests/parser.rs`
  - `test_seq_glue_string_tokeniser`: `src/parser/tokeniser.rs`
  - `test_seq_glue_sequence_builder`: `src/parser/builder.rs`
  - `test_seq_glue_reply_builder`: empty in VTE ("Nothing to test here; ReplyBuilder is just a constructor for SequenceBuilder"); the replies' forms are held by `src/parser/builder.rs`'s `each_kind_of_reply_is_written_in_its_form`
  - `test_seq_control`: `tests/parser.rs`
  - `test_seq_esc_invalid`: `tests/parser.rs`
  - `test_seq_esc_charset_94`: `src/parser/charset.rs`
  - `test_seq_esc_charset_96`: `src/parser/charset.rs`
  - `test_seq_esc_charset_94_n`: `src/parser/charset.rs`
  - `test_seq_esc_charset_96_n`: `src/parser/charset.rs`
  - `test_seq_esc_charset_control`: `src/parser/charset.rs`
  - `test_seq_esc_charset_other`: `src/parser/charset.rs`
  - `test_seq_esc_nF`: `tests/parser.rs`
  - `test_seq_esc_Fpes`: `tests/parser.rs`
  - `test_seq_esc_known`: `tests/parser.rs`
  - `test_seq_csi`: `tests/parser.rs`
  - `test_seq_csi_known`: `tests/parser.rs`
  - `test_seq_csi_param`: `tests/parser.rs`
  - `test_seq_csi_clear`: `tests/parser.rs`
  - `test_seq_csi_max`: `tests/parser.rs`
  - `test_seq_sci`: `tests/parser.rs`
  - `test_seq_sci_known`: `tests/parser.rs`
  - `test_seq_dcs`: `tests/parser.rs`
  - `test_seq_dcs_known`: `tests/parser.rs`
  - `test_seq_osc`: `tests/parser.rs`
- `modes-test.cc`, 2 tests:
  - `test_modes_ecma`: `src/modes/mod.rs`
  - `test_modes_private`: `src/modes/mod.rs`
- `tabstops-test.cc`, 7 tests:
  - `test_tabstops_default`: `src/tabstops.rs`
  - `test_tabstops_get_set`: `src/tabstops.rs`
  - `test_tabstops_clear`: `src/tabstops.rs`
  - `test_tabstops_reset`: `src/tabstops.rs`
  - `test_tabstops_resize`: `src/tabstops.rs`
  - `test_tabstops_previous`: `src/tabstops.rs`
  - `test_tabstops_next`: `src/tabstops.rs`
- `termprops-test.cc`, 13 tests:
  - `test_termprops_names`: `src/termprops.rs`
  - `test_termprops_register`: `src/termprops.rs`
  - `test_termprops_valueless`: `src/termprops.rs`
  - `test_termprops_bool`: `src/termprops.rs`
  - `test_termprops_int`: `src/termprops.rs`
  - `test_termprops_uint`: `src/termprops.rs`
  - `test_termprops_double`: `src/termprops.rs`
  - `test_termprops_rgb`: `src/termprops.rs`
  - `test_termprops_rgba`: `src/termprops.rs`
  - `test_termprops_string`: `src/termprops.rs`
  - `test_termprops_data`: `src/termprops.rs`
  - `test_termprops_uuid`: `src/termprops.rs`
  - `test_termprops_uri`: `src/termprops.rs`
- `utf8-test.cc`, 2 tests:
  - `test_utf8_decoder_decode`: `src/utf8.rs`
  - `test_utf8_decoder_replacement`: `src/utf8.rs`
- `uuid-test.cc`, 8 tests:
  - `test_uuid_equal`: not ported: the crate compares no UUIDs, it reads one and writes it back
  - `test_uuid_string`: `src/termprops.rs`
  - `test_uuid_random`: not ported: the crate makes no UUID
  - `test_uuid_namespace`: not ported: the crate makes no UUID of a namespace
  - `test_uuid_generate_v3`: not ported: the crate makes no UUID
  - `test_uuid_generate_v4`: not ported: the crate makes no UUID
  - `test_uuid_generate_v5`: not ported: the crate makes no UUID
  - `test_uuid_to_string`: `src/termprops.rs`
- `color-test.cc`, 5 tests:
  - `test_color_parse_css`: `src/colour/parse.rs`
  - `test_color_parse_x11`: `src/colour/parse.rs`
  - `test_color_parse_named`: `src/colour/parse.rs`'s `every_name_of_rgb_txt_reads_as_its_colour`, every name of rgb.txt rather than VTE's `color-names-tests.hh` made from it
  - `test_color_parse_nothing`: `src/colour/parse.rs`
  - `test_color_to_string`: `src/colour/mod.rs`
- `color-names-tests.hh`: the cases of `test_color_parse_named`, above
- `minifont-test.cc`: not ported, minifont.cc was not taken
- `pastify-test.cc`: not ported, pastify.cc was not taken
- `refptr-test.cc`: not ported, refptr.hh was not taken
- `unicode-width-test.cc`: not ported, unicode-width.hh was not taken; atomos-terminal-text's tests hold the widths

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
    Copyright © 2021, 2022, 2023 Christian Persch
        (termprops.hh)
    Copyright © 2022 Christian Persch
        (uuid.cc)
    Copyright © 2022, 2023 Christian Persch
        (uuid.hh)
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
licence's text is in `LICENSES/GPL-3.0-or-later.txt`. The brief that began
the port asked for the LGPL-3.0-or-later; the repository holds no member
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

## Not taken

What of VTE's `src/` the crate did not take, a unit each, and why
(CONTRIBUTING §5d rule 47; the units are `ci/adopted/vte.units`).

- `vte:src/app/` -- VTE's test application, a GTK window around the widget; the emulator has no window
- `vte:src/bidi.cc` -- the bidirectional reordering of rows (with fribidi) for the view; the second part of the port (B3)
- `vte:src/bidi.hh` -- the declarations of bidi.cc; the second part of the port (B3)
- `vte:src/bidiarrays.hh` -- the bidirectional algorithm's arrays for the view; BiDi comes with the second part of the port (B3)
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
- `vte:src/ringview.cc` -- the rows the view shows, reordered for BiDi; the second part of the port (B3)
- `vte:src/ringview.hh` -- the declarations of ringview.cc; the second part of the port (B3)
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
- `vte:src/vtestream-base.h` -- the scrollback's stream; the scrollback store is the second part of the port (B3)
- `vte:src/vtestream-file.h` -- the scrollback's file stream; the second part of the port (B3)
- `vte:src/vtestream.cc` -- the scrollback's file-backed, compressed and encrypted stream; the second part of the port (B3)
- `vte:src/vtestream.h` -- the declarations of the scrollback's stream; the second part of the port (B3)
- `vte:src/vtetypebuiltins.cc.template` -- the template of the GObject enum types; no GObject here
- `vte:src/vtetypebuiltins.h.template` -- the template of the GObject enum types' declarations; no GObject here
- `vte:src/vtetypes.hh` -- the declarations of vtetypes.cc, of which the colour's reading was taken with the file
- `vte:src/vteunistr.h` -- the C declarations of vteunistr.cc, whose code was taken
- `vte:src/vteutils.cc` -- temporary files for the scrollback's stream; the second part of the port (B3)
- `vte:src/vteutils.h` -- the declarations of vteutils.cc; the second part of the port (B3)
- `vte:src/vteuuid.cc` -- the public UUID object; the crate reads a UUID in its termprops alone, after uuid.cc
- `vte:src/vteuuidinternal.hh` -- the declarations of vteuuid.cc; no public C interface here
- `vte:src/widget.cc` -- the GTK widget; no widget here
- `vte:src/widget.hh` -- the declarations of the GTK widget; no widget here
- `vte:src/window` -- a shell script that sends window functions by hand; a tool, not code of the library
- `vte:src/xticker.c` -- a program that writes a ticker into the title bar, for VTE's developers; not a part of the library

## Files

- `vte:src/attr.hh` -> `src/cell.rs` -- the attributes' bit layout
- `vte:src/cell.hh` -> `src/cell.rs` -- the cell, packed into VTE's 20 bytes, and its attributes' bits
- `vte:src/color-names.hh` -> `src/colour/names.rs` -- generated anew from X.Org's rgb.txt 1.1.1 (`data/x11/rgb.txt`), as VTE generates its table, by `atomos_conformance::terminal_tables`
- `vte:src/color-parser.cc` -> `src/colour/parse.rs` -- the CSS and X11 forms of a colour's text; the parts VTE copied from GTK and from Pango (Tk) among them
- `vte:src/color-triple.hh` -> `src/cell.rs` -- the three colours of a cell, packed
- `vte:src/color.hh` -> `src/colour/mod.rs` -- the colour types
- `vte:src/modes.hh` -> `src/modes/mod.rs` -- the modes' sets, their saved copies and their numbers
- `vte:src/modes.py` -> `src/modes/table.rs` -- generated from VTE's `src/modes.py` (`data/vte/modes.py`, byte for byte) and `data/added-modes.tsv` by `atomos_conformance::terminal_tables`, as VTE generates `modes-ecma.hh` and `modes-dec.hh`
- `vte:src/osc-colors.cc` -> `src/colour/mod.rs` -- the colours of OSC 4, 10 to 19 and 104 to 119, read and reported
- `vte:src/osc-colors.hh` -> `src/colour/mod.rs`
- `vte:src/parser-arg.hh` -> `src/parser/argument.rs`
- `vte:src/parser-charset-tables.hh` -> `src/parser/charset.rs`
- `vte:src/parser-charset.hh` -> `src/parser/charset.rs`
- `vte:src/parser-decsgr.hh` -> `src/parser/sgr.rs`
- `vte:src/parser-glue.hh` -> `src/parser/builder.rs` -- `SequenceBuilder` and `ReplyBuilder`
- `vte:src/parser-glue.hh` -> `src/parser/tokeniser.rs` -- `StringTokeniser`
- `vte:src/parser-osc.hh` -> `src/parser/osc.rs`
- `vte:src/parser-reply.hh` -> `src/parser/builder.rs` -- the replies' kinds and forms
- `vte:src/parser-seq.py` -> `src/parser/commands.rs` -- generated from VTE's `src/parser-seq.py` (`data/vte/parser-seq.py`, byte for byte) and `data/added-sequences.tsv` by `atomos_conformance::terminal_tables`, as VTE generates `parser-cmd.hh`, `parser-c01.hh`, `parser-esc.hh`, `parser-csi.hh`, `parser-dcs.hh` and `parser-sci.hh`; the sequences VTE compiles out as no-ops kept and marked
- `vte:src/parser-sgr.hh` -> `src/parser/sgr.rs`
- `vte:src/parser-string.hh` -> `src/parser/string.rs`
- `vte:src/parser.cc` -> `src/parser/charset.rs` -- `parse_host_escape` and `parse_charset_*`
- `vte:src/parser.cc` -> `src/parser/mod.rs` -- the parsing of a sequence's command from its kind, intermediates and final
- `vte:src/parser.hh` -> `src/parser/mod.rs` -- the state machine, the sequence and its parameters' readers
- `vte:src/ring.cc` -> `src/ring.rs` -- the writable rows and the hyperlinks' pool; the hyperlinks found by a hash map in constant time, and no scrollback store yet
- `vte:src/ring.hh` -> `src/ring.rs`
- `vte:src/sgr.hh` -> `src/terminal/reports.rs` -- the colour forms DECRQSS reports SGR in
- `vte:src/sgr.hh` -> `src/terminal/settings.rs` -- `collect_sgr_color`, the colours of SGR 38, 48 and 58
- `vte:src/tabstops.hh` -> `src/tabstops.rs`
- `vte:src/termprops.hh` -> `src/termprops.rs` -- the properties' types and values
- `vte:src/utf8.cc` -> `src/utf8.rs` -- Bjoern Hoehrmann's decoder (MIT) with VTE's rejecting states
- `vte:src/utf8.hh` -> `src/utf8.rs`
- `vte:src/uuid.cc` -> `src/termprops.rs` -- the reading of a UUID
- `vte:src/uuid.hh` -> `src/termprops.rs`
- `vte:src/vte.cc` -> `src/terminal/mod.rs` -- `Terminal`: its fields, the feeding of bytes (`process_incoming`), `insert_char`, `set_size` and `reset`
- `vte:src/vte.cc` -> `src/terminal/screen.rs` -- the screen's methods the handlers call
- `vte:src/vte.cc` -> `src/termprops.rs` -- `emit_pending_signals`, its properties
- `vte:src/vte/vteglobals.h` -> `src/termprops.rs` -- the built-in properties' names, `VTE_TERMPROP_*`
- `vte:src/vtedefines.hh` -> `src/cell.rs` -- the default colours' indices and the palette's size
- `vte:src/vtedefines.hh` -> `src/termprops.rs` -- `VTE_MAX_TERMPROP_NUM`
- `vte:src/vtegtk.cc` -> `src/termprops.rs` -- the built-in properties, `vte_install_termprop` and `vte_install_termprop_alias`
- `vte:src/vteinternal.hh` -> `src/terminal/mod.rs`
- `vte:src/vteinternal.hh` -> `src/terminal/screen.rs` -- the screen and the scrolling region
- `vte:src/vteinternal.hh` -> `src/termprops.rs` -- `reset_termprop`
- `vte:src/vterowdata.cc` -> `src/row.rs`
- `vte:src/vterowdata.hh` -> `src/row.rs`
- `vte:src/vteseq.cc` -> `src/terminal/cursor.rs` -- the handlers that move the cursor and set tab stops, and the C0 controls
- `vte:src/vteseq.cc` -> `src/terminal/dispatch.rs` -- the dispatch of each command to its handler, in parser-seq.py's order
- `vte:src/vteseq.cc` -> `src/terminal/edit.rs` -- the handlers that insert, delete, erase, scroll and repeat, and DEC's rectangles
- `vte:src/vteseq.cc` -> `src/terminal/osc.rs` -- the OSC handler: titles, colours, termprops, hyperlinks and shell integration
- `vte:src/vteseq.cc` -> `src/terminal/reports.rs` -- the reports: DA, DSR, DECRQM, DECRQSS, XTVERSION and the replies' writing
- `vte:src/vteseq.cc` -> `src/terminal/settings.rs` -- the handlers that set modes, margins, character sets and renditions, save and restore the cursor, and reset
- `vte:src/vteseq.cc` -> `src/terminal/window.rs` -- the window's handlers, the title stack and the kitty keyboard protocol's flags
- `vte:src/vteseq.cc` -> `src/termprops.rs` -- `parse_termprop` and `set_termprop_uri`
- `vte:src/vtetypes.cc` -> `src/colour/mod.rs` -- `vte::color::rgb::parse`
- `vte:src/vteunistr.cc` -> `src/cluster.rs` -- a cell's characters after its first, interned; the clusters of mode 2027 are atomos's addition
- own -> `src/lib.rs` -- the crate's root
