#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
#
# VTE 0.80.1's command tables -- parser-c01.hh, parser-cmd.hh, parser-csi.hh,
# parser-dcs.hh, parser-esc.hh and parser-sci.hh, and the list of their
# handlers, parser-cmd-handlers.hh, which parser-cat does not read -- as
# VTE's build makes them (src/meson.build, `parser-seq`): VTE's own
# generator, the crate's data/vte/parser-seq.py, carried byte for byte,
# writes them here, and this script records each table's SHA-256 beside
# the generator's in made.tsv, which tests/sources.rs holds the tables and
# the generator to. Run by hand when that file changes; the tables it
# writes and their record are committed, and the oracle tests of
# tests/parser.rs build VTE's parser-cat with them. Nothing builds or runs
# this.

set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
generator="data/vte/parser-seq.py"
python3 -I "$here/../../../../$generator" --destdir "$here"
made="$(sha256sum "$here/../../../../$generator" | cut -d' ' -f1)"
{
    printf '# The tables VTE 0.80.1'"'"'s generator, the crate'"'"'s %s, wrote here\n' "$generator"
    printf '# (make-fixtures.sh, which writes this record too). Tab-separated: the\n'
    printf '# table, beside this record; the generator, from the crate'"'"'s directory;\n'
    printf '# the generator'"'"'s SHA-256 when it wrote the table; the table'"'"'s SHA-256.\n'
    for table in "$here"/*.hh; do
        printf '%s\t%s\t%s\t%s\n' "$(basename "$table")" "$generator" "$made" \
            "$(sha256sum "$table" | cut -d' ' -f1)"
    done
} > "$here/made.tsv"
