#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""What Pango counts of a text, as GNOME Text Editor 51.0's statistics ask it.

Run as a program, it reads one JSON string a line on its standard input and
writes, for each, a JSON object on its standard output: `port`, what the
statistics count when Pango's attributes are read as Pango gives them --
one for each character, white space counted wherever it stands -- and
`upstream`, what src/editor-document-statistics.c's worker counts, its
array sized and read by bytes and its line ends counted by the byte after
the line. Each holds `characters`, `lines`, `spaces` and `words`. A
request that is a JSON object `{"unassigned": [code points]}` is answered
`{"unassigned": [...]}`: those of its code points GLib's Unicode leaves
unassigned (`g_unichar_type`), where the tree's newer version may class a
character Pango cannot.

The libraries are Debian's: GLib 2.84 and Pango 1.56, asked through ctypes.
make-fixtures.py beside it loads it to write rows.tsv.
"""

import ctypes
import json
import sys

PANGO = ctypes.CDLL("libpango-1.0.so.0")
PANGO.pango_language_from_string.restype = ctypes.c_void_p
PANGO.pango_language_from_string.argtypes = [ctypes.c_char_p]
PANGO.pango_get_log_attrs.argtypes = [
    ctypes.c_char_p,
    ctypes.c_int,
    ctypes.c_int,
    ctypes.c_void_p,
    ctypes.c_void_p,
    ctypes.c_int,
]
LANGUAGE = PANGO.pango_language_from_string(b"en")
GLIB = ctypes.CDLL("libglib-2.0.so.0")
GLIB.g_unichar_type.restype = ctypes.c_int
GLIB.g_unichar_type.argtypes = [ctypes.c_uint32]
# G_UNICODE_UNASSIGNED of GLib's GUnicodeType.
UNASSIGNED = 2
# PangoLogAttr is one guint32 of bit fields; is_white is its fourth bit and
# is_word_start its sixth.
IS_WHITE = 1 << 3
IS_WORD_START = 1 << 5


def lines_of(data):
    """The lines as upstream's LineReader gives them: each line's bytes and
    the byte after them, 0 for the end of the text."""
    position = 0
    while position < len(data):
        start = position
        end = data.find(b"\n", position)
        if end == -1:
            length = len(data) - start
            position = len(data)
        else:
            length = end - start
            if length > 0 and data[end - 1] == 13:
                length -= 1
            position = end + 1
        after = data[start + length] if start + length < len(data) else 0
        yield data[start:start + length], after


def port(text):
    """The statistics with Pango's attributes read one for each character,
    and both characters of a line's end counted as the white space each is."""
    data = text.encode()
    counts = {"characters": len(text), "lines": 0, "spaces": 0, "words": 0}
    for line, after in lines_of(data):
        counts["lines"] += 1
        counts["spaces"] += {10: 1, 13: 2}.get(after, 0)
        if not line:
            continue
        characters = len(line.decode())
        attributes = (ctypes.c_uint32 * (characters + 1))()
        PANGO.pango_get_log_attrs(line, len(line), 0, LANGUAGE, attributes, characters + 1)
        for value in attributes[:characters]:
            if value & IS_WHITE:
                counts["spaces"] += 1
            if value & IS_WORD_START:
                counts["words"] += 1
    return counts


def upstream(text):
    """The statistics as editor_document_statistics_worker counts them."""
    data = text.encode()
    counts = {"characters": len(text), "lines": 0, "spaces": 0, "words": 0}
    attributes = None
    capacity = 0
    for line, after in lines_of(data):
        counts["lines"] += 1
        if after in (10, 13):
            counts["spaces"] += 1
        if not line:
            continue
        if len(line) > capacity:
            attributes = (ctypes.c_uint32 * (len(line) + 1))()
            capacity = len(line)
        PANGO.pango_get_log_attrs(line, len(line), 0, LANGUAGE, attributes, len(line) + 1)
        for value in attributes[:len(line)]:
            if value & IS_WHITE:
                counts["spaces"] += 1
            if value & IS_WORD_START:
                counts["words"] += 1
    return counts


def unassigned(codes):
    """The code points of `codes` GLib's Unicode leaves unassigned."""
    return [code for code in codes if GLIB.g_unichar_type(code) == UNASSIGNED]


if __name__ == "__main__":
    for request in sys.stdin:
        asked = json.loads(request)
        if isinstance(asked, dict):
            print(json.dumps({"unassigned": unassigned(asked["unassigned"])}), flush=True)
        else:
            print(json.dumps({"port": port(asked), "upstream": upstream(asked)}), flush=True)
