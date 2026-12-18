#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""The open popover's search as GNOME Text Editor 51.0 decides it.

Run as a program, it reads one JSON request a line on its standard input --
an object with `op` and `items` -- and writes a JSON list of answers, one
for each item, on its standard output:

- `casefold`: each item a text; GLib's `g_utf8_casefold` of it.
- `toupper`: each item a code point; GLib's `g_unichar_toupper` of it.
- `assigned`: each item a code point; whether GLib's Unicode assigns it
  (`g_unichar_type` is not `G_UNICODE_UNASSIGNED`).
- `fuzzy`: each item `[haystack, needle]`; GtkSourceView 5's
  `gtk_source_completion_fuzzy_match`, its score or null.
- `matches`: each item `[title, subtitle, search]`; what
  `_editor_sidebar_item_matches` (src/editor-sidebar-item.c:557) answers
  for an item of that title and subtitle and a search folded as the open
  popover folds it, its score or null.

The libraries are Debian's: GLib 2.84 and GtkSourceView 5.16, asked through
ctypes. make-fixtures.py beside it loads it to write rows.tsv.
"""

import ctypes
import json
import sys

GLIB = ctypes.CDLL("libglib-2.0.so.0")
GLIB.g_utf8_casefold.restype = ctypes.c_void_p
GLIB.g_utf8_casefold.argtypes = [ctypes.c_char_p, ctypes.c_ssize_t]
GLIB.g_free.argtypes = [ctypes.c_void_p]
GLIB.g_unichar_toupper.restype = ctypes.c_uint32
GLIB.g_unichar_toupper.argtypes = [ctypes.c_uint32]
GLIB.g_unichar_type.restype = ctypes.c_int
GLIB.g_unichar_type.argtypes = [ctypes.c_uint32]
G_UNICODE_UNASSIGNED = 2
SOURCE_VIEW = ctypes.CDLL("libgtksourceview-5.so.0")
SOURCE_VIEW.gtk_source_completion_fuzzy_match.restype = ctypes.c_int
SOURCE_VIEW.gtk_source_completion_fuzzy_match.argtypes = [
    ctypes.c_char_p,
    ctypes.c_char_p,
    ctypes.POINTER(ctypes.c_uint),
]


def casefold(text):
    pointer = GLIB.g_utf8_casefold(text.encode(), -1)
    folded = ctypes.string_at(pointer).decode()
    GLIB.g_free(pointer)
    return folded


def fuzzy(haystack, needle):
    score = ctypes.c_uint(0)
    found = SOURCE_VIEW.gtk_source_completion_fuzzy_match(
        haystack.encode(), needle.encode(), ctypes.byref(score)
    )
    return score.value if found else None


def matches(title, subtitle, search):
    """_editor_sidebar_item_matches, line for line, with the search folded
    as on_search_entry_changed_cb (src/editor-open-popover.c:122) folds it;
    an empty search is none, which matches with the score 0."""
    if not search:
        return 0
    search = casefold(search).encode()
    best = None
    for keyword in (casefold(title).encode(), casefold(subtitle).encode()):
        if keyword.startswith(search):
            return 0
        if search in keyword:
            return 1
        score = fuzzy(keyword.decode(), search.decode())
        if score is not None:
            best = score + 2 if best is None else min(best, score + 2)
    return best


OPERATIONS = {
    "casefold": casefold,
    "toupper": GLIB.g_unichar_toupper,
    "assigned": lambda code: GLIB.g_unichar_type(code) != G_UNICODE_UNASSIGNED,
    "fuzzy": lambda pair: fuzzy(*pair),
    "matches": lambda triple: matches(*triple),
}

if __name__ == "__main__":
    for request in sys.stdin:
        asked = json.loads(request)
        operation = OPERATIONS[asked["op"]]
        print(json.dumps([operation(item) for item in asked["items"]]), flush=True)
