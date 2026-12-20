#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""GNOME Text Editor 51.0's src/editor-path.c, run on GLib and the C library.

Run as a program, it reads one JSON request a line on its standard input --
an object with `op` and `items` -- and writes a JSON list of answers, one
for each item, on its standard output:

- `build`: each item a list of path elements; GLib's `g_build_filename` of
  them.
- `expand`, `collapse`: each item `[path, home]`; `_editor_path_expand` or
  `_editor_path_collapse` of the path, the home directory being `home`.

`_editor_path_expand` and `_editor_path_collapse` are upstream's, line for
line, with `g_get_home_dir ()` handed in: `g_shell_quote`, `wordexp` with
`WRDE_NOCMD`, `g_path_is_absolute`, `g_build_filename`, `g_str_has_prefix`.
The libraries are Debian's GLib 2.84 and glibc, asked through ctypes.
make-fixtures.py beside it loads it to write rows.tsv.
"""

import ctypes
import json
import sys

GLIB = ctypes.CDLL("libglib-2.0.so.0")
GLIB.g_shell_quote.restype = ctypes.c_void_p
GLIB.g_shell_quote.argtypes = [ctypes.c_char_p]
GLIB.g_path_is_absolute.restype = ctypes.c_int
GLIB.g_path_is_absolute.argtypes = [ctypes.c_char_p]
GLIB.g_build_filename.restype = ctypes.c_void_p
GLIB.g_free.argtypes = [ctypes.c_void_p]
LIBC = ctypes.CDLL("libc.so.6")
WRDE_NOCMD = 4


class WordExpansion(ctypes.Structure):
    _fields_ = [
        ("we_wordc", ctypes.c_size_t),
        ("we_wordv", ctypes.POINTER(ctypes.c_char_p)),
        ("we_offs", ctypes.c_size_t),
    ]


LIBC.wordexp.restype = ctypes.c_int
LIBC.wordexp.argtypes = [ctypes.c_char_p, ctypes.POINTER(WordExpansion), ctypes.c_int]
LIBC.wordfree.argtypes = [ctypes.POINTER(WordExpansion)]


def taken(pointer):
    """A string GLib allocated, freed."""
    text = ctypes.string_at(pointer).decode()
    GLIB.g_free(pointer)
    return text


def build(elements):
    arguments = [ctypes.c_char_p(element.encode()) for element in elements]
    return taken(GLIB.g_build_filename(*arguments, ctypes.c_char_p(None)))


def expand(path, home):
    quoted = GLIB.g_shell_quote(path.encode())
    state = WordExpansion()
    result = LIBC.wordexp(ctypes.string_at(quoted), ctypes.byref(state), WRDE_NOCMD)
    GLIB.g_free(quoted)
    expanded = None
    if result == 0 and state.we_wordc > 0:
        expanded = state.we_wordv[0].decode()
    LIBC.wordfree(ctypes.byref(state))
    if expanded is None or not GLIB.g_path_is_absolute(expanded.encode()):
        # g_path_is_absolute (NULL) is false, and g_build_filename stops at
        # its NULL argument: a failed expansion is the home directory.
        expanded = build([home] if expanded is None else [home, expanded])
    return expanded


def collapse(path, home):
    expanded = expand(path, home)
    if expanded == home:
        return "~/"
    if expanded.startswith(home):
        return build(["~", expanded[len(home):]])
    return expanded


OPERATIONS = {
    "build": build,
    "expand": lambda pair: expand(*pair),
    "collapse": lambda pair: collapse(*pair),
}

if __name__ == "__main__":
    for request in sys.stdin:
        asked = json.loads(request)
        operation = OPERATIONS[asked["op"]]
        print(json.dumps([operation(item) for item in asked["items"]]), flush=True)
