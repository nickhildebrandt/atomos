#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""rows.tsv beside it, made again from Pango by oracle.py beside it.

Each row is a text and what the statistics count of it, as Pango's
attributes say when they are read one for each character; where GNOME Text
Editor 51.0's worker counts otherwise, the row says what it counts and why
the port does not. A text is written as a JSON string, every character
beyond printable ASCII escaped.

Thai is not among the texts: Pango finds its words with libthai's
dictionary, which the port does not (tests/statistics.rs says what it counts
instead).
"""

import importlib.util
import json
import pathlib

HERE = pathlib.Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location("oracle", HERE / "oracle.py")
ORACLE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(ORACLE)

TEXTS = [
    "",
    "a",
    "a\n",
    "\n",
    "\n\n",
    "a\nb",
    "one two  three",
    "don't stop",
    "e-mail, U.S.A. and 3.14",
    "foo_bar a1b 42nd",
    "tab\tand\x0cfeed",
    "vertical\x0btab",
    "a\r\nb\r\n",
    "a\rb",
    "a\r",
    "caf\u00e9 cafe\u0301",
    "Silben\u00adtrennung",
    "x\u200cy \u200ca",
    "\u0301a",
    "\u03b1\u03b2\u03b3 \u03b4\u03b5\u03b6 \u03b7\u03b8\nx \u00e9\u00e9",
    "x y z w\n\u00e9\u00e9\u00e9",
    "\u65e5\u672c\u8a9e\u3072\u3089\u304c\u306a\u30ab\u30bf\u30ab\u30ca",
    "\u3072\u3089\u30ab\u30bf",
    "\u30ab\u30bf\u3072\u3089",
    "\u2f00\u3072\u2f01x",
    "1\u3072",
    "\u2160\u2161 \u24b6\u24b7",
    "$100 \u20ac5",
    "no\u00a0break\u3000ideographic\u2028line\u2029paragraph",
    "\u0645\u0631\u062d\u0628\u0627 \u0628\u0627\u0644\u0639\u0627\u0644\u0645",
    "\u043f\u0440\u0438\u0432\u0435\u0442, \u043c\u0438\u0440!",
    "emoji \U0001f600 here",
    "  leading and trailing  ",
]


def escaped(text):
    """A text as a row writes it: a JSON string, every character beyond
    printable ASCII escaped."""
    return json.dumps(text)


def written(counts):
    return "/".join(str(counts[key]) for key in ("characters", "lines", "spaces", "words"))


def why(port, upstream, text):
    reasons = []
    if port["spaces"] != upstream["spaces"] and "\r\n" in text:
        reasons.append("upstream counts a CRLF line end as one space")
    if any(ord(character) > 127 for character in text) and port != upstream:
        reasons.append("upstream reads a line's attributes by bytes, past its characters")
    return "; ".join(reasons)


def main():
    rows = [
        "# What GNOME Text Editor 51.0's statistics count, as Pango 1.56 says when its",
        "# attributes are read one for each character (make-fixtures.py, oracle.py).",
        "# text\tcharacters\tlines\tspaces\twords\tupstream (characters/lines/spaces/words, \"-\": the same)\twhy",
    ]
    for text in TEXTS:
        port = ORACLE.port(text)
        upstream = ORACLE.upstream(text)
        rows.append("\t".join([
            escaped(text),
            str(port["characters"]),
            str(port["lines"]),
            str(port["spaces"]),
            str(port["words"]),
            "-" if port == upstream else written(upstream),
            why(port, upstream, text) if port != upstream else "",
        ]))
    (HERE / "rows.tsv").write_text("\n".join(rows) + "\n")


if __name__ == "__main__":
    main()
