#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""rows.tsv beside it, made again from GLib and GtkSourceView by oracle.py.

Three kinds of row, each named in its first field:

- `casefold`, a text and GLib's folding of it;
- `fuzzy`, a text, a folded search, and GtkSourceView's score, `-` where it
  finds no match;
- `matches`, an item's title and subtitle, a search as typed, and the score
  GNOME Text Editor 51.0 gives the item, `-` where it does not match.

Where the port answers otherwise, the row holds the port's answer and its
last field says what upstream answers and why. A text is written as a
JSON string, every character beyond printable ASCII escaped.
"""

import importlib.util
import json
import pathlib

HERE = pathlib.Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location("oracle", HERE / "oracle.py")
ORACLE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(ORACLE)

FOLDED = [
    "",
    "ABC def",
    "Stra\u00dfe STRASSE",
    "\u03a3\u0391\u03a3 \u03c2",
    "\u0130stanbul",
    "\ufb01le \ufb03",
    "\u13a0\uab70",
    "\u00b5 \u017f \u1e9e",
    "\u01c5 \u01c4 \u01c6",
    "\u1f88 \u1f80",
    "\u0390",
]

FUZZY = [
    ("hello", "hlo"),
    ("hello", "hello"),
    ("Hello", "h"),
    ("hello", "H"),
    ("abc", "x"),
    ("", "a"),
    ("abc", ""),
    ("aXbxc", "xc"),
    ("text-editor", "ted"),
    ("hellO", "o"),
    ("hOello", "o"),
    ("readme.md", "rm"),
    ("\u00e9a", "a"),
    ("aaa", "aaaa"),
    ("ab", "ba"),
]

# The port's answers where upstream's differ, and why.
FUZZY_DEPARTURES = {
    ("\u65e5\u672c", "\u672c"): (
        6,
        "upstream: - (strchr takes the code point's low byte, a comma, and finds none)",
    ),
    ("a\u9000", "\u00e9"): (
        None,
        "upstream: 4 (strchr finds the low byte 0xE9 inside U+9000 and goes on mid-character)",
    ),
    ("a\u00e9", "\u00e9"): (
        2,
        "upstream: - (strchr looks for the byte 0xE9, which UTF-8 writes U+00E9 without)",
    ),
}

MATCHES = [
    ("notes.md", "~/Documents", "notes"),
    ("notes.md", "~/Documents", "md"),
    ("notes.md", "~/Documents", "doc"),
    ("notes.md", "~/Documents", "nts"),
    ("notes.md", "~/Documents", "~/do"),
    ("notes.md", "~/Documents", "NOTES"),
    ("notes.md", "~/Documents", "xyz"),
    ("notes.md", "~/Documents", ""),
    ("README", "~/src/project", "rdme"),
    ("README", "~/src/project", "sp"),
    ("Stra\u00dfe.txt", "~", "strasse"),
    ("Shopping list", "Draft", "draft"),
    ("a", "b", "ab"),
]

MATCH_DEPARTURES = {
    ("\u65e5\u672c.txt", "~", "\u672ct"): (
        12,
        "upstream: - (the fuzzy match looks for the low byte of U+672C)",
    ),
}


def escaped(text):
    """A text as a row writes it: a JSON string, every character beyond
    printable ASCII escaped."""
    return json.dumps(text)


def score(value):
    return "-" if value is None else str(value)


def main():
    rows = [
        "# GNOME Text Editor 51.0's open popover search, as GLib 2.84 and GtkSourceView 5",
        "# answer it (make-fixtures.py, oracle.py).",
        "# casefold\ttext\tfolded",
        "# fuzzy\thaystack\tneedle\tscore (\"-\": no match)\twhy the port departs",
        "# matches\ttitle\tsubtitle\tsearch\tscore (\"-\": no match)\twhy the port departs",
    ]
    for text in FOLDED:
        rows.append("\t".join(["casefold", escaped(text), escaped(ORACLE.casefold(text))]))
    for haystack, needle in FUZZY:
        rows.append("\t".join(
            ["fuzzy", escaped(haystack), escaped(needle), score(ORACLE.fuzzy(haystack, needle)), ""]
        ))
    for (haystack, needle), (port, why) in FUZZY_DEPARTURES.items():
        assert score(ORACLE.fuzzy(haystack, needle)) in why, (haystack, needle)
        rows.append("\t".join(["fuzzy", escaped(haystack), escaped(needle), score(port), why]))
    for title, subtitle, search in MATCHES:
        rows.append("\t".join([
            "matches",
            escaped(title),
            escaped(subtitle),
            escaped(search),
            score(ORACLE.matches(title, subtitle, search)),
            "",
        ]))
    for (title, subtitle, search), (port, why) in MATCH_DEPARTURES.items():
        assert score(ORACLE.matches(title, subtitle, search)) in why, (title, search)
        rows.append("\t".join(
            ["matches", escaped(title), escaped(subtitle), escaped(search), score(port), why]
        ))
    (HERE / "rows.tsv").write_text("\n".join(rows) + "\n")


if __name__ == "__main__":
    main()
