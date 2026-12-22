#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""rows.tsv beside it, made again from upstream's src/editor-path.c as
oracle.py runs it on GLib and the C library.

Each row is `collapse` or `expand`, a path, a home directory, and the
answer, each a JSON string. Where the port answers otherwise, the row
holds the port's answer, and its last field says what upstream answers and
why.
"""

import importlib.util
import json
import pathlib

HERE = pathlib.Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location("oracle", HERE / "oracle.py")
ORACLE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(ORACLE)

HOME = "/home/ann"

CASES = [
    ("collapse", "/home/ann", HOME),
    ("collapse", "/home/ann/", HOME),
    ("collapse", "/home/ann/notes", HOME),
    ("collapse", "/home/ann/notes/", HOME),
    ("collapse", "/home/ann//notes", HOME),
    ("collapse", "/etc/fstab", HOME),
    ("collapse", "/", HOME),
    ("collapse", "/home", HOME),
    ("collapse", "notes", HOME),
    ("collapse", "", HOME),
    ("collapse", "/home/ann/it's here", HOME),
    ("collapse", "/home/ann/$HOME", HOME),
    ("collapse", "/home/ann/a b/c", HOME),
    ("collapse", "/home/ann/notes", "/home/ann/"),
    ("collapse", "/home/ann/", "/home/ann/"),
    ("collapse", "/home/ann//", HOME),
    ("collapse", "/home/ann//notes", "/home/ann/"),
    ("collapse", "/etc", "/"),
    ("collapse", "/", "/"),
    ("expand", "/etc", HOME),
    ("expand", "notes", HOME),
    ("expand", "notes/", HOME),
    ("expand", "", HOME),
    ("expand", "~bob/x", HOME),
    ("expand", "a//b", "/home/ann/"),
]

# Why the port matches a home directory written with trailing separators
# by its name, without them.
BY_NAME = (
    "a home directory is matched by its name, without its trailing separators, "
    "and what follows the name is kept, so that a collapsed path collapses to itself"
)

# The port's answers where upstream's differ, and why.
DEPARTURES = {
    ("collapse", "/home/annabel/x", HOME): (
        "/home/annabel/x",
        "a home directory is a path's prefix only where a separator follows it",
    ),
    ("collapse", "/home/anna", HOME): (
        "/home/anna",
        "a home directory is a path's prefix only where a separator follows it",
    ),
    ("collapse", "~/notes", HOME): ("~/notes", "~ is expanded before the path is collapsed"),
    ("collapse", "~", HOME): ("~/", "~ is expanded before the path is collapsed"),
    ("expand", "~/notes", HOME): ("/home/ann/notes", "~ is expanded; upstream's quotes kept it"),
    ("expand", "~", HOME): ("/home/ann", "~ is expanded; upstream's quotes kept it"),
    ("expand", "~/", HOME): ("/home/ann/", "~ is expanded; upstream's quotes kept it"),
    ("collapse", "/etc", ""): ("/etc", "an empty home directory collapses nothing"),
    ("collapse", "/home/ann", "/home/ann/"): ("~/", BY_NAME),
    ("collapse", "/home/ann//", "/home/ann/"): ("~//", BY_NAME),
    ("collapse", "/home/ann///", "/home/ann/"): ("~///", BY_NAME),
    ("collapse", "/home/ann/notes", "/home/ann//"): ("~/notes", BY_NAME),
    ("collapse", "~///", "/home/ann/"): ("~///", "~ is expanded before the path is collapsed"),
    ("expand", "'quoted", HOME): (
        "/home/ann/'quoted",
        "glibc's wordexp splits the quoted path into an empty word and the rest",
    ),
}


def main():
    rows = [
        "# GNOME Text Editor 51.0's src/editor-path.c, run on GLib 2.84 (make-fixtures.py, oracle.py).",
        "# operation\tpath\thome\tanswer\twhy the port departs",
    ]
    for operation, path, home in CASES:
        answer = getattr(ORACLE, operation)(path, home)
        rows.append("\t".join(
            [operation, json.dumps(path), json.dumps(home), json.dumps(answer), ""]
        ))
    for (operation, path, home), (port, why) in DEPARTURES.items():
        upstream = getattr(ORACLE, operation)(path, home)
        assert upstream != port, (operation, path, home)
        rows.append("\t".join([
            operation, json.dumps(path), json.dumps(home), json.dumps(port),
            "upstream: %s (%s)" % (json.dumps(upstream), why),
        ]))
    (HERE / "rows.tsv").write_text("\n".join(rows) + "\n")


if __name__ == "__main__":
    main()
