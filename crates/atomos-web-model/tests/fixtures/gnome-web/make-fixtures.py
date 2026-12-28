#!/usr/bin/python3 -I
# SPDX-License-Identifier: Apache-2.0
#
# The GNOME Web profiles the importer's tests read, made by the writers
# GNOME Web itself writes with: its history by SQLite (Python's `sqlite3`,
# with GNOME Web 51's own `CREATE TABLE` statements and its pragmas), its
# bookmarks' values by GLib's GVariant (through GObject Introspection),
# each a `v` around `(xssxbas)` as GNOME Web's
# `src/bookmarks/ephy-bookmarks-export.c` builds it. GLib keeps its GVDB
# builder to itself, so the container around those values is laid here by
# GLib's `gvdb/gvdb-format.h`: a header, then each hash table with no bloom
# filter, one bucket, and its items. Run by hand where a test's expectation
# changes; its outputs are committed (CONTRIBUTING §5d rule 32), and so is
# the seed it writes for the fuzz target read_gnome_web_history.

import os
import sqlite3
import struct
import sys

import gi

gi.require_version("GLib", "2.0")
from gi.repository import GLib  # noqa: E402

HERE = os.path.dirname(os.path.abspath(sys.argv[0]))


def bookmark(added, title, identity, tags, big_endian=False):
    value = GLib.Variant("v", GLib.Variant("(xssxbas)", (added, title, identity, 0, False, tags)))
    if big_endian:
        value = value.byteswap()
    return value.get_data_as_bytes().get_data()


class File:
    def __init__(self, big_endian):
        self.data = bytearray(24)
        self.big_endian = big_endian

    def put(self, data, align=8):
        while len(self.data) % align:
            self.data.append(0)
        start = len(self.data)
        self.data += data
        return start, len(self.data)

    def table(self, items):
        # items: (name, kind, (start, end))
        keys = []
        for name, _, _ in items:
            keys.append(self.put(name.encode(), 1))
        header = struct.pack("<II", 0, 1) + struct.pack("<I", 0)
        body = b""
        for (name, kind, (start, end)), (key_start, key_end) in zip(items, keys):
            body += struct.pack(
                "<IIIHcBII", 0, 0xFFFFFFFF, key_start, key_end - key_start, kind, 0, start, end
            )
        return self.put(header + body, 4)

    def finish(self, root):
        signature = b"raVGtnai" if self.big_endian else b"GVariant"
        self.data[0:24] = signature + struct.pack("<IIII", 0, 0, root[0], root[1])
        return bytes(self.data)


def bookmarks_file(path, big_endian=False):
    f = File(big_endian)
    rows = [
        ("https://www.gnome.org/", 1_700_000_000_000_000, "GNOME", "a1", ["Favorites"]),
        ("https://example.org/news", 1_700_000_100_000_000, "News & more", "a2", ["Reading", "Work"]),
        ("https://example.org/untitled", 1_700_000_200_000_000, "", "a3", []),
    ]
    values = []
    for address, added, title, identity, tags in rows:
        values.append((address, b"v", f.put(bookmark(added, title, identity, tags, big_endian))))
    marks = f.table(values)
    tags = f.table([(tag, b"\0", (0, 0)) for tag in ["Favorites", "Reading", "Work", "Unused"]])
    root = f.table([("bookmarks", b"H", marks), ("tags", b"H", tags)])
    with open(path, "wb") as out:
        out.write(f.finish(root))


def history_file(path, pinned_later=False):
    if os.path.exists(path):
        os.remove(path)
    db = sqlite3.connect(path)
    db.execute("PRAGMA main.journal_mode=WAL")
    db.execute(
        "CREATE TABLE hosts (id INTEGER PRIMARY KEY,url LONGVARCAR,title LONGVARCAR,"
        "visit_count INTEGER DEFAULT 0 NOT NULL,zoom_level REAL DEFAULT 0.0)"
    )
    urls = (
        "CREATE TABLE urls (id INTEGER PRIMARY KEY,"
        "host INTEGER NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,"
        "url LONGVARCAR,title LONGVARCAR,sync_id LONGVARCAR,"
        "visit_count INTEGER DEFAULT 0 NOT NULL,typed_count INTEGER DEFAULT 0 NOT NULL,"
        "last_visit_time INTEGER,thumbnail_update_time INTEGER DEFAULT 0,"
        "hidden_from_overview INTEGER DEFAULT 0"
    )
    db.execute(urls + (")" if pinned_later else ",pinned INTEGER DEFAULT 0 NOT NULL)"))
    db.execute(
        "CREATE TABLE visits (id INTEGER PRIMARY KEY,"
        "url INTEGER NOT NULL REFERENCES urls(id) ON DELETE CASCADE,"
        "visit_time INTEGER NOT NULL,visit_type INTEGER NOT NULL,referring_visit INTEGER)"
    )
    db.execute("INSERT INTO hosts (url, title) VALUES ('https://example.org', 'example.org')")
    for number in range(1, 301):
        title = "x" * 10_000 if number == 7 else ("" if number == 8 else f"Page {number}")
        db.execute(
            "INSERT INTO urls (id, host, url, title, typed_count, last_visit_time) VALUES (?, 1, ?, ?, 0, 0)",
            (number, f"https://example.org/page/{number}", title),
        )
    if pinned_later:
        db.execute("ALTER TABLE urls ADD COLUMN pinned INTEGER DEFAULT 0 NOT NULL")
    for number in range(1, 2001):
        page = (number - 1) % 300 + 1
        kind = 2 if number % 10 == 0 else (8 if number % 10 == 5 else 1)
        db.execute(
            "INSERT INTO visits (url, visit_time, visit_type) VALUES (?, ?, ?)",
            (page, 1_700_000_000_000_000 + number * 1_000_000, kind),
        )
    # A visit of a page the table of addresses does not hold.
    db.execute("PRAGMA foreign_keys=OFF")
    db.execute("INSERT INTO visits (url, visit_time, visit_type) VALUES (999, 1, 1)")
    db.commit()
    db.close()


def small_history(path):
    # The seed of the fuzz target read_gnome_web_history: GNOME Web's two
    # tables on pages of 512 bytes, a title long enough for an overflow
    # page, a typed visit, one from a bookmark and one of no page.
    if os.path.exists(path):
        os.remove(path)
    db = sqlite3.connect(path)
    db.execute("PRAGMA page_size=512")
    db.execute("PRAGMA main.journal_mode=WAL")
    db.execute(
        "CREATE TABLE urls (id INTEGER PRIMARY KEY,url LONGVARCAR,title LONGVARCAR,"
        "visit_count INTEGER DEFAULT 0 NOT NULL)"
    )
    db.execute(
        "CREATE TABLE visits (id INTEGER PRIMARY KEY,url INTEGER NOT NULL,"
        "visit_time INTEGER NOT NULL,visit_type INTEGER NOT NULL)"
    )
    for number, title in [(1, "Page"), (2, "y" * 700), (3, "")]:
        db.execute("INSERT INTO urls (id, url, title) VALUES (?, ?, ?)", (number, f"https://a.example/{number}", title))
    for page, kind in [(1, 1), (2, 2), (3, 8), (1, 1), (9, 1)]:
        db.execute("INSERT INTO visits (url, visit_time, visit_type) VALUES (?, 1700000000000000, ?)", (page, kind))
    db.commit()
    db.close()



def endless_payload(source, path):
    # The seed of a cell whose payload's length is the most a varint of
    # nine bytes says, 2^64 - 1: the first cell of the table urls, on the
    # second page of the small history, its length made nine bytes of 0xff.
    with open(source, "rb") as small:
        data = bytearray(small.read())
    page = 512
    cell = page + int.from_bytes(data[page + 8 : page + 10], "big")
    data[cell : cell + 9] = b"\xff" * 9
    with open(path, "wb") as out:
        out.write(bytes(data))
bookmarks_file(os.path.join(HERE, "bookmarks.gvdb"))
bookmarks_file(os.path.join(HERE, "bookmarks-big-endian.gvdb"), big_endian=True)
history_file(os.path.join(HERE, "ephy-history.db"))
history_file(os.path.join(HERE, "ephy-history-altered.db"), pinned_later=True)
SEEDS = os.path.join(HERE, "..", "..", "..", "..", "..", "fuzz", "corpus", "read_gnome_web_history")
small_history(os.path.join(SEEDS, "small.db"))
endless_payload(os.path.join(SEEDS, "small.db"), os.path.join(SEEDS, "endless-payload.db"))
