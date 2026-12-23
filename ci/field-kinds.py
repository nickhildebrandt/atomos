#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""The field table of the contract stage (docs/schema/rules.md, "Defaults
and absence"; docs/schema/fields.md).

Every field a file can write is of one kind, and its kind decides what its
absence means. `docs/schema/fields.md` is the table: a section for each file
a person writes -- `## A machine's file`, `## The project file` -- and in
each one row per field, as the schema's walk (`schema_fields` in
ci/legacy.sh) names it for that file, with its kind and what its absence
means. This holds the table to the schema and to the rules:

- **One row per field, in its file's section.** Every path the walk finds
  for a file is a row of that file's section, once; every row is a path the
  walk finds there; the rows are in the walk's order, so that a new field
  has one place. A path both files write -- `tests.on` -- is a row of each.
- **A kind of the rules'.** `identity`, `fact`, `choice`, `standard`,
  `opening`, `narrowing`, `derived` or `tuning` for a field that holds a
  value; `list`, `feature`, `part` or `settings` for one that holds others
  (D1); `record` for what
  atomos's own commands write and sign; `removed` for a key the language
  once had and whose function left it (Q-331), which a file never writes:
  its absence is nothing, and its row says it is refused wherever it is
  written. A field that holds others is of a container's kind, and one that
  holds a value of a value's.
- **One kind for one leaf name** (S-CLASS-13), across both files:
  `reachable_from` is an opening wherever it is written, `address` a fact.
  A leaf that holds others in one place and a value in another is two
  words in one; among the fields that hold a value, the kinds are compared
  -- a block's kind is what its absence means as a block, so `list`,
  `feature` and `settings` may differ -- with an opening and its narrowing
  one kind, the two sides of who reaches what (`ports`: a route's narrows,
  a service's opens).
  Apart are a record, which no person writes; a removed key, which names
  nothing there is; a reference named, by P3, for the list it refers to,
  in a block that encloses it (`dns.allowances.networks`, the names of
  `networks`); and a test's kind key -- a row of `tests` whose absence
  reads `none: a kind of test, ...` -- which names the property the test
  asks of rather than setting it
  (`tests.dhcp` beside `networks.dhcp`); a test's other fields, `port`,
  `timeout`, `on`, are compared like any.
- **Required is said, and why.** A field the schema reads with no default
  says `Refused:` and why it must be written; one with a default says what
  its absence means, and never begins with a refusal, in any case.
- **A choice is written where it applies (D7).** Its row's absence begins
  `choice-not-written` and says where it applies: `validate` refuses it
  there, all at once, with the line to copy -- whether the reader takes the
  field as optional and the choices' settling refuses it, or the block it
  is the one field of requires it. Only a choice, an opening and a block
  are refused so; a `standard` is never refused, its absence the standard.
- **Only what cannot be guessed is required (D4).** An identity always is.
  A `choice`, `derived`, `narrowing`, `tuning` or `opening` field never is,
  but where it is the one field of its block, which a file writes to say it
  (D1: a block written empty is refused) -- a removed key beside it is no
  field of the block's. No field of a `settings` block is required: its
  absence is its block's default.
- **Nor required in some places alone.** A `standard`, `derived`,
  `narrowing` or `tuning` field whose absence is an answer atomos gives
  cannot be
  refused where it is absent: a row of one of those kinds whose absence
  says `refused` anywhere is a field atomos cannot always guess, and so a
  fact (`machines.site`: the one site, refused where there are several).
  An opening's absence is that nothing is reached; where that leaves its
  block doing nothing, the block is refused (§11b), and its row says so.

    python3 -I ci/field-kinds.py check <fields.md>   < walk (file TAB path TAB required|optional)

prints one line per finding, `FAIL\t<why>`, and exits 1 where there is
one, 0 where there is none, 2 where it cannot read what it is to check.
It holds itself to its breakers first: each a table broken one way, which
it must refuse.
"""

import re
import sys

VALUES = {"identity", "fact", "choice", "standard", "opening", "narrowing", "derived", "tuning"}
CONTAINERS = {"list", "feature", "part", "settings"}
RECORD = "record"
# A key the language once had and whose function left it (Q-331): never
# written, so never required, and its absence nothing.
REMOVED = "removed"
KINDS = VALUES | CONTAINERS | {RECORD, REMOVED}
# What a removed key's row says of its absence: nothing, and that the key
# is refused wherever it is written.
REMOVED_SAID = "none: refused wherever it is written"

# Kinds whose absence always has an answer (D2, D3, D8; an opening's is
# that nothing is reached): never required, but as the one field of a
# block written for it.
GUESSED = {"choice", "standard", "derived", "narrowing", "tuning", "opening"}
# The kinds a leaf name may share: an opening and the narrowing of one.
FAMILY = {"narrowing": "opening"}
# Kinds whose absence is an answer atomos gives: never refused, anywhere.
ANSWERED = GUESSED - {"opening", "choice"}
# What a choice's row says of its absence (D7): refused where it applies,
# and where that is. A choice is never answered; an opening or a block may
# be refused so where what it holds is a choice.
CHOICE_SAID = "choice-not-written"
REFUSED_AS_A_CHOICE = {"choice", "opening"} | CONTAINERS
# What a test's kind key says of its absence: one of several sources of a
# test, exactly one written (docs/schema/rules.md), apart in the one-kind
# rule.
TEST_KIND = "none: a kind of test"
ROW = re.compile(r"^\| `([a-z0-9_.]+)` \| ([a-z]+) \| (.+?) \|\s*$")
# Each file's section of the table, by its heading.
SECTIONS = {"## A machine's file": "machine", "## The project file": "project"}


def rows_of(text):
    """The table's rows: (file, path, kind, absent), in their order, each
    of the section it stands in."""
    out, file = [], None
    for line in text.splitlines():
        if line.startswith("## "):
            file = SECTIONS.get(line.strip())
            continue
        m = ROW.match(line)
        if m and file:
            out.append((file,) + m.groups())
    return out


def refused(absent):
    """Whether a row says its field must be written: always, or where it
    applies, as a choice is (D7)."""
    return absent.lower().startswith("refused") or absent.startswith(CHOICE_SAID)


def as_a_choice(absent):
    """Whether a row says its field is a choice refused where it applies."""
    return absent.startswith(CHOICE_SAID)


def test_kind(path, absent):
    """Whether a row is a test's kind key."""
    return path.startswith("tests.") and absent.startswith(TEST_KIND)


def parent(path):
    return path.rsplit(".", 1)[0] if "." in path else ""


def leaf_of(path):
    return path.rsplit(".", 1)[-1]


def compared(rows):
    """The rows the one-kind rule compares, by leaf name: every row but a
    record, a removed key, a test's kind key, and a reference named, by P3,
    for the list it refers to -- a value whose leaf is that of a list
    declared in a block that encloses it, or at the file's top
    (`dns.allowances.networks`, the names of `networks`): one word for one
    thing, said where it is declared."""
    lists = {(file, path) for file, path, kind, _ in rows if kind in CONTAINERS}
    out = {}
    for row in rows:
        file, path, kind, absent = row
        if kind in (RECORD, REMOVED) or test_kind(path, absent):
            continue
        leaf, above = leaf_of(path), parent(path)
        scopes = []
        while above:
            above = parent(above)
            scopes.append(above)
        if kind in VALUES and any(
            (file, f"{scope}.{leaf}" if scope else leaf) in lists for scope in scopes
        ):
            continue
        out.setdefault(leaf, []).append(row)
    return out


def findings(walk, rows):
    """What is wrong with `rows` against `walk`, a list of (file, path,
    required)."""
    out = []
    required = {(file, path): need for file, path, need in walk}
    for file in sorted({file for file, _, _ in walk} | {row[0] for row in rows}):
        order = [path for f, path, _ in walk if f == file]
        written = [path for f, path, _, _ in rows if f == file]
        for path in order:
            if written.count(path) != 1:
                out.append(f"{file}: {path}: {written.count(path)} rows, where a field has one")
        for path in written:
            if path not in order:
                out.append(f"{file}: {path}: a row for no field the schema reads there")
        if [p for p in written if p in order] != [p for p in order if p in written]:
            out.append(f"{file}: the rows are not in the walk's order, which is the schema's paths sorted")
    for file, path, kind, absent in rows:
        if (file, path) not in required:
            continue
        need = required[(file, path)]
        order = [p for f, p, _ in walk if f == file]
        holds = any(other.startswith(path + ".") for other in order)
        where = f"{file}: {path}"
        if kind not in KINDS:
            out.append(f"{where}: `{kind}` is no kind of the rules'")
            continue
        if kind != RECORD and holds != (kind in CONTAINERS):
            out.append(
                f"{where}: `{kind}` for a field that "
                + ("holds others: list, feature or settings" if holds else "holds a value")
            )
        if kind == REMOVED and (need or not absent.startswith(REMOVED_SAID)):
            out.append(f"{where}: a removed key is never required, and its row says `{REMOVED_SAID}` and why")
        said = refused(absent)
        if kind == "choice" and not as_a_choice(absent):
            out.append(f"{where}: a choice, and its row does not say `{CHOICE_SAID}` and where it applies (D7)")
        if as_a_choice(absent) and kind not in REFUSED_AS_A_CHOICE:
            out.append(f"{where}: `{CHOICE_SAID}` for a {kind}, which is no choice's")
        if need and not said:
            out.append(f"{where}: required, and its row does not say `Refused:` and why")
        if not need and said and not as_a_choice(absent):
            out.append(f"{where}: has a default, and its row begins with a refusal")
        if said and len(absent.split()) < 4:
            out.append(f"{where}: `Refused:` without a reason")
        if kind == "identity" and not need:
            out.append(f"{where}: an identity is always required, as nothing names the entry otherwise")
        gone = {p for f, p, k, _ in rows if f == file and k == REMOVED}
        siblings = [
            p for p in order if parent(p) == parent(path) and "." in p and p != path and p not in gone
        ]
        if need and kind in GUESSED and (not parent(path) or siblings):
            out.append(f"{where}: a {kind} field is never required (D4) but as the one field of its block")
        if not need and kind in ANSWERED and "refused" in absent.lower():
            out.append(
                f"{where}: a {kind} field refused where it is absent, which its kind never is: "
                "required in some places, it is a fact"
            )
        container = next((r for r in rows if r[0] == file and r[1] == parent(path)), None)
        if need and container and container[2] == "settings":
            out.append(f"{where}: a field of a settings block is required, and a settings block's fields all have defaults")
    known = {(file, path) for file, path, _ in walk}
    for leaf, same in sorted(compared([row for row in rows if row[:2] in known]).items()):
        said = {(kind, f"{file}: {path}") for file, path, kind, _ in same}
        values = {FAMILY.get(kind, kind) for kind, _ in said if kind in VALUES}
        holds = any(kind in CONTAINERS for kind, _ in said)
        if len(values) > 1 or (values and holds):
            out.append(
                f"`{leaf}` is of more than one kind: "
                + ", ".join(f"{where} {kind}" for kind, where in sorted(said, key=lambda k: k[1]))
            )
    return out


def breakers(walk, rows):
    """The table broken one way at a time: each must be refused."""
    first, rest = rows[0], rows[1:]
    leaf = next(row for row in rows if row[2] in VALUES and not refused(row[3]))
    needed = next(row for row in rows if row[3].lower().startswith("refused"))
    swap = lambda row, new: [new if r == row else r for r in rows]
    yield "a field without its row", rest
    yield "a row twice", rows + [first]
    yield "a row of no field", rows + [(first[0], "no.such.field", "fact", "none")]
    yield "a row in the other file's section", swap(first, ("project" if first[0] == "machine" else "machine",) + first[1:])
    yield "the rows out of order", rest + [first]
    yield "a kind of nobody's", swap(leaf, leaf[:2] + ("setting", leaf[3]))
    yield "a value's field as a list", swap(leaf, leaf[:2] + ("list", leaf[3]))
    yield "a required field without its reason", swap(needed, needed[:3] + ("none",))
    yield "a default said as required", swap(leaf, leaf[:3] + ("Refused: it must be written",))
    yield "a default said as required, in lower case", swap(leaf, leaf[:3] + ("refused: it must be written",))
    yield "a reason of no words", swap(needed, needed[:3] + ("Refused: yes",))
    choice = next((r for r in rows if r[2] == "choice"), None)
    if choice:
        yield "a choice said to have a default", swap(choice, choice[:3] + ("none",))
    fact = next((r for r in rows if r[2] == "fact" and not refused(r[3])), None)
    if fact:
        yield "a fact refused as a choice", swap(fact, fact[:3] + (CHOICE_SAID + ": where it applies",))
    gone = next((r for r in rows if r[2] == REMOVED), None)
    if gone:
        yield "a removed key said to be absent as any", swap(gone, gone[:3] + ("none",))
    facts = [r for r in rows if refused(r[3]) and r[2] == "fact"]
    if facts:
        row = facts[0]
        yield "a required field said to be tuning", swap(row, row[:2] + ("tuning", row[3]))
        yield "a required field said to be an opening", swap(row, row[:2] + ("opening", row[3]))
    leaves = {leaf: [r for r in same if r[2] in VALUES] for leaf, same in compared(rows).items()}
    shared = next((same for same in leaves.values() if len(same) > 1), None)
    if shared:
        other = shared[1]
        yield "one leaf name of two kinds", swap(other, other[:2] + ("derived" if other[2] != "derived" else "fact", other[3]))
    # A value appended at the walk's end, under a block of no list's, named
    # as a list is elsewhere -- and as no value is: two words in one, and
    # that alone.
    roots = {r[1] for r in rows if r[2] in CONTAINERS and "." not in r[1]}
    groups = compared(rows)
    held = next(
        (
            r
            for r in rows
            if r[2] in CONTAINERS
            and "." in r[1]
            and leaf_of(r[1]) not in roots
            and all(o[2] in CONTAINERS for o in groups.get(leaf_of(r[1]), []))
        ),
        None,
    )
    if held:
        added = (held[0], "zz." + leaf_of(held[1]))
        yield "a leaf a list in one place and a value in another", (walk + [added + (False,)], rows + [added + ("fact", "none")])
    # A test's field that is not its kind key, its name given to a value of
    # another kind and to nothing else: compared like any.
    asked = next(
        (
            r
            for r in rows
            if r[1].startswith("tests.")
            and not test_kind(r[1], r[3])
            and r[2] in VALUES
            and r[2] != "identity"
            and {o[1] for o in groups.get(leaf_of(r[1]), [])} == {r[1]}
        ),
        None,
    )
    if asked:
        added = (asked[0], "zz." + leaf_of(asked[1]))
        other = "tuning" if FAMILY.get(asked[2], asked[2]) != "tuning" else "fact"
        yield "a test's field of two kinds", (walk + [added + (False,)], rows + [added + (other, "none")])
    # A field whose absence is an answer, said to be refused somewhere.
    required = {(f, p): n for f, p, n in walk}
    answered = next((r for r in rows if r[2] in ANSWERED and not required.get(r[:2], True)), None)
    if answered:
        yield "an answered field refused where it is absent", swap(answered, answered[:3] + (answered[3] + "; refused on a virtual machine",))
    settings = [r for r in rows if r[2] == "settings"]
    for block in settings:
        child = next((r for r in rows if r[0] == block[0] and parent(r[1]) == block[1] and r[2] in VALUES), None)
        if child:
            needs = [(f, p, True if (f, p) == child[:2] else n) for f, p, n in walk]
            broken = swap(child, child[:3] + ("Refused: written whenever the block is",))
            yield "a settings block with a required field", (needs, broken)
            break
    optional_names = [r for r in rows if r[2] == "identity"]
    if optional_names:
        row = optional_names[0]
        loose = [(f, p, False if (f, p) == row[:2] else n) for f, p, n in walk]
        yield "an identity with a default", (loose, swap(row, row[:3] + ("none, and the entry unnamed",)))


def main(argv):
    if len(argv) != 3 or argv[1] != "check":
        print(__doc__, file=sys.stderr)
        return 2
    try:
        text = open(argv[2], encoding="utf-8").read()
    except OSError as error:
        print(f"FAIL\t{argv[2]}: {error}")
        return 2
    walk = []
    for line in sys.stdin.read().splitlines():
        parts = line.split("\t")
        if len(parts) != 3 or parts[0] not in SECTIONS.values() or parts[2] not in ("required", "optional"):
            print(f"FAIL\tthe walk said {line!r}, not a file, a path and whether it is required")
            return 2
        walk.append((parts[0], parts[1], parts[2] == "required"))
    rows = rows_of(text)
    if not walk or not rows:
        print("FAIL\tno walk or no table to hold to each other")
        return 2
    unseen = []
    for name, broken in breakers(walk, rows):
        against, table = broken if isinstance(broken, tuple) else (walk, broken)
        if not findings(against, table):
            unseen.append(name)
    for name in unseen:
        print(f"FAIL\tthe breaker went unseen: {name}")
    found = findings(walk, rows)
    for finding in found:
        print(f"FAIL\t{finding}")
    return 1 if unseen or found else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
