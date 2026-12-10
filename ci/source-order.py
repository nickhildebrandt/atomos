# SPDX-License-Identifier: Apache-2.0
"""The order of what rustfmt leaves alone: derive lists and import groups
(CONTRIBUTING.md section 5d rules 24 and 25, findings S21 and S22).

rustfmt sorts the imports of one run and leaves a derive list as written: it
has no option that orders a derive, and the one that would group imports,
`group_imports = "StdExternalCrate"`, is unstable, which section 2 of
CONTRIBUTING.md rules out. So this script holds both, in the `format` stage.

`derives`: a derive lists the traits std can derive, in std's documented
order -- Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default --
then serde's Serialize, Deserialize; then every other crate's derive (clap's
Parser, Args, Subcommand, ValueEnum; zeroize's Zeroize, ZeroizeOnDrop), in
the alphabetical order of its name, the path before it not counted; then the
error derive, `thiserror::Error` or `Error`, last. A derive inside a
`cfg_attr` is a list of its own and is held to the same order. With `--fix`
each list is rewritten in place, every name moved into the slot its order
gives it, so that the separators and lines rustfmt wrote stay as they were.

`imports`: the `use` items of one scope -- a file, a module, a function body
-- are one run, nothing but attributes and comments between them, of four
groups in this order: std (`std`, `core`, `alloc`); external and workspace
crates; `crate`, `super`, `self` and what the file declares (a test's
`common`, an enum whose variants a function imports); then re-exports, `pub
use` of any visibility. One blank line lies between two groups and none
within one. Within a group rustfmt's sorting stands. With `--fix` a scope's
imports are written again as that run, where its first one stood -- or past
the `mod` declarations that alone stood between its first and a later one --
each with the comments and attributes right above it; `cargo fmt` sorts them
after.

Read on standard input: the Rust files, one path per line. Said on standard
output, a line each: `FAIL<TAB>path:line: what is wrong` for every
departure, and last `NOTE<TAB>` with what was read. With `--fix` a line
`FIXED<TAB>path` says each file written again. The exit status is non-zero
only where the script itself could not run.
"""

import os
import re
import sys

# The traits std derives, in the order std documents them.
STD = ("Debug", "Clone", "Copy", "PartialEq", "Eq", "PartialOrd", "Ord", "Hash", "Default")
SERDE = ("Serialize", "Deserialize")
STD_CRATES = ("std", "core", "alloc")
LOCAL_ROOTS = ("crate", "super", "self")
# The rules a finding names, as CONTRIBUTING.md numbers them: \u00a7 is the
# section sign, written so because the source is ASCII.
RULE_24 = "\u00a75d rule 24"
RULE_25 = "\u00a75d rule 25"


def masked(text):
    """The text with every comment and every literal's contents made spaces.

    Offsets and newlines stay where they were, so a match in the masked text
    is a span of the original. A derive written in a string -- a fixture, a
    golden -- is then not read as one.
    """
    out = list(text)
    i = 0
    n = len(text)

    def blank(start, end):
        for k in range(start, end):
            if out[k] != "\n":
                out[k] = " "

    while i < n:
        c = text[i]
        if text.startswith("//", i):
            end = text.find("\n", i)
            end = n if end < 0 else end
            blank(i, end)
            i = end
        elif text.startswith("/*", i):
            depth = 0
            j = i
            while j < n:
                if text.startswith("/*", j):
                    depth += 1
                    j += 2
                elif text.startswith("*/", j):
                    depth -= 1
                    j += 2
                    if depth == 0:
                        break
                else:
                    j += 1
            blank(i, j)
            i = j
        elif c in "rbc" and re.match(r"(?:br|cr|r)#*\"", text[i:i + 300]) and not _ident_before(text, i):
            raw = re.match(r"(?:br|cr|r)(#*)\"", text[i:])
            hashes = raw.group(1)
            start = i + raw.end()
            close = text.find('"' + hashes, start)
            end = n if close < 0 else close + 1 + len(hashes)
            blank(start, end - 1 - len(hashes))
            i = end
        elif c == '"' or (c in "bc" and text.startswith('"', i + 1) and not _ident_before(text, i)):
            j = i + (1 if c == '"' else 2)
            start = j
            while j < n and text[j] != '"':
                j += 2 if text[j] == "\\" else 1
            blank(start, j)
            i = j + 1
        elif c == "'":
            literal = re.match(r"'(?:\\(?:u\{[0-9A-Fa-f_]*\}|x[0-9A-Fa-f]{2}|.)|[^\\'\n])'", text[i:])
            if literal:
                blank(i + 1, i + literal.end() - 1)
                i += literal.end()
            else:
                i += 1
        else:
            i += 1
    return "".join(out)


def _ident_before(text, i):
    return i > 0 and (text[i - 1].isalnum() or text[i - 1] == "_")


def closing(code, open_at):
    """The offset of the bracket that closes the one at `open_at`."""
    pairs = {"(": ")", "[": "]", "{": "}"}
    stack = []
    for k in range(open_at, len(code)):
        ch = code[k]
        if ch in pairs:
            stack.append(pairs[ch])
        elif ch in ")]}":
            if not stack or stack.pop() != ch:
                return -1
            if not stack:
                return k
    return -1


def split_top(code, start, end):
    """The spans of the comma-separated parts of code[start:end], brackets kept whole."""
    parts = []
    depth = 0
    begin = start
    for k in range(start, end):
        ch = code[k]
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif ch == "," and depth == 0:
            parts.append((begin, k))
            begin = k + 1
    parts.append((begin, end))
    return parts


# -- derives -----------------------------------------------------------------


def rank(name):
    """Where a derive stands in a list: its tier, then its place in the tier."""
    last = name.split("::")[-1]
    if last in STD:
        return (0, STD.index(last), "")
    if last in SERDE:
        return (1, SERDE.index(last), "")
    if last == "Error":
        return (3, 0, "")
    return (2, 0, last)


def derive_lists(text, code):
    """Each derive list of a file: the spans of its names, in the order written.

    A list whose names are not all paths -- a macro's `$trait` -- is passed
    over: what it derives is known only where the macro is called.
    """
    lists = []
    for attribute in re.finditer(r"#\s*!?\s*\[", code):
        open_at = attribute.end() - 1
        close = closing(code, open_at)
        if close < 0:
            continue
        inner = code[open_at + 1:close]
        head = re.match(r"\s*(derive|cfg_attr)\s*\(", inner)
        if not head:
            continue
        paren = open_at + 1 + head.end() - 1
        end = closing(code, paren)
        if end < 0:
            continue
        if head.group(1) == "derive":
            candidates = [(paren, end)]
        else:
            candidates = []
            for begin, finish in split_top(code, paren + 1, end)[1:]:
                nested = re.match(r"\s*derive\s*\(", code[begin:finish])
                if nested:
                    nested_paren = begin + nested.end() - 1
                    nested_end = closing(code, nested_paren)
                    if nested_end >= 0:
                        candidates.append((nested_paren, nested_end))
        for begin, finish in candidates:
            names = []
            for left, right in split_top(code, begin + 1, finish):
                word = text[left:right].strip()
                if not word:
                    continue
                offset = left + (len(text[left:right]) - len(text[left:right].lstrip()))
                names.append((offset, offset + len(word), word))
            if names and all(re.fullmatch(r"(::)?[A-Za-z_][A-Za-z0-9_]*(::[A-Za-z_][A-Za-z0-9_]*)*", w) for _, _, w in names):
                lists.append(names)
    return lists


def derives(paths, fix):
    lists = 0
    wrong = 0
    for path in paths:
        text = read(path)
        code = masked(text)
        edits = []
        for names in derive_lists(text, code):
            lists += 1
            written = [w for _, _, w in names]
            ordered = sorted(written, key=rank)
            if written == ordered:
                continue
            wrong += 1
            if fix:
                edits.extend((left, right, word) for (left, right, _), word in zip(names, ordered))
            else:
                line = text.count("\n", 0, names[0][0]) + 1
                print(f"FAIL\t{path}:{line}: derives {', '.join(written)}; the order is {', '.join(ordered)} ({RULE_24})")
        if edits:
            for left, right, word in sorted(edits, reverse=True):
                text = text[:left] + word + text[right:]
            with open(path, "w", encoding="utf-8") as file:
                file.write(text)
            print(f"FIXED\t{path}")
    said = "put in order" if fix else "out of order"
    print(f"NOTE\t{lists} derive list(s) in {len(paths)} file(s), {wrong} {said}")


# -- imports -----------------------------------------------------------------

GROUPS = ("std", "external and workspace crates", "crate, super and what the file declares", "re-exports")
USE = re.compile(r"^[ \t]*(pub(?:\s*\([^)]*\))?\s+)?use\s+(::)?([A-Za-z_][A-Za-z0-9_]*)", re.MULTILINE)
# What a file declares, and an import may name first: a test's `mod common`,
# an enum whose variants a function imports.
DECLARED = re.compile(
    r"^[ \t]*(?:pub(?:\s*\([^)]*\))?\s+)?(?:mod|enum|struct|trait|type|union)\s+([A-Za-z_][A-Za-z0-9_]*)",
    re.MULTILINE,
)


def group(visible, rooted, first, own):
    """The group of an import, an index of GROUPS: by whether it is a
    re-export, and by the first name of its path -- `::name` is a crate's."""
    if visible:
        return 3
    if not rooted and first in STD_CRATES:
        return 0
    if not rooted and (first in LOCAL_ROOTS or first in own):
        return 2
    return 1


def scopes(code):
    """For each offset, the offset of the brace that opens its scope (-1 for the file's)."""
    enclosing = [-1] * (len(code) + 1)
    stack = [-1]
    for k, ch in enumerate(code):
        enclosing[k] = stack[-1]
        if ch == "{":
            stack.append(k)
        elif ch == "}" and len(stack) > 1:
            stack.pop()
    return enclosing


class Import:
    """One `use` item: its lines, its group, where it starts and ends."""

    def __init__(self, text, start, end, kind):
        self.start = start
        self.end = end
        self.first = text.count("\n", 0, start)
        self.last = text.count("\n", 0, end)
        self.kind = kind


def scoped_imports(text, code):
    """The imports of a file, a list for each scope that has any, in the order written."""
    own = set(DECLARED.findall(code))
    enclosing = scopes(code)
    by_scope = {}
    for found in USE.finditer(code):
        start = found.start() + len(found.group(0)) - len(found.group(0).lstrip())
        end = code.find(";", found.end())
        if end < 0:
            continue
        kind = group(found.group(1), found.group(2), found.group(3), own)
        by_scope.setdefault(enclosing[start], []).append(Import(text, start, end, kind))
    return list(by_scope.values())


def without_attributes(between):
    """The text with every attribute taken out, or None where one does not close."""
    while True:
        attribute = re.search(r"#\s*!?\s*\[", between)
        if not attribute:
            return between
        close = closing(between, attribute.end() - 1)
        if close < 0:
            return None
        between = between[:attribute.start()] + between[close + 1:]


def adjoining(code, previous, following):
    """Whether two imports of a scope are one run: nothing but attributes,
    comments and blank lines lie between them."""
    between = without_attributes(code[previous.end + 1:following.start])
    return between is not None and not between.strip()


def departures(code, lines, uses):
    """Each departure of one scope's imports from the groups: its line and what it is."""
    found = []
    highest = 0
    for index, item in enumerate(uses):
        if item.kind < highest:
            found.append((item.first, f"an import of {GROUPS[item.kind]} after one of {GROUPS[highest]}"))
        highest = max(highest, item.kind)
        if index == 0:
            continue
        previous = uses[index - 1]
        if not adjoining(code, previous, item):
            found.append((item.first, "an import apart from the others of its scope, other items between"))
            continue
        blank = any(not line.strip() for line in lines[previous.last + 1:item.first])
        if item.kind == previous.kind and blank:
            found.append((item.first, f"a blank line inside the group of {GROUPS[item.kind]}"))
        elif item.kind != previous.kind and not blank:
            found.append((item.first, f"no blank line between the groups of {GROUPS[previous.kind]} and {GROUPS[item.kind]}"))
    return found


def attribute_lines(text, code):
    """The lines an outer attribute stands on."""
    held = set()
    for attribute in re.finditer(r"#\s*\[", code):
        close = closing(code, attribute.end() - 1)
        if close >= 0:
            held.update(range(text.count("\n", 0, attribute.start()), text.count("\n", 0, close) + 1))
    return held


def chunks(text, lines, uses, attributed):
    """Each import's lines, with the comments and attributes right above it,
    or None where an import shares a line with other code."""
    found = []
    for item in uses:
        line_start = text.rfind("\n", 0, item.start) + 1
        line_end = text.find("\n", item.end)
        line_end = len(text) if line_end < 0 else line_end
        tail = text[item.end + 1:line_end].strip()
        if text[line_start:item.start].strip() or (tail and not tail.startswith("//")):
            return None
        top = item.first
        while top > 0:
            above = lines[top - 1].strip()
            comment = above.startswith("//") and not above.startswith("//!")
            if not above or not (comment or top - 1 in attributed):
                break
            top -= 1
        found.append((top, item.last, item.kind))
    return found


def regrouped(lines, pieces):
    """One scope's imports in their groups, and the lines they leave: their
    own, and the blank lines between two of them."""
    block = []
    for kind in range(len(GROUPS)):
        members = [piece for piece in pieces if piece[2] == kind]
        if not members:
            continue
        if block:
            block.append("")
        for top, last, _ in members:
            block.extend(lines[top:last + 1])
    gone = set()
    for index, (top, last, _) in enumerate(pieces):
        gone.update(range(top, last + 1))
        if index + 1 < len(pieces):
            gap = range(last + 1, pieces[index + 1][0])
            if all(not lines[k].strip() for k in gap):
                gone.update(gap)
    return block, gone


def head(code, uses):
    """Which import the regrouped imports of a scope stand at: the first,
    or past the `mod` declarations that lie between the first and a later
    one -- so that a test's `mod common;` stays before the `use common::`."""
    at = 0
    for index in range(1, len(uses)):
        if adjoining(code, uses[index - 1], uses[index]):
            continue
        between = without_attributes(code[uses[index - 1].end + 1:uses[index].start])
        if between is None:
            break
        if re.sub(r"(?:pub(?:\s*\([^)]*\))?\s+)?mod\s+[A-Za-z_][A-Za-z0-9_]*\s*;", "", between).strip():
            break
        at = index
    return at


def imports(paths, fix):
    items = 0
    wrong = 0
    for path in paths:
        text = read(path)
        code = masked(text)
        lines = text.split("\n")
        attributed = None
        inserted = {}
        gone = set()
        for uses in scoped_imports(text, code):
            items += len(uses)
            found = departures(code, lines, uses)
            wrong += len(found)
            if not found:
                continue
            if not fix:
                for line, words in found:
                    print(f"FAIL\t{path}:{line + 1}: {words} ({RULE_25})")
                continue
            if attributed is None:
                attributed = attribute_lines(text, code)
            pieces = chunks(text, lines, uses, attributed)
            if pieces is None:
                print(f"FAIL\t{path}:{uses[0].first + 1}: an import shares its line with other code; move these by hand ({RULE_25})")
                continue
            block, left = regrouped(lines, pieces)
            inserted[pieces[head(code, uses)][0]] = block
            gone |= left
        if inserted:
            written = []
            after_block = False
            for index, line in enumerate(lines):
                if index in inserted:
                    if written and written[-1].strip() and not written[-1].rstrip().endswith("{"):
                        written.append("")
                    written.extend(inserted[index])
                    after_block = True
                if index in gone:
                    continue
                if after_block and line.strip() and not line.strip().startswith("}"):
                    written.append("")
                after_block = False
                written.append(line)
            with open(path, "w", encoding="utf-8") as file:
                file.write("\n".join(written))
            print(f"FIXED\t{path}")
    said = "put in their groups" if fix else "from the groups"
    print(f"NOTE\t{items} import(s) in {len(paths)} file(s), {wrong} departure(s) {said}")


def read(path):
    with open(path, encoding="utf-8") as file:
        return file.read()


def main(argv):
    if len(argv) < 2 or argv[1] not in ("derives", "imports") or argv[2:] not in ([], ["--fix"]):
        print("usage: source-order.py derives|imports [--fix] < paths", file=sys.stderr)
        return 2
    paths = [os.path.relpath(line) for line in sys.stdin.read().split("\n") if line]
    if argv[1] == "derives":
        derives(paths, bool(argv[2:]))
    else:
        imports(paths, bool(argv[2:]))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
