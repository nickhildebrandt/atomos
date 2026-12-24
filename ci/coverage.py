# SPDX-License-Identifier: Apache-2.0
"""Every line covered, but for three lists (CONTRIBUTING.md 7).

Read from an lcov export of the fixed tests' run -- and in the release tier
of the machines' run beside it, which only adds the lines it reached, and of
each run's processes that ended inside a call, set apart and exported alone,
which add the lines they counted (`cargo xtask conservation`,
atomos_ci::conservation): each crate's own source file -- in the src/ of
its directory, crates/<crate>/ or, after the repository's move,
crates/<place>/<crate>/ -- its lines inside an item marked
#[cfg(test)] aside, which are what measures the code rather than the code,
and so a module's unit tests in a file of their own, a `tests.rs` its
parent module declares `#[cfg(test)] mod tests;` (roadmap M3.83).
Held against three lists:

- the exceptions, `<path>\t<scope>\t<what, why, how instead>`: code only a
  running machine reaches, and no machine of a test is measured in. Every
  row names its scope (the lists' rule C-LISTS-1 refuses one that names
  none): `whole`, the whole file, which is taken off once it comes out
  whole; or some lines alone, `lines: 130-134` or `lines: 48`, every other
  line of the file held to 100 %, and a line it names that a test reaches
  failing as well, so that it is narrowed. A column that begins as
  `lines:` and is spelt otherwise is refused, never read as the whole
  file's.
- the machines' list, `<path>\t<tests>\t<lines>\t<what, why>` and, for a
  file its machines reach by their timing, `\tvaries: <why>` -- and, for a
  figure the owner let rise, `granted: Q-<n>` before the why, which the
  driver's rule C-LISTS-2 holds against the base and this reading passes
  over, as it passes over a debt's `until:` and `row:`: code only a
  running machine reaches, whose machines are measured (roadmap M0.101) --
  the tests named, `<crate>/<target>::<test>` a space between, booted with
  programs built for measuring and their counters read back. Where they ran,
  `machines` as the sixth argument, such a file is short by no more lines
  than it says -- none, or those its tests do not reach, which its why
  says; fewer fail too, as the list is lowered with them, but where the file
  varies, which is said and not failed; where they did not, `host`, it is
  excepted -- and one the host's tests cover whole is taken off.
- the gaps, `<path>\t<lines>` and, for a file a test reaches by its timing,
  `\tvaries: <why>`, or for lines a later row of the roadmap is to cover,
  `\topen: <the row, what covers them>`: what each file was measured short
  by when the rule came in. More uncovered lines fail; fewer fail too, as the
  list is lowered with them -- but where the file varies, which is said and
  not failed, and where the machines ran, whose lines the host's tests that
  the list is held to do not reach.

The tests `ci/obsolete.tsv` leaves out (CONTRIBUTING 9) are run by the
stage in a pass of each row's own, whose verdict it tolerates: the file
ATOMOS_COVERAGE_LEFT_OUT names, a line each `<row>\t<lcov export>`, joins
what each pass reached to the measurement, and the lines only it reached
are said by their row -- no gap while the row lives (the coordinator's
ruling of 2026-12-24).

Before anything is read, the marking is held to FIXED, the shapes that misled
it once, and the judging to JUDGED, a run of each kind it fails or lets
pass, on exports made up for it. A test item that ends at no brace, `;` or
`,` fails, as it would mark the code after it. A core path is on no list, and a file on one list alone.
Each line it says is `FAIL\t...` or `NOTE\t...`. `write` as its seventh
argument writes the gaps as measured, keeping what varies and what is open -- from
the host's tests alone, which the list is held to; `say` says each file's lines
reached and measured, `reached <path>: <reached> of <measured>`, which the move's
rehearsal compares before and after the move (roadmap M3.82, V9).
"""

import contextlib
import io
import os
import re
import sys
import tempfile

# A count at or above this is one below zero, as LLVM's lcov export prints it.
BELOW_ZERO_THRESHOLD = 1 << 63


def blanked(text):
    """The text with every comment, string and character literal made
    spaces, its newlines kept: what is left is what braces are counted in."""
    out = list(text)
    n, i = len(text), 0

    def blank(start, end):
        for k in range(start, min(end, n)):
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
            depth, j = 1, i + 2
            while j < n and depth:
                if text.startswith("/*", j):
                    depth, j = depth + 1, j + 2
                elif text.startswith("*/", j):
                    depth, j = depth - 1, j + 2
                else:
                    j += 1
            blank(i, j)
            i = j
        elif c in "rb" and (i == 0 or not (text[i - 1].isalnum() or text[i - 1] == "_")):
            # r"..", r#".."#, br"..": raw, nothing escaped in them.
            j = i + 1 if c == "r" else (i + 2 if text.startswith("br", i) else i + 1)
            if c == "b" and not text.startswith("br", i):
                i += 1
                continue
            hashes = 0
            while j < n and text[j] == "#":
                hashes, j = hashes + 1, j + 1
            if j < n and text[j] == '"':
                close = '"' + "#" * hashes
                end = text.find(close, j + 1)
                end = n if end < 0 else end + len(close)
                blank(i, end)
                i = end
            else:
                i += 1
        elif c == '"':
            j = i + 1
            while j < n and text[j] != '"':
                j += 2 if text[j] == "\\" else 1
            blank(i, j + 1)
            i = j + 1
        elif c == "'":
            # A character, '{' or '\'' or '\u{7b}' -- or a lifetime, 'a,
            # which is left as it is.
            if i + 1 < n and text[i + 1] == "\\":
                end = text.find("'", i + 2)
                if text.startswith("u{", i + 2):
                    end = text.find("'", text.find("}", i + 2))
                end = n if end < 0 else end
                blank(i, end + 1)
                i = end + 1
            elif i + 2 < n and text[i + 2] == "'":
                blank(i, i + 3)
                i += 3
            else:
                i += 1
        else:
            i += 1
    return "".join(out)


def test_items(text):
    """The lines of every item marked #[cfg(test)] in `text`: from the
    attribute to the brace that closes its block -- or, an item with no
    block, to the `;` or `,` that ends it, or to the end of the block it
    stands in, a last field or arm. Each range with what it ends at, which
    is one of those three or nothing, where it ran to the end of the file."""
    clean = blanked(text)
    ranges = []
    at = clean.find("#[cfg(test)]")
    while at >= 0:
        # Braces, and before the first of them what an item's head nests:
        # parentheses and brackets -- a function's arguments -- and angle
        # brackets, a generic's, but for the arrows `->` and `=>`; after `=`
        # or `=>` comes an expression, where `<` compares.
        depth, opened, nested, angled = 0, False, 0, 0
        j, ending = at + len("#[cfg(test)]"), ""
        while j < len(clean):
            c = clean[j]
            if c == "{":
                depth, opened = depth + 1, True
            elif c == "}":
                if not opened and depth == 0:
                    # The block the item stands in closes: it ends before.
                    ending, j = "}", j - 1
                    while j > at and clean[j].isspace():
                        j -= 1
                    break
                depth -= 1
                if opened and depth == 0:
                    ending = "}"
                    break
            elif not opened:
                if c in "([":
                    nested += 1
                elif c in ")]":
                    nested -= 1
                elif c == "=":
                    angled = 0
                elif c == "<":
                    angled += 1
                elif c == ">" and clean[j - 1] not in "-=":
                    angled -= 1
                elif c == ";" and nested == 0:
                    ending = ";"
                    break
                elif c == "," and nested == 0 and angled <= 0:
                    ending = ","
                    break
            j += 1
        first = clean.count("\n", 0, at) + 1
        last = clean.count("\n", 0, min(j, len(clean))) + 1
        ranges.append((first, last, ending))
        at = clean.find("#[cfg(test)]", max(j, at + 1))
    return ranges


# A module's unit tests in a file of their own (rule 29 as M3.79 replaces
# it, roadmap M3.83): the parent's declaration, outside comments and strings.
DECLARED = re.compile(r"#\[cfg\(test\)\]\s*mod\s+tests\s*;")


def test_module(root, path):
    """Whether `path`, under the root, holds a module's unit tests whole: a
    `tests.rs` whose parent module -- `mod.rs`, `lib.rs` or `main.rs` beside
    it, or the leaf named as its folder -- declares `#[cfg(test)] mod
    tests;`. A `tests.rs` no parent so declares is measured as code."""
    folder, name = os.path.split(path)
    if name != "tests.rs":
        return False
    for parent in [f"{folder}/{each}" for each in ("mod.rs", "lib.rs", "main.rs")] + [folder + ".rs"]:
        try:
            text = open(root + parent, encoding="utf-8").read()
        except (OSError, UnicodeDecodeError):
            continue
        if DECLARED.search(blanked(text)):
            return True
    return False


# What test_module is held to: each file, under a root made for it, and
# whether it holds a module's unit tests whole.
MODULES = {
    "crates/a/src/lib.rs": "// #[cfg(test)] mod tests;\nfn a() {}\n",
    "crates/a/src/tests.rs": "fn b() {}\n",
    "crates/a/src/b/mod.rs": "fn c() {}\n\n#[cfg(test)]\nmod tests;\n",
    "crates/a/src/b/tests.rs": "fn d() {}\n",
    "crates/a/src/c.rs": "#[cfg(test)]\nmod tests;\n",
    "crates/a/src/c/tests.rs": "fn e() {}\n",
    "crates/a/src/d/mod.rs": "mod tests;\n",
    "crates/a/src/d/tests.rs": "fn f() {}\n",
}
WHOLE = {"crates/a/src/b/tests.rs", "crates/a/src/c/tests.rs"}


def in_tests(path):
    """The lines of `path` that items marked #[cfg(test)] hold, and those
    of its ranges that end at nothing -- which would mark code that is no
    test's."""
    try:
        text = open(path, encoding="utf-8").read()
    except (OSError, UnicodeDecodeError):
        return set(), []
    ranges = test_items(text)
    marked = {line for first, last, _ in ranges for line in range(first, last + 1)}
    return marked, [first for first, _, ending in ranges if not ending]


# What the marking is held to before anything is read: a brace in a string,
# a character and a comment; a field and an arm with no comma after them;
# a comparison in a guard; a function's arguments and a generic's.
FIXED = [
    ('fn a() {}\n#[cfg(test)]\nmod t {\n    fn b() { c("%}"); }\n    // }\n    fn d() { e(\'}\'); }\n}\nfn f() {}\n',
     [(2, 7, "}")]),
    ("struct A {\n    x: u8,\n    #[cfg(test)]\n    y: u8\n}\nfn real() {}\n",
     [(3, 4, "}")]),
    ("fn g(x: u8) -> u8 {\n    match x {\n        #[cfg(test)]\n        0 if x < 1 => 5,\n        _ => 6,\n    }\n}\nfn real() {}\n",
     [(3, 4, ",")]),
    ("#[cfg(test)]\npub(crate) fn h(a: u8, b: Vec<(u8, u8)>) -> u8 {\n    a\n}\nfn real() {}\n",
     [(1, 4, "}")]),
    ("enum E {\n    #[cfg(test)]\n    K(Arc<Mutex<Vec<u8>>>),\n    L,\n}\n#[cfg(test)]\nmod reach;\nfn real() {}\n",
     [(2, 3, ","), (6, 7, ";")]),
    ('#[cfg(test)]\nconst S: &str = r#"{"#;\nfn real() {}\n', [(1, 2, ";")]),
]


# What the judging is held to before anything is read: a run of each kind,
# by its sources, its exports, its three lists, what ran and `write` -- and
# what it must say, each FAIL and each NOTE it may say instead of one, a word
# and a part of the line. A FAIL it says that is not named here is wrong too.
# `x.rs` holds lines 1 to 3, the host's export reaches 2 of them;
# `z.rs` is a file no program of the host's export holds.
# Crate a lies in crates/ itself and b in its domain's folder, as the
# repository's move (M3.82) lays every crate; c's file outside its src/, and
# the domain's own file, are no crate's source.
SOURCES = {"crates/a/Cargo.toml": "[package]\n", "crates/a/src/x.rs": "fn a() {\n    b();\n}\n",
           "crates/a/src/y.rs": "fn c() {}\n", "crates/a/src/z.rs": "fn d() {}\n",
           "crates/foundation/b/Cargo.toml": "[package]\n", "crates/foundation/b/src/v.rs": "fn e() {}\n",
           "crates/foundation/c/Cargo.toml": "[package]\n", "crates/foundation/c/tests/t.rs": "fn f() {}\n",
           "crates/foundation/src/w.rs": "fn g() {}\n"}
HOST = "SF:{root}crates/a/src/x.rs\nDA:1,1\nDA:2,0\nDA:3,1\nend_of_record\n" \
    "SF:{root}crates/a/src/y.rs\nDA:1,1\nend_of_record\n" \
    "SF:{root}crates/foundation/b/src/v.rs\nDA:1,1\nend_of_record\n" \
    "SF:{root}crates/foundation/c/tests/t.rs\nDA:1,0\nend_of_record\n" \
    "SF:{root}crates/foundation/src/w.rs\nDA:1,0\nend_of_record\n"
# The machines reach line 2, and a line and a file the host's export does
# not hold, which are no line to count.
REACHED = "SF:{root}crates/a/src/x.rs\nDA:2,4\nDA:9,1\nend_of_record\n" \
    "SF:{root}crates/a/src/z.rs\nDA:1,1\nend_of_record\n"
UNREACHED = "SF:{root}crates/a/src/x.rs\nDA:2,0\nend_of_record\n"
# A summed count below zero, which no export holds once the processes that
# ended inside a call are set apart: one that does is said.
SUMMED_BELOW_ZERO = "SF:{root}crates/a/src/x.rs\nDA:1,1\nDA:2,18446744073709551615\nend_of_record\n"
X = "crates/a/src/x.rs"
LISTED = f"{X}\ta/qemu::t\t1\twhy\n"
JUDGED = [
    # What ran is one of two.
    ([HOST], "", "", "", "neither", "", [("FAIL", "what ran is `host` or `machines`")]),
    # Said, each file's lines reached and measured.
    ([HOST], f"{X}\t1\n", "", "", "host", "say",
     [("NOTE", "reached crates/a/src/x.rs: 2 of 3"), ("NOTE", "reached crates/a/src/y.rs: 1 of 1")]),
    # The gaps are never written from the machines' run.
    ([HOST, REACHED], "", "", LISTED, "machines", "write", [("FAIL", "the gaps are written from the host's")]),
    # The machines' lines join the host's: x.rs whole.
    ([HOST, REACHED], "", "", f"{X}\ta/qemu::t\t0\twhy\n", "machines", "", []),
    # Short by more than the list allows.
    ([HOST, UNREACHED], "", "", f"{X}\ta/qemu::t\t0\twhy\n", "machines", "",
     [("FAIL", "has 1 uncovered lines with the machines' tests, 0 allowed (lines 2)")]),
    # Short by fewer: lowered, unless the file varies.
    ([HOST, REACHED], "", "", LISTED, "machines", "", [("FAIL", "the list allows 1: lower it")]),
    ([HOST, UNREACHED], "", "", f"{X}\ta/qemu::t\t2\twhy\n", "machines", "",
     [("FAIL", "the list allows 2 (lines 2): lower it")]),
    ([HOST, REACHED], "", "", f"{X}\ta/qemu::t\t1\twhy\tvaries: timing\n", "machines", "",
     [("NOTE", "the list allows 1: lower it")]),
    # The host's tests short of the gaps, or of a file on no list, said
    # with the lines, as a run that varies is read from its log alone.
    ([HOST], f"{X}\t0\n", "", "", "host", "", [("FAIL", "has 1 uncovered lines, 0 allowed (lines 2)")]),
    ([HOST], "", "", "", "host", "", [("FAIL", "has 1 uncovered lines, and is on no list (lines 2)")]),
    # Short by as many as it allows, said with which.
    ([HOST, UNREACHED], "", "", LISTED, "machines", "", [("NOTE", "has the 1 uncovered lines with the machines' "
                                                         "tests the list allows (lines 2)")]),
    # An owner's grant before the why, passed over; two `varies:`, and a
    # part that is neither, refused.
    ([HOST], "", "", f"{X}\ta/qemu::t\t1\tgranted: Q-1\twhy\n", "host", "", []),
    ([HOST], "", "", f"{X}\ta/qemu::t\t1\tgranted: Q-1\twhy\tvaries: timing\n", "host", "", []),
    ([HOST], "", "", f"{X}\ta/qemu::t\t1\twhy\tvaries: a\tvaries: b\n", "host", "",
     [("FAIL", "without its tests")]),
    # An entry without its parts, or with a fifth that is not `varies:`.
    ([HOST], "", "", f"{X}\ta/qemu::t\t1\n", "host", "", [("FAIL", "names crates/a/src/x.rs without its tests")]),
    ([HOST], "", "", f"{X}\ta/qemu::t\tone\twhy\n", "host", "", [("FAIL", "without its tests")]),
    ([HOST], "", "", f"{X}\ta/qemu::t\t1\twhy\tvaries:\n", "host", "", [("FAIL", "without its tests")]),
    ([HOST], "", "", f"{X}\ta/qemu::t\t1\twhy\tlater\n", "host", "", [("FAIL", "without its tests")]),
    # A file that is none, and one no program holds.
    ([HOST], "", "", f"{X}\ta/qemu::t\t1\twhy\ncrates/a/src/w.rs\ta/qemu::t\t1\twhy\n", "host", "",
     [("FAIL", "names crates/a/src/w.rs, which is no file")]),
    ([HOST], "", "", f"{X}\ta/qemu::t\t1\twhy\ncrates/a/src/z.rs\ta/qemu::t\t1\twhy\n", "host", "",
     [("FAIL", "names crates/a/src/z.rs, which no program the run measured holds")]),
    # A file on two lists.
    ([HOST], f"{X}\t1\n", "", LISTED, "host", "", [("FAIL", "is on the gaps and on the machines' list")]),
    ([HOST], "", f"{X}\twhy\n", LISTED, "host", "", [("FAIL", "is on the exceptions and on the machines' list")]),
    # An exception of some lines alone (FD-4 of shell1's review of
    # 2026-12-21: a file of "one line only" was excepted whole): the line
    # short named; one short it does not name, and one named a test reaches;
    # a range that reaches over a line covered; columns spelt otherwise.
    ([HOST], "", f"{X}\tlines: 2\twhy\n", "", "host", "", []),
    ([HOST], "", f"{X}\tlines: 3\twhy\n", "", "host", "",
     [("FAIL", "has uncovered lines its exception does not name: 2"),
      ("FAIL", "names lines a test reaches: 3")]),
    ([HOST], "", f"{X}\tlines: 1-2\twhy\n", "", "host", "", [("FAIL", "names lines a test reaches: 1")]),
    ([HOST], "", f"{X}\tlines:2\twhy\n", "", "host", "", [("FAIL", "names its lines wrongly")]),
    ([HOST], "", f"{X}\tLines: 2\twhy\n", "", "host", "", [("FAIL", "names its lines wrongly")]),
    ([HOST], "", f"{X}\tline: 2\twhy\n", "", "host", "", [("FAIL", "names its lines wrongly")]),
    ([HOST], "", f"{X}\tlines: 3-2\twhy\n", "", "host", "", [("FAIL", "names its lines wrongly")]),
    # An exception the machines cover whole moves to their list; an entry of
    # their list the host covers whole leaves it.
    ([HOST, REACHED], "", f"{X}\twhy\n", "", "machines", "", [("FAIL", "move it to ci/coverage-machines.tsv")]),
    ([HOST.replace("DA:2,0", "DA:2,1")], "", "", LISTED, "host", "",
     [("FAIL", "is covered whole without a machine")]),
]


def joined(lcov_paths, root):
    """Each crate's own source file, by its path under the root: whether
    each of its lines outside a test item was reached -- by the lcov exports
    `lcov_paths`, a `:` between: the first, the host's, says which lines are
    measured, and each other only marks those of them it reached (the
    machines', ci/legacy.sh's coverage_machines, and the processes each run
    set apart, its coverage_set_apart)."""
    first, *others = lcov_paths.split(":")
    files = lines_of(first, root, True)
    for other in others:
        for name, reached in lines_of(other, root, False).items():
            for number, was in reached.items():
                if was and number in files.get(name, {}):
                    files[name][number] = True
    return files


def checked():
    """Whether the marking still marks what FIXED says, and the judging
    judges what JUDGED says: what they did not."""
    # On one line, as the stage reads what is said a line at a time.
    wrong = [f"FAIL\tthe marking of test items is wrong: {got} where {want} in {text!r}"
             for text, want in FIXED for got in [test_items(text)] if got != want]
    with tempfile.TemporaryDirectory() as made:
        root = made + "/"
        for name, text in SOURCES.items():
            os.makedirs(os.path.dirname(root + name), exist_ok=True)
            with open(root + name, "w", encoding="utf-8") as out:
                out.write(text)
        reports = []
        for number, export in enumerate([HOST, REACHED]):
            reports.append(f"{root}{number}.info")
            with open(reports[-1], "w", encoding="utf-8") as out:
                out.write(export.format(root=root))
        for name, text in MODULES.items():
            os.makedirs(os.path.dirname(root + name), exist_ok=True)
            with open(root + name, "w", encoding="utf-8") as out:
                out.write(text)
        whole = {name for name in MODULES if test_module(root, name)}
        if whole != WHOLE:
            wrong.append(f"FAIL\tthe unit tests' own files are found wrong: {sorted(whole)} where {sorted(WHOLE)}")
        got = joined(":".join(reports), root)
        if got != {X: {1: True, 2: True, 3: True}, "crates/a/src/y.rs": {1: True},
                   "crates/foundation/b/src/v.rs": {1: True}}:
            wrong.append(f"FAIL\tthe machines' export is joined wrong: {got}")
        # A left-out pass reaches line 2, which the host's export misses:
        # reached, and named by its row; a pass that reaches only what the
        # host did names nothing.
        passes = []
        for row, export in (("test a/lib/a/old", REACHED), ("test a/lib/a/kept", HOST)):
            passes.append((row, f"{root}left-{len(passes)}.info"))
            with open(passes[-1][1], "w", encoding="utf-8") as out:
                out.write(export.format(root=root))
        with open(f"{root}passes.tsv", "w", encoding="utf-8") as out:
            out.write("".join(f"{row}\t{export}\n" for row, export in passes))
        for kind in ("gaps", "exceptions", "machines"):
            with open(f"{root}none-{kind}.tsv", "w", encoding="utf-8") as out:
                out.write("")
        uncovered, which, named = measured(reports[0], root, left_out_passes(f"{root}passes.tsv"))
        if uncovered.get(X) != 0 or named != {X: {"test a/lib/a/old": {2}}}:
            wrong.append(f"FAIL\ta left-out pass is joined wrong: {uncovered}, {named}")
        said = judged(reports[0], root, *[f"{root}none-{kind}.tsv" for kind in ("gaps", "exceptions", "machines")],
                      "host", "", set(), left_out_passes(f"{root}passes.tsv"))
        if not any(line.startswith("NOTE\t") and "lines 2 reached only by the tests ci/obsolete.tsv leaves out "
                   "by its row test a/lib/a/old" in line for line in said) or any(
                       line.startswith("FAIL\t") for line in said):
            wrong.append(f"FAIL\ta line only a left-out pass reached is not said by its row: {said}")
        with open(f"{root}below.info", "w", encoding="utf-8") as out:
            out.write(SUMMED_BELOW_ZERO.format(root=root))
        with contextlib.redirect_stdout(io.StringIO()) as printed:
            got = joined(f"{root}below.info", root)
        if got != {X: {1: True, 2: False}} or f"FAIL\t{X}:2 reads below zero" not in printed.getvalue():
            wrong.append(f"FAIL\ta summed count below zero is read wrong: {got}, said {printed.getvalue()!r}")
        for number, (exports, gaps, exceptions, machines, ran, write, want) in enumerate(JUDGED):
            paths = []
            for kind, export in enumerate(exports):
                paths.append(f"{root}{number}-{kind}.info")
                with open(paths[-1], "w", encoding="utf-8") as out:
                    out.write(export.format(root=root))
            lists = []
            for kind, text in (("gaps", gaps), ("exceptions", exceptions), ("machines", machines)):
                lists.append(f"{root}{number}-{kind}.tsv")
                with open(lists[-1], "w", encoding="utf-8") as out:
                    out.write(text)
            said = judged(":".join(paths), root, *lists, ran, write, set())
            missed = [(word, part) for word, part in want
                      if not any(line.startswith(word + "\t") and part in line for line in said)]
            unnamed = [line for line in said if line.startswith("FAIL\t")
                       and not any(word == "FAIL" and part in line for word, part in want)]
            if missed or unnamed:
                wrong.append(f"FAIL\tthe judging of run {number} of JUDGED is wrong: "
                             f"it did not say {missed} and said {unnamed}")
    return wrong


def excepted_lines(entry):
    """The lines an exception's scope names -- `lines: 130-134,140` or
    `lines: 48`, one spelling -- as a set; None for `whole`, the whole
    file, the column that names no lines; the empty set for a column that
    begins as one and names none rightly. A row that names no scope at all
    never comes here: the lists' rule C-LISTS-1 refuses it."""
    kind, colon, span = entry[0].partition(":")
    # Any column that begins as one -- `lines:130`, `Line : 4` -- is read
    # as one, so that a slip of spelling is refused rather than taken for
    # an exception of the whole file.
    if not colon or kind.strip().lower() not in ("line", "lines"):
        return None
    if kind != "lines" or not span.startswith(" "):
        return set()
    lines = set()
    for part in span.split(","):
        start, dash, end = part.strip().partition("-")
        if not start.isdigit() or (dash and not end.isdigit()) or (dash and int(end) < int(start)):
            return set()
        lines.update(range(int(start), int(end if dash else start) + 1))
    return lines


def judged_lines(name, lines, uncovered):
    """What an exception of `lines` alone says of the file `name`, whose
    `uncovered` lines the run measured: a line short outside them fails, and
    so does one of them a test reached."""
    if not lines:
        return [f"FAIL\tthe exception {name} names its lines wrongly: `lines: <a>-<b>,<c>`"]
    said = []
    outside = sorted(set(uncovered) - lines)
    if outside:
        said.append(f"FAIL\t{name} has uncovered lines its exception does not name: "
                    f"{ranges(outside)}: cover them")
    reached = sorted(lines - set(uncovered))
    if reached:
        said.append(f"FAIL\tthe exception {name} names lines a test reaches: {ranges(reached)}: narrow it")
    return said


# A debt's and a grant's columns, which the driver's rules C-LISTS-1 and
# C-LISTS-2 hold (CONTRIBUTING §10) and the coverage passes over.
DEBT_COLUMNS = ("until: ", "row: ", "granted: ")


def listed(path, says):
    """`<path>\t<rest>` a line, # a remark: by path, the rest split at tabs."""
    entries = {}
    for number, line in enumerate(open(path, encoding="utf-8"), 1):
        line = line.rstrip("\n")
        if not line or line.startswith("#"):
            continue
        name, _, rest = line.partition("\t")
        if not rest.strip():
            says(f"FAIL\t{os.path.basename(path)}:{number}: {name} says nothing after its tab")
            continue
        if name in entries:
            says(f"FAIL\t{os.path.basename(path)}:{number}: {name} is listed twice")
        entries[name] = rest.split("\t")
    return entries


# The protocols' generated code is not measured: the one rule for generated
# code, whose reason CONTRIBUTING.md 7 states (roadmap M22.74). That crate's
# alone, which stage 2 holds to its generator byte for byte (`cargo xtask
# generate --check`, ci/generated.tsv) and which is the only one the lint
# stage's rule of M22.74 lets hold generated code: another crate's
# src/generated/ is measured as any of its code is.
GENERATED = "crates/atomos-wayland-protocols/src/generated/"


def in_source(root, path):
    """Whether `path`, under the root, is a file of its crate's `src/`: the
    crate's directory the outermost under crates/ that holds a Cargo.toml,
    wherever under crates/ it lies -- `crates/<name>`, or its domain's
    folder after the repository's move (roadmap M3.81, M3.82)."""
    parts = path.split("/")
    if parts[0] != "crates":
        return False
    for depth in range(2, len(parts)):
        if os.path.isfile(root + "/".join(parts[:depth]) + "/Cargo.toml"):
            return len(parts) > depth + 1 and parts[depth] == "src"
    return False


def lines_of(lcov_path, root, marking):
    """Each crate's own source file in one lcov export, by its path under the
    root: whether each of its lines outside a test item was reached --
    generated code apart. With `marking`, a test item that ends at no brace,
    `;` or `,` is said."""
    files, current, marked = {}, None, set()
    for line in open(lcov_path, encoding="utf-8"):
        if line.startswith("SF:"):
            path = line[3:].strip()
            relative = path[len(root):] if path.startswith(root) else ""
            current = relative if (
                in_source(root, relative)
                and not relative.startswith(GENERATED) and not test_module(root, relative)
            ) else None
            marked, unended = in_tests(root + current) if current else (set(), [])
            if current:
                files.setdefault(current, {})
                for line in unended if marking else []:
                    print(f"FAIL\ta test item in {current} at line {line} ends at no brace, `;` or `,`")
        elif line.startswith("DA:") and current:
            number, count = line[3:].strip().split(",")[:2]
            if int(count) >= BELOW_ZERO_THRESHOLD:
                # As LLVM prints minus one: a profile of a process that ended
                # inside a call summed, which `cargo xtask conservation`
                # sets apart. The line is not read as reached.
                print(f"FAIL\t{current}:{number} reads below zero in {os.path.basename(lcov_path)}: a process "
                      "that ended inside a call was summed, not set apart (cargo xtask conservation)")
                count = "0"
            if int(number) not in marked:
                files[current][int(number)] = files[current].get(int(number), False) or count != "0"
    return files


def left_out_passes(path):
    """The passes of the tests `ci/obsolete.tsv` leaves out the file at
    `path` names, a line each `<row>\t<lcov export>`: (row, export) each;
    none where no path is given."""
    if not path:
        return []
    passes = []
    for line in open(path, encoding="utf-8"):
        row, _, export = line.rstrip("\n").partition("\t")
        if row and export:
            passes.append((row, export))
    return passes


def excused(files, passes, root):
    """The lines of `files` ([`joined`]) no test of the measurement reached
    and a left-out pass of `passes` did, marked reached: by file, each row
    with the lines only its pass reached."""
    named = {}
    for row, export in passes:
        for name, reached in lines_of(export, root, False).items():
            for number, was in reached.items():
                if was and files.get(name, {}).get(number) is False:
                    named.setdefault(name, {}).setdefault(row, set()).add(number)
    for name, rows in named.items():
        for numbers in rows.values():
            for number in numbers:
                files[name][number] = True
    return named


def measured(lcov_paths, root, passes=()):
    """Each crate's own source file, by its path under the root: how many of
    its lines outside a test item no test reached, and which ([`joined`]),
    with the lines only a left-out pass of `passes` reached by file and row
    ([`excused`])."""
    files = joined(lcov_paths, root)
    named = excused(files, passes, root)
    which = {name: sorted(number for number, was in lines.items() if not was) for name, lines in files.items()}
    return {name: len(numbers) for name, numbers in which.items()}, which, named


def ranges(numbers):
    """Line numbers said as runs: `3, 7-9`."""
    runs = []
    for number in sorted(set(numbers)):
        if runs and runs[-1][1] == number - 1:
            runs[-1][1] = number
        else:
            runs.append([number, number])
    return ", ".join(str(a) if a == b else f"{a}-{b}" for a, b in runs)


def judged(lcov_paths, root, gaps_path, exceptions_path, machines_path, ran, write, core, passes=()):
    """What the run of `lcov_paths` is said to be, held against the three
    lists, a line each: what ran, `host` or `machines`, and with `write` the
    gaps written as measured first."""
    if ran not in ("host", "machines"):
        return [f"FAIL\twhat ran is `host` or `machines`, not {ran!r}"]
    if write == "write" and ran == "machines":
        return ["FAIL\tthe gaps are written from the host's tests alone, which stage 2 holds them to: "
                "write them from a run without the machines"]
    said = []
    says = said.append
    uncovered, which, named = measured(lcov_paths, root, passes)
    for name, rows in sorted(named.items()):
        for row, numbers in sorted(rows.items()):
            says(f"NOTE\t{name}: lines {ranges(numbers)} reached only by the tests ci/obsolete.tsv leaves out "
                 f"by its row {row}: no gap while the row lives")
    gaps = listed(gaps_path, says)
    exceptions = listed(exceptions_path, says)
    machines = listed(machines_path, says)

    if write == "say":
        # Each file's lines reached and measured, for the move's rehearsal
        # to hold before and after the move (roadmap M3.82, its check V9).
        for name, lines in sorted(joined(lcov_paths, root).items()):
            says(f"NOTE\treached {name}: {sum(lines.values())} of {len(lines)}")

    if write == "write":
        with open(gaps_path, "w", encoding="utf-8") as out:
            out.write(
                "# Each file measured short of 100 % line coverage, and the uncovered\n"
                "# lines it may keep -- only ever fewer (CONTRIBUTING.md 7, M0.8). A third\n"
                "# column, `varies: <why>`, for a file a test reaches by its timing, or\n"
                "# `open: <row>`, for lines a later row of the roadmap is to cover.\n"
                "# @generated by ATOMOS_COVERAGE_GAPS=write cargo xtask ci coverage.\n"
                "# Exceptions: each row admits lines short of 100 %; whether each becomes a\n"
                "# debt is the owner's question F-C3, and until then a crate's lines only\n"
                "# fall, summed with the machines' list's, but by the owner's grant, `granted: Q-<n>`\n"
                "# at the row's end (C-LISTS-2).\n"
                "# kind: exceptions\n"
                "# columns:\tpath\t#lines\t[varies:]\t[open:]\n"
            )
            for name in sorted(uncovered):
                if uncovered[name] and name not in exceptions and name not in machines and name not in core:
                    kept = [part for part in gaps.get(name, [])[1:]
                            if part.startswith(("varies:", "open:", "granted: "))]
                    varies = any(part.startswith("varies:") for part in kept)
                    lines = uncovered[name]
                    if varies and gaps[name][0].isdigit():
                        lines = max(lines, int(gaps[name][0]))
                    out.write("\t".join([name, str(lines), *kept]) + "\n")
        gaps = listed(gaps_path, says)

    for name in sorted(core & (set(gaps) | set(exceptions) | set(machines))):
        says(f"FAIL\tthe core path {name} is listed short of 100 %: the core is covered whole")
    for first, second, names in (("gaps", "exceptions", set(gaps) & set(exceptions)),
                                 ("gaps", "machines' list", set(gaps) & set(machines)),
                                 ("exceptions", "machines' list", set(exceptions) & set(machines))):
        for name in sorted(names):
            says(f"FAIL\t{name} is on the {first} and on the {second}: a file is on one list")
    for name in sorted(exceptions):
        lines = excepted_lines(exceptions[name])
        if not os.path.isfile(root + name):
            says(f"FAIL\tthe exception {name} is no file")
        elif lines is not None:
            said.extend(judged_lines(name, lines, which.get(name, [])))
        elif uncovered.get(name) == 0 and ran == "machines":
            says(f"FAIL\tthe exception {name} is covered whole with the machines' tests: "
                 "move it to ci/coverage-machines.tsv with the tests that reach it")
        elif uncovered.get(name) == 0:
            says(f"FAIL\tthe exception {name} is covered whole: take it off the list")
    for name, entry in sorted(machines.items()):
        entry = [part for part in entry if not part.startswith(DEBT_COLUMNS)]
        extra = entry[3:]
        variants = [part[len("varies:"):].strip() for part in extra if part.startswith("varies:")]
        varies = bool(variants)
        if len(entry) < 3 or len(variants) != len(extra) or len(variants) > 1 \
                or not all(variants) or not entry[0].strip() \
                or not entry[1].isdigit() or not entry[2].strip():
            says(f"FAIL\tthe machines' list names {name} without its tests, the lines it is short by "
                 "and why, a tab between, and at most `varies: <why>` after them")
        elif not os.path.isfile(root + name):
            says(f"FAIL\tthe machines' list names {name}, which is no file")
        elif name not in uncovered:
            says(f"FAIL\tthe machines' list names {name}, which no program the run measured holds")
        elif ran == "machines" and uncovered[name] > int(entry[1]):
            says(f"FAIL\t{name} has {uncovered[name]} uncovered lines with the machines' tests, "
                 f"{entry[1]} allowed (lines {ranges(which[name])}): cover them")
        elif ran == "machines" and uncovered[name] < int(entry[1]):
            says(f"{'NOTE' if varies else 'FAIL'}\t{name} has {uncovered[name]} uncovered lines with the machines' tests, "
                 f"the list allows {entry[1]}{f' (lines {ranges(which[name])})' if which[name] else ''}: lower it")
        elif ran == "machines" and uncovered[name]:
            says(f"NOTE\t{name} has the {uncovered[name]} uncovered lines with the machines' tests the list allows "
                 f"(lines {ranges(which[name])})")
        elif ran == "host" and not uncovered[name]:
            says(f"FAIL\t{name} is covered whole without a machine: take it off ci/coverage-machines.tsv")
    for name, entry in sorted(gaps.items()):
        allowed, varies = entry[0], any(part.startswith("varies:") for part in entry[1:])
        if not allowed.isdigit():
            says(f"FAIL\tthe gap of {name} is no number of lines: {allowed}")
            continue
        if name not in uncovered:
            says(f"FAIL\tthe gap {name} is no file the run measured: take it out")
        elif uncovered[name] > int(allowed):
            says(f"FAIL\t{name} has {uncovered[name]} uncovered lines, {allowed} allowed "
                 f"(lines {ranges(which[name])}): cover them")
        elif uncovered[name] < int(allowed):
            word = "NOTE" if varies or ran == "machines" else "FAIL"
            says(f"{word}\t{name} has {uncovered[name]} uncovered lines, the list allows {allowed}: lower it"
                 + (" where the host's tests reach as many" if ran == "machines" else ""))
    for name, count in sorted(uncovered.items()):
        if count and name not in gaps and name not in exceptions and name not in machines:
            says(f"FAIL\t{name} has {count} uncovered lines, and is on no list "
                 f"(lines {ranges(which[name])}): cover them")
    excepted = set(exceptions) | (set(machines) if ran == "host" else set())
    missing = sum(count for name, count in uncovered.items() if name not in excepted)
    files = [name for name in uncovered if name not in excepted]
    whole = sum(1 for name in files if not uncovered[name])
    says(f"NOTE\t{whole} of {len(files)} files covered whole; {missing} lines short in all, "
         f"{len(gaps)} file(s) on the list of gaps, {len(exceptions)} excepted, "
         f"{len(machines)} only machines reach ({'measured in them' if ran == 'machines' else 'excepted here'})")
    return said


def main(argv):
    lcov_paths, root, gaps_path, exceptions_path, machines_path, ran, write = argv[1:8]
    said = checked() or judged(lcov_paths, root.rstrip("/") + "/", gaps_path, exceptions_path,
                               machines_path, ran, write, set(argv[8:]),
                               left_out_passes(os.environ.get("ATOMOS_COVERAGE_LEFT_OUT", "")))
    print("\n".join(said))


if __name__ == "__main__":
    main(sys.argv)
