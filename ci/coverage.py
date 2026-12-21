# SPDX-License-Identifier: Apache-2.0
"""Every line covered, but for two lists (CONTRIBUTING.md 7).

Read from an lcov export of the fixed tests' run: each crate's own source
file -- crates/<crate>/src/... -- its lines inside an item marked
#[cfg(test)] aside, which are what measures the code rather than the code.
Held against two lists:

- the exceptions, `<path>\t<what, why, how instead>`: code only a running
  machine reaches. One that comes out whole is taken off.
- the gaps, `<path>\t<lines>` and, for a file a test reaches by its timing,
  `\tvaries: <why>`: what each file was measured short by when the rule came
  in. More uncovered lines fail; fewer fail too, as the list is lowered with
  them -- but where the file varies, which is said and not failed.

Before anything is read, the marking is held to FIXED: the shapes that misled
it once. A test item that ends at no brace, `;` or `,` fails, as it would mark
the code after it. A core path is on neither list. Each line it says is
`FAIL\t...` or `NOTE\t...`. `write` as its fifth argument writes the gaps as
measured, keeping what varies.
"""

import os
import sys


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


def checked():
    """Whether the marking still marks what FIXED says: what it did not."""
    # On one line, as the stage reads what is said a line at a time.
    return [f"FAIL\tthe marking of test items is wrong: {got} where {want} in {text!r}"
            for text, want in FIXED for got in [test_items(text)] if got != want]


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
# alone, which the contract stage holds to its generator byte for byte and
# which is the only one it lets hold generated code
# (check_protocol_code_generated): another crate's src/generated/ is measured
# as any of its code is.
GENERATED = "crates/atomos-wayland-protocols/src/generated/"


def measured(lcov_path, root):
    """Each crate's own source file, by its path under the root: how many of
    its lines outside a test item no test reached -- generated code apart."""
    uncovered, current, marked = {}, None, set()
    for line in open(lcov_path, encoding="utf-8"):
        if line.startswith("SF:"):
            path = line[3:].strip()
            relative = path[len(root):] if path.startswith(root) else ""
            parts = relative.split("/")
            current = relative if (
                len(parts) > 3 and parts[0] == "crates" and parts[2] == "src"
                and not relative.startswith(GENERATED)
            ) else None
            marked, unended = in_tests(root + current) if current else (set(), [])
            if current:
                uncovered.setdefault(current, 0)
                for line in unended:
                    print(f"FAIL\ta test item in {current} at line {line} ends at no brace, `;` or `,`")
        elif line.startswith("DA:") and current:
            number, count = line[3:].strip().split(",")[:2]
            if int(number) not in marked and count == "0":
                uncovered[current] += 1
    return uncovered


def main(argv):
    lcov_path, root, gaps_path, exceptions_path, write = argv[1:6]
    core = set(argv[6:])
    root = root.rstrip("/") + "/"
    said = checked()
    if said:
        print("\n".join(said))
        return
    says = said.append
    uncovered = measured(lcov_path, root)
    gaps = listed(gaps_path, says)
    exceptions = listed(exceptions_path, says)

    if write == "write":
        with open(gaps_path, "w", encoding="utf-8") as out:
            out.write(
                "# Each file measured short of 100 % line coverage, and the uncovered\n"
                "# lines it may keep -- only ever fewer (CONTRIBUTING.md 7, M0.8). A third\n"
                "# column, `varies: <why>`, for a file a test reaches by its timing.\n"
                "# Written by ATOMOS_COVERAGE_GAPS=write ci/run-all.sh coverage.\n"
            )
            for name in sorted(uncovered):
                if uncovered[name] and name not in exceptions and name not in core:
                    varies = [part for part in gaps.get(name, [])[1:] if part.startswith("varies:")]
                    lines = uncovered[name]
                    if varies and gaps[name][0].isdigit():
                        lines = max(lines, int(gaps[name][0]))
                    out.write("\t".join([name, str(lines), *varies]) + "\n")
        gaps = listed(gaps_path, says)

    for name in sorted(core & (set(gaps) | set(exceptions))):
        says(f"FAIL\tthe core path {name} is listed short of 100 %: the core is covered whole")
    for name in sorted(exceptions):
        if not os.path.isfile(root + name):
            says(f"FAIL\tthe exception {name} is no file")
        elif uncovered.get(name) == 0:
            says(f"FAIL\tthe exception {name} is covered whole: take it off the list")
    for name, entry in sorted(gaps.items()):
        allowed, varies = entry[0], any(part.startswith("varies:") for part in entry[1:])
        if not allowed.isdigit():
            says(f"FAIL\tthe gap of {name} is no number of lines: {allowed}")
            continue
        if name not in uncovered:
            says(f"FAIL\tthe gap {name} is no file the run measured: take it out")
        elif uncovered[name] > int(allowed):
            says(f"FAIL\t{name} has {uncovered[name]} uncovered lines, {allowed} allowed: cover them")
        elif uncovered[name] < int(allowed):
            word = "NOTE" if varies else "FAIL"
            says(f"{word}\t{name} has {uncovered[name]} uncovered lines, the list allows {allowed}: lower it")
    for name, count in sorted(uncovered.items()):
        if count and name not in gaps and name not in exceptions:
            says(f"FAIL\t{name} has {count} uncovered lines, and is in neither list: cover them")
    missing = sum(count for name, count in uncovered.items() if name not in exceptions)
    files = [name for name in uncovered if name not in exceptions]
    whole = sum(1 for name in files if not uncovered[name])
    says(f"NOTE\t{whole} of {len(files)} files covered whole; {missing} lines short in all, "
         f"{len(gaps)} file(s) on the list of gaps, {len(exceptions)} excepted")
    print("\n".join(said))


if __name__ == "__main__":
    main(sys.argv)
