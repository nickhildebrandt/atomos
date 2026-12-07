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

A core path is on neither list. Each line it says is `FAIL\t...` or
`NOTE\t...`. `write` as its fifth argument writes the gaps as measured,
keeping what varies.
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


def in_tests(path):
    """The lines of every item marked #[cfg(test)]: from the attribute to the
    brace that closes its block -- or, an item with no block, to the `;` or
    `,` that ends it. And each range, said by its first line, for a check
    that marks only what it should."""
    try:
        text = open(path, encoding="utf-8").read()
    except (OSError, UnicodeDecodeError):
        return set(), []
    clean = blanked(text)
    marked, ranges = set(), []
    at = clean.find("#[cfg(test)]")
    while at >= 0:
        # Braces, and before the first of them what an item's head nests:
        # parentheses and brackets -- a function's arguments -- and angle
        # brackets, a generic's, but for the arrows `->` and `=>`.
        depth, opened, nested, angled = 0, False, 0, 0
        j = at + len("#[cfg(test)]")
        while j < len(clean):
            c = clean[j]
            if c == "{":
                depth, opened = depth + 1, True
            elif c == "}":
                depth -= 1
                if opened and depth == 0:
                    break
            elif not opened:
                if c in "([":
                    nested += 1
                elif c in ")]":
                    nested -= 1
                elif c == "<":
                    angled += 1
                elif c == ">" and clean[j - 1] not in "-=":
                    angled -= 1
                elif c == ";" and nested == 0:
                    break
                elif c == "," and nested == 0 and angled <= 0:
                    break
            j += 1
        first = clean.count("\n", 0, at) + 1
        last = clean.count("\n", 0, j) + 1
        marked.update(range(first, last + 1))
        ranges.append((first, last))
        at = clean.find("#[cfg(test)]", j)
    return marked, ranges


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


def measured(lcov_path, root):
    """Each crate's own source file, by its path under the root: how many of
    its lines outside a test item no test reached."""
    uncovered, current, marked = {}, None, set()
    for line in open(lcov_path, encoding="utf-8"):
        if line.startswith("SF:"):
            path = line[3:].strip()
            relative = path[len(root):] if path.startswith(root) else ""
            parts = relative.split("/")
            current = relative if len(parts) > 3 and parts[0] == "crates" and parts[2] == "src" else None
            marked = in_tests(root + current)[0] if current else set()
            if current:
                uncovered.setdefault(current, 0)
        elif line.startswith("DA:") and current:
            number, count = line[3:].strip().split(",")[:2]
            if int(number) not in marked and count == "0":
                uncovered[current] += 1
    return uncovered


def main(argv):
    lcov_path, root, gaps_path, exceptions_path, write = argv[1:6]
    core = set(argv[6:])
    root = root.rstrip("/") + "/"
    said = []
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
