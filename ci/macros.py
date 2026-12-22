# SPDX-License-Identifier: Apache-2.0
"""A macro is for generated code and for clear repetition alone, never a
language of its own inside logic (CONTRIBUTING §5d rule 44, the owner's
decision of 2026-12-21).

Read: the repository root, the list of the files that define macros
(ci/macros.tsv), and the Rust sources and manifests to inspect, as
arguments. Written on standard output: one finding a line,
`<kind>\t<where>\t<what>`, and last a line `inspected <n>` with the number
of sources read. Before it reads anything it asks itself the cases in
FIXED, and answers with lines starting FAIL instead where one is wrong.

What a reading can hold of the rule is where macros are, not what they
mean: every `macro_rules!` is in a file of ci/macros.tsv, which names the
file, how many it defines, and why -- `generated:` for code a generator's
macro writes, `repetition:` for the same item written for many types or
forms, or `debt:` for a macro that is neither, kept until it is removed.
The count is met exactly, so that a new macro is a new row someone reads
and the list only shrinks. A crate of procedural macros
(`proc-macro = true`) is refused outright: the workspace writes none.
Whether a `repetition:` is one, and that no macro is a language of its
own, review holds. Comments and literals are masked first, so that a
macro a comment or a string shows is not one.
"""

import os
import re
import sys

COMMENT = re.compile(r"(//[^\n]*|/\*.*?\*/)|(r(#*)\".*?\"\3|b?\"(?:[^\"\\]|\\.)*\"|b?'(?:[^'\\]|\\.)')", re.S)
DEFINED = re.compile(r"\bmacro_rules\s*!\s*\w+\s*[{(\[]")
PROC_MACRO = re.compile(r"^\s*proc-macro\s*=\s*true\s*$", re.M)
REASONS = ("generated:", "repetition:", "debt:")


def masked(text):
    """`text` with every comment and every literal blanked, lines kept."""
    return COMMENT.sub(lambda m: re.sub(r"[^\n]", " ", m.group(0)), text)


def defined(text):
    """How many macros `text`, Rust source, defines."""
    return len(DEFINED.findall(masked(text)))


def procedural(text):
    """Whether `text`, a manifest, makes a crate of procedural macros."""
    return bool(PROC_MACRO.search(text))


FIXED = [
    (defined, "macro_rules! twice { ($e:expr) => { $e * 2 }; }", 1),
    (defined, "macro_rules! a { () => {} }\nmacro_rules! b ( () => {} );", 2),
    (defined, "// macro_rules! shown { () => {} }\nfn f() {}", 0),
    (defined, "/* macro_rules! hidden { () => {} } */", 0),
    (defined, "const S: &str = \"macro_rules! quoted { () => {} }\";", 0),
    (defined, "a.macro_rules_count(); my_macro_rules!(x);", 0),
    (procedural, "[lib]\nproc-macro = true\n", True),
    (procedural, "[lib]\n# proc-macro = true\n", False),
    (procedural, "[package]\nname = \"x\"\n", False),
]


def fixed():
    """The FIXED cases this reading answers wrongly, as FAIL lines."""
    return [f"FAIL\tthe case {source!r} reads {reading(source)!r}, not {expected!r}"
            for reading, source, expected in FIXED if reading(source) != expected]


def listed(path):
    """The rows of `path`: each file, its count and its reason."""
    rows = {}
    with open(path, encoding="utf-8") as handle:
        for number, line in enumerate(handle, 1):
            line = line.rstrip("\n")
            if not line or line.startswith("#"):
                continue
            # A debt's and a grant's columns, which the driver's rule C-LISTS-1 holds
            # (CONTRIBUTING §10), passed over.
            fields = [field for field in line.split("\t") if not field.startswith(("until: ", "row: ", "granted: "))]
            if len(fields) != 3 or not fields[1].isdigit():
                rows[f"line {number}"] = (None, line)
                continue
            rows[fields[0]] = (int(fields[1]), fields[2])
    return rows


def main(argv):
    wrong = fixed()
    if wrong:
        print("\n".join(wrong))
        return 1
    root, list_path, paths = argv[1], argv[2], argv[3:]
    rows = listed(list_path)
    found = {}
    inspected = 0
    for path in paths:
        name = os.path.relpath(path, root)
        with open(path, encoding="utf-8") as handle:
            text = handle.read()
        if name.endswith("Cargo.toml"):
            if procedural(text):
                print(f"PROC\t{name}\ta crate of procedural macros")
            continue
        inspected += 1
        count = defined(text)
        if count:
            found[name] = count
    for name, (count, reason) in sorted(rows.items()):
        if count is None:
            print(f"ROW\t{list_path}\t{name} is not <file>, a tab, <count>, a tab, <reason>: {reason}")
        elif not reason.startswith(REASONS):
            print(f"ROW\t{name}\tits reason starts with none of {', '.join(REASONS)}")
        elif name not in found:
            print(f"GONE\t{name}\tdefines no macro: take its row off the list")
        elif found[name] != count:
            print(f"COUNT\t{name}\tdefines {found[name]}, the list says {count}")
    for name, count in sorted(found.items()):
        if name not in rows:
            print(f"NEW\t{name}\tdefines {count} macro(s) and is on no row")
    print(f"inspected {inspected}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
