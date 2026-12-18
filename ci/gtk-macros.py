#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""The gtk-rs macros atomos code may use (docs/desktop/rules.md R6.5,
desktop-quality US-16).

gtk-rs's macros expand to `unsafe` blocks the crate's
`#![forbid(unsafe_code)]` lets through, since they come from another crate.
That is sound only for macros someone looked at, so the macros are an
allow-list, `ci/gtk-macros.tsv`: a new one is a decision, written there with
its reason. Read are every Rust source of the crates given:

- a function-like macro by its path, `glib::clone!`, `gtk::...!`;
- an attribute macro, `#[glib::object_subclass]`;
- a derive, `#[derive(glib::Properties, gtk::CompositeTemplate)]`;
- and a `use` that imports one of the three under a bare name, which would
  hide it from the reading above.

The helper attributes an allowed macro reads (`#[template_child]`,
`#[property]`, `#[weak]`) are that macro's and are not counted.

    python3 -I ci/gtk-macros.py <repository> <file>...

prints `FAIL\t<where>\t<why>` per finding and a `NOTE` line, and exits 1
where there is a finding, 2 where the list cannot be read. Before it reads
anything it asks itself the cases in FIXED.
"""

import re
import sys
from pathlib import Path

CRATES = r"(?:glib|gtk|gio|gdk|gsk|adw|sourceview5)"
COMMENT = re.compile(r"//[^\n]*")
STRING = re.compile(r'r(#*)".*?"\1|"(?:[^"\\]|\\.)*"', re.S)
FUNCTION = re.compile(r"\b" + CRATES + r"::(?:[a-z_][a-z0-9_]*::)*([a-z_][a-z0-9_]*)!")
ATTRIBUTE = re.compile(r"#\[\s*" + CRATES + r"::(?:[a-z_][a-z0-9_]*::)*([a-z_][a-z0-9_]*)")
DERIVE = re.compile(r"#\[\s*derive\s*\(([^)]*)\)")
DERIVED = re.compile(CRATES + r"::(?:[a-z_][a-z0-9_]*::)*([A-Za-z_][A-Za-z0-9_]*)")
IMPORT = re.compile(r"\buse\s+" + CRATES + r"::(?:[a-z_][a-z0-9_]*::)*\{?([^;]*)")


def masked(text):
    """The text with comments and string literals blanked, lines kept."""
    def blank(match):
        return re.sub(r"[^\n]", " ", match.group(0))
    return COMMENT.sub(blank, STRING.sub(blank, text))


def used(text, known):
    """Every gtk-rs macro the text uses, as (line, name): `known` is the
    allow-list, which tells an imported macro's bare name from a type's."""
    code = masked(text)
    found = []
    for pattern in (FUNCTION, ATTRIBUTE):
        for match in pattern.finditer(code):
            found.append((code.count("\n", 0, match.start()) + 1, match.group(1)))
    for match in DERIVE.finditer(code):
        line = code.count("\n", 0, match.start()) + 1
        found += [(line, item.group(1)) for item in DERIVED.finditer(match.group(1))]
    for match in IMPORT.finditer(code):
        line = code.count("\n", 0, match.start()) + 1
        for name in re.findall(r"[A-Za-z_][A-Za-z0-9_]*", match.group(1)):
            if name in known or name in ("clone", "closure", "closure_local"):
                found.append((line, f"use of {name}"))
    return found


def held(sources, allowed):
    """Every finding over `sources` ({where: text}) against `allowed`."""
    for where, text in sorted(sources.items()):
        for line, name in used(text, allowed):
            if name.startswith("use of "):
                yield (f"{where}:{line}", f"imports the gtk-rs macro {name[7:]} under a bare name; "
                       "write it by its path, so that the allow-list sees it")
            elif name not in allowed:
                yield (f"{where}:{line}", f"uses the gtk-rs macro {name}, which ci/gtk-macros.tsv "
                       "does not allow; a new macro is a decision, written there with its reason")


FIXED = [
    ("allowed macros", "let c = glib::clone!(#[weak] w, move || ());\n#[glib::object_subclass]\n"
     "#[derive(Debug, glib::Properties, gtk::CompositeTemplate)]\nstruct S;", 0),
    ("a macro nobody allowed", "glib::g_message!(\"x\");", 1),
    ("a derive nobody allowed", "#[derive(Default, glib::SharedBoxed)]\nstruct S;", 1),
    ("an attribute nobody allowed", "#[glib::async_test]\nfn f() {}", 1),
    ("a bare import", "use glib::clone;\nclone!(move || ());", 1),
    ("a comment and a string", "// glib::g_message!\nlet s = \"gtk::foo!\";", 0),
    ("a type is no macro", "use glib::{Object, Properties};\nlet o: glib::Object;", 1),
]
ALLOWED = {"clone", "object_subclass", "Properties", "CompositeTemplate"}


def asked_itself():
    """The fixed cases, each answered; a line per wrong answer."""
    for what, text, expected in FIXED:
        found = list(held({"case.rs": text}, ALLOWED))
        if len(found) != expected:
            yield f"the gtk-rs macro check's case \"{what}\" found {len(found)}, not {expected}: {found}"


def main(arguments):
    if len(arguments) < 1:
        print("usage: gtk-macros.py <repository> <file>...", file=sys.stderr)
        return 2
    repository = Path(arguments[0])
    wrong = list(asked_itself())
    allowed = set()
    try:
        for number, line in enumerate((repository / "ci/gtk-macros.tsv").read_text().splitlines(), 1):
            if not line.strip() or line.startswith("#"):
                continue
            name, _, why = line.partition("\t")
            if not name or not why.strip():
                wrong.append(f"ci/gtk-macros.tsv:{number} names no macro or gives no reason")
                continue
            allowed.add(name)
    except OSError as error:
        print(f"ci/gtk-macros.tsv: {error}", file=sys.stderr)
        return 2
    sources = {}
    for path in arguments[1:]:
        absolute = Path(path) if Path(path).is_absolute() else repository / path
        try:
            where = str(absolute.relative_to(repository))
        except ValueError:
            where = path
        sources[where] = absolute.read_text(encoding="utf-8")
    found = list(held(sources, allowed))
    for line in wrong:
        print(f"FAIL\tci/gtk-macros.py\t{line}")
    for where, why in found:
        print(f"FAIL\t{where}\t{why}")
    print(f"NOTE\t{len(sources)} Rust source(s) use only the {len(allowed)} gtk-rs macro(s) ci/gtk-macros.tsv allows")
    return 1 if wrong or found else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
