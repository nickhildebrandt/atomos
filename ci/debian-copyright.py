# SPDX-License-Identifier: Apache-2.0
"""The Debian package's copyright file, in the machine-readable format
(DEP-5, https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/),
made from the lock (decision 0069).

atomos's own code is under Apache-2.0 (CONTRIBUTING.md, section 11). Every
crate outside the workspace that the shipped programs are built from has a
Files paragraph of its own: the crate where `cargo vendor --versioned-dirs`
lays it out, its copyright holders as its licence files name them (the
manifest's authors where they name none), its SPDX licence written in DEP-5's
syntax, and the text of each licence file the crate ships, as it ships it.
A fork under forks/ (decision 0112) is named where the source tree holds it.
The one text Debian keeps itself, the Apache License 2.0, is referred to in
/usr/share/common-licenses rather than repeated: Debian's policy, 12.5.

Which crates: those the named workspace packages need to run -- normal
dependencies, through the resolve cargo made from Cargo.lock for the target
the programs are built for. A build script's or a test's dependencies are
not in a program. A crate that ships no licence file, or whose licence is an
expression this file cannot write in DEP-5, fails it: a package does not go
out with a crate whose terms it cannot state.

Rust's standard library is compiled into every program as well, and has a
paragraph for each of its crates: those the toolchain ships for the target
(`lib/rustlib/<target>/lib/lib<crate>-<hash>.rlib`) but the ones only tests
and procedural macros link (NOT_LINKED), each at the version the library's
own Cargo.lock names, read from the toolchain's `rust-src` component -- the
crates from outside the Rust project as they are vendored there, with their
licence files, and the Rust project's own under the licence their manifests
name, its texts the toolchain's (`share/doc/rust/licenses`). The one place
whose terms the manifests do not say, the Unicode tables in `core`, is
stated as the Rust project states it (IN_TREE). A crate of the target this
file cannot place fails it.

    python3 -I ci/debian-copyright.py <metadata.json> <package>[,<package>...] <sysroot> <target>

<metadata.json> is `cargo metadata --format-version 1 --locked
--filter-platform <target>`; <sysroot> is `rustc --print sysroot`. The file
is written on standard output; the same lock, toolchain and sources give the
same bytes.

Before it answers it asks itself the cases in FIXED, as ci/affected.py does,
and fails naming the one it got wrong.
"""

import json
import os
import re
import sys
import tomllib

FORMAT = "https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/"
SOURCE = "https://github.com/nickhildebrandt/atomos"

# A licence's DEP-5 short name where it differs from SPDX's: DEP-5 calls
# the MIT licence, in the form crates use, Expat (its list of short names).
SHORT_NAMES = {
    "MIT": "Expat",
    "BSD-2-Clause": "BSD-2-clause",
    "BSD-3-Clause": "BSD-3-clause",
    "BSD-4-Clause": "BSD-4-clause",
}

# SPDX's GNU licences by version, "-only" and "-or-later" (and the older
# "+"), which DEP-5 writes as the name, the version without a trailing ".0",
# and "+" for "or any later version": GPL-2.0-or-later is GPL-2+.
GNU_VERSIONED = re.compile(r"^(GPL|LGPL|AGPL|GFDL)-(\d+(?:\.\d+)?)(-only|-or-later|\+)?$")

# The standard library's crates the toolchain ships for the target that no
# program links, and why.
NOT_LINKED = {
    "getopts": "the test harness's",
    "proc_macro": "the compiler's interface to procedural macros",
    "profiler_builtins": "linked only into a program built to measure coverage",
    "rustc_literal_escaper": "proc_macro's",
    "rustc_std_workspace_std": "the test harness's",
    "sysroot": "the test harness's",
    "test": "the test harness",
}

# Where the standard library's terms are other than its crates' manifests
# say, as the Rust project states them for its in-tree files
# (share/doc/rust/COPYRIGHT-library.html): (path, SPDX licence, holders).
IN_TREE = [
    ("library/core/src/unicode", "Unicode-3.0", ["1991-2024 Unicode, Inc"]),
]
RUST_PROJECT = "The Rust Project Developers (see https://thanks.rust-lang.org)"

# Exceptions, as DEP-5 writes them: "<licence> with <name> exception".
EXCEPTIONS = {"LLVM-exception": "LLVM"}

# The files a crate's licence is in, as crates name them.
LICENCE_FILE = re.compile(r"(?i)^(licen[cs]e|copying|notice|unlicense|copyright)([-._].*)?$")

# The head of the Apache License 2.0, by which its full text is known.
APACHE_HEAD = re.compile(r"Apache License\s+Version 2\.0, January 2004")
# Its end: its terms, and the appendix on applying it where the file
# carries it.
APACHE_TAIL = re.compile(
    r"END OF TERMS AND CONDITIONS(?:\s*APPENDIX: How to apply the Apache License.*?"
    r"limitations under the License\.)?", re.DOTALL)
APACHE_REFERENCE = (
    "On Debian systems, the complete text of the Apache License, Version 2.0,\n"
    "can be found in /usr/share/common-licenses/Apache-2.0."
)

# A copyright notice in a licence file, and the templates licence texts
# carry for one ("Copyright [yyyy] [name of copyright owner]").
NOTICE = re.compile(r"^\s*(?:Copyright\s*((?:\([cC]\)|\u00a9)?)|((?:\([cC]\)|\u00a9)))\s*(.+?)\s*$")
TEMPLATE = re.compile(r"[\[<{](?:yyyy|year|name|copyright)", re.IGNORECASE)


class Unwritable(Exception):
    """An expression or a crate this file cannot state in DEP-5."""


def tokens(expression):
    """SPDX's tokens; the old `/` crates still write is OR."""
    return re.findall(r"\(|\)|/|[A-Za-z0-9.+-]+", expression)


def parse(expression):
    """An SPDX expression as a tree: ("or"|"and", [children]), ("with",
    licence, exception), or a licence's name. AND binds tighter than OR."""
    items = tokens(expression)
    position = 0

    def peek():
        return items[position] if position < len(items) else None

    def take():
        nonlocal position
        token = peek()
        position += 1
        return token

    def primary():
        token = take()
        if token == "(":
            inner = disjunction()
            if take() != ")":
                raise Unwritable(f"unbalanced parentheses in {expression!r}")
            return inner
        if token is None or token in (")", "/") or token.upper() in ("AND", "OR", "WITH"):
            raise Unwritable(f"a licence expected in {expression!r}")
        if peek() is not None and peek().upper() == "WITH":
            take()
            exception = take()
            if exception is None or not re.fullmatch(r"[A-Za-z0-9.+-]+", exception):
                raise Unwritable(f"an exception expected in {expression!r}")
            return ("with", token, exception)
        return token

    def conjunction():
        parts = [primary()]
        while peek() is not None and peek().upper() == "AND":
            take()
            parts.append(primary())
        return parts[0] if len(parts) == 1 else ("and", parts)

    def disjunction():
        parts = [conjunction()]
        while peek() is not None and (peek().upper() == "OR" or peek() == "/"):
            take()
            parts.append(conjunction())
        return parts[0] if len(parts) == 1 else ("or", parts)

    tree = disjunction()
    if peek() is not None:
        raise Unwritable(f"{expression!r} goes on after its end")
    return tree


def short(licence):
    versioned = GNU_VERSIONED.match(licence)
    if versioned:
        name, number, kind = versioned.groups()
        number = number.removesuffix(".0")
        return f"{name}-{number}{'+' if kind in ('-or-later', '+') else ''}"
    return SHORT_NAMES.get(licence, licence)


def dep5(expression):
    """The expression in DEP-5's syntax: "or" and "and", where "and" binds
    tighter, and a comma before "and" holding a whole "or" together -- the
    form DEP-5 gives for "A or B, and C". A deeper nesting has no DEP-5
    form and is refused."""

    def simple(node):
        if isinstance(node, str):
            return short(node)
        if node[0] == "with":
            exception = EXCEPTIONS.get(node[2])
            if exception is None:
                raise Unwritable(f"no DEP-5 name for the exception {node[2]}")
            return f"{short(node[1])} with {exception} exception"
        raise Unwritable("nested")

    def alternatives(node):
        if isinstance(node, tuple) and node[0] == "or":
            return " or ".join(conjunct(part) for part in node[1])
        return conjunct(node)

    def conjunct(node):
        if isinstance(node, tuple) and node[0] == "and":
            return " and ".join(simple(part) for part in node[1])
        return simple(node)

    tree = parse(expression)
    try:
        if isinstance(tree, tuple) and tree[0] == "and":
            return ", and ".join(alternatives(part) for part in tree[1])
        return alternatives(tree)
    except Unwritable as error:
        if str(error) == "nested":
            raise Unwritable(f"{expression!r} nests deeper than DEP-5 can write") from None
        raise


def licences_in(expression):
    """Every licence's SPDX name the expression names."""
    names = set()

    def walk(node):
        if isinstance(node, str):
            names.add(node)
        elif node[0] == "with":
            names.add(node[1])
        else:
            for part in node[1]:
                walk(part)

    walk(parse(expression))
    return names


def reachable(metadata, roots):
    """The packages the named workspace packages need to run: normal
    dependencies only, through the resolve cargo made for the target."""
    nodes = {node["id"]: node for node in metadata["resolve"]["nodes"]}
    packages = {package["id"]: package for package in metadata["packages"]}
    missing = roots - {package["name"] for package in metadata["packages"]}
    if missing:
        raise Unwritable(f"no workspace package named {', '.join(sorted(missing))}")
    todo = [package["id"] for package in metadata["packages"] if package["name"] in roots]
    seen = set()
    while todo:
        current = todo.pop()
        if current in seen:
            continue
        seen.add(current)
        for dependency in nodes[current]["deps"]:
            if any(kind["kind"] is None for kind in dependency["dep_kinds"]):
                todo.append(dependency["pkg"])
    return [packages[identifier] for identifier in seen]


def body(text):
    """A field's continuation lines: each indented by one space, an empty
    line written as " .", as DEP-5 (and Debian's control files) write them."""
    lines = []
    for line in text.expandtabs(8).rstrip().splitlines():
        line = line.rstrip()
        lines.append(" ." if not line else " " + line)
    return lines


def holders(texts, package):
    """The copyright notices the crate's licence files carry, in the order
    they first appear; where they carry none, the manifest's authors.

    A notice is a line that starts with "Copyright", "(c)" or the sign, and
    either carries the mark or a year: "Copyright (c) Microsoft Corporation",
    "Copyright 2018 Developers of the Rand project". A licence's words about
    notices ("copyright notice and this permission notice") and its
    templates ("Copyright [yyyy] [name of copyright owner]") are none."""
    found = []
    for text in texts:
        for line in text.splitlines():
            match = NOTICE.match(line)
            if not match or TEMPLATE.search(line):
                continue
            holder = match.group(3).rstrip(".").strip()
            dated = re.search(r"\b(?:19|20)\d\d\b", holder)
            # A leading "(c)" is a clause's number as often as a mark, as in
            # the Apache License's section 4: only a year makes it a notice.
            if not (match.group(1) or dated) or (match.group(2) and not dated):
                continue
            if holder and holder not in found:
                found.append(holder)
    if found:
        return found
    authors = [re.sub(r"\s*<[^>]*>", "", author).strip() for author in package.get("authors") or []]
    authors = [author for author in authors if author]
    return authors or [f"The {package['name']} authors"]


def paragraph(files, expression, texts, notices):
    """One Files paragraph: the files, their holders, the licence in DEP-5's
    syntax, and the text of each licence file, as (name, text); the Apache
    License's own text referred to where Debian keeps it."""
    lines = [f"Files: {files}", "Copyright: " + notices[0]]
    lines += [" " + notice for notice in notices[1:]]
    lines.append("License: " + dep5(expression))
    parts = []
    referred = False
    for entry, text in texts:
        if APACHE_HEAD.search(text) and "Apache-2.0" in licences_in(expression):
            # The licence's text itself is Debian's; what stands before it in
            # the file -- a notice -- and after it -- an exception, another
            # licence -- is the crate's and is kept.
            before = text[:APACHE_HEAD.search(text).start()].strip()
            end = APACHE_TAIL.search(text, APACHE_HEAD.search(text).end())
            after = text[end.end():].strip() if end else ""
            if before:
                parts.append(f"{entry}, before the Apache License's text:\n\n{before}")
            if after:
                parts.append(f"{entry}, after the Apache License's text:\n\n{after}")
            referred = True
            continue
        parts.append(f"{entry}:\n\n{text.strip()}")
    if referred or "Apache-2.0" in licences_in(expression):
        parts.append(APACHE_REFERENCE)
    lines += body("\n\n".join(parts))
    return lines


def licence_files(directory):
    """The licence files a crate ships in `directory`, sorted, and their texts."""
    files = sorted(entry for entry in os.listdir(directory) if LICENCE_FILE.match(entry)
                   and os.path.isfile(os.path.join(directory, entry)))
    texts = []
    for entry in files:
        with open(os.path.join(directory, entry), encoding="utf-8", errors="replace") as handle:
            texts.append((entry, handle.read()))
    return texts


def crate_paragraph(package):
    """One crate's Files paragraph."""
    name, version = package["name"], package["version"]
    expression = package.get("license")
    directory = os.path.dirname(package["manifest_path"])
    texts = licence_files(directory)
    if package.get("license_file"):
        named = os.path.normpath(package["license_file"])
        if named not in {entry for entry, _ in texts}:
            with open(os.path.join(directory, named), encoding="utf-8", errors="replace") as handle:
                texts = sorted(texts + [(named, handle.read())])
    if not texts:
        raise Unwritable(f"{name} {version} ships no licence file")
    if not expression:
        raise Unwritable(f"{name} {version} names no SPDX licence")
    notices = holders([text for _, text in texts], package)
    if not package["source"]:
        # A fork stays where the source tree holds it; cargo vendor lays out
        # only what comes from a registry.
        if "/forks/" not in directory:
            raise Unwritable(f"{name} {version} comes from a path outside forks/, which no rule allows")
        place = "forks/" + directory.rsplit("/forks/", 1)[1]
        return paragraph(f"{place}/*", expression, texts, notices)
    return paragraph(f"vendor/{name}-{version}/*", expression, texts, notices)


def standard_library(sysroot, target):
    """The Files paragraphs of Rust's standard library: one for each crate
    the toolchain ships for `target` that a program links, then IN_TREE."""
    library = os.path.join(sysroot, "lib", "rustlib", "src", "rust", "library")
    if not os.path.isfile(os.path.join(library, "Cargo.lock")):
        raise Unwritable(f"no {library}/Cargo.lock: the toolchain's rust-src component is not installed")
    shipped = set()
    for entry in os.listdir(os.path.join(sysroot, "lib", "rustlib", target, "lib")):
        rlib = re.fullmatch(r"lib(\w+)-[0-9a-f]+\.rlib", entry)
        if rlib and rlib.group(1) not in NOT_LINKED:
            shipped.add(rlib.group(1))
    with open(os.path.join(library, "Cargo.lock"), "rb") as handle:
        locked = tomllib.load(handle)["package"]
    in_tree = in_tree_crates(library)
    found = {}
    for package in locked:
        crate = package["name"].replace("-", "_")
        if crate in shipped:
            if crate in found:
                raise Unwritable(f"the standard library's lock names {package['name']} twice")
            found[crate] = package
    unplaced = shipped - set(found)
    if unplaced:
        raise Unwritable(f"the toolchain ships {', '.join(sorted(unplaced))} for {target}, which the library's lock does not name")
    out = []
    for crate in sorted(found):
        name, version = found[crate]["name"], found[crate]["version"]
        if found[crate].get("source"):
            directory = os.path.join(library, "vendor", f"{name}-{version}")
            with open(os.path.join(directory, "Cargo.toml"), "rb") as handle:
                manifest = tomllib.load(handle)
        elif name in in_tree:
            directory, manifest = in_tree[name]
        else:
            raise Unwritable(f"the standard library's {name} is neither vendored nor in its tree")
        expression = manifest["package"].get("license")
        if not isinstance(expression, str):
            raise Unwritable(f"the standard library's {name} {version} names no SPDX licence")
        texts = []
        # A crate of the Rust project's own carries its licence files in
        # its directory or one above it, within the library.
        place = directory
        while not texts and place.startswith(library):
            texts = licence_files(place)
            place = os.path.dirname(place)
        if not texts and found[crate].get("source"):
            raise Unwritable(f"the standard library's {name} {version} ships no licence file")
        if not texts:
            texts = toolchain_texts(sysroot, expression)
        authors = manifest["package"].get("authors")
        notices = holders([text for _, text in texts],
                          {"name": name, "authors": authors if isinstance(authors, list) else [RUST_PROJECT]})
        relative = os.path.relpath(directory, os.path.dirname(library))
        out.append("")
        out += paragraph(f"rust/{relative}/*", expression, texts, notices)
    for path, expression, notices in IN_TREE:
        out.append("")
        out += paragraph(f"rust/{path}/*", expression, toolchain_texts(sysroot, expression), notices)
    return out


def in_tree_crates(library):
    """The Rust project's own crates of the library, by name: `std` and what
    it names by path, and the paths the library's workspace patches
    crates.io's names to -- each its directory and its manifest. Followed
    from `std` rather than looked for, since a crate's name may stand in two
    manifests of the tree (compiler-builtins keeps a shim for its tests)."""

    def manifest_of(directory):
        with open(os.path.join(directory, "Cargo.toml"), "rb") as handle:
            return tomllib.load(handle)

    todo = [os.path.join(library, "std")]
    patched = manifest_of(library).get("patch", {}).get("crates-io", {})
    todo += [os.path.join(library, spec["path"]) for spec in patched.values() if "path" in spec]
    found = {}
    while todo:
        directory = os.path.normpath(todo.pop())
        manifest = manifest_of(directory)
        name = manifest["package"]["name"]
        if name in found:
            continue
        found[name] = (directory, manifest)
        tables = [manifest.get("dependencies", {})]
        tables += [table.get("dependencies", {}) for table in manifest.get("target", {}).values()]
        for table in tables:
            for spec in table.values():
                if isinstance(spec, dict) and "path" in spec:
                    todo.append(os.path.join(directory, spec["path"]))
    return found


def toolchain_texts(sysroot, expression):
    """The texts of the licences `expression` names, and of its exceptions,
    as the toolchain ships them; the Apache License's referred to."""
    names = set(licences_in(expression))
    names |= {node for node in re.findall(r"WITH\s+([A-Za-z0-9.+-]+)", expression)}
    texts = []
    for licence in sorted(names - {"Apache-2.0"}):
        path = os.path.join(sysroot, "share", "doc", "rust", "licenses", f"{licence}.txt")
        if not os.path.isfile(path):
            raise Unwritable(f"the toolchain ships no text of {licence}")
        with open(path, encoding="utf-8") as handle:
            texts.append((f"{licence}.txt", handle.read()))
    return texts


def document(metadata, roots, sysroot, target):
    crates = {}
    for package in reachable(metadata, roots):
        if package["source"]:
            crates[(package["name"], package["version"])] = package
        elif package["id"] not in metadata["workspace_members"]:
            # A fork under forks/ (decision 0112): another's crate compiled
            # in as the published one would be, so named as it is.
            crates[(package["name"], package["version"])] = package
    out = [
        f"Format: {FORMAT}",
        "Upstream-Name: atomos",
        f"Source: {SOURCE}",
        "Comment: atomos and the programs it puts into the images it builds, with",
        " the crates they are built from, compiled in. Each crate's Files paragraph",
        " names it where `cargo vendor --versioned-dirs` lays the lock out, with the",
        " licence files it ships, as it ships them. Rust's standard library, compiled",
        " in as well, is named where the toolchain's rust-src component lays it",
        " (rust/library).",
        " A fork, which the lock patches to forks/, is named where the source tree",
        " holds it.",
        "",
        "Files: *",
        "Copyright: The atomos authors",
        "License: Apache-2.0",
        " " + APACHE_REFERENCE.replace("\n", "\n "),
    ]
    for key in sorted(crates):
        out.append("")
        out += crate_paragraph(crates[key])
    out += standard_library(sysroot, target)
    return "\n".join(out) + "\n"


# (SPDX expression, its DEP-5 form, or None where it has to be refused).
FIXED = [
    ("MIT", "Expat"),
    ("MIT OR Apache-2.0", "Expat or Apache-2.0"),
    ("MIT/Apache-2.0", "Expat or Apache-2.0"),
    ("Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT",
     "Apache-2.0 with LLVM exception or Apache-2.0 or Expat"),
    ("(MIT OR Apache-2.0) AND Unicode-3.0", "Expat or Apache-2.0, and Unicode-3.0"),
    ("(Apache-2.0 OR MIT) AND BSD-3-Clause", "Apache-2.0 or Expat, and BSD-3-clause"),
    ("BSD-2-Clause OR Apache-2.0 OR MIT", "BSD-2-clause or Apache-2.0 or Expat"),
    ("MIT AND Zlib OR ISC", "Expat and Zlib or ISC"),
    ("MIT AND Apache-2.0 WITH LLVM-exception AND (MIT OR Apache-2.0)",
     "Expat, and Apache-2.0 with LLVM exception, and Expat or Apache-2.0"),
    ("GPL-2.0-or-later OR LGPL-2.1-only", "GPL-2+ or LGPL-2.1"),
    ("LGPL-3.0-or-later AND GPL-3.0-only", "LGPL-3+, and GPL-3"),
    ("GPL-2.0+ OR AGPL-3.0", "GPL-2+ or AGPL-3"),
    ("0BSD OR MIT OR Apache-2.0", "0BSD or Expat or Apache-2.0"),
    ("((MIT OR ISC) AND Zlib) OR BSD-3-Clause", None),
    ("MIT WITH Unknown-exception", None),
    ("MIT OR", None),
    ("(MIT", None),
]

FIXED_HOLDERS = [
    ("Copyright (c) 2014 The Rust Project Developers\n\nPermission is hereby granted",
     ["2014 The Rust Project Developers"]),
    ("Copyright [yyyy] [name of copyright owner]\nThe above copyright notice", ["The x authors"]),
    ("THE SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS", ["The x authors"]),
    ("Copyright 2018 Ana\nCopyright 2018 Ana\n(c) 2019 Bo", ["2018 Ana", "2019 Bo"]),
    ("(c) You must retain, in the Source form\nCopyright (c) Microsoft Corporation.", ["Microsoft Corporation"]),
]


# (a licence file's text, what the paragraph says under its License field)
FIXED_TEXTS = [
    ("Copyright 2020 Ana\n\n                Apache License\n          Version 2.0, January 2004\n"
     "terms\nEND OF TERMS AND CONDITIONS\n\nAPPENDIX: How to apply the Apache License to your "
     "work.\nboilerplate\nlimitations under the License.\n\n---- LLVM Exceptions ----\nexception\n",
     [" x, before the Apache License's text:", " .", " Copyright 2020 Ana", " .",
      " x, after the Apache License's text:", " .", " ---- LLVM Exceptions ----", " exception", " ."]
     + body(APACHE_REFERENCE)),
    ("                Apache License\n          Version 2.0, January 2004\nterms\n"
     "END OF TERMS AND CONDITIONS\n", body(APACHE_REFERENCE)),
]


def asked_itself():
    """FIXED and FIXED_HOLDERS, each answered as expected, or what was not."""
    for expression, expected in FIXED:
        try:
            said = dep5(expression)
        except Unwritable:
            said = None
        if said != expected:
            return f"{expression!r} gave {said!r}, not {expected!r}"
    for text, expected in FIXED_TEXTS:
        said = paragraph("x", "Apache-2.0", [("x", text)], ["y"])[3:]
        if said != expected:
            return f"the licence file {text!r} gave {said!r}, not {expected!r}"
    for text, expected in FIXED_HOLDERS:
        said = holders([text], {"name": "x", "authors": []})
        if said != expected:
            return f"the notices of {text!r} gave {said!r}, not {expected!r}"
    return None


def main(arguments):
    wrong = asked_itself()
    if wrong:
        sys.exit(f"FAIL debian-copyright.py answers its own case wrongly: {wrong}")
    if len(arguments) != 4:
        sys.exit("usage: debian-copyright.py <metadata.json> <package>[,<package>...] <sysroot> <target>")
    with open(arguments[0], encoding="utf-8") as handle:
        metadata = json.load(handle)
    try:
        sys.stdout.write(document(metadata, set(arguments[1].split(",")), arguments[2], arguments[3]))
    except Unwritable as error:
        sys.exit(f"debian-copyright.py: {error}")


if __name__ == "__main__":
    main(sys.argv[1:])
