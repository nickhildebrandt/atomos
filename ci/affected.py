# SPDX-License-Identifier: Apache-2.0
"""The crates whose tests the commit tier runs (F11, the owner's decision of
2026-12-08).

A commit changes some crates. Their tests, and the tests of every crate that
depends on one of them, decide whether the commit is good. Normal and dev
dependencies both count: a crate whose tests use a changed crate is tested
again. Testing that much and no less is what lets a bisect stop at the commit
that broke something.

A change outside a crate belongs to the crates that read it (M0.27): each
crate's sources are read for the paths they name outside the crate -- a
document, an example, another crate's fixtures -- by their string literals,
resolved as the compiler resolves `include_str!` and `include_bytes!`, from
the file, and as a test resolves every other path, from the crate. A path a
crate's tests read is that crate's alone; one its library or its build
script reads is every crate's that depends on it too. A crate that names the
repository's root rather than what it reads is refused, as nothing could be
told of it. What changes every build -- the workspace's manifest and lock
file, the toolchain -- belongs to every crate; prose no test reads, and the
pipeline itself, which its own stages check, to none.

Read on standard input: the changed paths, one per line, relative to the
repository root. Written on standard output: the crates' names, one per line,
or `*` alone for all of them. An empty output means no crate's tests.

How much every commit is tested rests on this file, and a mistake in it would
test too little without a word. So before it answers it asks itself the cases
in FIXED, and answers with a line starting FAIL instead where one is wrong.
"""

import json
import os
import re
import subprocess
import sys

# What no crate's test reads, but where one names it. The stages that read
# these (docs, deps, coverage) run in the commit tier anyway.
PROSE = (
    "docs/planning/",
    "docs/measurements/",
    "docs/decisions/",
    "docs/QUESTIONS.md",
    "ci/",
)


# What every crate is built with: a change to one is a change to all.
EVERY = (
    "Cargo.toml",
    "Cargo.lock",
    "rust-toolchain.toml",
    ".cargo/",
)

# A string literal of Rust's, and the macro it is the argument of, where it
# is one: `include_str!` and `include_bytes!` resolve a path from the file.
LITERAL = re.compile(r'(include_(?:str|bytes)!\(\s*)?"((?:[^"\\]|\\.)*)"')


def named(literal, source, crate):
    """The repository path a literal names outside its crate, from the file
    `source` it is in and the crate's directory `crate`, both from the root;
    `.` for the root itself; None where it names none -- no `..` in it, a
    place outside the repository, or nothing named after the `..` -- the
    target of a link, a template's start -- but the root."""
    included, text = literal
    # From the crate's directory, written before it: `concat!` and
    # `format!` with CARGO_MANIFEST_DIR.
    text = re.sub(r"^(\{[^}]*\})?/(?=\.\./)", "", text)
    if not text.startswith("../"):
        return None
    # A template names the directory its placeholder is in.
    if "{" in text:
        text = text[: text.index("{")]
        text = text[: text.rfind("/") + 1]
    base = os.path.dirname(source) if included else crate
    path = os.path.normpath(os.path.join(base, text))
    if path.startswith("..") or path == crate or path.startswith(crate + "/"):
        return None
    if not text.strip("./") and path != ".":
        return None
    return path


# A way up from a crate's directory that names no path: the statement after
# CARGO_MANIFEST_DIR, up to its end, climbing by its parent, its ancestors or
# a `..` joined alone.
CLIMB = re.compile(r'\.parent\(|\.ancestors\(|\.join\(\s*"\.\."\s*\)')


# A name bound to the crate's directory itself, by `let`, `const` or
# `static`: the statement that binds it.
BOUND = re.compile(r"\b(?:let|const|static)\s+(?:mut\s+)?(\w+)[^=;]*=([^;]*);")


def climbs(text):
    """The lines, counted from one, where `text` climbs from the crate's
    directory rather than naming where it goes -- in the statement that
    names the directory, or from a name bound to it alone, later in the
    file: what the literals cannot tell, and so refused as the root named
    is."""
    def commented(at):
        line_start = text.rfind("\n", 0, at) + 1
        return text[line_start:at].lstrip().startswith("//")

    def line(at):
        return text.count("\n", 0, at) + 1

    def climbed(after):
        end = text.find(";", after)
        return CLIMB.search(text[after: end if end >= 0 else len(text)]) is not None

    found = [line(match.start()) for match in re.finditer(r"CARGO_MANIFEST_DIR", text)
             if not commented(match.start()) and climbed(match.end())]
    for binding in BOUND.finditer(text):
        name, value = binding.groups()
        # Bound to the directory alone: no literal of a path beside it.
        alone = value.replace('"CARGO_MANIFEST_DIR"', "")
        if "CARGO_MANIFEST_DIR" not in value or '"' in alone or commented(binding.start()):
            continue
        # Each use after, to the end of its statement: wrapped or not.
        used = re.compile(r"\b" + re.escape(name) + r"\b")
        found += [line(use.start()) for use in used.finditer(text, binding.end())
                  if not commented(use.start()) and climbed(use.end())]
    return sorted(set(found))


def reads(root, crates):
    """What each crate's sources name outside it: for each crate's name, the
    paths, each with whether its dependents read it too -- named outside its
    tests -- and the places that name the repository's root or climb to a
    place above the crate without naming it."""
    listed = subprocess.run(
        ["git", "ls-files", "--cached", "--others", "--exclude-standard", "crates"],
        cwd=root,
        check=True,
        capture_output=True,
        text=True,
    ).stdout.split()
    found = {name: set() for name in crates}
    rooted = []
    for source in sorted(set(listed)):
        located = crate_of(source, crates)
        if not source.endswith(".rs") or located is None:
            continue
        name = located
        crate = crates[name][0]
        shared = source[len(crate) + 1:].split("/")[0] != "tests"
        try:
            with open(os.path.join(root, source), encoding="utf-8") as file:
                text = file.read()
        except FileNotFoundError:
            continue
        rooted += [f"{source}:{number}" for number in climbs(text)]
        lines = text.split("\n")
        for number, line in enumerate(lines, 1):
            if line.lstrip().startswith("//"):
                continue
            for match in LITERAL.finditer(line):
                path = named(match.groups(), source, crate)
                if path == ".":
                    rooted.append(f"{source}:{number}")
                elif path is not None:
                    found[name].add((path, shared))
    return found, rooted


def crate_of(path, crates):
    """The name of the crate `path` lies in -- the member whose directory
    holds it, wherever under crates/ that is (roadmap M3.81) -- or None."""
    holding = [(len(directory), name) for name, (directory, _) in crates.items()
               if path.startswith(directory + "/")]
    return max(holding)[1] if holding else None


def members(root):
    """Each workspace crate, by its name: its directory from the root, as
    Cargo reads its manifest -- `crates/<name>`, or the folder of its domain
    after the repository's move -- and the names of the workspace crates it
    depends on."""
    out = subprocess.run(
        ["cargo", "metadata", "--format-version", "1", "--no-deps", "--offline"],
        cwd=root,
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    packages = json.loads(out)["packages"]
    names = {package["name"] for package in packages}
    found = {}
    real = os.path.realpath(root)
    for package in packages:
        directory = os.path.relpath(os.path.dirname(os.path.realpath(package["manifest_path"])), real)
        uses = {
            dependency["name"]
            for dependency in package["dependencies"]
            if dependency["name"] in names
        }
        found[package["name"]] = (directory, uses)
    return found


def affected(paths, crates, read):
    """The crates a change to these paths touches -- the crate a path is in,
    and each crate that reads it -- and every crate that depends on one
    whose library or build reads it; None for all of them."""
    touched, alone = set(), set()
    for path in paths:
        # A crate that names the path reads it, prose or the pipeline's own
        # file as it may be: a test holding a measurement or a lock list of
        # ci/ is that crate's (R143-7).
        for name, named_paths in read.items():
            for named_path, shared in named_paths:
                if path == named_path or path.startswith(named_path + "/"):
                    (touched if shared else alone).add(name)
        if path.startswith(PROSE):
            continue
        if path.startswith(EVERY):
            return None
        if path.split("/")[0] == "crates":
            # A path under crates/ in no crate -- a domain's folder, a
            # crate gone -- could be any crate's.
            name = crate_of(path, crates)
            if name is None:
                return None
            touched.add(name)
    users = {name: set() for name in crates}
    for name, (_, uses) in crates.items():
        for used in uses:
            users[used].add(name)
    pending = list(touched)
    while pending:
        for user in users[pending.pop()]:
            if user not in touched:
                touched.add(user)
                pending.append(user)
    return touched | alone


# A workspace of four, as `members` sees one: c uses b in its tests alone (a
# dev-dependency), b uses a, and d stands apart. c and d lie in their
# domains' folders, as the repository's move (M3.82) lays every crate.
SHAPE = {
    "crate-a": ("crates/a", set()),
    "crate-b": ("crates/b", {"crate-a"}),
    "crate-c": ("crates/desktop/apps/c/crate-c", {"crate-b"}),
    "crate-d": ("crates/foundation/crate-d", set()),
}

# What SHAPE's crates read outside themselves: a's tests a document, b's
# library the examples, and d's tests a's fixtures, the measurements and a
# lock list of the pipeline's.
READ = {
    "crate-a": {("docs/boot/testd.md", False)},
    "crate-b": {("examples", True)},
    "crate-c": set(),
    "crate-d": {("crates/a/tests/fixtures", False), ("docs/measurements", False),
                ("ci/sysroot.lock", False)},
}

# What a change to these paths must test in SHAPE: None is every crate.
FIXED = [
    (["crates/a/src/lib.rs"], {"crate-a", "crate-b", "crate-c"}),
    (["crates/b/tests/x.rs"], {"crate-b", "crate-c"}),
    (["crates/desktop/apps/c/crate-c/src/main.rs", "crates/foundation/crate-d/Cargo.toml"],
     {"crate-c", "crate-d"}),
    (["docs/planning/roadmap.md", "docs/QUESTIONS.md", "ci/run-all.sh"], set()),
    # Prose and the pipeline's files a crate's tests name are that crate's.
    (["docs/measurements/0001-x.md"], {"crate-d"}),
    (["ci/sysroot.lock", "ci/run-all.sh"], {"crate-d"}),
    (["docs/decisions/0001-x.md", "crates/foundation/crate-d/src/lib.rs"], {"crate-d"}),
    (["crates/foundation/crate-d/tests/fixtures/x/Cargo.toml"], {"crate-d"}),
    (["Cargo.lock"], None),
    (["rust-toolchain.toml"], None),
    (["examples/office/gw01.atomos.yaml"], {"crate-b", "crate-c"}),
    (["examples"], {"crate-b", "crate-c"}),
    (["examplesmore/x.yaml"], set()),
    (["docs/boot/testd.md"], {"crate-a"}),
    (["docs/boot/other.md", "fuzz/fuzz_targets/x.rs"], set()),
    (["crates/a/tests/fixtures/one.yaml"], {"crate-a", "crate-b", "crate-c", "crate-d"}),
    (["crates/gone/src/lib.rs"], None),
    (["crates/foundation/README.md"], None),
    (["crates/Cargo.toml"], None),
    ([], set()),
]

# What a literal names, in a file of crates/a: the literal as LITERAL reads
# it -- the macro, where it is one, and the text -- the file, and the path.
NAMED = [
    (("include_str!(", "../../../../docs/boot/testd.md"), "crates/a/src/x/y.rs", "docs/boot/testd.md"),
    (("", "../../docs/boot/testd.md"), "crates/a/src/x/y.rs", "docs/boot/testd.md"),
    (("", "/../../docs/warnings/README.md"), "crates/a/tests/w.rs", "docs/warnings/README.md"),
    (("", "../../examples"), "crates/a/tests/e.rs", "examples"),
    (("", "../../docs/modules/{name}.md"), "crates/a/tests/m.rs", "docs/modules"),
    (("", "{}/../../fuzz/corpus/read_deb/seed-{form}.deb"), "crates/a/src/d.rs",
     "fuzz/corpus/read_deb"),
    (("", "../b/src"), "crates/a/build.rs", "crates/b/src"),
    (("", "../.."), "crates/a/tests/c.rs", "."),
    (("", "../{mount}"), "crates/a/src/b.rs", None),
    (("", "../"), "crates/a/tests/c.rs", None),
    (("", "../run/systemd"), "crates/a/tests/c.rs", "crates/run/systemd"),
    (("", "../../../etc"), "crates/a/tests/c.rs", None),
    (("include_str!(", "../data/zone.tab"), "crates/a/src/c.rs", None),
    (("", "docs/boot/testd.md"), "crates/a/tests/c.rs", None),
]


# What climbs from a crate's directory, and what names where it goes.
CLIMBED = [
    ('let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();', [1]),
    ('let r = Path::new(env!("CARGO_MANIFEST_DIR"))\n    .ancestors()\n    .nth(2);', [1]),
    ('let r = Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join("..");', [1]),
    ('let a = 1;\nlet d = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs");\n'
     'let p = d.parent();', []),
    ('// Path::new(env!("CARGO_MANIFEST_DIR")).parent()', []),
    ('let f = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/x");', []),
    ('let here = Path::new(env!("CARGO_MANIFEST_DIR"));\nlet up = here\n    .parent();', [2]),
    ('const HERE: &str = env!("CARGO_MANIFEST_DIR");\nfn f() { Path::new(HERE); }\n'
     'fn g() { PathBuf::from(HERE).join(".."); }', [3]),
    ('let here = Path::new(env!("CARGO_MANIFEST_DIR"));\nlet d = here.join("../../docs");\n'
     'let p = d.parent();', []),
    ('let docs = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs");\n'
     'let up = docs.parent();', []),
    ('let path = Path::new(env!("CARGO_MANIFEST_DIR"))\n    .join("tests/golden");\n'
     'create_dir_all(path.parent());', []),
    ('const CHECKOUT: &str = env!("CARGO_MANIFEST_DIR");\nlet up = Path::new(CHECKOUT).parent();',
     [2]),
    ('const CHECKOUT: &str = env!("CARGO_MANIFEST_DIR");\nlet x = Path::new(CHECKOUT).join("x");',
     []),
]


def checked():
    """Whether the answers to FIXED and NAMED are still the right ones: what
    is not."""
    wrong = [f"FAIL\taffected.py answers {got} for {paths} where {want}"
             for paths, want in FIXED for got in [affected(paths, SHAPE, READ)] if got != want]
    wrong += [f"FAIL\taffected.py names {got} for {literal} in {source} where {want}"
              for literal, source, want in NAMED
              for got in [named(literal, source, "crates/a")] if got != want]
    wrong += [f"FAIL\taffected.py finds a climb at {got} in {text!r} where {want}"
              for text, want in CLIMBED for got in [climbs(text)] if got != want]
    return wrong


def main():
    root = sys.argv[1]
    said = checked()
    if said:
        print("\n".join(said))
        return
    paths = [line.strip() for line in sys.stdin if line.strip()]
    crates = members(root)
    read, rooted = reads(root, crates)
    if rooted:
        print("\n".join(f"FAIL\t{place} names the repository's root, or climbs to it: name the "
                        "paths it reads beneath it, so a change to one tests it (M0.27)"
                        for place in rooted))
        return
    found = affected(paths, crates, read)
    if found is None:
        print("*")
        return
    for name in sorted(found):
        print(name)


if __name__ == "__main__":
    main()
