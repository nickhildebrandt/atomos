# SPDX-License-Identifier: Apache-2.0
"""The crates whose tests the commit tier runs (F11, the owner's decision of
2026-12-08).

A commit changes some crates. Their tests, and the tests of every crate that
depends on one of them, decide whether the commit is good. Normal and dev
dependencies both count: a crate whose tests use a changed crate is tested
again. Testing that much and no less is what lets a bisect stop at the commit
that broke something.

A change outside crates/ belongs to every crate when a test may read it: the
workspace's manifest and lock file, the toolchain, an example, a fixture, the
documentation the tests check. It belongs to none when it is prose that no
test reads, or the pipeline itself, which its own stages check.

Read on standard input: the changed paths, one per line, relative to the
repository root. Written on standard output: the crates' names, one per line,
or `*` alone for all of them. An empty output means no crate's tests.

How much every commit is tested rests on this file, and a mistake in it would
test too little without a word. So before it answers it asks itself the cases
in FIXED, and answers with a line starting FAIL instead where one is wrong.
"""

import json
import subprocess
import sys

# What no crate's test reads. The stages that read these (docs, deps,
# coverage) run in the commit tier anyway.
PROSE = (
    "docs/planning/",
    "docs/measurements/",
    "docs/decisions/",
    "docs/QUESTIONS.md",
    "ci/",
)


def members(root):
    """Each workspace crate: its directory under crates/, its name, and the
    names of the workspace crates it depends on."""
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
    for package in packages:
        directory = package["manifest_path"].rsplit("/", 2)[-2]
        uses = {
            dependency["name"]
            for dependency in package["dependencies"]
            if dependency["name"] in names
        }
        found[package["name"]] = (directory, uses)
    return found


def affected(paths, crates):
    """The crates a change to these paths touches, and every crate that
    depends on one of them; None for all of them."""
    by_directory = {directory: name for name, (directory, _) in crates.items()}
    touched = set()
    for path in paths:
        if path.startswith(PROSE):
            continue
        parts = path.split("/")
        if len(parts) >= 3 and parts[0] == "crates":
            name = by_directory.get(parts[1])
            if name is None:
                return None
            touched.add(name)
            continue
        return None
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
    return touched


# A workspace of four, as `members` sees one: c uses b in its tests alone (a
# dev-dependency), b uses a, and d stands apart.
SHAPE = {
    "crate-a": ("a", set()),
    "crate-b": ("b", {"crate-a"}),
    "crate-c": ("c", {"crate-b"}),
    "crate-d": ("d", set()),
}

# What a change to these paths must test in SHAPE: None is every crate.
FIXED = [
    (["crates/a/src/lib.rs"], {"crate-a", "crate-b", "crate-c"}),
    (["crates/b/tests/x.rs"], {"crate-b", "crate-c"}),
    (["crates/c/src/main.rs", "crates/d/Cargo.toml"], {"crate-c", "crate-d"}),
    (["docs/planning/roadmap.md", "docs/QUESTIONS.md", "ci/run-all.sh"], set()),
    (["docs/decisions/0001-x.md", "crates/d/src/lib.rs"], {"crate-d"}),
    (["Cargo.lock"], None),
    (["examples/office/gateway.atomos.yaml"], None),
    (["fuzz/fuzz_targets/x.rs"], None),
    (["docs/boot/testd.md"], None),
    (["crates/gone/src/lib.rs"], None),
    (["crates/Cargo.toml"], None),
    ([], set()),
]


def checked():
    """Whether the answers to FIXED are still the right ones: what is not."""
    return [f"FAIL\taffected.py answers {got} for {paths} where {want}"
            for paths, want in FIXED for got in [affected(paths, SHAPE)] if got != want]


def main():
    root = sys.argv[1]
    said = checked()
    if said:
        print("\n".join(said))
        return
    paths = [line.strip() for line in sys.stdin if line.strip()]
    found = affected(paths, members(root))
    if found is None:
        print("*")
        return
    for name in sorted(found):
        print(name)


if __name__ == "__main__":
    main()
