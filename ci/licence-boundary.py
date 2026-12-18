#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""The licence boundary of the atomos Desktop (CONTRIBUTING section 11,
decision 0103).

atomos is Apache-2.0. The atomos Desktop ports GNOME, whose code, interface
definitions, assets and translations are GPL; a crate that ports or derives
from them is licensed GPL-3.0-or-later from its first commit, and so is
everything linked with it. The boundary is held on what Cargo resolved for
both workspaces -- the main one and `fuzz/` -- with every feature on, never
on a manifest's text, so an edge counts whatever section, target or feature
declares it and through whatever crate it is reached:

1. **A member's own licence** is one of three: `Apache-2.0`, atomos's;
   `GPL-3.0-or-later`, a desktop crate's; or `Apache-2.0 AND
   GPL-3.0-or-later`, a package that holds files under each -- the fuzz
   targets, of which one feeds a desktop crate's reader.
2. **A copyleft package** is one whose licence the list of section 11
   cannot satisfy and the desktop's grant can: GPL-3.0-or-later,
   LGPL-3.0-or-later and -only, CC-BY-SA-3.0. Every such package is an
   exception of `deny.toml`'s that names it, granting its licences and no
   more -- a grant of a licence the package's expression does not name
   fails -- and an exception that names no copyleft package of either lock
   fails, so that the list only shrinks. An exception the grant does not cover -- the
   manual's toolchain -- is the licence fence's (decision 0070), not this.
3. **Nothing Apache-only links copyleft.** A member whose licence is
   `Apache-2.0` alone reaches no copyleft package through any edge --
   normal, build or development, directly or through any crate between.
   A desktop crate may depend on atomos's Apache crates; the other way
   is refused.
4. **A GPL member says where it comes from**: an `ATTRIBUTION.md` beside
   its manifest names the upstream project, its version and its authors.

    python3 -I ci/licence-boundary.py <repository> <metadata.json> \
        <fuzz-metadata.json>

prints one line per finding, `FAIL\t<why>`, then `NOTE\t<what was held>`,
and exits 1 where there is a finding. Before it reads anything it asks
itself the cases in FIXED, and a wrong answer is a finding.
"""

import json
import re
import sys
import tomllib
from pathlib import Path

ATOMOS = "Apache-2.0"
DESKTOP = "GPL-3.0-or-later"
BOTH = "Apache-2.0 AND GPL-3.0-or-later"
OWN = (ATOMOS, DESKTOP, BOTH)
# The desktop's grant (decision 0103): what a crate of the atomos Desktop
# may be licensed under, or link, beyond section 11's list.
GRANT = {"GPL-3.0-or-later", "LGPL-3.0-or-later", "LGPL-3.0-only", "CC-BY-SA-3.0"}

TOKEN = re.compile(r"\(|\)|[A-Za-z0-9.+-]+")


def satisfiable(expression, allowed):
    """Whether the SPDX expression can be met with the licences `allowed`:
    an `OR` by one of its sides, an `AND` by both, `WITH` an exception by its
    licence. A `+` after an identifier is cargo's old `-or-later`."""
    tokens = TOKEN.findall(expression.replace("/", " OR "))
    position = 0

    def peek():
        return tokens[position] if position < len(tokens) else None

    def take():
        nonlocal position
        position += 1
        return tokens[position - 1]

    def primary():
        token = take()
        if token == "(":
            value = alternatives()
            if take() != ")":
                raise ValueError(f"an unclosed parenthesis in {expression!r}")
            return value
        if token.endswith("+"):
            token = token[:-1] + "-or-later"
        value = token in allowed
        if peek() == "WITH":
            take()
            take()
        return value

    def conjunction():
        value = primary()
        while peek() == "AND":
            take()
            value = primary() and value
        return value

    def alternatives():
        value = conjunction()
        while peek() == "OR":
            take()
            value = conjunction() or value
        return value

    result = alternatives()
    if position != len(tokens):
        raise ValueError(f"{expression!r} is no SPDX expression")
    return result


def identifiers(expression):
    """The licences an SPDX expression names, cargo's old `+` read as
    `-or-later`, its operators, parentheses and exceptions left out."""
    tokens = TOKEN.findall(expression.replace("/", " OR "))
    named, skip = set(), False
    for token in tokens:
        if skip:
            skip = False
        elif token == "WITH":
            skip = True
        elif token not in ("AND", "OR", "(", ")"):
            named.add(token[:-1] + "-or-later" if token.endswith("+") else token)
    return named


def held(workspaces, policy, exceptions, attributions):
    """Every finding over `workspaces` -- each a (name, metadata) pair --
    against section 11's `policy` (a set), `deny.toml`'s `exceptions` (a
    list of {crate, allow}) and the members that have an `ATTRIBUTION.md`
    (a set of manifest paths). Yields strings."""
    granted = policy | GRANT
    excepted = {entry["crate"]: set(entry.get("allow", [])) for entry in exceptions}
    named = set()
    for workspace, metadata in workspaces:
        packages = {package["id"]: package for package in metadata["packages"]}
        members = set(metadata["workspace_members"])
        copyleft = set()
        for identifier, package in packages.items():
            licence = package.get("license") or ""
            name = package["name"]
            if identifier in members and licence not in OWN:
                yield (f"{workspace}: {name} is licensed {licence!r}, none of "
                       f"{', '.join(OWN)} (CONTRIBUTING section 11)")
                continue
            if not licence or satisfiable(licence, policy):
                continue
            if not satisfiable(licence, granted):
                # Outside both: the manual's toolchain, held by the licence
                # fence (decision 0070), or a licence nothing grants, which
                # cargo-deny refuses.
                continue
            copyleft.add(identifier)
            if identifier in members:
                named.add(name)
                if package["manifest_path"] not in attributions and licence != BOTH:
                    yield (f"{workspace}: {name} is licensed {licence} and has no "
                           f"ATTRIBUTION.md beside its manifest naming what it ports")
            named.add(name)
            if name not in excepted:
                yield (f"{workspace}: {name} is licensed {licence!r}, which deny.toml "
                       f"grants it nowhere (decision 0103)")
            elif not satisfiable(licence, policy | excepted[name]):
                yield (f"{workspace}: deny.toml's exception for {name} does not cover "
                       f"its licence {licence!r}")
            elif excepted[name] - identifiers(licence):
                yield (f"{workspace}: deny.toml's exception for {name} grants "
                       f"{', '.join(sorted(excepted[name] - identifiers(licence)))}, "
                       f"which its licence {licence!r} does not name")
        reaching = set(copyleft)
        edges = [(node["id"], dependency["pkg"])
                 for node in metadata["resolve"]["nodes"]
                 for dependency in node.get("deps", [])]
        grown = True
        while grown:
            grown = False
            for dependent, dependency in edges:
                if dependency in reaching and dependent not in reaching:
                    reaching.add(dependent)
                    grown = True
        for identifier in sorted(members & reaching):
            package = packages[identifier]
            if package.get("license") == ATOMOS:
                through = sorted(packages[d]["name"] for p, d in edges
                                 if p == identifier and d in reaching)
                yield (f"{workspace}: {package['name']} is licensed Apache-2.0 and links "
                       f"copyleft code through {', '.join(through)} (decision 0103)")
    for name in sorted(set(excepted) - named):
        if excepted[name] <= GRANT:
            yield f"deny.toml grants {name} the desktop's licences, and it names no copyleft package of either lock"


def metadata_of(packages, edges, members):
    """A `cargo metadata` of `packages` ({name: licence}), `edges` (pairs of
    names) and `members` (names), for the fixed cases."""
    return {
        "packages": [{"id": name, "name": name, "license": licence,
                      "manifest_path": f"/{name}/Cargo.toml"}
                     for name, licence in packages.items()],
        "workspace_members": list(members),
        "resolve": {"nodes": [{"id": name, "deps": [{"pkg": dependency}
                                                     for parent, dependency in edges
                                                     if parent == name]}
                              for name in packages]},
    }


POLICY = {"Apache-2.0", "MIT", "AFL-2.1"}
FIXED = [
    # (what, packages, edges, members, exceptions, attributed, findings)
    ("a desktop crate on an Apache crate and an LGPL library",
     {"app": DESKTOP, "kit": ATOMOS, "rug": "LGPL-3.0+", "gtk": "MIT"},
     [("app", "kit"), ("app", "rug"), ("kit", "gtk")], {"app", "kit"},
     [{"crate": "app", "allow": [DESKTOP]}, {"crate": "rug", "allow": ["LGPL-3.0-or-later"]}],
     {"app"}, 0),
    ("an Apache crate on a GPL crate",
     {"app": DESKTOP, "tool": ATOMOS}, [("tool", "app")], {"app", "tool"},
     [{"crate": "app", "allow": [DESKTOP]}], {"app"}, 1),
    ("an Apache crate on a permissive crate that links LGPL",
     {"tool": ATOMOS, "wrapper": "MIT", "rug": "LGPL-3.0-or-later"},
     [("tool", "wrapper"), ("wrapper", "rug")], {"tool"},
     [{"crate": "rug", "allow": ["LGPL-3.0-or-later"]}], set(), 1),
    ("an LGPL library no exception grants",
     {"app": DESKTOP, "rug": "LGPL-3.0-or-later"}, [("app", "rug")], {"app"},
     [{"crate": "app", "allow": [DESKTOP]}], {"app"}, 1),
    ("an exception that names nothing",
     {"tool": ATOMOS}, [], {"tool"}, [{"crate": "gone", "allow": [DESKTOP]}], set(), 1),
    ("a GPL member without its attribution",
     {"app": DESKTOP}, [], {"app"}, [{"crate": "app", "allow": [DESKTOP]}], set(), 1),
    ("a member under a licence of its own choosing",
     {"tool": "MIT"}, [], {"tool"}, [], set(), 1),
    ("a dual licence section 11 satisfies",
     {"tool": ATOMOS, "dbus": "AFL-2.1 OR GPL-2.0-or-later"}, [("tool", "dbus")], {"tool"},
     [], set(), 0),
    ("the fuzz targets, under both, on a desktop reader",
     {"fuzz": BOTH, "model": DESKTOP}, [("fuzz", "model")], {"fuzz", "model"},
     [{"crate": "model", "allow": [DESKTOP]}, {"crate": "fuzz", "allow": [DESKTOP]}], {"model"}, 0),
    ("an exception that grants more than the licence names",
     {"app": DESKTOP, "rug": "LGPL-3.0+"}, [("app", "rug")], {"app"},
     [{"crate": "app", "allow": [DESKTOP]},
      {"crate": "rug", "allow": ["LGPL-3.0-or-later", "CC-BY-SA-3.0"]}], {"app"}, 1),
    ("a grant to a member that is not copyleft",
     {"fuzz": ATOMOS}, [], {"fuzz"}, [{"crate": "fuzz", "allow": [DESKTOP]}], set(), 1),
]


def asked_itself():
    """The fixed cases, each answered; a line per wrong answer."""
    for what, packages, edges, members, exceptions, attributed, expected in FIXED:
        metadata = metadata_of(packages, edges, members)
        found = list(held([("case", metadata)], POLICY, exceptions,
                          {f"/{name}/Cargo.toml" for name in attributed}))
        if len(found) != expected:
            yield f"the licence boundary's case \"{what}\" found {len(found)}, not {expected}: {found}"
    for expression, allowed, expected in (
            ("MIT OR Apache-2.0", {"MIT"}, True),
            ("MIT AND LGPL-3.0+", {"MIT"}, False),
            ("(MIT OR GPL-3.0-only) AND Apache-2.0 WITH LLVM-exception", {"MIT", "Apache-2.0"}, True),
            ("MIT/Apache-2.0", {"Apache-2.0"}, True)):
        if satisfiable(expression, allowed) != expected:
            yield f"the licence boundary reads {expression!r} wrongly"
    if identifiers("(MIT OR LGPL-3.0+) AND Apache-2.0 WITH LLVM-exception") != {
            "MIT", "LGPL-3.0-or-later", "Apache-2.0"}:
        yield "the licence boundary names an expression's licences wrongly"


def main(arguments):
    if len(arguments) != 3:
        print("usage: licence-boundary.py <repository> <metadata.json> <fuzz-metadata.json>",
              file=sys.stderr)
        return 2
    repository = Path(arguments[0])
    wrong = list(asked_itself())
    with open(repository / "deny.toml", "rb") as file:
        deny = tomllib.load(file)
    policy = set(deny["licenses"]["allow"])
    exceptions = deny["licenses"].get("exceptions", [])
    workspaces = []
    for name, path in (("workspace", arguments[1]), ("fuzz", arguments[2])):
        with open(path, encoding="utf-8") as file:
            workspaces.append((name, json.load(file)))
    attributions = {str(manifest) for manifest in
                    (path.parent / "Cargo.toml" for path in repository.glob("crates/*/ATTRIBUTION.md"))}
    found = wrong + list(held(workspaces, policy, exceptions, attributions))
    for finding in found:
        print(f"FAIL\t{finding}")
    desktop = sorted(package["name"] for _, metadata in workspaces for package in metadata["packages"]
                     if package["id"] in metadata["workspace_members"]
                     and package.get("license") == DESKTOP)
    print(f"NOTE\t{len(desktop)} member(s) licensed {DESKTOP} ({', '.join(desktop) or 'none'}), "
          f"and no Apache-2.0 member links copyleft code")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
