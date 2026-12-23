# SPDX-License-Identifier: Apache-2.0
"""Another's code is a dependency as published, or adopted under crates/:
there is no third way (CONTRIBUTING §5d rule 47, decision 0149).

Read: the repository root, then the metadata Cargo resolves for the
workspace and for the fuzz targets (`cargo metadata --format-version 1`), as
arguments. Written on standard output: one finding a line, `FAIL\t<what>`,
and `NOTE\t<what>` for what holds. Exit 1 where a finding was written.
Before it reads anything it asks itself the cases in FIXED, and fails where
one is wrong.

A crate can be put in place of a registry's in three ways, and each is
refused where it is written:

- a `[patch]` or `[replace]` table of either manifest, in any spelling TOML
  allows -- a quoted key, a dotted one, a header with spaces in it -- as
  the manifests are parsed, not searched;
- a `[patch]` table, `paths` override or `[source]` replacement of a
  configuration Cargo reads (`.cargo/config.toml`, or `.cargo/config`)
  anywhere in the tree, where any cargo run below it would take it;
- and whatever comes through all the same: a package of either graph that
  comes from no registry and is not both a member of the workspace and a
  crate under crates/ -- nor the fuzz targets' own package. `cargo deny`
  refuses an unknown registry or git source, but not a path. Cargo makes
  every path dependency inside the workspace's directory a member, so
  membership alone would let a copy kept anywhere in the tree in; a crate
  under crates/ that the workspace excludes is refused as any other.

A metadata file given as `-` is one Cargo could not write: the run says so
in its own words, and the manifests and configurations are read all the
same.
"""

import json
import os
import sys
import tomllib

# What a manifest may not hold at its top, and a configuration Cargo reads.
MANIFEST_KEYS = ("patch", "replace")
CONFIGURATION_KEYS = ("patch", "paths", "source")


def refused(text, keys):
    """The keys of `keys` the TOML `text` holds at its top, in order; a
    text that is no TOML says so as its one finding."""
    try:
        table = tomllib.loads(text)
    except tomllib.TOMLDecodeError as error:
        return [f"no TOML ({error})"]
    return [key for key in keys if key in table]


def outsiders(metadata, allowed):
    """Each package of `metadata` built from a path whose manifest is none
    of `allowed`, as `name version from manifest`."""
    return [f"{package['name']} {package['version']} from {package['manifest_path']}"
            for package in metadata["packages"]
            if package["source"] is None
            and os.path.realpath(package["manifest_path"]) not in allowed]


def member_manifests(metadata, under):
    """The manifests of the workspace's members beneath the directory
    `under`, by their real paths."""
    members = set(metadata["workspace_members"])
    under = os.path.join(os.path.realpath(under), "")
    return {manifest for manifest in (os.path.realpath(package["manifest_path"])
                                      for package in metadata["packages"] if package["id"] in members)
            if manifest.startswith(under)}


def allowed_manifests(workspace, root):
    """The manifests a package built from a path may have: the workspace's
    members under crates/, and the fuzz targets' own package -- not the
    fuzz workspace's other members, which Cargo makes of any path
    dependency beneath fuzz/. None for a workspace Cargo could not say."""
    members = member_manifests(workspace, os.path.join(root, "crates")) if workspace else set()
    return members | {os.path.realpath(os.path.join(root, "fuzz", "Cargo.toml"))}


def configurations(root):
    """Every configuration Cargo reads beneath `root`, by its path from
    there; build outputs and Git's own directory are passed over."""
    found = []
    for place, directories, files in os.walk(root):
        directories[:] = sorted(name for name in directories
                                if name not in (".git", "target", "out"))
        if os.path.basename(place) == ".cargo":
            found += [os.path.relpath(os.path.join(place, name), root)
                      for name in sorted(files) if name in ("config", "config.toml")]
    return found


def package(name, path, member=True, source=None):
    """A package of metadata, for FIXED."""
    return {"id": name if member else f"{name}-other", "name": name, "version": "1.0.0",
            "source": source, "manifest_path": path}


FIXED_REFUSED = [
    ("[workspace]\nmembers = []\n", MANIFEST_KEYS, []),
    ("[patch.crates-io]\na = { path = \"x\" }\n", MANIFEST_KEYS, ["patch"]),
    ("[ \"patch\" . 'crates-io' ]\na.path = \"x\"\n", MANIFEST_KEYS, ["patch"]),
    ("patch.crates-io.a.path = \"x\"\n", MANIFEST_KEYS, ["patch"]),
    ("[replace]\n\"a:1.0.0\" = { path = \"x\" }\n", MANIFEST_KEYS, ["replace"]),
    ("[package]\nname = \"patch\"\n[dependencies]\npatch = \"1\"\n", MANIFEST_KEYS, []),
    ("paths = [\"../a\"]\n[source.crates-io]\nreplace-with = \"v\"\n", CONFIGURATION_KEYS,
     ["paths", "source"]),
    ("[alias]\nxtask = \"run\"\n", CONFIGURATION_KEYS, []),
]

FIXED_OUTSIDERS = [
    # A member, a registry's crate and a member listed under another id.
    ({"workspace_members": ["a"], "packages": [
        package("a", "/r/crates/a/Cargo.toml"),
        package("b", "/elsewhere/b/Cargo.toml", member=False, source="registry+x")]},
     {"/r/crates/a/Cargo.toml"}, []),
    # A path crate the workspace does not list, under crates/ or not.
    ({"workspace_members": ["a"], "packages": [
        package("a", "/r/crates/a/Cargo.toml"),
        package("c", "/r/crates/c/Cargo.toml", member=False),
        package("d", "/r/forks/d/Cargo.toml", member=False)]},
     {"/r/crates/a/Cargo.toml"},
     ["c 1.0.0 from /r/crates/c/Cargo.toml", "d 1.0.0 from /r/forks/d/Cargo.toml"]),
]


def fixed():
    """FIXED's cases, each answered as written: the wrong ones."""
    wrong = []
    for text, keys, expected in FIXED_REFUSED:
        if refused(text, keys) != expected:
            wrong.append(f"refused({text!r}) is {refused(text, keys)}, not {expected}")
    if not refused("[patch\n", MANIFEST_KEYS)[0].startswith("no TOML"):
        wrong.append("a text that is no TOML is not said to be none")
    for metadata, members, expected in FIXED_OUTSIDERS:
        if outsiders(metadata, members) != expected:
            wrong.append(f"outsiders of {metadata['packages']} are {outsiders(metadata, members)}, "
                         f"not {expected}")
    if member_manifests(FIXED_OUTSIDERS[1][0], "/r/crates") != {"/r/crates/a/Cargo.toml"}:
        wrong.append("a workspace's members are not read by their ids")
    if member_manifests(FIXED_OUTSIDERS[1][0], "/r/vendored") != set():
        wrong.append("a member beneath no allowed place is allowed")
    # The fuzz targets' own package, and no other member of their workspace.
    fuzz = {"workspace_members": ["atomos-fuzz", "copy"], "packages": [
        package("atomos-fuzz", "/r/fuzz/Cargo.toml"),
        package("copy", "/r/fuzz/vendored/copy/Cargo.toml"),
        package("a", "/r/crates/a/Cargo.toml", member=False)]}
    allowed = allowed_manifests(FIXED_OUTSIDERS[0][0], "/r")
    if outsiders(fuzz, allowed) != ["copy 1.0.0 from /r/fuzz/vendored/copy/Cargo.toml"]:
        wrong.append(f"the fuzz workspace's outsiders are {outsiders(fuzz, allowed)}")
    return wrong


def main():
    if len(sys.argv) != 4:
        sys.exit("usage: published-or-adopted.py <root> "
                 "<workspace-metadata.json|-> <fuzz-metadata.json|->")
    root, workspace, fuzz = sys.argv[1:4]
    wrong = fixed()
    for case in wrong:
        print(f"FAIL\tci/published-or-adopted.py answers its FIXED case wrong: {case}")
    if wrong:
        return 1
    findings = []
    for manifest in ("Cargo.toml", "fuzz/Cargo.toml"):
        with open(os.path.join(root, manifest), encoding="utf-8") as handle:
            for key in refused(handle.read(), MANIFEST_KEYS):
                findings.append(f"{manifest} has a [{key}] table" if key in MANIFEST_KEYS
                                else f"{manifest} is {key}")
    for configuration in configurations(root):
        with open(os.path.join(root, configuration), encoding="utf-8") as handle:
            for key in refused(handle.read(), CONFIGURATION_KEYS):
                findings.append(f"{configuration} has {key}"
                                if key in CONFIGURATION_KEYS else f"{configuration} is {key}")
    graphs = []
    for lock, said in (("Cargo.lock", workspace), ("fuzz/Cargo.lock", fuzz)):
        if said != "-":
            with open(said, encoding="utf-8") as handle:
                graphs.append((lock, json.load(handle)))
    allowed = allowed_manifests(dict(graphs).get("Cargo.lock"), root)
    for lock, metadata in graphs:
        outside = outsiders(metadata, allowed)
        findings += [f"{what} in {lock}: built from a path, and no member of the workspace under crates/"
                     for what in outside]
        if not outside:
            print(f"NOTE\tevery package of {lock} comes from crates.io, is a member under crates/ "
                  "or is the fuzz targets' own")
    for finding in findings:
        print(f"FAIL\t{finding}, which no rule allows (decision 0149)")
    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
