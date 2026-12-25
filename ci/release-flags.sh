# SPDX-License-Identifier: Apache-2.0
#
# What a release lays beside its programs, once they are built. The
# programs themselves -- the command line, every program beside it, the
# tools a release is made with and the atomos Desktop's, with its tree in
# <target>/release/desktop -- are built one way alone, by the CI's driver
# (`cargo xtask release programs`, atomos_ci::release::programs, decision
# 0318): the effect stage, the release step, the README and every hint
# build them so, with the revision stated and the machine's paths written
# as neutral ones. What is left here lays the lists beside them:
#
#   . ci/release-flags.sh; release_lay <checkout> <target directory>

# The set a release builds, a program a line -- its package, its name, its
# profile, its part (command-line, beside, tool or desktop) and the
# directory below / a system holds it in, `-` for a tool -- as the
# one entry point lists it (`cargo xtask release programs --list`), asked
# of the checkout's own driver. Exit 1, said, where it cannot be listed.
release_set() {
    local checkout="$1"
    (cd "$checkout" && cargo xtask release programs --list) || {
        echo "release_set: the set a release builds could not be listed by cargo xtask release programs --list in $checkout" >&2
        return 1
    }
}

# The lists a release lays beside its programs, one a line, in the order
# release_lay lays them: the directory under <target>/release each is, and
# the function that lays it there. Each is where `atomos` reads it beside
# itself and where the release step takes it into the Debian package from,
# under target/release (crates/atomos-cli's [package.metadata.deb]): the
# atomos Manual's HTML (M14.22) and the crates each program is built from
# (M4.102); the atomos Desktop's tree (M12.1) is laid by the build of the
# programs itself. None reads what another lays. One table, which
# release_lay lays by and atomos-cli's tests/released.rs holds to the
# package and its readers: a list added is a line here, and every caller
# lays it.
release_lists() {
    printf '%s\n' \
        'manual release_manual' \
        'crates release_crates'
}

# Every list of release_lists laid beside the programs built in
# <target>/release, in its order, each by its function with the checkout,
# the target directory and the set a release builds (release_set). The one
# way the effect stage, the machines' coverage, the release step and a
# working copy lay them, after `cargo xtask release programs` built the
# programs.
#
#   . ci/release-flags.sh; release_lay <checkout> <target directory>
#
# What it says goes to standard error. Every list an earlier run laid
# goes first, so that each list there is this run's. Exit 0: every list is
# laid, each a directory where the table names it; otherwise neither the
# list that failed -- what its step wrote before it failed goes -- nor any
# after it is there, and what failed is said above: the set not listed, a
# tool of the set not built, a list's own step, or a step that ended
# without its directory.
release_lay() {
    local checkout="$1" target="$2" members program part list step
    local -a lists=()
    [ -n "$checkout" ] && [ -n "$target" ] || {
        echo "release_lay: a checkout and a target directory are to be named" >&2
        return 1
    }
    # Read whole before a step runs: a step's programs read no table on
    # their standard input.
    mapfile -t lists < <(release_lists)
    for list in "${lists[@]}"; do
        rm -rf -- "$target/release/${list%% *}"
    done
    members="$(release_set "$checkout")" || return 1
    while read -r _ program _ part _; do
        [ "$part" = tool ] || continue
        [ -x "$target/release/$program" ] || {
            echo "release_lay: $target/release/$program is not built: cargo xtask release programs builds it with the programs" >&2
            return 1
        }
    done <<<"$members"
    for list in "${lists[@]}"; do
        step="${list#* }"
        list="${list%% *}"
        "$step" "$checkout" "$target" "$members" || {
            rm -rf -- "$target/release/$list"
            echo "release_lay: the $list could not be laid in $target/release ($step, above)" >&2
            return 1
        }
        [ -d "$target/release/$list" ] || {
            echo "release_lay: $step ended without laying $target/release/$list" >&2
            return 1
        }
    done
}

# The atomos Manual's HTML, with its offline search, built into
# <target>/release/manual: beside the programs, where `atomos` looks for it
# to lay it into every image whose configuration has a desktop session, and
# where the release step takes it into the Debian package from (M14.22). The
# diagrams first, drawn by Graphviz (ci/manual-diagrams.sh, decision 0087);
# then the pages, by the atomos-manual-build `cargo xtask release programs`
# built -- nothing is compiled here. The two hidden files a build leaves are
# no part of the manual and go: mdBook's .nojekyll, a word to GitHub Pages,
# and the mark that tells the next build it may empty the directory, which
# it may in the target directory all the same. A step of release_lay.
release_manual() {
    local checkout="$1" target="$2"
    "$checkout/ci/manual-diagrams.sh" "$target" >&2 || return 1
    CARGO_TARGET_DIR="$target" "$target/release/atomos-manual-build" manual build \
        --into "$target/release/manual" >&2 || return 1
    rm -f "$target/release/manual/.nojekyll" "$target/release/manual/.atomos-manual-build"
}

# The crates each program a release ships -- each of the set it is handed
# but the tools -- is built from, written into <target>/release/crates, a
# file a program named as it is: beside the programs, where `atomos` reads
# the list of each it lays into an image for the image's bill of materials
# (atomos_engine::sbom::crates, roadmap M4.102), and where the release step
# takes them into the Debian package from. cargo's answer, not a reading of
# the lock or the manifests: `cargo tree` over every package of the set,
# which `cargo xtask release programs` builds together and whose features
# cargo unifies, for the release's platform, along normal dependencies
# alone, as cargo-auditable records what a binary is built from. Each crate
# of a registry once, at its version, with the SHA-256 of its archive the
# lock pins, `required` where the program carries its code and `excluded`
# where only a procedural macro brings it in. The crates of the workspace
# are atomos itself, and listed by none. Nothing is compiled or fetched:
# the programs are built, and cargo answers from the lock and the
# registry's index the build left. A step of release_lay.
release_crates() {
    local checkout="$1" target="$2" members="$3" package program part
    local -a packages=() programs=()
    while read -r package program _ part _; do
        [ -n "$package" ] || continue
        [[ " ${packages[*]} " == *" $package "* ]] || packages+=("$package")
        [ "$part" = tool ] || programs+=("$package=$program")
    done <<<"$members"
    python3 -I - "$checkout" "$target/release/crates" "${programs[*]}" "${packages[@]}" <<'PYTHON'
import os, pathlib, subprocess, sys, tomllib

checkout, into, named, *packages = sys.argv[1:]
cargo = os.environ.get("CARGO", "cargo")
platform = "x86_64-unknown-linux-gnu"
registry = "registry+https://github.com/rust-lang/crates.io-index"


def linked(edges):
    """Each package's crates of a registry along `edges`, by name and version."""
    command = [cargo, "tree", "--offline", "--locked", "--quiet", "--no-dedupe",
               "--target", platform, "--edges", edges, "--prefix", "depth", "--format", "{p}"]
    for package in packages:
        command += ["--package", package]
    said = subprocess.run(command, cwd=checkout, capture_output=True, text=True)
    if said.returncode != 0:
        sys.exit(f"release_crates: cargo tree could not say what the programs link:\n{said.stderr}")
    found, root = {}, None
    # A blank line between one package's tree and the next.
    for line in filter(None, said.stdout.splitlines()):
        depth = len(line) - len(line.lstrip("0123456789"))
        words = line[depth:].split(" ")
        name, version = words[0], words[1].removeprefix("v")
        if line[:depth] == "0":
            root = name
            found.setdefault(root, set())
        # A crate of the workspace is said with its path, one of a registry
        # with nothing after its version but `(proc-macro)` for a macro.
        elif all(word == "(proc-macro)" for word in words[2:]):
            found[root].add((name, version))
    return found


every = linked("normal")
carried = linked("normal,no-proc-macro")
lock = tomllib.loads((pathlib.Path(checkout) / "Cargo.lock").read_text())
pinned = {(package["name"], package["version"]): package.get("checksum")
          for package in lock["package"] if package.get("source") == registry}
into = pathlib.Path(into)
into.mkdir(parents=True)
for pair in named.split(" "):
    package, program = pair.split("=")
    lines = [f"# The crates {program} is built from (ci/release-flags.sh's release_crates):",
             "# <crate> <version> <sha256> <scope>"]
    for name, version in sorted(every[package]):
        checksum = pinned.get((name, version))
        if checksum is None:
            sys.exit(f"release_crates: {name} {version}, which {program} links, is no crate of "
                     "crates.io the lock pins a SHA-256 of")
        scope = "required" if (name, version) in carried[package] else "excluded"
        lines.append(f"{name} {version} {checksum} {scope}")
    (into / program).write_text("\n".join(lines) + "\n")
PYTHON
}
