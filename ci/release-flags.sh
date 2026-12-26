# SPDX-License-Identifier: Apache-2.0
#
# What a release lays beside its programs, once they are built. The
# programs themselves -- the command line, every program beside it, the
# tools a release is made with and the atomos Desktop's, with its tree in
# <target>/release/desktop -- are built one way alone, by the CI's driver
# (`cargo xtask release programs`, atomos_ci::release::programs, decision
# 0318): the effect stage, the release step, the README and every hint
# build them so, with the revision stated and the machine's paths written
# as neutral ones. What is left here reads the set they are (release_set)
# and lays the lists beside them:
#
#   . ci/release-flags.sh; release_lay <checkout> <target directory>

# The set a release builds, a program a line -- its package, its name, its
# profile, its kind (command-line, beside, release-tool or desktop) and the
# directory below / a system holds it in, `-` for a tool -- as the CI's
# driver derives it from where each program is declared and writes it down
# (crates/atomos-epoch/data/release-set.tsv, `cargo xtask features
# regenerate`, atomos_ci::release::set): the command line, the package the
# Debian package is (decision 0069); the programs the one table of programs
# puts beside it and the atomos Desktop's, each with its profile
# (crates/atomos-programs/programs.tsv); and the tools the release is made
# with (each package that declares host = "release-tool"). `cargo xtask
# release programs` builds exactly this set, and the deps stage fails a
# commit whose file is not what the driver derives: so the set read here
# is the set built, and nothing here computes it. Exit 1, said, where the
# file cannot be read or names no program.
#
#   . ci/release-flags.sh; release_set <checkout>
release_set() {
    local set="$1/crates/atomos-epoch/data/release-set.tsv" program package kind profile directory found=0
    if [ -z "$1" ]; then
        echo "release_set: a checkout is to be named" >&2
        return 1
    fi
    if [ ! -r "$set" ]; then
        echo "release_set: $set cannot be read; \`cargo xtask features regenerate\` writes it" >&2
        return 1
    fi
    while IFS=$'\t' read -r program package kind profile _ directory; do
        case "$program" in '' | '#'*) continue ;; esac
        printf '%s %s %s %s %s\n' "$package" "$program" "$profile" "$kind" "$directory"
        found=1
    done <"$set"
    if [ "$found" -eq 0 ]; then
        echo "release_set: $set names no program" >&2
        return 1
    fi
}

# The programs no image carries yet that a machine's test runs, and the
# tools of the build host's a machine's test runs, one a line: the package
# that builds it -- the program's name --, the cargo profile it would ship
# with, and the directory its role lays it in under an image's root, `-` for
# a tool, which no image carries. Read from atomos's one table of programs:
# the set `tested`, which a crate declares with `tested_on_machines = true`
# (crates/atomos-programs), a program's beside `carried = false` and a
# tool's beside `host = "tool"`. The effect stage builds them after the
# programs a release ships, in cargo runs of their own, one a profile
# (`cargo xtask release programs --tested`), so that the features cargo
# unifies for the release's programs, and so their bytes, are the release's
# (stage_effect, ci/legacy.sh); the machines' coverage builds them so for
# measuring (coverage_machines); the release step never asks for them, and
# no package carries them.
#
#   . ci/release-flags.sh; release_tested_programs <checkout>
release_tested_programs() {
    local table="$1/crates/atomos-programs/programs.tsv" program package directory profile set
    if [ ! -r "$table" ]; then
        echo "release_tested_programs: the table of programs $table cannot be read" >&2
        return 1
    fi
    while IFS=$'\t' read -r program package directory profile set; do
        if [ "${program:0:1}" != "#" ] && [ "$set" = tested ]; then
            printf '%s %s %s\n' "$package" "$profile" "$directory"
        fi
    done <"$table"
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
    local checkout="$1" target="$2" members program kind list step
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
    while read -r _ program _ kind _; do
        [ "$kind" = release-tool ] || continue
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
# the lock or the manifests: `cargo tree` over the packages of each cargo
# build `cargo xtask release programs` makes of the set, one a profile,
# whose features cargo unifies within it -- the release profile's, the root
# `release` of the epoch generator, and the compositor's of its own --
# for the release's platform, along normal dependencies alone, as
# cargo-auditable records what a binary is built from. Each crate of a
# registry once, at its version, with the SHA-256 of its archive the lock
# pins, `required` where the program carries its code and `excluded` where
# only a procedural macro brings it in. The crates of the workspace are
# atomos itself, and listed by none. Nothing is compiled or fetched: the
# programs are built, and cargo answers from the lock and the registry's
# index the build left. A step of release_lay.
release_crates() {
    local checkout="$1" target="$2" members="$3" package program profile kind
    local -a programs=() invocations=()
    local -A by_profile=()
    while read -r package program profile kind _; do
        [ -n "$package" ] || continue
        [[ " ${by_profile[$profile]:-} " == *" $package "* ]] || by_profile[$profile]+="${by_profile[$profile]:+ }$package"
        [ "$kind" = release-tool ] || programs+=("$package=$program")
    done <<<"$members"
    for profile in "${!by_profile[@]}"; do
        invocations+=("${by_profile[$profile]}")
    done
    crates_listed "$checkout" "$target/release/crates" "${programs[*]}" "${invocations[@]}"
}

# The crates of the programs named, `<package>=<program>` words in one
# argument, written into <into>, a file a program, as release_crates says
# it: `cargo tree` over each cargo build after them -- an argument each,
# the packages it builds together, whose features cargo unifies -- from
# the checkout's lock. <into> is made where it is not there. release_crates
# lays the release's; the effect stage lays, beside them, those of the
# programs no image carries that a machine's test runs, built in cargo
# builds of their own, one a profile (release_tested_programs), so over
# their own builds alone.
#
#   . ci/release-flags.sh; crates_listed <checkout> <into> <named> <packages>...
crates_listed() {
    python3 -I - "$@" <<'PYTHON'
import os, pathlib, subprocess, sys, tomllib

checkout, into, named, *invocations = sys.argv[1:]
cargo = os.environ.get("CARGO", "cargo")
platform = "x86_64-unknown-linux-gnu"
registry = "registry+https://github.com/rust-lang/crates.io-index"


def linked(edges):
    """Each package's crates of a registry along `edges`, by name and version:
    one tree an invocation, its packages' features unified as it builds them."""
    found = {}
    for packages in invocations:
        tree(edges, packages.split(), found)
    return found


def tree(edges, packages, found):
    """The crates of `packages`, built in one invocation, into `found`."""
    command = [cargo, "tree", "--offline", "--locked", "--quiet", "--no-dedupe",
               "--target", platform, "--edges", edges, "--prefix", "depth", "--format", "{p}"]
    for package in packages:
        command += ["--package", package]
    said = subprocess.run(command, cwd=checkout, capture_output=True, text=True)
    if said.returncode != 0:
        sys.exit(f"release_crates: cargo tree could not say what the programs link:\n{said.stderr}")
    root = None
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


every = linked("normal")
carried = linked("normal,no-proc-macro")
lock = tomllib.loads((pathlib.Path(checkout) / "Cargo.lock").read_text())
pinned = {(package["name"], package["version"]): package.get("checksum")
          for package in lock["package"] if package.get("source") == registry}
into = pathlib.Path(into)
into.mkdir(parents=True, exist_ok=True)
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
