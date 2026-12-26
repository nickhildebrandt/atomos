# SPDX-License-Identifier: Apache-2.0
#
# How the programs a release ships are built: the effect stage builds them so
# (ci/legacy.sh), and the release step asks cargo for them again the same
# way, which must find nothing to build -- so both take the flags from here.
#
#   . ci/release-flags.sh; release_build_config <checkout>
#
# prints one cargo argument a line, and exits 1 where the revision cannot be
# stated. First the revision the programs say (decision 0068): ci/revision.py
# computes it from the checkout with Git itself and refuses an
# ATOMOS_COMMIT or ATOMOS_COMMIT_DATE already set that says otherwise, and
# cargo sets the two for the build (`--config env.*`), so that every build
# made with these arguments -- the effect stage's, the release step's, the
# reproducibility check's second one, a rebuild of a release -- says the
# same revision without anything else setting it; and the compiler, as
# `rustc -vV` says its release and its commit (ATOMOS_TOOLCHAIN, which the
# record of every image the programs build names). Then what it adds to
# .cargo/config.toml's flags (cargo joins the two lists): the paths of the
# machine that built them
# written as neutral ones, so that no program carries the checkout's place,
# cargo's or rustup's home, or the name of the account in them -- what
# rustc would otherwise write into every panic's location and debug path.
# Stable cargo has no trim-paths yet; this is what it would do.
#
# The standard library's own sources are written as the Rust project's
# build names them, /rustc/<the compiler's commit>: where the toolchain's
# rust-src component is installed (rust-toolchain.toml installs it), rustc
# names the copy in it instead for the code of the library a program
# inlines, and the programs were other bytes with the component than
# without it (found by ci/package-check.sh's second compile, 2026-12-13).
# rustc takes the last prefix that matches, so this one comes after the
# toolchain's home, which holds it.
#
# The neutral paths are crates/atomos-engine/data/release-paths, which the
# build of the programs in their own environment (atomos_engine::programs)
# reads too: it builds at those very paths, so that both ways of building
# the release programs name their sources alike.
release_build_config() {
    local checkout="$1"
    local cargo_home="${CARGO_HOME:-$HOME/.cargo}" rustup_home="${RUSTUP_HOME:-$HOME/.rustup}"
    local sysroot described commit toolchain stated line place path
    local neutral_checkout="" neutral_cargo="" neutral_rustup=""
    # Read as the engine's build script reads it, and refused where that
    # refuses: a place and its path split at one space, the path absolute
    # and of lower-case letters and slashes, each place said once.
    while IFS= read -r line; do
        case "$line" in '' | '#'*) continue ;; esac
        place="${line%% *}"
        path="${line#* }"
        if [ "$place" = "$line" ] || ! [[ "$path" =~ ^/[a-z/]+$ ]]; then
            echo "release-paths: \"$line\" is no place and its absolute path of lower-case letters" >&2
            return 1
        fi
        case "$place" in
            checkout) [ -z "$neutral_checkout" ] && neutral_checkout="$path" || place="" ;;
            cargo-home) [ -z "$neutral_cargo" ] && neutral_cargo="$path" || place="" ;;
            rustup-home) [ -z "$neutral_rustup" ] && neutral_rustup="$path" || place="" ;;
            *)
                echo "release-paths: $place is no place this reads" >&2
                return 1
                ;;
        esac
        if [ -z "$place" ]; then
            echo "release-paths: \"$line\" says a place a second time" >&2
            return 1
        fi
    done <"$checkout/crates/atomos-engine/data/release-paths"
    if [ -z "$neutral_checkout" ] || [ -z "$neutral_cargo" ] || [ -z "$neutral_rustup" ]; then
        echo "release-paths: the checkout, cargo-home and rustup-home are each to be named" >&2
        return 1
    fi
    stated="$(python3 -I "$checkout/ci/revision.py" "$checkout")" || return 1
    while IFS= read -r line; do
        printf -- '--config\nenv.%s="%s"\n' "${line%%=*}" "${line#*=}"
    done <<<"$stated"
    sysroot="$(cd "$checkout" && rustc --print sysroot)"
    described="$(cd "$checkout" && rustc -vV)" || return 1
    commit="$(sed -n 's/^commit-hash: //p' <<<"$described")"
    # The compiler the programs are built with, which a build's record
    # names and a build from a record holds the atomos that builds to
    # (Q-328): its release and its commit, as atomos-revision reads them.
    # Cargo lets a variable already set win over its own configuration's, so
    # one set that says another is refused, as ci/revision.py refuses a
    # revision handed it: the tooling vouches for what it asked the compiler.
    toolchain="$(sed -n 's/^release: //p' <<<"$described") $commit"
    if [ -n "${ATOMOS_TOOLCHAIN+set}" ] && [ "$ATOMOS_TOOLCHAIN" != "$toolchain" ]; then
        echo "release-flags: ATOMOS_TOOLCHAIN is set to \"$ATOMOS_TOOLCHAIN\", and the compiler says \"$toolchain\": unset it" >&2
        return 1
    fi
    printf -- '--config\nenv.ATOMOS_TOOLCHAIN="%s"\n' "$toolchain"
    printf -- '--config\n'
    printf 'target.x86_64-unknown-linux-gnu.rustflags=["--remap-path-prefix=%s=%s", "--remap-path-prefix=%s=%s", "--remap-path-prefix=%s=%s", "--remap-path-prefix=%s/lib/rustlib/src/rust=/rustc/%s"]\n' \
        "$checkout" "$neutral_checkout" "$cargo_home" "$neutral_cargo" "$rustup_home" "$neutral_rustup" "$sysroot" "$commit"
}

# The programs a release ships, one a line: the package that builds each and
# its name. One list, the Debian package's -- every program of the
# workspace's own its assets put in /usr/lib/atomos (crates/atomos-cli's
# [package.metadata.deb], decision 0069) -- which the effect stage builds,
# the acceptance tests hand each command (atomos-cli's tests/released.rs
# holds their table to it), the identity check asks for its version, the
# README's check holds its `cargo build` to and the release step packs. An asset is cargo-deb's either way, a list of three or
# a table with its `source`. Exit 1 where no crate of the workspace is
# atomos-cli, wherever it lies, where an asset names a program no package
# of the workspace builds, or where the list comes out empty: every
# consumer reads the same refusal.
#
#   . ci/release-flags.sh; release_programs <checkout>
release_programs() {
    python3 -I - "$1" <<'PYTHON'
import pathlib, sys, tomllib

root = pathlib.Path(sys.argv[1])


def manifests(directory):
    """Each crate's manifest below `directory`: the outermost Cargo.toml on
    every path down, wherever under crates/ a crate lies -- crates/ itself,
    or its domain's folder after the repository's move (roadmap M3.81); one
    beneath a crate's is that crate's data."""
    for child in sorted(directory.iterdir()):
        if (child / "Cargo.toml").is_file():
            yield child / "Cargo.toml"
        elif child.is_dir():
            yield from manifests(child)


built = {}
deb = None
for manifest in manifests(root / "crates"):
    read = tomllib.loads(manifest.read_text())
    package = read["package"]["name"]
    if package == "atomos-cli":
        deb = read
    names = [target["name"] for target in read.get("bin", [])]
    if not names and (manifest.parent / "src" / "main.rs").is_file():
        names = [package]
    for name in names:
        built[name] = package
if deb is None:
    sys.exit("no crate of the workspace is atomos-cli, whose manifest says what the Debian package ships")
shipped = []
for asset in deb["package"]["metadata"]["deb"]["assets"]:
    source = asset[0] if isinstance(asset, list) else asset.get("source", "")
    name = source.removeprefix("target/release/")
    if name == source or "/" in name:
        continue
    if name not in built:
        sys.exit(f"the Debian package ships {source}, which no package of the workspace builds")
    shipped.append((built[name], name))
if not shipped:
    sys.exit("the Debian package's assets name no program the workspace builds")
for package, name in shipped:
    print(package, name)
PYTHON
}

# The tools a release is made with and never ships, one a line: built by the
# effect stage with the programs a release ships, with the same flags, and
# asked for again by the release step, which finds them built as it finds the
# programs. atomos-manual-build builds the manual (release_manual) and
# gathers the desktop (release_desktop); release_lay refuses a target
# directory where one is not built, before it lays anything.
release_tools() {
    printf '%s\n' atomos-manual-build
}

# The lists a release lays beside its programs, one a line, in the order
# release_lay lays them: the directory under <target>/release each is, and
# the function that lays it there. Each is where `atomos` reads it beside
# itself and where the release step takes it into the Debian package from,
# under target/release (crates/atomos-cli's [package.metadata.deb]): the
# atomos Manual's HTML (M14.22), the atomos Desktop's tree (M12.1) and the
# crates each program is built from (M4.102). None reads what another
# lays. One table, which release_lay lays by and atomos-cli's
# tests/released.rs holds to the package and its readers: a list added is
# a line here, and every caller lays it.
release_lists() {
    printf '%s\n' \
        'manual release_manual' \
        'desktop release_desktop' \
        'crates release_crates'
}

# Every list of release_lists laid beside the programs built in
# <target>/release, in its order, each by its function with the checkout,
# the target directory and the cargo arguments given after it -- the
# release's, release_build_config's, from the effect stage and the release
# step, and none where the revision comes from the environment -- which
# the steps that build anything build with. The one way the effect stage,
# the machines' coverage, the release step and a working copy lay them.
#
#   . ci/release-flags.sh; release_lay <checkout> <target directory> [<cargo argument>...]
#
# What it says goes to standard error. Every list an earlier run laid
# goes first, so that each list there is this run's. Exit 0: every list is
# laid, each a directory where the table names it; otherwise neither the
# list that failed -- what its step wrote before it failed goes -- nor any
# after it is there, and what failed is said above: a tool of
# release_tools not built, a list's own step, or a step that ended without
# its directory.
release_lay() {
    local checkout="$1" target="$2" tool list step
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
    while read -r tool; do
        [ -x "$target/release/$tool" ] || {
            echo "release_lay: $target/release/$tool is not built: the effect stage builds it with the programs" >&2
            return 1
        }
    done < <(release_tools)
    for list in "${lists[@]}"; do
        step="${list#* }"
        list="${list%% *}"
        "$step" "$checkout" "$target" "${@:3}" || {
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
# then the pages, by the atomos-manual-build the effect stage built -- nothing is
# compiled here. The two hidden files a build leaves are no part of the
# manual and go: mdBook's .nojekyll, a word to GitHub Pages, and the mark
# that tells the next build it may empty the directory, which it may in the
# target directory all the same. A step of release_lay, which hands it the
# cargo arguments too; it builds nothing with them.
release_manual() {
    local checkout="$1" target="$2"
    "$checkout/ci/manual-diagrams.sh" "$target" >&2 || return 1
    CARGO_TARGET_DIR="$target" "$target/release/atomos-manual-build" manual build \
        --into "$target/release/manual" >&2 || return 1
    rm -f "$target/release/manual/.nojekyll" "$target/release/manual/.atomos-manual-build"
}

# The atomos Desktop's programs, one a line: the package that builds it --
# the program's name --, the directory, under the image's root, the
# desktop's tree lays it in, and the cargo profile it is built with. Read
# from atomos's one table of programs, as its derivation writes it for the
# shell (crates/atomos-programs/programs.tsv, derived from every crate's
# [package.metadata.atomos] and held to the table by its own test): every
# program the Desktop root takes -- its session's services, the kit's apps
# and what each needs --, each in the directory its role puts it in, with
# release, or the profile its panic strategy needs (the compositor's
# release-compositor, release that unwinds, so that a client whose request
# fails a handler is ended alone, roadmap M22.8). Those of release the
# effect stage builds and the release step asks for again with the programs
# a release ships, with the same flags; those of another profile
# release_desktop builds (release_desktop_profiles). Never programs of
# /usr/lib/atomos on the machine that builds, but what release_desktop
# gathers for the images.
release_desktop_programs() {
    local table program package directory profile set
    table="$(dirname "${BASH_SOURCE[0]}")/../crates/atomos-programs/programs.tsv"
    if [ ! -r "$table" ]; then
        echo "release_desktop_programs: the table of programs $table cannot be read" >&2
        return 1
    fi
    while IFS=$'\t' read -r program package directory profile set; do
        if [ "${program:0:1}" != "#" ] && [ "$set" = desktop ]; then
            printf '%s %s %s\n' "$package" "$directory" "$profile"
        fi
    done <"$table"
}

# The desktop's programs of a profile other than release, one profile a
# line: the profile, then a `-p` and the package of each program built with
# it -- the cargo arguments that build them, which release_desktop builds
# them with, and the machines' coverage too, for measuring.
release_desktop_profiles() {
    local program profile
    local -A packages=()
    while read -r program _ profile; do
        [ "$profile" = release ] || packages[$profile]+=" -p $program"
    done < <(release_desktop_programs)
    for profile in "${!packages[@]}"; do
        printf '%s%s\n' "$profile" "${packages[$profile]}"
    done
}

# The programs no image carries yet that a machine's test runs, and the
# tools of the build host's a machine's test runs, one a line: the package
# that builds it -- the program's name --, the cargo profile it would ship
# with, and the directory its role lays it in under an image's root, `-` for
# a tool, which no image carries. Read from atomos's one table of programs as
# release_desktop_programs reads it: the set `tested`, which a crate
# declares with `tested_on_machines = true` (crates/atomos-programs), a
# program's beside `carried = false` and a tool's beside `host = "tool"`.
# The effect stage builds them after the programs a release ships, in a
# cargo run of their own for each profile (release_tested_profiles), so that
# the features cargo unifies for the release's programs, and so their bytes,
# are the release's (stage_effect, ci/legacy.sh); the machines' coverage
# builds them so for measuring (coverage_machines); the release step never
# asks for them, and no package carries them.
release_tested_programs() {
    local table program package directory profile set
    table="$(dirname "${BASH_SOURCE[0]}")/../crates/atomos-programs/programs.tsv"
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

# release_tested_programs by their profiles, one a line: the profile, then
# a `-p` and the package of each built with it -- the arguments of the one
# cargo run that builds them, which the effect stage and the machines'
# coverage each make for a profile. Fails where the table cannot be read.
release_tested_profiles() {
    local tested package profile
    local -A packages=()
    tested="$(release_tested_programs)" || return 1
    while read -r package profile _; do
        if [ -n "$package" ]; then
            packages[$profile]+=" -p $package"
        fi
    done <<<"$tested"
    for profile in "${!packages[@]}"; do
        printf '%s%s\n' "$profile" "${packages[$profile]}"
    done
}

# The atomos Desktop as an image with a desktop session carries it, built
# into <target>/release/desktop: a tree rooted as the image is, beside the
# programs, where `atomos` looks for it to lay it into the image, and where
# the release step takes it into the Debian package from (M12.1). First
# cargo builds the programs of the profiles the release's own build does
# not make (release_desktop_profiles), into <target>/<profile>, in the
# checkout, with the cargo arguments release_lay hands it -- the effect
# stage's and the release step's, which finds them built. Then the
# atomos-manual-build the effect stage built gathers every program
# release_desktop_programs names from the directory of its profile --
# refusing, said, where one is not built -- with the desktop entry, message
# catalogues, icons, settings schema and D-Bus activation file each
# declares; then GLib's compiler compiles the schemas, the one program the tree needs (§3), into the
# directory GLib is told of by GSETTINGS_SCHEMA_DIR on the machine
# (atomos_config::schema::desktop::SCHEMAS, held to this path by
# atomos-manual-build's tests). The checkout is the one
# atomos-manual-build was built from, which it reads the apps' data from.
# A step of release_lay.
release_desktop() {
    local checkout="$1" target="$2" into="$2/release/desktop" schemas profile packages
    while read -r profile packages; do
        # shellcheck disable=SC2086 # the packages' arguments, a word each
        (cd "$checkout" && CARGO_TARGET_DIR="$target" cargo build --quiet --locked "${@:3}" \
            --profile "$profile" $packages) >&2 || {
            echo "release_desktop: cargo could not build the desktop's programs of the $profile profile" >&2
            return 1
        }
    done < <(release_desktop_profiles)
    CARGO_TARGET_DIR="$target" "$target/release/atomos-manual-build" desktop build \
        --into "$into" >&2 || return 1
    schemas="$into/usr/share/atomos/desktop/schemas"
    glib-compile-schemas --strict --targetdir "$schemas" "$schemas" >&2 || {
        echo "release_desktop: glib-compile-schemas refused the kit's schemas in $schemas" >&2
        return 1
    }
    chmod 0644 "$schemas/gschemas.compiled"
}

# The crates each program a release ships and each of the atomos
# Desktop's is built from, written into <target>/release/crates, a file a
# program named as it is: beside the programs, where `atomos` reads the list
# of each it lays into an image for the image's bill of materials
# (atomos_engine::sbom::crates, roadmap M4.102), and where the release step
# takes them into the Debian package from. cargo's answer, not a reading of
# the lock or the manifests: `cargo tree` over the packages the effect stage
# builds together -- the programs, the tools and the desktop's, whose
# features cargo unifies -- for the release's platform, along normal
# dependencies alone, as cargo-auditable records what a binary is built
# from. Each crate of a registry once, at its version, with the SHA-256 of
# its archive the lock pins, `required` where the program carries its code
# and `excluded` where only a procedural macro brings it in. The crates of
# the workspace are atomos itself, and listed by none. Nothing is compiled
# or fetched: the effect stage built the programs, and cargo answers from
# the lock and the registry's index it left. A step of release_lay, which
# hands it the cargo arguments too; it builds nothing with them.
release_crates() {
    local checkout="$1" target="$2" shipped program package
    local -a packages=() programs=()
    shipped="$(release_programs "$checkout")" || return 1
    while read -r package program; do
        packages+=("$package")
        programs+=("$package=$program")
    done <<<"$shipped"
    while read -r package; do packages+=("$package"); done < <(release_tools)
    while read -r program _; do
        packages+=("$program")
        programs+=("$program=$program")
    done < <(release_desktop_programs)
    crates_listed "$checkout" "$target/release/crates" "${programs[*]}" "${packages[@]}"
}

# The crates of the programs named, `<package>=<program>` words in one
# argument, written into <into>, a file a program, as release_crates says
# it: `cargo tree` over the packages after them, which are built together,
# from the checkout's lock. <into> is made where it is not there. release_crates
# lays the release's; the effect stage lays, beside them, those of the
# programs no image carries that a machine's test runs, built in their own
# cargo run (release_tested_programs), so over their own packages alone.
crates_listed() {
    python3 -I - "$@" <<'PYTHON'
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
