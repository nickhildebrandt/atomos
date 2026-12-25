#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# The Debian package a release is (decision 0069): the command line and the
# programs it puts into images, for Debian 13 (trixie) and amd64, installed
# with `apt install ./atomos_<version>_amd64.deb`, which resolves what it
# depends on. Made by cargo-deb from the metadata in
# crates/atomos-cli/Cargo.toml, out of the very programs the effect stage
# built and tested, and every list a release lays beside them, laid here
# (ci/release-flags.sh's release_lay): the atomos Manual's HTML, built by
# the atomos-manual-build the effect stage built with them and installed at
# /usr/share/atomos/manual, which /usr/share/doc/atomos/html and
# /usr/lib/atomos/manual name (M14.22); the atomos Desktop, its programs
# with their entries, catalogues, icons and schemas, gathered by the same
# atomos-manual-build and installed at /usr/lib/atomos/desktop, beside the
# programs (M12.1); and the list of the crates each program is built from,
# installed at /usr/lib/atomos/crates, beside them (M4.102).
#
#   ci/release-package.sh [--compile] <directory> [<version>]
#
# Without --compile nothing is compiled: cargo, asked for the programs with
# the effect stage's command and flags, has to find every one of them built,
# and where it would compile anything the package is not made -- it would
# hold programs nobody tested. --compile lets cargo build them: what the
# reproducibility check's second package is made of, in a checkout and a
# target directory of its own (ci/package-check.sh).
#
# <version> is the release's, as the release step names it
# (0.1.0-nightly.20261213); without it the workspace's. Debian's version is
# made from it: a pre-release sorts before its release only with a tilde,
# so the first hyphen becomes one, and the package's own revision is 1
# (0.1.0~nightly.20261213-1). The package is written into <directory>, with
# its bill of materials and its guide beside it (`cargo xtask release
# describe`), and its path is the one line on standard output.
#
# The same commit gives the same bytes: every time in it is
# SOURCE_DATE_EPOCH, the commit's own time unless the caller sets one, as
# reproducible-builds.org defines it; the entries are in one order, owned by
# 0/0, with fixed modes; the compression is xz at its level 6, the output
# the same on any number of cores. The programs are not stripped or touched
# again: they are the bytes cargo built, with ci/release-flags.sh's paths.
#
# The maintainer, "<name> <address>" as Debian's policy asks for (5.6.2), is
# the metadata's, which the changelog's trailer names as well. The
# changelog names the commit, and says so where the checkout is not shown
# to be it -- ci/revision.py's judgement, the one the programs say.
#
# Exit 0: made. 1: something failed, or cargo would have compiled. 2: it
# could not run here -- a tool missing, or not the version it is held to.
set -euo pipefail
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

# cargo-deb: maintained, reproducible with SOURCE_DATE_EPOCH, and the
# version the package is held to (decision 0069).
CARGO_DEB_VERSION="3.8.0"

compile=0
if [ "${1:-}" = --compile ]; then
    compile=1
    shift
fi
if [ $# -lt 1 ] || [ $# -gt 2 ]; then
    echo "usage: ci/release-package.sh [--compile] <directory> [<version>]" >&2
    exit 2
fi
out="$1"
for tool in cargo dpkg dpkg-shlibdeps python3 gzip git rustc dot; do
    command -v "$tool" >/dev/null 2>&1 || {
        echo "release-package: $tool is not installed (ci/host-setup.sh installs it)" >&2
        exit 2
    }
done
# cargo-deb is a subcommand of cargo's, asked through cargo as it is run:
# cargo finds it on the path or in the bin of its own home, where
# ci/host-setup.sh's `cargo install` puts it and which no Debian shell puts
# on the path (the README's steps on a new Debian 13 found that).
said="$(cargo deb --version 2>/dev/null)" || said="no cargo-deb that cargo finds"
[ "$said" = "cargo-deb $CARGO_DEB_VERSION" ] || {
    echo "release-package: $said, not cargo-deb $CARGO_DEB_VERSION (ci/host-setup.sh installs it)" >&2
    exit 2
}

workspace="$(sed -n '/^\[workspace.package\]/,/^\[/s/^version = "\(.*\)"/\1/p' Cargo.toml)"
version="${2:-$workspace}"
case "$version" in
    "$workspace" | "$workspace"-*) ;;
    *) echo "release-package: $version is not a version of the workspace's $workspace" >&2; exit 1 ;;
esac
debian_version="${version/-/\~}-1"
dpkg --validate-version "$debian_version" 2>/dev/null || {
    echo "release-package: $version gives $debian_version, which is not a Debian version" >&2
    exit 1
}
# The revision the programs say (decision 0068), computed here as
# ci/release-flags.sh states it to cargo below: the changelog says it by the
# same definition of a tree with changes.
stated="$(python3 -I ci/revision.py "$REPO_ROOT")" || {
    echo "release-package: the revision cannot be stated; ci/revision.py says why above" >&2
    exit 1
}
commit="${stated%%$'\n'*}"
commit="${commit#ATOMOS_COMMIT=}"
# Within the 80 columns a changelog's line has (lintian).
built_from="    built from commit ${commit%-dirty}."
if [ "${commit%-dirty}" != "$commit" ]; then
    built_from="    built from commit ${commit%-dirty},"$'\n'"    with changes to it not committed."
fi
export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct HEAD)}"
# Nothing of the caller's locale, zone or file mask reaches the package.
export LC_ALL=C.UTF-8 TZ=UTC
umask 022

# The programs, with the effect stage's command and flags: cargo, asked
# again, builds nothing where they were tested -- and says of every unit it
# looked at whether it was fresh.
release_config=()
# shellcheck source=ci/release-flags.sh
. "$REPO_ROOT/ci/release-flags.sh"
configured="$(release_build_config "$REPO_ROOT")" || {
    echo "release-package: the release's build arguments could not be made" >&2
    exit 1
}
mapfile -t release_config <<<"$configured"
# The programs of a release, as the effect stage builds them, an
# invocation of cargo at a time (ci/release-flags.sh's
# release_invocations): the release set's packages in the one of the
# release profile -- the programs it ships, the tools it is made with and
# the atomos Desktop's of that profile, the root `release` of the epoch
# generator, by the arguments release_package_arguments says, adding none
# -- and the atomos Desktop's programs of each other profile in one of its
# own, as release_desktop builds them. The package carries the Desktop's in
# the tree it gathers, and the copyright file names their crates.
if ! shipped="$(release_programs "$REPO_ROOT")" || ! built="$(release_invocations "$REPO_ROOT")" \
    || ! desktop="$(release_desktop_programs)"; then
    echo "release-package: the release set could not be read" >&2
    exit 1
fi
PROGRAMS=()
declare -A packages=()
while read -r program _; do
    PROGRAMS+=("$program")
done <<<"$shipped"
while read -r profile arguments; do
    packages[$profile]="$arguments"
done <<<"$built"
while read -r program _; do
    PROGRAMS+=("$program")
done <<<"$desktop"
compiled=""
for profile in "${!packages[@]}"; do
    # shellcheck disable=SC2086 # the packages' arguments, a word each
    anew="$(cargo build --quiet --locked --profile "$profile" --message-format=json-render-diagnostics \
        "${release_config[@]}" ${packages[$profile]} | python3 -I -c '
import json, sys
names = set()
for line in sys.stdin:
    message = json.loads(line)
    if message.get("reason") == "compiler-artifact" and not message["fresh"]:
        names.add(message["target"]["name"])
print(" ".join(sorted(names)))')" || {
        echo "release-package: cargo could not build the programs of the $profile profile" >&2
        exit 1
    }
    compiled="${compiled:+$compiled${anew:+ }}$anew"
done
if [ "$compile" -eq 0 ] && [ -n "$compiled" ]; then
    echo "release-package: cargo compiled $compiled anew: the package would hold programs the effect stage did not test" >&2
    exit 1
fi

# Where cargo put them, and the maintainer the metadata names.
said="$(cargo metadata --quiet --format-version 1 --no-deps --locked | python3 -I -c '
import json, sys
metadata = json.load(sys.stdin)
cli = next(package for package in metadata["packages"] if package["name"] == "atomos-cli")
print(metadata["target_directory"])
print(cli["metadata"]["deb"]["maintainer"])')"
target="${said%%$'\n'*}"
maintainer="${said#*$'\n'}"
generated="$target/release/package"
rm -rf "$generated"
mkdir -p "$generated"

# The copyright file, from the lock and the toolchain: every crate in the
# programs, Rust's standard library's included, its holders and its licence
# texts (ci/debian-copyright.py).
cargo metadata --quiet --format-version 1 --locked --filter-platform x86_64-unknown-linux-gnu \
    >"$generated/metadata.json"
roots="$(IFS=,; echo "${PROGRAMS[*]}")"
python3 -I ci/debian-copyright.py "$generated/metadata.json" "$roots" "$(rustc --print sysroot)" \
    x86_64-unknown-linux-gnu >"$generated/copyright"
rm "$generated/metadata.json"

# The changelog Debian's policy asks every package for (12.7): the one
# entry of this release. A changelog's trailer names the maintainer as the
# control file does.
{
    printf 'atomos (%s) trixie; urgency=medium\n\n' "$debian_version"
    printf '  * atomos %s,\n%s\n\n' "$version" "$built_from"
    printf ' -- %s  %s\n' "$maintainer" "$(date -u -d "@$SOURCE_DATE_EPOCH" -R)"
} | gzip -9 -n >"$generated/changelog.Debian.gz"

# The manual pages, one a command, compressed as Debian's policy asks
# (12.1), with no name or time in the gzip header.
mkdir "$generated/man"
"$target/release/atomos" __manual "$generated/man"
for page in "$generated"/man/*.1; do gzip -9 -n "$page"; done

# The completion scripts, from the parser of the program packaged.
"$target/release/atomos" completions bash >"$generated/atomos.bash"
"$target/release/atomos" completions zsh >"$generated/_atomos"
"$target/release/atomos" completions fish >"$generated/atomos.fish"

# Every list a release lays beside the programs (release_lists): the
# manual and the desktop, as every image with a desktop session takes
# them, and what each program is built from, which `atomos` reads for the
# bill of materials of every image it lays them into (roadmap M4.102).
release_lay "$REPO_ROOT" "$target" "${release_config[@]}" || {
    echo "release-package: the lists a release lays could not be laid beside the programs" >&2
    exit 1
}

mkdir -p "$out"
cargo deb --quiet --locked --no-build --no-strip -p atomos-cli \
    --deb-version "$debian_version" --output "$out" >&2
package="$out/atomos_${debian_version}_amd64.deb"
[ -f "$package" ] || { echo "release-package: cargo-deb wrote no $package" >&2; exit 1; }

# What the release says of itself, beside the package: its bill of
# materials, atomos-<version>.cdx.json, and its guide, INSTALL.txt, read
# from the package as it is by the atomos-manual-build the effect stage
# built with the programs -- `cargo xtask release describe`'s program, run
# as release_manual runs it, so that nothing is compiled -- at the time
# SOURCE_DATE_EPOCH names (roadmap M0.345).
CARGO_TARGET_DIR="$target" "$target/release/atomos-manual-build" release describe \
    "$package" "$version" "$commit" "$out" >&2 || {
    echo "release-package: the package's bill of materials and guide could not be written" >&2
    exit 1
}
readlink -f "$package"
