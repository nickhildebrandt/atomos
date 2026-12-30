#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# The manual's diagrams rendered (decision 0087, CONTRIBUTING §8a): every
# manual/diagrams/<name>.dot drawn by Graphviz to SVG, by the recipe
# manual/diagrams.recipe, as <target>/manual/diagrams/<key>.svg, where
# `cargo xtask build manual` and `verify` read it and draw it into the page
# that names it. Graphviz is a program of its own, so the CI scripting runs
# it and the task never does (§3).
#
#   ci/manual-diagrams.sh [<target directory>]
#
# The target directory defaults to the one cargo states.
#
# A drawing's key is the SHA-256 of the recipe's SHA-256, in hexadecimal,
# a line feed, and the source: a source or a recipe changed is drawn anew,
# and one unchanged is not drawn again. Checkouts that share a target
# directory share its drawings, so none sweeps another's away: a drawing
# goes when no run has drawn or kept it for a week, and every run holds a
# lock on the directory while it draws and sweeps.
#
# The same bytes on every machine:
# - One Graphviz, Debian 13's, its packages at the version the recipe
#   pins; another is refused, as its layout may differ.
# - Graphviz is given the plugins the recipe names alone, its core renderer
#   and its dot layout, never its Pango plugin: it then measures each label
#   by its own tables of the type's widths, as fontconfig would by whatever
#   fonts the machine has.
# - A warning is a failure: a source Graphviz has to guess about draws
#   something nobody meant.

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SOURCES="$ROOT/manual/diagrams"
RECIPE="$ROOT/manual/diagrams.recipe"

# How long a drawing no run has drawn or kept stays, in minutes: a week.
KEPT_FOR=$((7 * 24 * 60))
# How long a partial drawing a run that died left stays: an hour, longer
# than any run draws.
PARTIAL_FOR=60

die() { printf 'manual-diagrams: %s\n' "$*" >&2; exit 1; }

if [ "$#" -gt 1 ]; then
    die "usage: ci/manual-diagrams.sh [<target directory>]"
fi
if [ "$#" -eq 1 ]; then
    target="$1"
else
    target="$(cargo metadata --format-version 1 --no-deps --offline \
        | python3 -I -c 'import json, sys; print(json.load(sys.stdin)["target_directory"])')" \
        || die "cargo metadata names no target directory; name it: ci/manual-diagrams.sh <target>"
fi

# The recipe, a setting a line.
[ -f "$RECIPE" ] || die "manual/diagrams.recipe is not there: it says how every diagram is drawn"
pinned="" packages=() plugins=() arguments=()
while read -r setting value; do
    case "$setting" in
        ''|'#'*) ;;
        graphviz) pinned="$value" ;;
        packages) read -r -a packages <<<"$value" ;;
        plugins) read -r -a plugins <<<"$value" ;;
        arguments) read -r -a arguments <<<"$value" ;;
        *) die "manual/diagrams.recipe: \`$setting\` is no setting of the recipe's" ;;
    esac
done <"$RECIPE"
if [ -z "$pinned" ] || [ "${#packages[@]}" -eq 0 ] || [ "${#plugins[@]}" -eq 0 ] \
   || [ "${#arguments[@]}" -eq 0 ]; then
    die "manual/diagrams.recipe names no graphviz, packages, plugins or arguments"
fi
recipe="$(sha256sum <"$RECIPE" | cut -d' ' -f1)"

command -v dot >/dev/null 2>&1 \
    || die "Graphviz is not installed: apt install graphviz (ci/host-setup.sh installs it)"
for package in "${packages[@]}"; do
    installed="$(dpkg-query -W -f '${Version}' "$package" 2>/dev/null)" || installed="none"
    [ "$installed" = "$pinned" ] \
        || die "$package is at $installed, not at $pinned, Debian 13's, which the manual's diagrams are drawn by (manual/diagrams.recipe)"
done
version="$(dot -V 2>&1)"
case "$version" in
    "dot - graphviz version ${pinned%%-*} "*) ;;
    *) die "this dot is not the Graphviz of the package graphviz $pinned: $version" ;;
esac

# The plugins Graphviz is given: of its own directory of them, as Graphviz
# names it, those the recipe names alone, in a directory of their own with
# the configuration `dot -c` writes for them.
libdir="$(dot -v -Tsvg </dev/null 2>&1 >/dev/null | sed -n 's/^libdir = "\(.*\)"$/\1/p')"
[ -d "$libdir" ] || die "Graphviz names no directory of its plugins: $libdir"
mkdir -p "$target/manual/diagrams" "$target/manual/graphviz-plugins"
# Absolute: Graphviz reads its plugins' directory, and the paths its
# configuration names, from wherever it runs.
target="$(cd "$target" && pwd)"
rendered="$target/manual/diagrams"

# One run at a time draws and sweeps here: a sweep never takes a drawing
# another run has just kept, and the plugins' directory is made by one.
exec 9>"$target/manual/diagrams.lock"
flock 9

plugins_at="$target/manual/graphviz-plugins"
for plugin in "${plugins[@]}"; do
    [ -e "$libdir/$plugin" ] || die "Graphviz has no $plugin in $libdir"
    ln -sfn "$libdir/$plugin" "$plugins_at/$plugin"
done
for link in "$plugins_at"/*.so*; do
    case " ${plugins[*]} " in
        *" $(basename "$link") "*) ;;
        *) rm -f "$link" ;;
    esac
done
GVBINDIR="$plugins_at" dot -c
export GVBINDIR="$plugins_at"

partial=""
trap 'if [ -n "$partial" ]; then rm -f "$partial"; fi' EXIT

drawn=0 kept=0 failed=0
shopt -s nullglob
for source in "$SOURCES"/*.dot; do
    name="$(basename "$source" .dot)"
    digest="$( { printf '%s\n' "$recipe"; cat "$source"; } | sha256sum | cut -d' ' -f1)"
    out="$rendered/$digest.svg"
    if [ -f "$out" ]; then
        # Kept: a drawing in use is never swept.
        touch "$out"
        kept=$((kept + 1))
        continue
    fi
    partial="$(mktemp "$rendered/.$digest.XXXXXX.partial")"
    said="$(dot "${arguments[@]}" -o "$partial" "$source" 2>&1)" && status=0 || status=$?
    if [ "$status" -ne 0 ] || [ -n "$said" ]; then
        rm -f "$partial"
        partial=""
        printf 'manual-diagrams: manual/diagrams/%s.dot does not draw cleanly:\n%s\n' \
            "$name" "${said:-Graphviz failed and said nothing}" >&2
        failed=$((failed + 1))
        continue
    fi
    chmod 0644 "$partial"
    mv "$partial" "$out"
    partial=""
    drawn=$((drawn + 1))
done

# A drawing no run has drawn or kept for a week, of a source changed or
# gone here or in another checkout; and a partial drawing a run that died
# left.
gone=0
for stale in "$rendered"/*.svg "$rendered"/*.partial "$rendered"/.*.partial; do
    case "$stale" in
        *.partial) limit=$PARTIAL_FOR ;;
        *) limit=$KEPT_FOR ;;
    esac
    if [ -n "$(find "$stale" -maxdepth 0 -mmin +"$limit")" ]; then
        rm -f "$stale"
        gone=$((gone + 1))
    fi
done

printf 'manual-diagrams: %d drawn, %d as they were, %d gone, into %s\n' \
    "$drawn" "$kept" "$gone" "$rendered"
[ "$failed" -eq 0 ] || die "$failed source(s) do not draw; each is named above"
