#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# The release's Debian package, checked (decision 0069): the `package` stage
# of the release tier, and the package a release publishes.
#
#   ci/package-check.sh [<directory> [<version>]]
#
# makes the package as ci/release-package.sh does, of <version> -- the
# release's, 0.1.0-nightly.20261213; by default the nightly of today's UTC
# date -- and, where every check holds, leaves it in <directory>
# (target/package-check/checked by default), its path the last line said:
# the file the release step publishes, so that the bytes checked are the
# bytes published.
#
# 0. The programs are the effect stage's: their hashes are taken before the
#    package is made, the package holds those very bytes, and cargo, asked
#    for them again, compiles nothing (ci/release-package.sh refuses to).
# 1. Reproducible, atomos's repeatability test (decision 0115, section 6):
#    a second package is made in a second checkout on the same machine -- the
#    same revision (ci/revision.py witness), at another path -- compiled anew into another target directory, on half
#    the cores, under a file mask that shuts everybody else out and in
#    another time zone and locale (which ci/release-package.sh is held to
#    resetting); the two are the same bytes. Where they are not, what
#    differs is named: the archive's member, and each program.
# 2. What it holds, read with dpkg-deb: its fields, the maintainer the
#    metadata names, its dependencies -- the command line's own, by trixie's
#    package names, and nothing the image programs link -- no maintainer
#    script, every entry owned by 0/0, dated SOURCE_DATE_EPOCH (the
#    caller's, or the commit's time) and of the mode it is declared with,
#    and the changelog naming the version and the commit it was made from.
#    The atomos Manual's HTML (M14.22): its files under
#    /usr/share/atomos/manual, the very tree the release step built, linked
#    from /usr/share/doc/atomos/html and /usr/lib/atomos/manual; every page
#    of the manual's desktop part there, as manual/src/SUMMARY.md names
#    them, each with the search index it loads; the page of third-party
#    notices; and every link and anchor of it followed in the unpacked
#    package, offline (`atomos-manual-build validate manual --pages`).
# 3. Installed as a user installs it, `apt install ./atomos_<version>_amd64.deb`,
#    on a new Debian 13 made for the check with mmdebstrap in a user
#    namespace, no root and no virtual machine (ci/package-machine.sh):
#    atomos says its version, checks an example's configuration and refuses
#    it broken, and is purged with what it brought, the machine's file list
#    the one before it was installed.
# 4. lintian, Debian 13's own, in that machine, at its normal profile: no
#    error and no warning, the overrides the package ships each with its
#    reason (packaging/debian/lintian-overrides).
#
# Exit 0: every check held. 1: one did not. 2: it could not run here -- a
# tool missing, the effect stage's programs not built, or the archive not
# reachable when it starts; a failure of the archive later fails the
# machine, 1. A release takes 2 for a failure as much as 1: a package not
# checked is not let through.
#
# The machine fetches Debian 13's packages from deb.debian.org, as apt on a
# user's machine does (docs/downloads.md).
set -euo pipefail
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"
WORK="${ATOMOS_PACKAGE_WORK:-$REPO_ROOT/target/package-check}"
# mmdebstrap lays Debian 13 in under two minutes and apt installs lintian in
# one, on the build machine (2026-12-13); a home line may take five times as
# long.
MACHINE_WITHIN=1200
# The second package compiles the programs a release ships anew: the whole
# check, nine programs then, took under four minutes on half of the build
# machine's cores (2026-12-13); a slower machine may take ten times as long.
# The atomos Desktop's programs, six of them then, with atomos-manual-build,
# compiled from nothing in 100 seconds on 32 cores of atomos-build3
# (2026-12-21), well within it; the fifteen of the Desktop's part of the
# set since M22.124's first step -- Files and its thumbnailer, the Console, the
# Camera and the System Monitor added -- in 65 seconds on 32 cores of
# atomos-build5 at a load of 50 (2026-12-22).
WITNESS_WITHIN=1800
# Laying a sysroot, as the CI's driver holds it to (docs/build/sysroot.md):
# from this user's store it is a copy of files, and built anew it is not.
SYSROOT_WITHIN=3600

# What the command line links, by the trixie packages that hold it: what
# dpkg-shlibdeps reads from its ELF ($auto), and nothing the image programs
# alone link. cargo-deb leaves libgcc-s1 out,
# which libc6 depends on. A library linked anew changes this list on purpose.
# Each name once: libssl3t64 is named twice, by $auto and at atomos-openssl's
# floor (crates/atomos-cli/Cargo.toml), both of which dpkg holds.
DEPENDS="libbz2-1.0 libc6 libjemalloc2 liblzma5 libssl3t64 libzstd1 zlib1g"

say() { printf '  %s\n' "$*"; }
FAILED=0
failed() {
    printf '  FAIL  %s\n' "$*" >&2
    FAILED=$((FAILED + 1))
}

if [ $# -gt 2 ]; then
    echo "usage: ci/package-check.sh [<directory> [<version>]]" >&2
    exit 2
fi
for tool in ar cargo cmp dpkg-deb git mmdebstrap python3 sha256sum tar taskset xz; do
    command -v "$tool" >/dev/null 2>&1 || {
        echo "package-check: $tool is not installed (ci/host-setup.sh installs it)" >&2
        exit 2
    }
done

# The programs the package ships beside the command line, by their names:
# the one set a release builds (ci/release-flags.sh's release_set).
# shellcheck source=ci/release-flags.sh
. "$REPO_ROOT/ci/release-flags.sh"
listed="$(release_set "$REPO_ROOT")" || exit 1
# And the atomos Desktop's, which the package carries in its tree at
# /usr/lib/atomos/desktop (gathered by `cargo xtask build programs`),
# each in the directory the list names for it, built with its profile: the
# same list, read once.
PROGRAMS=()
DESKTOP=()
declare -A placed built_with
while read -r _ program profile kind directory; do
    case "$kind" in
        command-line | beside) PROGRAMS+=("$program") ;;
        desktop)
            DESKTOP+=("$program")
            placed[$program]="$directory"
            built_with[$program]="$profile"
            ;;
    esac
done <<<"$listed"

workspace="$(sed -n '/^\[workspace.package\]/,/^\[/s/^version = "\(.*\)"/\1/p' Cargo.toml)"
checked="${1:-$WORK/checked}"
version="${2:-$workspace-nightly.$(date -u +%Y%m%d)}"
debian_version="${version/-/\~}-1"
name="atomos_${debian_version}_amd64.deb"
commit="$(git rev-parse HEAD)"
# The changelog's words, by ci/revision.py's judgement of the tree, as
# ci/release-package.sh writes them (decision 0068).
stated="$(python3 -I ci/revision.py "$REPO_ROOT")" || {
    echo "package-check: the revision cannot be stated; ci/revision.py says why above" >&2
    exit 1
}
built_from="    built from commit $commit."
case "$stated" in
    *-dirty$'\n'*) built_from="    built from commit $commit,"$'\n'"    with changes to it not committed." ;;
esac
# One date for both packages and for the check: the caller's, or the
# commit's time, as ci/release-package.sh takes it.
export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct HEAD)}"
said="$(cargo metadata --quiet --format-version 1 --no-deps --locked | python3 -I -c '
import json, sys
metadata = json.load(sys.stdin)
cli = next(package for package in metadata["packages"] if package["name"] == "atomos-cli")
print(metadata["target_directory"])
print(cli["metadata"]["deb"]["maintainer"])')"
target="${said%%$'\n'*}"
maintainer="${said#*$'\n'}"

# 0. The effect stage's programs, as they are before the package is made.
declare -A tested
for program in "${PROGRAMS[@]}"; do
    [ -f "$target/release/$program" ] || {
        echo "package-check: $target/release/$program is not built: the package is made of the effect stage's programs" >&2
        exit 2
    }
    tested[$program]="$(sha256sum "$target/release/$program" | cut -d' ' -f1)"
done
for program in "${DESKTOP[@]}"; do
    built="$target/${built_with[$program]}/$program"
    [ -f "$built" ] || {
        echo "package-check: $built is not built: the package's desktop is made of the effect stage's programs" >&2
        exit 2
    }
    tested[$program]="$(sha256sum "$built" | cut -d' ' -f1)"
done
if ! timeout 10 bash -c 'exec 3<>/dev/tcp/deb.debian.org/80' 2>/dev/null; then
    echo "package-check: deb.debian.org is not reachable, and the machine is made from it" >&2
    exit 2
fi

mkdir -p "$WORK"
rm -rf "$WORK/first" "$WORK/witness" "$WORK/unpacked" "$WORK/machine-in"
[ "$checked" != "$WORK/checked" ] || rm -rf "$WORK/checked"

# 1. The package, of the effect stage's programs; then the witness: the same
# commit in a second checkout, compiled anew into a target directory of its
# own, on half the cores, under another file mask, zone and locale.
status=0
first="$(ci/release-package.sh "$WORK/first" "$version")" || status=$?
[ "$status" -eq 0 ] || exit "$status"
witness="$WORK/witness"
# The second checkout: the same commit, given every file of this working
# tree that differs from it and every file nobody added that nothing
# ignores, and held to be the same revision -- refused, saying why, where
# this tree differs from its commit in its index alone, which no second
# checkout is given (ci/revision.py witness, decision 0068).
mkdir -p "$witness"
python3 -I ci/revision.py witness "$REPO_ROOT" "$witness/atomos" || {
    failed "no second checkout of this revision could be made; ci/revision.py says why above"
    exit 1
}
half="$(python3 -I -c '
import os
cores = sorted(os.sched_getaffinity(0))
print(",".join(map(str, cores[:max(1, len(cores) // 2)])))')"
# The second checkout's own sysroot, held to the same pins, as a rebuild of a
# release lays it (docs/build/sysroot.md): never this checkout's.
(cd "$witness/atomos" && env -u ATOMOS_SYSROOT CARGO_TARGET_DIR="$witness/target" \
    timeout "$SYSROOT_WITHIN" cargo xtask build sysroot >&2) || {
    failed "the second checkout's sysroot could not be laid (cargo xtask build sysroot, above)"
    exit 1
}
second="$(cd "$witness/atomos" && umask 077 && CARGO_TARGET_DIR="$witness/target" \
    TZ=Pacific/Kiritimati LC_ALL=C timeout "$WITNESS_WITHIN" taskset -c "$half" \
    ci/release-package.sh --compile "$witness/out" "$version")" || status=$?
[ "$status" -eq 0 ] || { failed "the second package could not be made (ci/release-package.sh: $status)"; exit 1; }
if cmp -s "$first" "$second"; then
    say "made twice, the same bytes: $(sha256sum "$first" | cut -c1-16)... ($(stat -c %s "$first") bytes), the second compiled anew at $witness/atomos on cores $half"
    rm -rf "$witness"
else
    failed "made twice, two packages: $first and $second (the second kept in $witness)"
    for member in debian-binary control.tar.xz data.tar.xz; do
        cmp -s <(ar p "$first" "$member") <(ar p "$second" "$member") || say "  $member differs"
    done
    for program in "${PROGRAMS[@]}"; do
        cmp -s "$target/release/$program" "$witness/target/release/$program" \
            || say "  $program differs: compiled at another path, it is other bytes"
    done
    diff <(dpkg-deb --fsys-tarfile "$first" | tar -tv --full-time --numeric-owner) \
        <(dpkg-deb --fsys-tarfile "$second" | tar -tv --full-time --numeric-owner) | sed 's/^/    /' || true
fi
package="$first"
[ "$(basename "$package")" = "$name" ] || failed "the package is named $(basename "$package"), not $name"

# 2. What it holds.
field() { dpkg-deb --field "$package" "$1"; }
for pair in "Package=atomos" "Version=$debian_version" "Architecture=amd64" "Section=admin" \
    "Priority=optional" "Homepage=https://atomos.ts13.de" "Maintainer=$maintainer"; do
    said="$(field "${pair%%=*}")"
    [ "$said" = "${pair#*=}" ] || failed "${pair%%=*} is \"$said\", not \"${pair#*=}\""
done
depends="$(field Depends | tr ',' '\n' | sed 's/^ *//; s/ .*//' | sort -u | tr '\n' ' ' | sed 's/ $//')"
[ "$depends" = "$DEPENDS" ] || failed "it depends on \"$depends\", not on \"$DEPENDS\" (Depends: $(field Depends))"
say "Depends: $(field Depends)"
for absent in Pre-Depends Recommends Conflicts Breaks Replaces Provides; do
    [ -z "$(field "$absent")" ] || failed "it has a $absent field: $(field "$absent")"
done
# The control file, and the sums of the files where cargo-deb writes them;
# nothing else -- no maintainer script.
control="$(dpkg-deb --ctrl-tarfile "$package" | tar -t | grep -vx '\./' | sort | tr '\n' ' ')"
[ "$control" = "./control " ] || [ "$control" = "./control ./md5sums " ] \
    || failed "its control archive holds $control: a maintainer script or another file besides control and md5sums"

# tar shows times in the zone it runs in: UTC, as the epoch is said.
listing="$(TZ=UTC dpkg-deb --fsys-tarfile "$package" | TZ=UTC tar -tv --full-time --numeric-owner)"
day="$(date -u -d "@$SOURCE_DATE_EPOCH" '+%Y-%m-%d %H:%M:%S')"
while read -r mode owner _ _ _ path rest; do
    [ "$owner" = "0/0" ] || failed "$path is owned by $owner, not 0/0"
    case "$path" in
        ./usr/bin/atomos)
            if [ "$mode" != lrwxrwxrwx ] || [ "$rest" != "-> ../lib/atomos/atomos" ]; then
                failed "/usr/bin/atomos is $mode $rest, not a link to ../lib/atomos/atomos"
            fi ;;
        ./usr/lib/atomos/atomos) [ "$mode" = -rwxr-xr-x ] || failed "$path is $mode, not -rwxr-xr-x" ;;
        ./usr/share/doc/atomos/html)
            if [ "$mode" != lrwxrwxrwx ] || [ "$rest" != "-> ../../atomos/manual" ]; then
                failed "/usr/share/doc/atomos/html is $mode $rest, not a link to ../../atomos/manual"
            fi ;;
        ./usr/lib/atomos/manual)
            if [ "$mode" != lrwxrwxrwx ] || [ "$rest" != "-> ../../share/atomos/manual" ]; then
                failed "/usr/lib/atomos/manual is $mode $rest, not a link to ../../share/atomos/manual"
            fi ;;
        */) [ "$mode" = drwxr-xr-x ] || failed "$path is $mode, not drwxr-xr-x" ;;
        *) [ "$mode" = -rw-r--r-- ] || failed "$path is $mode, not -rw-r--r--" ;;
    esac
done <<<"$listing"
dated="$(awk '{ print $4 " " $5 }' <<<"$listing" | sort -u)"
[ "$dated" = "$day" ] || failed "its entries are dated $(tr '\n' ',' <<<"$dated"), not SOURCE_DATE_EPOCH, $day"
paths="$(awk '{ print $6 }' <<<"$listing" | sort | tr '\n' ' ')"
expected="./usr/ ./usr/bin/ ./usr/bin/atomos ./usr/lib/ ./usr/lib/atomos/"
for program in "${PROGRAMS[@]}"; do expected+=" ./usr/lib/atomos/$program"; done
expected+=" ./usr/share/ ./usr/share/bash-completion/ ./usr/share/bash-completion/completions/"
expected+=" ./usr/share/bash-completion/completions/atomos ./usr/share/doc/ ./usr/share/doc/atomos/"
expected+=" ./usr/share/doc/atomos/changelog.Debian.gz ./usr/share/doc/atomos/copyright"
expected+=" ./usr/share/fish/ ./usr/share/fish/vendor_completions.d/"
expected+=" ./usr/share/fish/vendor_completions.d/atomos.fish ./usr/share/lintian/"
expected+=" ./usr/share/lintian/overrides/ ./usr/share/lintian/overrides/atomos"
expected+=" ./usr/share/zsh/ ./usr/share/zsh/vendor-completions/"
expected+=" ./usr/share/zsh/vendor-completions/_atomos"
# The manual: the tree the release step built beside the programs, whole,
# and the two links to it.
expected+=" ./usr/share/atomos/ ./usr/share/atomos/manual/ ./usr/share/doc/atomos/html ./usr/lib/atomos/manual"
expected+=" $(cd "$target/release/manual" && find . -mindepth 1 \( -type d -printf './usr/share/atomos/manual/%P/\n' \
    -o -printf './usr/share/atomos/manual/%P\n' \) | sort | paste -sd' ')"
# The desktop: the tree the release step gathered beside the programs,
# whole, in /usr/lib/atomos/desktop.
expected+=" ./usr/lib/atomos/desktop/"
expected+=" $(cd "$target/release/desktop" && find . -mindepth 1 \( -type d -printf './usr/lib/atomos/desktop/%P/\n' \
    -o -printf './usr/lib/atomos/desktop/%P\n' \) | sort | paste -sd' ')"
# The list of the crates each program and each of the desktop's is built
# from, beside the programs (release_crates).
expected+=" ./usr/lib/atomos/crates/"
for program in "${PROGRAMS[@]}" "${DESKTOP[@]}"; do expected+=" ./usr/lib/atomos/crates/$program"; done
expected="$(tr ' ' '\n' <<<"$expected" | sort | tr '\n' ' ')"
[ "$paths" = "$expected" ] || failed "it holds other files than declared:"$'\n'"$(diff <(tr ' ' '\n' <<<"$expected") <(tr ' ' '\n' <<<"$paths") | sed 's/^/    /')"
mkdir -p "$WORK/unpacked"
dpkg-deb --extract "$package" "$WORK/unpacked"
for program in "${PROGRAMS[@]}"; do
    [ "$(sha256sum "$WORK/unpacked/usr/lib/atomos/$program" | cut -d' ' -f1)" = "${tested[$program]}" ] \
        || failed "$program in the package is not the program the effect stage built"
done
# The desktop's programs, where an image takes them from: the effect
# stage's, each in the directory the set's list names for it --
# an internal program a unit starts in usr/lib/atomos, the helpers apps
# start (Files's thumbnailer, the Archive Manager's archive reader, the
# decode helper) in usr/libexec/atomos, an app in usr/bin -- and nowhere
# else.
desktop="$WORK/unpacked/usr/lib/atomos/desktop"
for program in "${DESKTOP[@]}"; do
    at="$desktop/${placed[$program]}/$program"
    [ -f "$at" ] && [ "$(sha256sum "$at" | cut -d' ' -f1)" = "${tested[$program]}" ] \
        || failed "$program in the package's desktop is not the program the effect stage built"
done
[ -f "$desktop/usr/share/atomos/desktop/schemas/gschemas.compiled" ] \
    || failed "the package's desktop has no compiled settings schemas"
# Each list, the one the release step wrote of the programs it packed.
for program in "${PROGRAMS[@]}" "${DESKTOP[@]}"; do
    cmp -s "$WORK/unpacked/usr/lib/atomos/crates/$program" "$target/release/crates/$program" \
        || failed "the list of the crates $program is built from is not the one release_crates wrote"
done
changelog="$(printf 'atomos (%s) trixie; urgency=medium\n\n  * atomos %s,\n%s\n\n -- %s  %s' \
    "$debian_version" "$version" "$built_from" "$maintainer" "$(date -u -d "@$SOURCE_DATE_EPOCH" -R)")"
[ "$(gzip -dc "$WORK/unpacked/usr/share/doc/atomos/changelog.Debian.gz")" = "$changelog" ] \
    || failed "the changelog is not the entry of $version, built from commit $commit as the checkout is"
head -n 1 "$WORK/unpacked/usr/share/doc/atomos/copyright" \
    | grep -qx 'Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/' \
    || failed "the copyright file is not in the machine-readable format"
# The manual, as Help opens it: through /usr/share/doc/atomos/html, every
# page of the desktop part and the search index each page loads, by the
# path the page names it by; the notices of what is not atomos's in it; and
# every link of it followed where the package put it.
manual="$WORK/unpacked/usr/share/atomos/manual"
[ "$(readlink -f "$WORK/unpacked/usr/share/doc/atomos/html")" = "$(readlink -f "$manual")" ] \
    || failed "/usr/share/doc/atomos/html does not lead to /usr/share/atomos/manual"
if ! found="$(python3 -I - "$REPO_ROOT/manual/src/SUMMARY.md" "$WORK/unpacked/usr/share/doc/atomos/html" <<'PYTHON'
import os, re, sys

summary, html = sys.argv[1], sys.argv[2]
part, pages = False, []
for line in open(summary, encoding="utf-8"):
    if line.startswith("# "):
        part = line.strip() == "# The atomos Desktop"
    named = re.search(r"\]\((desktop/[^)]+)\.md\)", line) if part else None
    if named:
        pages.append(named.group(1) + ".html")
if not pages:
    sys.exit("manual/src/SUMMARY.md names no page in its part The atomos Desktop")
for page in pages:
    at = os.path.join(html, page)
    if not os.path.isfile(at):
        print(f"FAIL {page} is not there")
        continue
    index = re.search(r'path_to_searchindex_js = "([^"]+)"', open(at, encoding="utf-8").read())
    if not index:
        print(f"FAIL {page} names no search index")
    elif not os.path.isfile(os.path.join(os.path.dirname(at), index.group(1))):
        print(f"FAIL {page} loads the search index {index.group(1)}, which is not there")
    else:
        print(f"page {page}, its search index {os.path.normpath(os.path.join(os.path.dirname(page), index.group(1)))}")
PYTHON
)"; then
    failed "the manual's desktop pages could not be read (above)"
fi
while IFS= read -r line; do
    case "$line" in
        FAIL\ *) failed "the manual: ${line#FAIL }" ;;
        ?*) say "manual: $line" ;;
    esac
done <<<"$found"
[ -f "$manual/reference/third-party-notices.html" ] \
    || failed "the manual has no page of third-party notices, reference/third-party-notices.html"
if ! followed="$(CARGO_TARGET_DIR="$target" "$target/release/atomos-manual-build" validate manual --pages "$manual" 2>&1)"; then
    printf '%s\n' "$followed" | sed 's/^/    /' >&2
    failed "the manual in the package has a link that leads nowhere (above)"
fi
manual_files="$(find "$manual" -type f | wc -l)"
crates="$(grep -c '^Files: vendor/' "$WORK/unpacked/usr/share/doc/atomos/copyright" || true)"
standard="$(grep -c '^Files: rust/library/' "$WORK/unpacked/usr/share/doc/atomos/copyright" || true)"
desktop_files="$(find "$desktop" -type f | wc -l)"
say "it holds the ${#PROGRAMS[@]} programs the effect stage built, the atomos Manual's $manual_files files, the atomos Desktop's $desktop_files files, and the licences of $crates crates and $standard of Rust's standard library"

# 3. and 4. On a new Debian 13: installed, used, removed; then lintian. What
# goes in is staged under one relative name, which no space in the checkout's
# path can split.
machine="$WORK/machine.log"
mkdir -p "$WORK/machine-in"
cp "$package" "$REPO_ROOT/ci/package-machine.sh" "$WORK/machine-in/"
cp -R "$REPO_ROOT/examples/ci" "$WORK/machine-in/ci"
status=0
# The archives an installed Debian 13 reads, its updates and its security
# archive beside the release's: the package asks for the OpenSSL the security
# archive holds (crates/atomos-cli/Cargo.toml).
ARCHIVES=(
    "deb http://deb.debian.org/debian trixie main"
    "deb http://deb.debian.org/debian trixie-updates main"
    "deb http://deb.debian.org/debian-security trixie-security main"
)
# mmdebstrap runs with no descriptor inherited past standard error. apt
# hands its hooks a pipe by number, which dash's `cat >&N` refuses past 9
# ("Bad fd number", mmdebstrap's status 25), and every descriptor this
# script inherits -- the CI driver's jobserver among them -- pushes that
# pipe's number up: under `cargo xtask publish` it was 10 (2026-12-22; with
# seven descriptors held open, 15, and failed so; with none, it passed).
# shellcheck disable=SC2016 # expanded by the shell that runs each hook
(cd "$WORK" && for descriptor in /proc/self/fd/*; do
    descriptor=${descriptor##*/}
    if [ "$descriptor" -gt 2 ]; then exec {descriptor}>&-; fi
done && exec timeout "$MACHINE_WITHIN" mmdebstrap --mode=unshare --variant=apt --format=null \
    --customize-hook='copy-in machine-in /tmp' \
    --customize-hook='mv "$1/tmp/machine-in" "$1/tmp/package"' \
    --customize-hook='chroot "$1" sh /tmp/package/package-machine.sh install' \
    --customize-hook='chroot "$1" sh /tmp/package/package-machine.sh use' \
    --customize-hook='chroot "$1" sh /tmp/package/package-machine.sh remove' \
    --customize-hook='chroot "$1" apt-get install -y --no-install-recommends lintian' \
    --customize-hook='chroot "$1" sh -c "lintian --display-info --fail-on error,warning /tmp/package/atomos_*_amd64.deb; echo lintian: \$?"' \
    trixie /dev/null "${ARCHIVES[@]}") >"$machine" 2>&1 || status=$?
grep -E '^(version|link|completion|validated|refused|removed|found|left behind|breaker|lintian): |^[EWI]: atomos' "$machine" \
    | sed 's/^/  machine: /' || true
if [ "$status" -ne 0 ]; then
    failed "the new Debian 13 did not install, use and remove it (mmdebstrap: $status; $machine)"
else
    # Its version and the commit it was built from (decision 0068): this
    # workspace's, this checkout's, with -dirty where the tree had changes.
    grep -qxE "version: atomos ${workspace//./\\.} \($commit(-dirty)? [0-9]{4}-[0-9]{2}-[0-9]{2}\)" "$machine" \
        || failed "atomos, installed, does not say atomos $workspace ($commit <its date>)"
    grep -qx 'link: /usr/lib/atomos/atomos' "$machine" || failed "/usr/bin/atomos is not the program in /usr/lib/atomos"
    grep -qx 'validated: examples/ci' "$machine" || failed "atomos, installed, does not check examples/ci"
    grep -qx 'refused: examples/ci with a target no machine has' "$machine" || failed "atomos, installed, does not refuse examples/ci broken"
    grep -qx 'removed: nothing left behind' "$machine" || failed "atomos, purged, left files behind"
    grep -qx 'found: a file planted in /usr/lib/atomos' "$machine" || failed "the check for files left behind does not find one planted"
    grep -qx 'lintian: 0' "$machine" || failed "lintian found an error or a warning (above; $machine)"
fi

[ "$FAILED" -eq 0 ] || exit 1
mkdir -p "$checked"
cp "$package" "$checked/$name"
say "the package is reproducible, holds what it declares, installs, runs and is removed on a new Debian 13, and lintian is clean"
say "checked: $(readlink -f "$checked/$name")"
