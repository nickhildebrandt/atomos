#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
#
# The oracle's guest: secilc of the SELinux userspace release the line
# pins, in a throwaway Debian 13 root made for one run, the one definition
# every job that asks secilc uses (docs/build/selinux-oracle.md: what it is,
# the cases a job hands it and the answers it reads back). Run on a build
# VM, never in a build or on an image; nothing builds or runs this but a
# person or a job on its way to recorded answers. Usage:
#   bash guest.sh <cases> <answers>
set -euo pipefail
cases=$(realpath "$1")
mkdir -p "$2"
answers=$(realpath "$2")
cd "$(git -C "$(dirname "$0")" rev-parse --show-toplevel)"
release=3.12.2
base=https://github.com/SELinuxProject/selinux/releases/download/v$release
libsepol_sha256=42c93c36dec41acd72061b4fe39671076e4388378af2ec50017065e9fefdfbce
secilc_sha256=ce5c39834c5b409490f9a2024ca60af87465e28ac0bba6bf372c61814e7e64a8
key=crates/atomos-base-line/data/keys/selinux.asc
work=$(mktemp -d /var/tmp/selinux-oracle.XXXXXX)
trap 'rm -rf "$work"' EXIT
mkdir "$work/in"
cp "$key" "$work/in/selinux.asc"
for part in libsepol secilc; do
    for file in "$part-$release.tar.gz" "$part-$release.tar.gz.asc"; do
        curl --fail --silent --show-error --location --proto =https \
            --proto-redir =https --output "$work/in/$file" "$base/$file"
    done
done
printf '%s  %s\n' "$libsepol_sha256" "libsepol-$release.tar.gz" \
    "$secilc_sha256" "secilc-$release.tar.gz" > "$work/in/SHA256SUMS"
cat > "$work/in/inner.sh" <<'INNER'
#!/bin/sh
# Inside the root: verify, build, compile every case.
set -eu
release=$(cat /in/release)
cd /in
sha256sum --check --strict SHA256SUMS
gpg --batch --quiet --dearmor --output /in/keyring.gpg /in/selinux.asc
for part in libsepol secilc; do
    gpgv --keyring /in/keyring.gpg "$part-$release.tar.gz.asc" "$part-$release.tar.gz"
done
mkdir /build
tar -xzf "libsepol-$release.tar.gz" -C /build
tar -xzf "secilc-$release.tar.gz" -C /build
# The static library alone, so that secilc links this release's libsepol and
# no other: the root's own libsepol.so.2 (Debian's) is never loaded.
make -C "/build/libsepol-$release" PREFIX=/usr LIBDIR=/usr/lib DISABLE_SHARED=y install
make -C "/build/secilc-$release" secilc
secilc=/build/secilc-$release/secilc
if ldd "$secilc" | grep -q libsepol; then echo "secilc loads a libsepol" >&2; exit 2; fi
printf 'release\t%s\n' "$release" > /answers/versions.tsv
for part in libsepol secilc; do
    printf '%s\t%s\n' "$part" "$(sha256sum "$part-$release.tar.gz" | cut -d ' ' -f 1)" \
        >> /answers/versions.tsv
done
printf 'compiler\t%s\n' "$(cc --version | head -n 1)" >> /answers/versions.tsv
dpkg-query --show --showformat 'package\t${Package}\t${Version}\n' >> /answers/versions.tsv
: > /answers/readings.tsv
for case in /cases/*/; do
    name=$(basename "$case")
    case "$name" in *[!a-z0-9-]*) echo "a case's name is [a-z0-9-]+: $name" >&2; exit 2;; esac
    mkdir "/answers/$name"
    set --
    if [ -f "$case/secilc.args" ]; then
        while IFS= read -r argument; do set -- "$@" "$argument"; done < "$case/secilc.args"
    fi
    for file in "$case"*.cil; do set -- "$@" "$file"; done
    status=0
    "$secilc" -o "/answers/$name/policy" -f "/answers/$name/file_contexts" "$@" \
        > "/answers/$name/messages" 2>&1 || status=$?
    digest() { if [ -f "$1" ]; then sha256sum "$1" | cut -d ' ' -f 1; else echo -; fi; }
    handed=$(cat "$case"*.cil | sha256sum | cut -d ' ' -f 1)
    printf '%s\t%s\t%s\t%s\t%s\n' "$name" "$status" "$(digest "/answers/$name/policy")" \
        "$(digest "/answers/$name/file_contexts")" "$handed" >> /answers/readings.tsv
done
INNER
echo "$release" > "$work/in/release"
mmdebstrap --mode=unshare --variant=buildd --include=gnupg,gpgv,flex \
    --customize-hook='mkdir "$1/in" "$1/cases" "$1/answers"' \
    --customize-hook="sync-in $work/in /in" \
    --customize-hook="sync-in $cases /cases" \
    --customize-hook='chroot "$1" sh /in/inner.sh' \
    --customize-hook="sync-out /answers $answers" \
    trixie /dev/null http://deb.debian.org/debian
cat "$answers/readings.tsv"
