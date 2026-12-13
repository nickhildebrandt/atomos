#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# A release, installed as a user installs it (roadmap M2): a new Debian 13
# machine, booted from Debian's own cloud image, is given the release's files
# and the release key's public halves and nothing else, and runs the commands
# its INSTALL.txt shows -- each line that starts with "$ ", as written, with
# the lines that continue it -- in order, in the directory it was given them
# in. Every command has to succeed, each output INSTALL.txt says a command
# must give has to be there, and the atomos installed so has to say its
# version and check an example's configuration.
#
#   ci/release-install.sh <directory> <name> <package>
#
# <package> is the release's Debian package, atomos_<version>_amd64.deb
# (decision 0069), which INSTALL.txt installs with apt.
# <directory> holds what a user downloads: the release's files and
# release-key-ed25519.pem and release-key-mldsa87.pem. Exit 0: it installed
# and ran. 1: something INSTALL.txt says did not hold, or atomos did not run.
# 2: it could not run here -- a tool, KVM, or the pinned image.
#
# Nothing is downloaded here (docs/downloads.md): an image that is not there,
# or is not the one pinned, fails with the command that fetches and checks
# it. What the machine fetches -- Debian's packages INSTALL.txt installs --
# is what a user's machine fetches.
set -euo pipefail
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
IMAGES="${ATOMOS_DISTRO_IMAGES:-/var/tmp/atomos-distros/images}"
WORK="${ATOMOS_DISTRO_WORK:-/var/tmp/atomos-distros/work}"
# Debian 13's generic cloud image of 2026-12-09, by its SHA-256; Debian
# publishes its SHA-512 beside it, which it was checked against when pinned.
IMAGE="debian-13-genericcloud-amd64-20261209-2687.qcow2"
IMAGE_SHA256="003af4aaabaa9d85652a235b56ee2a15c8cfc2eb8f2c933d4d4223358e7e0bf0"
IMAGE_URL="https://cloud.debian.org/images/cloud/trixie/20261209-2687/$IMAGE"
# A boot and cloud-init in about three minutes on the build machine and the
# test laptop (measured with the other distributions' machines, M15.8); the
# installation is the package and what apt resolves for it, a few megabytes.
BOOTED_WITHIN=600
INSTALLED_WITHIN=600
MACHINE_WITHIN=$((BOOTED_WITHIN * 2 + INSTALLED_WITHIN))

[ $# -eq 3 ] || { echo "usage: ci/release-install.sh <directory> <name> <package>" >&2; exit 2; }
release="$(readlink -f "$1")" name="$2" package="$3"
say() { printf '  %s\n' "$*"; }
refused() { printf 'release-install: %s\n' "$*" >&2; exit 1; }

for tool in qemu-system-x86_64 qemu-img xorriso ssh scp ssh-keygen python3 sha256sum; do
    command -v "$tool" >/dev/null 2>&1 || { echo "release-install: $tool is not installed" >&2; exit 2; }
done
[ -w /dev/kvm ] || { echo "release-install: /dev/kvm is not there to use" >&2; exit 2; }
for file in INSTALL.txt "$package" release-key-ed25519.pem release-key-mldsa87.pem; do
    [ -f "$release/$file" ] || refused "$release has no $file"
done

# shellcheck source=ci/cloud-machine.sh
. "$REPO_ROOT/ci/cloud-machine.sh"
private_directory "$(dirname "$IMAGES")"
private_directory "$IMAGES"
private_directory "$WORK"
base="$IMAGES/$IMAGE"
if [ ! -f "$base" ] || ! printf '%s  %s\n' "$IMAGE_SHA256" "$base" | sha256sum --check --status; then
    echo "release-install: $base is not there, or not the image pinned" >&2
    echo "  -> curl -fLo '$base' '$IMAGE_URL' && echo '$IMAGE_SHA256  $base' | sha256sum --check" >&2
    exit 2
fi

# The commands, as INSTALL.txt shows them, and what it says they print.
commands="$WORK/release-install.commands"
mkdir -p "$WORK"
python3 -I - "$release/INSTALL.txt" >"$commands" <<'EOF'
import sys
lines = open(sys.argv[1], encoding="utf-8").read().splitlines()
out, i = [], 0
while i < len(lines):
    line = lines[i]
    if line.startswith("    $ "):
        command = line[len("    $ "):]
        while command.endswith("\\") and i + 1 < len(lines):
            i += 1
            command = command[:-1].rstrip() + " " + lines[i].strip()
        out.append(command)
    i += 1
if not out:
    sys.exit("INSTALL.txt shows no command")
print("\n".join(out))
EOF
expected="$(sed -n 's/^    \([0-9a-f]\{64\}\)  -$/\1/p' "$release/INSTALL.txt")"
[ "$(printf '%s\n' "$expected" | grep -c .)" -eq 2 ] || refused "INSTALL.txt does not show the two keys' fingerprints"
say "INSTALL.txt shows $(wc -l <"$commands") commands"

dir="$WORK/release-install"
say "debian-13 ($IMAGE)"
cloud_machine_boot release-install "$base" "$dir" "$MACHINE_WITHIN" "$BOOTED_WITHIN" \
    || refused "the machine was not up and set up within $BOOTED_WITHIN s (see $dir/serial.log)"
trap cloud_machine_stop EXIT
"${CLOUD_SSH[@]}" "cat /etc/debian_version; openssl version" | sed 's/^/  machine: /'

# What a user downloads, and nothing else, in a directory of its own.
"${CLOUD_SSH[@]}" "mkdir download"
"${CLOUD_SCP[@]}" "$release"/* "t@127.0.0.1:download/"

# Each command, as written, in that directory; what each printed, kept.
status=0
while IFS= read -r command; do
    printf '$ %s\n' "$command" >>"$dir/install.out"
    if ! "${CLOUD_SSH[@]}" "cd download && timeout $INSTALLED_WITHIN bash -o pipefail -c $(printf '%q' "$command")" \
            </dev/null >>"$dir/install.out" 2>&1; then
        say "FAILED: $command"
        status=1
        break
    fi
done <"$commands"
cat "$dir/install.out"
[ "$status" -eq 0 ] || refused "a command INSTALL.txt shows failed on a new Debian 13"

# What INSTALL.txt says the checks print.
for fingerprint in $expected; do
    grep -qx "$fingerprint  -" "$dir/install.out" || refused "a key's fingerprint is not the one INSTALL.txt shows"
done
[ "$(grep -c '^Signature Verified Successfully$' "$dir/install.out")" -eq 2 ] \
    || refused "the two signatures were not both verified"
! grep -E '^[^$].*: FAILED' "$dir/install.out" | grep -q . || refused "sha256sum -c found a file that is not the one listed"

# atomos, installed so: its version, and an example's configuration checked.
"${CLOUD_SCP[@]}" -r "$REPO_ROOT/examples/ci" "t@127.0.0.1:example"
"${CLOUD_SSH[@]}" "atomos --version && cd example && timeout $INSTALLED_WITHIN atomos validate" >"$dir/run.out" 2>&1 \
    || { cat "$dir/run.out"; refused "atomos, installed as INSTALL.txt says, does not run"; }
cat "$dir/run.out"
say "installed on a new Debian 13 as INSTALL.txt says, and it runs"
