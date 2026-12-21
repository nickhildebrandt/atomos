#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# The README's way to atomos, followed on a new Debian 13 machine (the
# owner's of 2026-12-17: the front door of the repository is kept current,
# always). The machine is booted from Debian's own cloud image and runs the
# steps the README marks -- the source fetched, the host set up, the
# programs built, the package made and installed -- in one shell session,
# in order, every command as written: ci/readme.py writes them, and its
# check in the contract stage holds which steps there are. Every
# confirmation a reader would give is given: standard input answers yes.
# Then the atomos installed so has to name the commit under test and check
# an example's configuration.
#
#   ci/readme-install.sh
#
# The source is the commit checked out here: the machine is handed it as a
# Git bundle, and Git there is told to fetch the address the README clones
# -- the workspace's repository, which ci/readme.py holds the clone to --
# from that bundle (`url.<bundle>.insteadOf`). The clone so runs as written
# and gets the commit under test, which no remote holds yet. What is not
# committed is not in it, and is said.
#
# Exit 0: built, packaged, installed and run. 1: a step failed, or atomos
# did not run as installed. 2: it could not run here -- a tool, KVM, or the
# pinned image.
#
# Nothing is downloaded here (docs/downloads.md): an image that is not there,
# or is not the one pinned, fails with the command that fetches and checks
# it. What the machine fetches -- Debian's packages, the pinned Rust
# release, the crates of the lock list, cargo-deb and Vale -- is what a
# reader's machine fetches.
set -euo pipefail
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
IMAGES="${ATOMOS_DISTRO_IMAGES:-/var/tmp/atomos-distros/images}"
WORK="${ATOMOS_DISTRO_WORK:-/var/tmp/atomos-distros/work}"
# A boot and cloud-init in about three minutes (measured with the release's
# machine). The steps install the host's packages, Rust and cargo-deb, and
# build the programs twice -- once as the README builds them, once with the
# release's flags for the package -- each a release build of the programs a
# release ships (nine when measured): on sixteen processors well within two
# hours.
BOOTED_WITHIN=600
STEPS_WITHIN=7200
CHECKED_WITHIN=600
MACHINE_WITHIN=$((BOOTED_WITHIN * 2 + STEPS_WITHIN + CHECKED_WITHIN))
# Room for two release builds and the host's packages.
CLOUD_CPUS=16
CLOUD_MEMORY=32G
CLOUD_DISK=80G

[ $# -eq 0 ] || { echo "usage: ci/readme-install.sh" >&2; exit 2; }
say() { printf '  %s\n' "$*"; }
refused() { printf 'readme-install: %s\n' "$*" >&2; exit 1; }

for tool in qemu-system-x86_64 qemu-img xorriso ssh scp ssh-keygen python3 sha256sum git; do
    command -v "$tool" >/dev/null 2>&1 || { echo "readme-install: $tool is not installed" >&2; exit 2; }
done
[ -w /dev/kvm ] || { echo "readme-install: /dev/kvm is not there to use" >&2; exit 2; }

# shellcheck source=ci/cloud-machine.sh
. "$REPO_ROOT/ci/cloud-machine.sh"
private_directory "$(dirname "$IMAGES")"
private_directory "$IMAGES"
private_directory "$WORK"
base="$(debian_13_image "$IMAGES")" || exit 2

# The steps, as the README shows them, and where the README clones from.
steps="$WORK/readme-install.steps"
python3 -I "$REPO_ROOT/ci/readme.py" steps "$REPO_ROOT" >"$steps" \
    || refused "ci/readme.py could not write the README's steps"
repository="$(sed -n '/^\[workspace.package\]/,/^\[/s/^repository = "\(.*\)"/\1/p' "$REPO_ROOT/Cargo.toml")"
[ -n "$repository" ] || refused "Cargo.toml names no repository in [workspace.package]"
say "the README's steps: $(sed -n "s/^printf '%s\\\\n' '### step: \(.*\)'$/\1/p" "$steps" | paste -sd ' ')"

# The commit under test, as a bundle the clone is answered from.
commit="$(git -C "$REPO_ROOT" rev-parse HEAD)"
bundle="$WORK/readme-install.bundle"
rm -f -- "$bundle"
git -C "$REPO_ROOT" bundle create --quiet "$bundle" HEAD
if ! git -C "$REPO_ROOT" diff --quiet HEAD --; then
    say "note: the checkout has changes not committed; the machine builds $commit without them"
fi

dir="$WORK/readme-install"
say "debian-13 ($DEBIAN_13_IMAGE), $CLOUD_CPUS processors, $CLOUD_MEMORY"
cloud_machine_boot readme-install "$base" "$dir" "$MACHINE_WITHIN" "$BOOTED_WITHIN" \
    || refused "the machine was not up and set up within $BOOTED_WITHIN s (see $dir/serial.log)"
trap cloud_machine_stop EXIT
"${CLOUD_SSH[@]}" "cat /etc/debian_version; nproc" | sed 's/^/  machine: /'

# shellcheck disable=SC2016 # expanded by the machine's shell
home="$("${CLOUD_SSH[@]}" 'printf %s "$HOME"')"
"${CLOUD_SCP[@]}" "$bundle" "t@127.0.0.1:atomos.bundle"
"${CLOUD_SCP[@]}" "$steps" "t@127.0.0.1:readme-steps.sh"
printf '[url "%s"]\n\tinsteadOf = %s\n' "$home/atomos.bundle" "$repository.git" \
    | "${CLOUD_SSH[@]}" "cat > .gitconfig"

# The steps, one shell session, stopped at the first command that fails.
status=0
"${CLOUD_SSH[@]}" "yes | timeout $STEPS_WITHIN bash -e -o pipefail readme-steps.sh" \
    </dev/null >"$dir/steps.out" 2>&1 || status=$?
tail -n 200 "$dir/steps.out"
if [ "$status" -ne 0 ]; then
    failed="$(sed -n 's/^### step: //p' "$dir/steps.out" | tail -n 1)"
    refused "the README's step ${failed:-before the first} failed on a new Debian 13 (exit $status; all of it in $dir/steps.out)"
fi

# atomos, installed so: the package's, the commit under test, and an
# example's configuration checked.
"${CLOUD_SCP[@]}" -r "$REPO_ROOT/examples/ci" "t@127.0.0.1:example"
"${CLOUD_SSH[@]}" "dpkg-query -W -f='\${Status} \${Version}\n' atomos && command -v atomos && atomos --version \
    && cd example && timeout $CHECKED_WITHIN atomos validate" >"$dir/run.out" 2>&1 \
    || { cat "$dir/run.out"; refused "atomos, installed as the README says, does not run"; }
cat "$dir/run.out"
grep -q '^install ok installed ' "$dir/run.out" || refused "the package is not installed"
grep -qx '/usr/bin/atomos' "$dir/run.out" || refused "the atomos on the path is not the package's /usr/bin/atomos"
# What it says it is: a release's identity, held to the one pattern
# (decision 0068), and the commit under test, clean.
said="$(grep -E -f "$REPO_ROOT/ci/release-identity.ere" "$dir/run.out" || true)"
case "$said" in
    "atomos "*" ($commit "*) ;;
    *) refused "the atomos installed does not name the commit under test, $commit, clean" ;;
esac
say "built, packaged and installed on a new Debian 13 as the README says, and it runs"
