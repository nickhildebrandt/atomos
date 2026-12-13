#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# The release stage on other distributions (M15.8, decision 0055): the
# sandbox's tests and the networked package test, run in a virtual machine
# of each distribution a build machine may be, booted from that project's
# own cloud image. Debian is the machine every other stage runs on.
#
#   ci/distros.sh [name...]    every distribution below, or those named
#
# Exit 0: every machine passed. 1: a check in one failed. 2: it could not
# run -- a tool, KVM, an image, the static busybox, the test binaries, or a
# name that is none of the distributions. A release takes 2 for a failure as
# much as 1: a distribution not tested is not let through.
#
# Each machine is new: a disk over the pinned image, a key made for the run,
# cloud-init's seed with the one account the tests run as. On a distribution
# whose AppArmor takes capabilities away in a user namespace an unconfined
# program makes (Ubuntu), the sandbox is first run without the profile
# atomos ships and has to be refused, naming it; then the profile is loaded
# and every test runs under it, as a build machine runs them.
#
# Nothing is downloaded here (docs/downloads.md): an image that is not there,
# or is not the one pinned, fails with the command that fetches and checks
# it. What the machines themselves fetch -- Debian's packages, for the
# package test -- is what a build machine fetches.

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
IMAGES="${ATOMOS_DISTRO_IMAGES:-/var/tmp/atomos-distros/images}"
WORK="${ATOMOS_DISTRO_WORK:-/var/tmp/atomos-distros/work}"

# How long each part may take, from what the runs by hand took (2026-12-06):
# a boot and cloud-init's packages in about three minutes, the sandbox's
# tests in two, the package test in about ten over a home line.
BOOTED_WITHIN=600
TESTS_WITHIN=1800
MACHINE_WITHIN=$((BOOTED_WITHIN + 3 * TESTS_WITHIN))

# One distribution a line: its name, its image's file, that file's SHA-256 as
# the project's signed checksum list gives it, where the file comes from, and
# `restricted` where AppArmor restricts unprivileged user namespaces.
#
# Ubuntu's address is the newest image of the release: when it moves on, the
# fetch command's check fails, and the pin is moved here with it.
DISTROS=(
    "ubuntu-24.04|noble-server-cloudimg-amd64.img|04e8f2461a16a44e78a370284471f29616cdd9baf1893df25807b71f985b6c94|https://cloud-images.ubuntu.com/noble/current/noble-server-cloudimg-amd64.img|restricted"
    "fedora-43|Fedora-Cloud-Base-Generic-43-1.6.x86_64.qcow2|846574c8a97cd2d8dc1f231062d73107cc85cbbbda56335e264a46e3a6c8ab2f|https://download.fedoraproject.org/pub/fedora/linux/releases/43/Cloud/x86_64/images/Fedora-Cloud-Base-Generic-43-1.6.x86_64.qcow2|"
)

FAILED=()

say() { printf '  %s\n' "$*"; }
failed() {
    printf '  FAIL  %s\n' "$*" >&2
    FAILED+=("$*")
}

# The executable cargo builds for one test target, built now.
test_binary() {
    local package="$1" target="$2"
    shift 2
    cargo test -q --no-run --message-format=json -p "$package" --test "$target" "$@" \
        | python3 -I -c '
import json, sys
target = sys.argv[1]
for line in sys.stdin:
    message = json.loads(line)
    if message.get("reason") == "compiler-artifact" and message.get("executable") \
            and message["target"]["name"] == target:
        print(message["executable"])
' "$target"
}

# The machines themselves, and the private directories they live in.
# shellcheck source=ci/cloud-machine.sh
. "$REPO_ROOT/ci/cloud-machine.sh"

# One machine, from boot to the end of its tests.
machine() {
    local name="$1" file="$2" sum="$3" url="$4" apparmor="$5"
    local base="$IMAGES/$file" dir="$WORK/$name"
    say "$name"
    if [ ! -f "$base" ] || ! printf '%s  %s\n' "$sum" "$base" | sha256sum --check --status; then
        failed "$name: $base is not there, or not the image pinned"
        say "  -> curl -fLo '$base' '$url' && echo '$sum  $base' | sha256sum --check"
        return
    fi
    if ! cloud_machine_boot "$name" "$base" "$dir" "$MACHINE_WITHIN" "$BOOTED_WITHIN"; then
        failed "$name: not up and set up within $BOOTED_WITHIN s (see $dir/serial.log)"
        return
    fi
    local ssh=("${CLOUD_SSH[@]}") scp=("${CLOUD_SCP[@]}")
    "${scp[@]}" "$SANDBOX" "t@127.0.0.1:sandbox"
    "${scp[@]}" "$APT" "t@127.0.0.1:apt"
    "${scp[@]}" "$REPO_ROOT/packaging/apparmor/atomos" "t@127.0.0.1:apparmor"
    "${scp[@]}" "$BUSYBOX" "t@127.0.0.1:busybox"
    "${ssh[@]}" "sudo install -m 755 busybox /usr/bin/busybox" \
        || failed "$name: Debian's busybox could not be put in place"
    # What the sandbox maps its ids with (decision 0055), as a build machine
    # has it: newuidmap and newgidmap -- Ubuntu's uidmap, Fedora's
    # shadow-utils -- and a range of subordinate ids for the account, which
    # the distribution's useradd gives it where its login.defs says so.
    "${ssh[@]}" "test -x /usr/bin/newuidmap || sudo apt-get install -y -q uidmap \
            || sudo dnf install -y -q shadow-utils
        grep -q '^t:' /etc/subuid || sudo usermod --add-subuids 100000-165535 t
        grep -q '^t:' /etc/subgid || sudo usermod --add-subgids 100000-165535 t" \
        >"$dir/subordinate.out" 2>&1 \
        || failed "$name: no subordinate ids for the tests' account (see $dir/subordinate.out)"
    "${ssh[@]}" "uname -r; cat /etc/os-release | grep ^PRETTY_NAME" >"$dir/machine.out" 2>&1 || true
    say "  $(tr '\n' ' ' <"$dir/machine.out")"

    # Where each test makes its directory: CARGO_TARGET_TMPDIR, which cargo
    # writes into the test program as this checkout's target/tmp (§5d rule
    # 31). The machine has no such path, so it is made there, the tests'
    # account's own.
    "${ssh[@]}" "sudo install -d -o t '$REPO_ROOT/target/tmp'" >"$dir/tmpdir.out" 2>&1 \
        || failed "$name: the tests' directory could not be made (see $dir/tmpdir.out)"

    # As the profile names it: where a build machine installs atomos.
    local installed="sudo install -m 755"
    if [ "$apparmor" = "restricted" ]; then
        if "${ssh[@]}" "$installed sandbox /usr/local/bin/atomos && timeout $TESTS_WITHIN /usr/local/bin/atomos" \
            >"$dir/unconfined.out" 2>&1; then
            failed "$name: the sandbox ran without the profile atomos ships, where AppArmor restricts it"
        elif ! grep -q "the AppArmor profile atomos ships" "$dir/unconfined.out"; then
            failed "$name: refused without the profile, but without naming it (see $dir/unconfined.out)"
        else
            say "  refused without the profile, and named it"
        fi
        "${ssh[@]}" "sudo install -m 644 apparmor /etc/apparmor.d/atomos && sudo apparmor_parser -r /etc/apparmor.d/atomos" \
            >"$dir/apparmor.out" 2>&1 || failed "$name: the profile does not load (see $dir/apparmor.out)"
    fi
    local test
    for test in sandbox apt; do
        if "${ssh[@]}" "$installed $test /usr/local/bin/atomos && timeout $TESTS_WITHIN /usr/local/bin/atomos" \
            >"$dir/$test.out" 2>&1; then
            say "  $test: passed"
        else
            failed "$name: the $test test failed (see $dir/$test.out)"
        fi
    done
    cloud_machine_stop
}

for tool in qemu-system-x86_64 qemu-img xorriso ssh scp ssh-keygen python3 sha256sum file; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        printf 'distros: %s is not installed\n' "$tool" >&2
        exit 2
    fi
done
if [ ! -w /dev/kvm ]; then
    printf 'distros: /dev/kvm is not there to use\n' >&2
    exit 2
fi

wanted=("$@")
for name in "${wanted[@]}"; do
    if ! printf '%s\n' "${DISTROS[@]}" | cut -d'|' -f1 | grep -qx "$name"; then
        printf 'distros: no distribution here is named %s\n' "$name" >&2
        exit 2
    fi
done

# The program the sandbox's tests run inside their trees: Debian's static
# busybox, whose shell finds its own applets, as a Debian image carries it.
# A distribution's own busybox is another build -- Fedora's shell finds no
# `rm` -- so the build machine's is copied in, not installed there.
BUSYBOX=/usr/bin/busybox
if ! file -L "$BUSYBOX" 2>/dev/null | grep -q 'statically linked'; then
    printf 'distros: %s is not a static busybox (Debian: busybox-static)\n' "$BUSYBOX" >&2
    exit 2
fi

cd "$REPO_ROOT"
SANDBOX="$(test_binary atomos-engine sandbox)"
APT="$(test_binary atomos-modules apt --features network)"
if [ -z "$SANDBOX" ] || [ -z "$APT" ]; then
    printf 'distros: the test binaries were not built\n' >&2
    exit 2
fi
private_directory "$(dirname "$IMAGES")"
private_directory "$IMAGES"
private_directory "$WORK"

for line in "${DISTROS[@]}"; do
    IFS='|' read -r name file sum url apparmor <<<"$line"
    if [ "${#wanted[@]}" -gt 0 ] && ! printf '%s\n' "${wanted[@]}" | grep -qx "$name"; then
        continue
    fi
    machine "$name" "$file" "$sum" "$url" "$apparmor"
done

if [ "${#FAILED[@]}" -gt 0 ]; then
    printf '%d distribution check(s) failed\n' "${#FAILED[@]}" >&2
    exit 1
fi
say "every distribution passed"
