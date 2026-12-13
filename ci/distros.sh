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

# A port on the loopback nobody listens on now.
free_port() {
    python3 -I -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])'
}

# A directory of this user's alone, made so: the images and every machine's
# disk, keys and seed are in it, and /var/tmp is everybody's. One that is
# there already is made private if it is this user's, and refused if it is
# anybody else's -- what is checked against its pin there stays what is
# booted.
private_directory() {
    install -d -m 700 "$1"
    if [ "$(stat -c %u "$1")" != "$(id -u)" ] || [ -n "$(find "$1" -maxdepth 0 -perm /022)" ]; then
        printf 'distros: %s is not this user'"'"'s alone (owner %s, mode %s)\n' \
            "$1" "$(stat -c %U "$1")" "$(stat -c %a "$1")" >&2
        exit 2
    fi
}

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
    if [ -d "$dir" ]; then
        rm -rf -- "${WORK:?}/${name:?}"
    fi
    mkdir -p "$dir/seed"
    ssh-keygen -q -t ed25519 -N '' -C "atomos-distros" -f "$dir/key"
    # The machine's own host key, made here too and handed to it in the
    # seed: ssh then knows whom it should meet on the forwarded port, and
    # anything else answering there is refused. The machine keeps the name
    # its image gives it: setting one is all cloud-init fails at on Fedora
    # 43, and `cloud-init status` is held to having failed at nothing.
    ssh-keygen -q -t ed25519 -N '' -C "atomos-distros-host" -f "$dir/host"
    cat >"$dir/seed/user-data" <<EOF
#cloud-config
users:
  - name: t
    shell: /bin/bash
    sudo: ALL=(ALL) NOPASSWD:ALL
    ssh_authorized_keys:
      - $(cat "$dir/key.pub")
preserve_hostname: true
ssh_deletekeys: true
ssh_keys:
  ed25519_private: |
$(sed 's/^/    /' "$dir/host")
  ed25519_public: $(cat "$dir/host.pub")
EOF
    printf 'instance-id: atomos-%s\n' "$name" >"$dir/seed/meta-data"
    xorriso -as mkisofs -quiet -o "$dir/seed.iso" -V cidata -J -r "$dir/seed" 2>/dev/null
    local format
    format="$(qemu-img info --output=json "$base" | python3 -I -c 'import json, sys; print(json.load(sys.stdin)["format"])')"
    qemu-img create -q -f qcow2 -F "$format" -b "$base" "$dir/disk.qcow2" 40G
    local port
    port="$(free_port)"
    printf '[127.0.0.1]:%s %s\n' "$port" "$(cut -d' ' -f1-2 "$dir/host.pub")" >"$dir/known_hosts"
    timeout "$MACHINE_WITHIN" qemu-system-x86_64 \
        -machine q35,accel=kvm -cpu host -m 8G -smp 4 \
        -display none -monitor none -serial "file:$dir/serial.log" \
        -drive "file=$dir/disk.qcow2,if=virtio" \
        -drive "file=$dir/seed.iso,media=cdrom,readonly=on" \
        -netdev "user,id=net,hostfwd=tcp:127.0.0.1:$port-:22" \
        -device virtio-net-pci,netdev=net >"$dir/qemu.out" 2>&1 &
    local qemu=$!
    local ssh=(ssh -q -i "$dir/key" -p "$port" -o BatchMode=yes -o ConnectTimeout=5
        -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$dir/known_hosts" t@127.0.0.1)
    local scp=(scp -q -i "$dir/key" -P "$port" -o BatchMode=yes
        -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$dir/known_hosts")

    local deadline=$((SECONDS + BOOTED_WITHIN)) up=0
    while [ "$SECONDS" -lt "$deadline" ] && kill -0 "$qemu" 2>/dev/null; do
        if "${ssh[@]}" true 2>/dev/null; then
            up=1
            break
        fi
        sleep 5
    done
    if [ "$up" -eq 0 ] \
        || ! "${ssh[@]}" "timeout $BOOTED_WITHIN cloud-init status --wait" >"$dir/cloud-init.out" 2>&1; then
        failed "$name: not up and set up within $BOOTED_WITHIN s (see $dir/serial.log)"
        kill "$qemu" 2>/dev/null || true
        wait "$qemu" 2>/dev/null || true
        return
    fi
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
    "${ssh[@]}" "sudo poweroff" 2>/dev/null || true
    local stopped=$((SECONDS + 60))
    while [ "$SECONDS" -lt "$stopped" ] && kill -0 "$qemu" 2>/dev/null; do
        sleep 2
    done
    kill "$qemu" 2>/dev/null || true
    wait "$qemu" 2>/dev/null || true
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
