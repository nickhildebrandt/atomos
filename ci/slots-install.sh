#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# A gate host's slots (CONTRIBUTING §2, `ci/host-setup.sh --slots`) made on
# a new Debian 13 machine, booted from Debian's own cloud image, twice -- the
# second run has to leave the first's state as it was -- and then held to
# what the script promises: the group `lanes`, a system group; 100 slots,
# `lane01` to `lane100` -- the names of two digits, then of three, each
# number spelled once -- in it, each with one range of subordinate IDs of
# its own, none overlapping another's, and lingering; each slot's
# environment, written once; the person's advisory snapshot linked entry by
# entry, the locks not, and AFL++'s place linked, each reached by the slot
# without its groups (as the build sandbox runs) through a home and a data
# directory closed to everyone else (held for lane01, lane02, lane99 and
# lane100, where the names pass from two digits to three); each of those
# four logs in as itself; `kill(2)` and `ptrace(2)` of one slot's process by
# another refused with EPERM, and a write into another's home with EACCES,
# between lane01 and lane02 and between lane99 and lane100. Last, a slot
# that makes its cargo home a link to the other's: a third run follows no
# link of its making, and the other slot's entries stay.
#
#   ci/slots-install.sh
#
# The person's toolchain, cargo programs, snapshot and AFL++ are stand-ins
# -- what the script links and opens a way to, not what it runs -- and the
# snapshots' refreshes, which run in the setup, are the task program's own
# (`cargo xtask schedule`), copied into the machine, which has no Rust: the
# driver's where the pipeline runs this (ATOMOS_CI_DRIVER), else built
# here. `cargo` there runs it, and cargo-deny, cargo-audit, curl and the
# verifier of Rust's manifests are stand-ins that write what the real ones
# would, without the network (the refresh itself:
# crates/atomos-xtask/tests/advisory_snapshot.rs).
# The scripts are this checkout's ci/ and rust-toolchain.toml as they
# stand, uncommitted changes included, with the members' manifests, from
# which the snapshots' refresh derives the register of adopted code
# (`atomos_ci::adopted::manifests`, which reads ./crates).
#
# Exit 0: every check held. 1: a run or a check failed. 2: it could not run
# here -- a tool, KVM, or the pinned image.
#
# Nothing is downloaded here (docs/downloads.md): an image that is not there,
# or is not the one pinned, fails with the command that fetches and checks
# it. The machine fetches Debian's package acl, as a person's does.
set -euo pipefail
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
IMAGES="${ATOMOS_DISTRO_IMAGES:-/var/tmp/atomos-distros/images}"
WORK="${ATOMOS_DISTRO_WORK:-/var/tmp/atomos-distros/work}"
# A boot and cloud-init in about three minutes (readme-install.sh's
# measurement); three runs of the setup for 100 slots and one package
# installed, with the boot and every check, took 88 seconds on build7
# (2026-12-27).
BOOTED_WITHIN=600
STEPS_WITHIN=900
MACHINE_WITHIN=$((BOOTED_WITHIN * 2 + STEPS_WITHIN))
CLOUD_CPUS=2
CLOUD_MEMORY=4G
CLOUD_DISK=20G

[ $# -eq 0 ] || { echo "usage: ci/slots-install.sh" >&2; exit 2; }
say() { printf '  %s\n' "$*"; }
refused() { printf 'slots-install: %s\n' "$*" >&2; exit 1; }

for tool in qemu-system-x86_64 qemu-img xorriso ssh scp ssh-keygen python3 sha256sum tar; do
    command -v "$tool" >/dev/null 2>&1 || { echo "slots-install: $tool is not installed" >&2; exit 2; }
done
[ -w /dev/kvm ] || { echo "slots-install: /dev/kvm is not there to use" >&2; exit 2; }

# shellcheck source=ci/cloud-machine.sh
. "$REPO_ROOT/ci/cloud-machine.sh"
private_directory "$(dirname "$IMAGES")"
private_directory "$IMAGES"
private_directory "$WORK"
base="$(debian_13_image "$IMAGES")" || exit 2

# The checkout's ci/ as it stands, Python's caches left out, the Rust
# release it pins (the snapshot's refresh fetches the index entries with it)
# and every member's manifest beneath crates/, build directories left out:
# the refresh reads the register of adopted code from them, and a machine
# given none says "./crates could not be read".
scripts="$WORK/slots-install.tar"
(cd "$REPO_ROOT" && find crates -name target -prune -o -name Cargo.toml -print0) \
    | tar --create --directory "$REPO_ROOT" --file "$scripts" --exclude=__pycache__ \
        --null --files-from=- ci rust-toolchain.toml

# The task program the setup's snapshot jobs run.
program="${ATOMOS_CI_DRIVER:-}"
if [ -z "$program" ]; then
    program="$(cd "$REPO_ROOT" && cargo build --locked --quiet -p atomos-xtask --message-format=json \
        | python3 -I -c 'import json, sys
for line in sys.stdin:
    said = json.loads(line)
    if said.get("executable"):
        print(said["executable"])' | tail -n 1)" \
        || { echo "slots-install: the task program could not be built" >&2; exit 2; }
fi
[ -x "$program" ] || { echo "slots-install: no task program to copy into the machine: [$program]" >&2; exit 2; }

dir="$WORK/slots-install"
say "debian-13 ($DEBIAN_13_IMAGE), $CLOUD_CPUS processors, $CLOUD_MEMORY"
cloud_machine_boot slots-install "$base" "$dir" "$MACHINE_WITHIN" "$BOOTED_WITHIN" \
    || refused "the machine was not up and set up within $BOOTED_WITHIN s (see $dir/serial.log)"
trap cloud_machine_stop EXIT
"${CLOUD_SSH[@]}" "cat /etc/debian_version" | sed 's/^/  machine: /'
"${CLOUD_SCP[@]}" "$scripts" "t@127.0.0.1:atomos-ci.tar"
"${CLOUD_SCP[@]}" "$program" "t@127.0.0.1:atomos-xtask"

# The machine's part, as the person `t`, who may sudo.
cat >"$dir/checks.sh" <<'CHECKS'
set -uo pipefail
failed=0
ok() { echo "ok    $*"; }
no() { echo "FAIL  $*"; failed=1; }
expect() { if [ "$2" = "$3" ]; then ok "$1"; else no "$1: wanted [$2], got [$3]"; fi; }
# Past 99, so that the names pass from two digits to three.
slots=100
mkdir -p atomos && tar --extract --file atomos-ci.tar --directory atomos && cd atomos || exit 1

# The person's places, stand-ins; the home and the data directory closed to
# everyone else, as a hardened person's are.
mkdir -p ~/.rustup/toolchains ~/.cargo/bin ~/.local/share/afl.rs
echo afl >~/.local/share/afl.rs/marker
chmod 0700 ~ ~/.local ~/.local/share
cat >~/.cargo/bin/cargo-deny <<'STAND_IN'
#!/bin/sh
# `cargo-deny fetch db`: one copy of the database, where the configuration's
# db-path names.
while [ $# -gt 0 ]; do [ "$1" = --config ] && config=$2; shift; done
db=$(sed -n 's/^db-path = "\(.*\)"$/\1/p' "$config")
mkdir -p "$db/advisory-db-0123456789abcdef/crates"
STAND_IN
cat >~/.cargo/bin/cargo-audit <<'STAND_IN'
#!/bin/sh
# `cargo audit`: the index entry of every crate of the lock --file names,
# where cargo keeps it for the crate's name and in its cache's layout,
# holding each version the lock names -- as the refresh reads it
# (crates/atomos-ci/src/snapshot/index.rs, `cached` and `read`).
while [ $# -gt 0 ]; do [ "$1" = --file ] && lock=$2; shift; done
cache="$CARGO_HOME/registry/index/index.crates.io-1949cf8c6b5b557f/.cache"
awk '/^name = /{ gsub(/"/, "", $3); name = $3 } /^version = /{ gsub(/"/, "", $3); print name, $3 }' "$lock" |
    while read -r name version; do
        lower=$(printf '%s' "$name" | tr '[:upper:]' '[:lower:]')
        case ${#lower} in
            1) place=1 ;;
            2) place=2 ;;
            3) place=3/$(printf '%s' "$lower" | cut -c1) ;;
            *) place=$(printf '%s' "$lower" | cut -c1-2)/$(printf '%s' "$lower" | cut -c3-4) ;;
        esac
        mkdir -p "$cache/$place"
        [ -e "$cache/$place/$lower" ] || printf '\003\002\000\000\000etag: "0"\000' >"$cache/$place/$lower"
        printf '%s\000{"vers":"%s"}\000' "$version" "$version" >>"$cache/$place/$lower"
    done
STAND_IN
cat >~/.cargo/bin/cargo <<'STAND_IN'
#!/bin/sh
# `cargo xtask <task>`: the task program copied in. `cargo build --package
# atomos-manual-build`, which the jobs' install asks for the verifier: its
# stand-in, named as cargo names a program it built.
case $1 in
    xtask) shift; exec "$HOME/atomos-xtask" "$@" ;;
    build)
        printf '{"reason":"compiler-artifact","target":{"name":"atomos-manual-build"},"executable":"%s"}\n' \
            "$HOME/stand-ins/atomos-manual-build"
        exit 0 ;;
esac
echo "cargo: only xtask and the verifier's build run here" >&2
exit 1
STAND_IN
cat >~/.cargo/bin/curl <<'STAND_IN'
#!/bin/sh
# Rust's release manifests and their signatures, as static.rust-lang.org
# answers them, written where --output names, the status said as
# --write-out '%{http_code}' asks; dev-static.rust-lang.org holds no
# candidate (crates/atomos-ci/src/snapshot/toolchain.rs); and the list of
# Rust's manifests, said (crates/atomos-ci/src/snapshot/mod.rs, RELEASES).
while [ $# -gt 1 ]; do [ "$1" = --output ] && output=$2; shift; done
case $1 in
    https://static.rust-lang.org/manifests.txt)
        echo static.rust-lang.org/dist/2026-12-22/channel-rust-1.101.0.toml; exit 0 ;;
    https://dev-static.rust-lang.org/*) printf 404; exit 0 ;;
    *.asc) echo signed >"$output" ;;
    *) printf '[pkg.rust]\nversion = "1.101.0 (4fe83d837 2026-12-22)"\n' >"$output" ;;
esac
printf 200
STAND_IN
# `cargo xtask rust-release verify --signature <signature> <manifest>`: a
# manifest the stand-in signed is believed, and its release said as the
# one line of JSON the refresh reads -- the stand-in cargo's build of it,
# and the copy the jobs'
# install lays beside the task program, which the refresh before it asks.
mkdir -p ~/stand-ins ~/.local/libexec/atomos
cat >~/stand-ins/atomos-manual-build <<'STAND_IN'
#!/bin/sh
[ "$1 $2" = "rust verify" ] || { echo "atomos-manual-build: only rust verify runs here" >&2; exit 1; }
[ "$(cat "$4")" = signed ] || { echo "error: $3 is not a release of Rust's as its project signs one" >&2; exit 1; }
printf '{"version":"1.101.0","said":"1.101.0 (4fe83d837 2026-12-22)","digest":"%s","artefacts":{}}\n' \
    "$(sha256sum "$3" | cut -d' ' -f1)"
STAND_IN
chmod +x ~/.cargo/bin/cargo-deny ~/.cargo/bin/cargo-audit ~/.cargo/bin/cargo ~/.cargo/bin/curl \
    ~/stand-ins/atomos-manual-build
cp ~/stand-ins/atomos-manual-build ~/.local/libexec/atomos/atomos-manual-build
# shellcheck disable=SC2016 # the person's shell expands it
printf 'export PATH="$HOME/.cargo/bin:$PATH"\n' >~/.cargo/env
# shellcheck disable=SC2016
grep -qxF '. "$HOME/.cargo/env"' ~/.profile || echo '. "$HOME/.cargo/env"' >>~/.profile

sudo apt-get update -q >/dev/null || exit 1
for run in 1 2; do
    # shellcheck disable=SC2024 # the output is the person's file, on purpose
    sudo bash ci/host-setup.sh --slots "$slots" acl subordinate-ids >"$HOME/setup-$run.out" 2>&1
    expect "host-setup --slots $slots, run $run" 0 "$?"
done
tail -n 5 ~/setup-2.out | sed 's/^/      /'

gid=$(getent group lanes | cut -d: -f3)
if [ -n "$gid" ] && [ "$gid" -lt 1000 ]; then ok "lanes is a system group ($gid)"; else no "lanes: [$gid]"; fi
groups=(lanes); if getent group kvm >/dev/null; then groups=(kvm lanes); fi
# Without its groups, as the build sandbox runs.
as_slot() { sudo setpriv --reuid="$slot" --regid="$slot" --clear-groups -- "$@"; }
expect "the slots are lane01 to lane$slots, each number spelled once" \
    "$(for n in $(seq 1 "$slots"); do printf 'lane%02d\n' "$n"; done | paste -sd' ')" \
    "$(getent passwd | cut -d: -f1 | grep -E '^lane[0-9]+$' | sort -V | paste -sd' ')"
for slot in lane01 lane02 lane99 lane100; do
    home=$(getent passwd "$slot" | cut -d: -f6)
    expect "$slot logs in as itself" "$slot" "$(sudo runuser -l "$slot" -c 'id -un' 2>&1)"
    expect "$slot is in ${groups[*]}" "$(printf '%s\n' "$slot" "${groups[@]}" | sort | paste -sd' ')" \
        "$(id -nG "$slot" | tr ' ' '\n' | sort | paste -sd' ')"
    for kind in uid gid; do
        expect "$slot has one range of sub${kind}s" 1 "$(grep -c "^$slot:" "/etc/sub$kind")"
    done
    if [ -e "/var/lib/systemd/linger/$slot" ]; then ok "$slot lingers"; else no "$slot does not linger"; fi
    # shellcheck disable=SC2016
    expect "$slot's profile reads its environment once" 1 \
        "$(sudo grep -cxF '. "$HOME/.cargo/env"' "$home/.profile")"
    expect "$slot's RUSTUP_HOME is the person's" "RUSTUP_HOME=$HOME/.rustup" \
        "$(sudo -u "$slot" bash -lc 'echo "RUSTUP_HOME=$RUSTUP_HOME"')"
    expect "$slot links the snapshot's entries, not its locks" \
        "advisory-db-0123456789abcdef>$HOME/.cargo/advisory-dbs/advisory-db-0123456789abcdef atomos-index>$HOME/.cargo/advisory-dbs/atomos-index atomos-refreshed>$HOME/.cargo/advisory-dbs/atomos-refreshed" \
        "$(sudo find "$home/.cargo/advisory-dbs" -mindepth 1 -maxdepth 1 -printf '%f>%l\n' | sort | paste -sd' ')"
    expect "$slot links AFL++'s place" "$HOME/.local/share/afl.rs" "$(sudo readlink "$home/.local/share/afl.rs")"
    expect "$slot without its groups reads AFL++'s place" afl "$(as_slot cat "$home/.local/share/afl.rs/marker" 2>&1)"
    expect "$slot without its groups reads the index entries" read \
        "$(as_slot cat "$home/.cargo/advisory-dbs/atomos-index/registry/index/index.crates.io-1949cf8c6b5b557f/.cache/ca/ll/calloop" >/dev/null 2>&1 && echo read)"
    expect "$slot without its groups passes the toolchain's place" yes "$(as_slot test -x "$HOME/.rustup" && echo yes)"
done
expect "no two ranges of subordinate IDs overlap" "" "$(for kind in uid gid; do
    sort -t: -k2,2n "/etc/sub$kind" | awk -F: 'NR > 1 && $2 < end { print FILENAME ": " $1 } { end = $2 + $3 }'
done)"
expect "nobody else may enter the person's home" "" "$(sudo -u nobody test -x "$HOME" && echo entered)"

# One slot's process, from another: kill(2) and ptrace(2) refused, and a
# write into its home: refused <from> <to>.
# A session of its own: sudo's terminal hangs up what is left in its own.
refused_between() {
    local pid said
    pid=$(sudo -u "$2" bash -c 'setsid sleep 600 </dev/null >/dev/null 2>&1 & echo $!')
    said=$(sudo -u "$1" kill -TERM "$pid" 2>&1; echo "rc=$?")
    case "$said" in *"Operation not permitted"*"rc=1") ok "$1's kill of $2's process: EPERM" ;; *) no "$1's kill of $2's process said: $said" ;; esac
    expect "$1's ptrace attach to $2's process: EPERM" "-1 Operation not permitted" \
        "$(sudo -u "$1" python3 -c 'import ctypes, os, sys; c = ctypes.CDLL(None, use_errno=True); r = c.ptrace(16, int(sys.argv[1]), 0, 0); print(r, os.strerror(ctypes.get_errno()))' "$pid" 2>&1)"
    expect "$2's process lives on" alive "$(sudo kill -0 "$pid" && echo alive)"
    sudo kill "$pid"
    expect "$1's write into $2's home: EACCES" "1 Permission denied" \
        "$(sudo -u "$1" python3 -c 'import os, sys
try:
    os.close(os.open(sys.argv[1], os.O_WRONLY | os.O_CREAT, 0o600)); print(0)
except OSError as e:
    print(1, os.strerror(e.errno))' "$(getent passwd "$2" | cut -d: -f6)/from-$1" 2>&1)"
}
refused_between lane01 lane02
refused_between lane99 lane100
refused_between lane100 lane99

# A slot's cargo home made a link to the other's: the next run follows it
# nowhere -- lane02's entries stay as they were -- refuses lane01 and says
# so, and sets lane02 up all the same: the stamp's link lane02 removed is
# there again.
before=$(sudo find /home/lane02/.cargo/advisory-dbs -mindepth 1 -printf '%f>%l\n' | sort | paste -sd' ')
sudo -u lane01 bash -c 'cd && mv .cargo .cargo.own && ln -s /home/lane02/.cargo .cargo'
sudo -u lane02 rm /home/lane02/.cargo/advisory-dbs/atomos-refreshed
# shellcheck disable=SC2024
sudo bash ci/host-setup.sh --slots "$slots" acl subordinate-ids >"$HOME/setup-3.out" 2>&1
expect "a third run, over lane01's link, fails and names lane01" \
    "1|host-setup: the slot(s) lane01 could not be set up in their homes (above)" \
    "$?|$(tail -n 1 "$HOME/setup-3.out")"
expect "lane02's entries untouched by it, and its own set up again" "$before" \
    "$(sudo find /home/lane02/.cargo/advisory-dbs -mindepth 1 -printf '%f>%l\n' | sort | paste -sd' ')"
exit "$failed"
CHECKS
"${CLOUD_SCP[@]}" "$dir/checks.sh" "t@127.0.0.1:checks.sh"
status=0
"${CLOUD_SSH[@]}" "timeout $STEPS_WITHIN bash checks.sh" </dev/null >"$dir/checks.out" 2>&1 || status=$?
cat "$dir/checks.out"
[ "$status" -eq 0 ] || refused "a gate host's slots, made twice on a new Debian 13, failed a check (exit $status; the setup's own output in the machine's ~/setup-*.out)"
say "a gate host's slots, made twice on a new Debian 13, hold"
