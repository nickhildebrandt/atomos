#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# A gate host's accounts (CONTRIBUTING §2, `ci/host-setup.sh --slots
# --runs`) made on a new Debian 13 machine, booted from Debian's own cloud
# image, twice -- the second run has to leave the first's state as it was --
# and then held to what the script promises: the group `lanes`, a system
# group; 100 slots, `lane01` to `lane100` -- the names of two digits, then of
# three, each number spelled once -- and the run accounts `qa`, `research`
# and the candidate stage's `candidate` in it, each with one range of
# subordinate IDs of its own, none overlapping another's, lingering, and
# none able to use sudo; the candidate stage's place beside the toolchain
# snapshot its own, which no other run and no keeper writes, and the
# snapshot none of its; the keeper
# accounts `toolchain`, `toolbuild`, `advisories`, `releases` and `crates`,
# system accounts with no login, in no group of the runs';
# `/etc/atomos/accounts` naming each, root's; rustup Debian's, root's; root's
# places, empty, and `/etc/atomos/build.env` naming them in each run
# account's login, read once, and the person's ~/.cargo/env of the layout
# before gone with its line, and so is every ACL entry the layout before
# gave a slot on the person's home and its way to the toolchain: no run
# account enters the person's home; a run account's write into each of root's
# places and into the snapshot keepers' programs and snapshots refused with
# EACCES; the advisory snapshot's entries linked entry by entry, the locks
# not, and AFL++'s place linked, each read by the account without its
# groups (as the build sandbox runs; held for lane01, lane02, lane99, lane100
# and qa);
# `kill(2)` and `ptrace(2)` of one account's process by another refused with
# EPERM, and a write into another's home with EACCES, between lane01 and
# lane02, lane99 and lane100, and qa and lane01. Last, a slot that makes its
# cargo home a link to the other's: a third run follows no link of its
# making, and the other slot's entries stay. And an account there before
# that is no plain run account -- one of the system's, one in the sudo
# group, one in the person's group -- named by --runs: the run refused
# before anything is made, and none of them taken over.
#
#   ci/slots-install.sh
#
# Nothing of the toolchain, the cargo programs or the snapshots is fetched
# or built: on a gate host those are the coordination's root helper's to put
# in root's places, and the setup makes the places alone. The advisory
# snapshot's entries are written as its keeper would, after the first run.
# The machine fetches Debian's package rustup, which the setup installs.
# The script is this checkout's ci/ as it stands, uncommitted changes
# included.
#
# Exit 0: every check held. 1: a run or a check failed. 2: it could not run
# here -- a tool, KVM, or the pinned image.
#
# Nothing is downloaded here (docs/downloads.md): an image that is not there,
# or is not the one pinned, fails with the command that fetches and checks
# it; the machine fetches the package rustup from Debian's archive.
set -euo pipefail
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
IMAGES="${ATOMOS_DISTRO_IMAGES:-/var/tmp/atomos-distros/images}"
WORK="${ATOMOS_DISTRO_WORK:-/var/tmp/atomos-distros/work}"
# A boot and cloud-init in about three minutes (readme-install.sh's
# measurement); three runs of the setup for 100 slots and one package
# installed, with the boot and every check, took 88 seconds on build7
# (2026-12-27); the run accounts' checks of root's places add some 30
# writes refused each.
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

# The checkout's ci/ as it stands, Python's caches left out.
scripts="$WORK/slots-install.tar"
tar --create --directory "$REPO_ROOT" --file "$scripts" --exclude=__pycache__ ci

dir="$WORK/slots-install"
say "debian-13 ($DEBIAN_13_IMAGE), $CLOUD_CPUS processors, $CLOUD_MEMORY"
cloud_machine_boot slots-install "$base" "$dir" "$MACHINE_WITHIN" "$BOOTED_WITHIN" \
    || refused "the machine was not up and set up within $BOOTED_WITHIN s (see $dir/serial.log)"
trap cloud_machine_stop EXIT
"${CLOUD_SSH[@]}" "cat /etc/debian_version" | sed 's/^/  machine: /'
"${CLOUD_SCP[@]}" "$scripts" "t@127.0.0.1:atomos-ci.tar"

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
chmod 0700 ~

for run in 1 2; do
    # shellcheck disable=SC2024 # the output is the person's file, on purpose
    sudo bash ci/host-setup.sh --slots "$slots" --runs qa,research subordinate-ids >"$HOME/setup-$run.out" 2>&1
    expect "host-setup --slots $slots --runs qa,research, run $run" 0 "$?"
    if [ "$run" = 1 ]; then
        # What the keeper advisories keeps, as it would write it, and AFL++'s
        # runtime as root moves it in: the second run links them. lane01's
        # cargo environment as the layout before wrote it: the second run
        # takes it away.
        sudo -u advisories bash -c 'cd /var/lib/atomos/advisories/.cargo/advisory-dbs \
            && mkdir -p advisory-db-0123456789abcdef atomos-index/registry/index/index.crates.io-1949cf8c6b5b557f/.cache/ca/ll \
            && echo calloop > atomos-index/registry/index/index.crates.io-1949cf8c6b5b557f/.cache/ca/ll/calloop \
            && touch atomos-refreshed db.lock'
        echo afl | sudo tee /opt/atomos/afl.rs/marker >/dev/null
        sudo -u lane01 bash -c 'echo "export RUSTUP_HOME=/home/t/.rustup" > ~/.cargo/env && echo ". \"\$HOME/.cargo/env\"" >> ~/.profile'
        # The way through the person's home to the toolchain, as the layout
        # before opened it for a slot: the second run takes it away.
        command -v setfacl >/dev/null || sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -q acl >/dev/null
        mkdir -p ~/.rustup ~/.cargo/bin ~/.cargo/advisory-dbs ~/.local/share/afl.rs
        for way in ~ ~/.rustup ~/.cargo ~/.cargo/bin ~/.cargo/advisory-dbs ~/.local ~/.local/share ~/.local/share/afl.rs; do
            setfacl -m u:lane01:x,u:lane100:x,u:qa:x "$way"
        done
        expect "the layout before's entries planted" 3 "$(getfacl -cp ~ | grep -c '^user:[a-z]')"
    fi
done
tail -n 5 ~/setup-2.out | sed 's/^/      /'
expect "no run account has an ACL entry on the person's home or its way to the toolchain" "" \
    "$(getfacl -cp ~ ~/.rustup ~/.cargo ~/.cargo/bin ~/.cargo/advisory-dbs ~/.local ~/.local/share ~/.local/share/afl.rs 2>&1 | grep '^user:[a-z]')"
for account in lane01 lane100 qa candidate; do
    expect "$account does not enter the person's home" refused \
        "$(sudo -u "$account" test -e /home/t/.profile && echo entered || echo refused)"
done

gid=$(getent group lanes | cut -d: -f3)
if [ -n "$gid" ] && [ "$gid" -lt 1000 ]; then ok "lanes is a system group ($gid)"; else no "lanes: [$gid]"; fi
groups=(lanes); if getent group kvm >/dev/null; then groups=(kvm lanes); fi
# Without its groups, as the build sandbox runs.
as_run() { sudo setpriv --reuid="$account" --regid="$account" --clear-groups -- "$@"; }
expect "the slots are lane01 to lane$slots, each number spelled once" \
    "$(for n in $(seq 1 "$slots"); do printf 'lane%02d\n' "$n"; done | paste -sd' ')" \
    "$(getent passwd | cut -d: -f1 | grep -E '^lane[0-9]+$' | sort -V | paste -sd' ')"
expect "/etc/atomos/accounts names the person, every run account and every keeper, and is root's" \
    "root:root:644|admin t $(for n in $(seq 1 "$slots"); do printf 'run lane%02d ' "$n"; done)run qa run research run candidate keeper toolchain keeper toolbuild keeper advisories keeper releases keeper crates" \
    "$(stat -c %U:%G:%a /etc/atomos/accounts)|$(sort -V /etc/atomos/accounts | awk '$1 == "admin"' | paste -sd' ') $(awk '$1 == "run"' /etc/atomos/accounts | paste -sd' ') $(awk '$1 == "keeper"' /etc/atomos/accounts | paste -sd' ')"
for place in /opt/atomos /opt/atomos/rustup /opt/atomos/rustup/toolchains /opt/atomos/cargo/bin \
    /opt/atomos/pins /opt/atomos/afl.rs /etc/atomos \
    /var/lib/atomos/advisories/.local/libexec/atomos /var/lib/atomos/advisories/.config/systemd/user \
    /var/lib/atomos/releases/.local/libexec/atomos /var/lib/atomos/releases/.config/systemd/user; do
    expect "$place is root's, written by none else" root:root:755 "$(stat -c %U:%G:%a "$place")"
done
expect "/etc/atomos/build.env is root's, written by none else" root:root:644 "$(stat -c %U:%G:%a /etc/atomos/build.env)"
expect "rustup is Debian's package, root's" "install ok installed|root:root:755" \
    "$(dpkg-query -W -f '${Status}' rustup 2>&1)|$(stat -c %U:%G:%a /usr/bin/rustup)"
expect "rustup's settings in root's home are root's" root:root:644 "$(stat -c %U:%G:%a /opt/atomos/rustup/settings.toml)"
expect "the toolchain snapshot's directory is its keeper's alone" releases:755 \
    "$(stat -c %U:%a /opt/atomos/rustup/atomos-toolchain-snapshot)"
expect "the candidate stage's place is its account's alone" candidate:candidate:755 \
    "$(stat -c %U:%G:%a /opt/atomos/rustup/atomos-candidate)"
# The candidate stage writes its word in its place, which releases reads,
# and writes nothing of the toolchain snapshot; no slot writes its place.
expect "candidate writes its word in its place" 0 \
    "$(sudo -u candidate bash -c 'echo digest > /opt/atomos/rustup/atomos-candidate/gated' 2>&1; echo $?)"
expect "releases reads the candidate stage's word" digest \
    "$(sudo -u releases cat /opt/atomos/rustup/atomos-candidate/gated 2>&1)"
for pair in candidate:/opt/atomos/rustup/atomos-toolchain-snapshot lane01:/opt/atomos/rustup/atomos-candidate \
    releases:/opt/atomos/rustup/atomos-candidate; do
    expect "${pair%%:*}'s write into ${pair#*:}: EACCES" "1 Permission denied" \
        "$(sudo -u "${pair%%:*}" python3 -c 'import os, sys
try:
    os.close(os.open(sys.argv[1], os.O_WRONLY | os.O_CREAT, 0o600)); print(0)
except OSError as e:
    print(1, os.strerror(e.errno))' "${pair#*:}/from-${pair%%:*}" 2>&1)"
done
for keeper in toolchain toolbuild advisories releases crates; do
    expect "$keeper is a keeper: a system account, no login, in no group but its own" \
        "/var/lib/atomos/$keeper /usr/sbin/nologin system $keeper" \
        "$(getent passwd "$keeper" | cut -d: -f6,7 | tr : ' ') $([ "$(id -u "$keeper")" -lt 1000 ] && echo system) $(id -nG "$keeper")"
done
for account in lane01 lane02 lane99 lane100 qa candidate; do
    home=$(getent passwd "$account" | cut -d: -f6)
    expect "$account logs in as itself" "$account" "$(sudo runuser -l "$account" -c 'id -un' 2>&1)"
    expect "$account is in ${groups[*]}" "$(printf '%s\n' "$account" "${groups[@]}" | sort | paste -sd' ')" \
        "$(id -nG "$account" | tr ' ' '\n' | sort | paste -sd' ')"
    for kind in uid gid; do
        expect "$account has one range of sub${kind}s" 1 "$(grep -c "^$account:" "/etc/sub$kind")"
    done
    if [ -e "/var/lib/systemd/linger/$account" ]; then ok "$account lingers"; else no "$account does not linger"; fi
    expect "$account may not use sudo" refused \
        "$(sudo -u "$account" sudo -n true >/dev/null 2>&1 && echo granted || echo refused)"
    expect "$account's profile reads the build environment once, and no cargo environment of its own" "1|0|gone" \
        "$(sudo grep -cxF '. /etc/atomos/build.env' "$home/.profile")|$(sudo grep -c 'cargo/env' "$home/.profile")|$(sudo test -e "$home/.cargo/env" && echo there || echo gone)"
    expect "$account's toolchain and programs are root's places" \
        "RUSTUP_HOME=/opt/atomos/rustup PATH=/opt/atomos/cargo/bin:" \
        "$(sudo -u "$account" bash -lc 'echo "RUSTUP_HOME=$RUSTUP_HOME PATH=${PATH%%:*}:"')"
    expect "$account links the snapshot's entries, not its locks" \
        "advisory-db-0123456789abcdef>/var/lib/atomos/advisories/.cargo/advisory-dbs/advisory-db-0123456789abcdef atomos-index>/var/lib/atomos/advisories/.cargo/advisory-dbs/atomos-index atomos-refreshed>/var/lib/atomos/advisories/.cargo/advisory-dbs/atomos-refreshed" \
        "$(sudo find "$home/.cargo/advisory-dbs" -mindepth 1 -maxdepth 1 -printf '%f>%l\n' | sort | paste -sd' ')"
    expect "$account runs rustup over root's home, which it may not write" "no installed toolchains|0" \
        "$(sudo -u "$account" bash -lc 'rustup toolchain list' 2>&1)|$?"
    expect "$account links AFL++'s place" /opt/atomos/afl.rs "$(sudo readlink "$home/.local/share/afl.rs")"
    expect "$account without its groups reads AFL++'s place" afl "$(as_run cat "$home/.local/share/afl.rs/marker" 2>&1)"
    expect "$account without its groups reads the index entries" calloop \
        "$(as_run cat "$home/.cargo/advisory-dbs/atomos-index/registry/index/index.crates.io-1949cf8c6b5b557f/.cache/ca/ll/calloop" 2>&1)"
    for place in /opt/atomos/rustup/toolchains /opt/atomos/cargo/bin /opt/atomos/pins /opt/atomos/afl.rs \
        /var/lib/atomos/advisories/.local/libexec/atomos /var/lib/atomos/releases/.local/libexec/atomos \
        /var/lib/atomos/advisories/.cargo/advisory-dbs /opt/atomos/rustup/atomos-toolchain-snapshot; do
        expect "$account's write into $place: EACCES" "1 Permission denied" \
            "$(sudo -u "$account" python3 -c 'import os, sys
try:
    os.close(os.open(sys.argv[1], os.O_WRONLY | os.O_CREAT, 0o600)); print(0)
except OSError as e:
    print(1, os.strerror(e.errno))' "$place/from-$account" 2>&1)"
    done
done
expect "no two ranges of subordinate IDs overlap" "" "$(for kind in uid gid; do
    sort -t: -k2,2n "/etc/sub$kind" | awk -F: 'NR > 1 && $2 < end { print FILENAME ": " $1 } { end = $2 + $3 }'
done)"

# One account's process, from another: kill(2) and ptrace(2) refused, and a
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
refused_between qa lane01
refused_between lane01 qa

# A slot's cargo home made a link to the other's: the next run follows it
# nowhere -- lane02's entries stay as they were -- refuses lane01 and says
# so, and sets lane02 up all the same: the link lane02 removed is there
# again.
before=$(sudo find /home/lane02/.cargo/advisory-dbs -mindepth 1 -printf '%f>%l\n' | sort | paste -sd' ')
sudo -u lane01 bash -c 'cd && mv .cargo .cargo.own && ln -s /home/lane02/.cargo .cargo'
sudo -u lane02 rm /home/lane02/.cargo/advisory-dbs/atomos-refreshed
# shellcheck disable=SC2024
sudo bash ci/host-setup.sh --slots "$slots" --runs qa,research subordinate-ids >"$HOME/setup-3.out" 2>&1
expect "a third run, over lane01's link, fails and names lane01" \
    "1|host-setup: the account(s) lane01 could not be set up in their homes (above)" \
    "$?|$(tail -n 1 "$HOME/setup-3.out")"
expect "lane02's entries untouched by it, and its own set up again" "$before" \
    "$(sudo find /home/lane02/.cargo/advisory-dbs -mindepth 1 -printf '%f>%l\n' | sort | paste -sd' ')"

# Accounts there before that are no plain run account, named by --runs: a
# system account below UID_MIN and one above UID_MAX (nobody), one in the
# sudo group, one in the person's group, and a group's name with no account.
# The run is refused before anything is made, and names each; none is taken
# over.
# The breaker: a plain account there before is taken.
sudo useradd --create-home --groups sudo granted1
sudo useradd --create-home --groups t peer1
sudo useradd --create-home plain1
accounts_before=$(sudo cat /etc/atomos/accounts)
# shellcheck disable=SC2024
sudo bash ci/host-setup.sh --slots "$slots" --runs qa,daemon,granted1,peer1,nobody,users subordinate-ids >"$HOME/setup-4.out" 2>&1
expect "accounts that are no plain run account are refused, each named" \
    "1|host-setup: daemon (a system account) granted1 (an account that may use sudo) peer1 (in the person's group t) nobody (a system account) users (a group's name): no plain run account, and none is taken over; nothing was set up" \
    "$?|$(tail -n 1 "$HOME/setup-4.out")"
expect "none of them is taken over" "$accounts_before|daemon|granted1 sudo|peer1 t|nogroup|none" \
    "$(sudo cat /etc/atomos/accounts)|$(id -nG daemon)|$(id -nG granted1)|$(id -nG peer1)|$(id -nG nobody)|$(id -u users 2>/dev/null || echo none)"
sudo -u lane01 bash -c 'cd && rm .cargo && mv .cargo.own .cargo'
# shellcheck disable=SC2024
sudo bash ci/host-setup.sh --slots "$slots" --runs qa,research,plain1 subordinate-ids >"$HOME/setup-5.out" 2>&1
taken=$?
expect "a plain account there before is taken as a run account" \
    "0|$(printf '%s\n' plain1 "${groups[@]}" | sort | paste -sd' ')|run plain1" \
    "$taken|$(id -nG plain1 | tr ' ' '\n' | sort | paste -sd' ')|$(grep -x 'run plain1' /etc/atomos/accounts)"
exit "$failed"
CHECKS
"${CLOUD_SCP[@]}" "$dir/checks.sh" "t@127.0.0.1:checks.sh"
status=0
"${CLOUD_SSH[@]}" "timeout $STEPS_WITHIN bash checks.sh" </dev/null >"$dir/checks.out" 2>&1 || status=$?
cat "$dir/checks.out"
[ "$status" -eq 0 ] || refused "a gate host's accounts, made twice on a new Debian 13, failed a check (exit $status; the setup's own output in the machine's ~/setup-*.out)"
say "a gate host's accounts, made twice on a new Debian 13, hold"
