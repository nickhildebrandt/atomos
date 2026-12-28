#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
#
# What needs root of what a machine needs to develop and test atomos, from
# the one list, ci/tools.tsv (decision 0200): its Debian packages, Vale,
# ProVerif, the person's subordinate IDs, udmabuf, perf and the bound of
# the data waiting to be written. `cargo xtask setup`
# runs it where the machine lacks any of them, naming the rows it lacks --
# of the stages `--for` names, or of every stage -- and installs the list's
# cargo programs itself, as the person; run by hand, once, as root, it sets up
# every row, those of measurements done by hand (`by-hand`) among them,
# which no stage asks for:
#
#     sudo bash ci/host-setup.sh [--slots <count>] [<name> ...]
#
# --slots <count> makes the machine a gate host that runs up to <count>
# gates at once, each as a Unix user of its own (below, "A gate host's
# slots"); the rows named, or every row, are set up as without it.
#
# It touches nothing of the machine's network: every measurement and test
# runs in a network namespace of its own or in a virtual machine, never in
# the host's, so no rule for sudo is needed for them either.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
# The checkout this script is part of, where the advisory snapshot is kept.
checkout=$(dirname "$here")

# The command line first, read before anything is asked of the machine, so
# that a wrong one is refused as anyone runs it.
# The gate slots asked for: none, or 1 to 499 (lane01 to lane99 are named
# with two digits, lane100 and on with three). Each slot is one named entry
# in the access ACL of every directory on its way to the person's places
# (passable, below). 503 is the most an access ACL alone holds on ext4
# with 4 KiB blocks, and 499 leave four for the person's own (measurement
# 0450). It is no promise for every directory: one with a default ACL of
# eight entries or more holds fewer, and there setfacl is refused with
# ENOSPC and the script stops at that directory.
slots=0
if [ "${1:-}" = --slots ]; then
    slots=${2:-}
    case "$slots" in
        [1-9] | [1-9][0-9] | [1-4][0-9][0-9]) ;;
        *)
            echo "host-setup: --slots takes a count from 1 to 499, not '$slots'" >&2
            exit 1
            ;;
    esac
    shift 2
fi

# Every row of the list has its six columns or more -- kind, name, version,
# stages, the file that uses it and why, then any the list gains --: one
# with fewer is refused at its line, never passed over, so that no row
# drops out of a machine's setup without a word.
short=$(awk -F '\t' '!/^#/ && NF > 0 && NF < 6 { print NR ": " NF; exit }' "$here/tools.tsv")
if [ -n "$short" ]; then
    echo "host-setup: line ${short%%:*} of $here/tools.tsv has ${short#*: } column(s), not the list's six or more: kind, name, version, stages, used by and why" >&2
    exit 1
fi

# The rows to set up: those named, each a name of the list; none named,
# every row.
declare -A wanted=()
if [ "$#" -eq 0 ]; then
    while IFS= read -r name; do wanted[$name]=1; done \
        < <(awk -F '\t' '!/^#/ && NF >= 6 { print $2 }' "$here/tools.tsv")
else
    for name in "$@"; do
        if ! awk -F '\t' -v name="$name" '!/^#/ && $2 == name { found = 1 } END { exit !found }' \
            "$here/tools.tsv"; then
            echo "host-setup: $name is no row of $here/tools.tsv" >&2
            exit 1
        fi
        wanted[$name]=1
    done
fi
named() { [ -n "${wanted[$1]:-}" ]; }

if [ "$(id -u)" -ne 0 ]; then
    echo "host-setup: run it as root: sudo bash $0" >&2
    exit 1
fi
# Whom the device access below is for: the user who ran sudo.
who=${SUDO_USER:?run it through sudo, so it knows whose machine it is}

# PipeWire's session daemon: its user units are masked, so that no test
# leans on a session daemon -- the Camera's window test starts its own
# (decision 0223), and the Settings' Sound tests theirs, with its PulseAudio
# module (decision 0241). Masked on every gate host -- one made now
# (--slots), or before, its group lanes there -- whatever was there before,
# and stopped in every user manager that runs it, so that every gate host
# is in the one state and a gate's verdict never depends on which host drew
# it (the list's setting pipewire-session, which the preflight checks;
# archreview-r27, R27-10); on another machine where this setup brings
# PipeWire; a machine of a person's own that had it before, a desktop's
# sound, keeps its session. WirePlumber, which the setup never brings, is
# bound to pipewire.service and so starts with it alone.
# Whether a package is installed, as dpkg says it: the units of PipeWire's
# session daemon are the package pipewire's.
# shellcheck disable=SC2016 # dpkg-query's own format, not the shell's
installed() { [ "$(dpkg-query -W -f='${db:Status-Status}' "$1" 2>/dev/null)" = installed ]; }
gate_host=no
if [ "$slots" -gt 0 ] || getent group lanes >/dev/null; then gate_host=yes; fi
daemon_before=no
if installed pipewire; then daemon_before=yes; fi

# The packages among them, each with why it is there. The answers Debian's
# packages would ask for take their defaults.
packages=()
while IFS= read -r package; do
    if named "$package"; then packages+=("$package"); fi
done < <(awk -F '\t' '$1 == "package" { print $2 }' "$here/tools.tsv")
if [ "${#packages[@]}" -gt 0 ]; then
    env DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends "${packages[@]}"
fi
if installed pipewire && { [ "$gate_host" = yes ] || [ "$daemon_before" = no ]; }; then
    systemctl --global mask pipewire.socket pipewire.service
    if [ "$gate_host" = yes ]; then
        # The managers that run already keep what they started: each is
        # told to stop it.
        while read -r _ user _; do
            systemctl --user --machine="$user@" stop pipewire.socket pipewire.service \
                || echo "host-setup: $user's PipeWire could not be stopped; the mask holds from its next start" >&2
        done < <(loginctl list-users --no-legend)
    fi
fi

# The local snapshots stages 1 and 2 judge against -- the advisories, with
# the index entries of the crates adopted code follows, and Rust's stable
# release -- refreshed now and by their timers from here on, every six hours
# (docs/ci.md, "Scheduled jobs"): stages 1 and 2 never fetch them. The jobs
# are the CI's own, defined once (atomos_ci::schedule); the advisories'
# refresh is given this checkout, whose adopted crates and Rust release it
# records for its timer. The timers are the person's user manager's,
# reached through its runtime directory: a login shell inside the session
# sudo was run from is given none (pam_systemd sets it for a new session
# alone). The advisories' refresh needs the person's cargo-deny and
# cargo-audit, which `cargo xtask setup` installs after this script: where
# they are not there yet, the timers are installed and refresh it once they
# are. Rust's release is believed by the verifier the install lays beside
# the timers' program (`~/.local/libexec/atomos`), so the jobs are installed
# before it is refreshed: on a new machine there is no verifier before.
runuser -l "$who" -c \
    "export XDG_RUNTIME_DIR=/run/user/$(id -u "$who") \
     && cd $(printf '%q' "$checkout") \
     && if command -v cargo-deny >/dev/null && command -v cargo-audit >/dev/null; then \
            cargo xtask schedule run advisory-snapshot .; \
        else \
            echo 'host-setup: the advisory snapshot is not refreshed now: cargo-deny or cargo-audit is not installed yet (cargo xtask setup installs them); its timer refreshes it'; \
        fi \
     && cargo xtask schedule install \
     && cargo xtask schedule run toolchain-snapshot"

# Vale, which Debian does not package, at the version and hash the manual's
# style check is pinned to (decision 0073).
if named vale; then
    bash "$(dirname "$0")/install-vale.sh" /usr/local
fi

# ProVerif, which proves the formal models in stage 3 (CONTRIBUTING section
# 7) and which Debian does not package, built from its maker's source
# release with Debian's OCaml (the row ocaml) at the version and SHA-256
# pinned here -- the hash read from what was downloaded on 2026-12-24 and,
# as the block linkmodels read it then, the one opam-repository's entry for
# 2.05 gives -- and refused where a byte differs. No signature of the
# maker's is checked: whether the maker publishes one is open (roadmap
# M4.197). It is fetched, unpacked and built as the person, in a directory
# of theirs that is removed after; root installs the one program it made.
# The version is raised here, deliberately, with the hash and the row.
if named proverif; then
    proverif_version=2.05
    proverif_sha256=4871f53c32ab4a04669a060c4886ba5d9080496963fb980a9a62d2c429ceabc4
    proverif_url="https://bblanche.gitlabpages.inria.fr/proverif/proverif${proverif_version}.tar.gz"
    proverif_said=$(/usr/local/bin/proverif -help 2>&1 || true)
    case "$proverif_said" in
        "Proverif ${proverif_version}."*)
            echo "host-setup: proverif ${proverif_version} is in /usr/local/bin already"
            ;;
        *)
            if ! command -v ocamlopt >/dev/null; then
                echo "host-setup: ProVerif is built with OCaml, which this machine lacks: name the row of its compiler as well" >&2
                exit 1
            fi
            proverif_scratch=$(runuser -u "$who" -- mktemp -d)
            trap 'rm -r "$proverif_scratch"' EXIT
            runuser -u "$who" -- curl --fail --silent --show-error --location --proto '=https' \
                --tlsv1.2 --output "$proverif_scratch/proverif.tar.gz" "$proverif_url"
            if ! echo "${proverif_sha256}  $proverif_scratch/proverif.tar.gz" | sha256sum --check --status; then
                echo "host-setup: the archive at $proverif_url is not the one pinned here" \
                    "(SHA-256 ${proverif_sha256}); nothing installed" >&2
                exit 1
            fi
            runuser -u "$who" -- tar --extract --gzip --file "$proverif_scratch/proverif.tar.gz" \
                --directory "$proverif_scratch"
            (cd "$proverif_scratch/proverif${proverif_version}" && runuser -u "$who" -- ./build -nointeract)
            install -D --mode 0755 "$proverif_scratch/proverif${proverif_version}/proverif" \
                /usr/local/bin/proverif
            rm -r "$proverif_scratch"
            trap - EXIT
            echo "host-setup: proverif ${proverif_version} installed in /usr/local/bin"
            ;;
    esac
fi

# The build sandbox maps a range of subordinate ids through newuidmap and
# newgidmap (decision 0055): 65536 of each for the user, past every range
# given already, where the user has none -- Debian's adduser gives every
# account it makes one, an older account may lack it.
subordinate_ids() {
    local kind first
    for kind in uid gid; do
        if ! grep -q "^${1}:" "/etc/sub${kind}"; then
            first=$(awk -F: 'BEGIN { end = 100000 } $2 + $3 > end { end = $2 + $3 } END { print end }' \
                "/etc/sub${kind}")
            usermod "--add-sub${kind}s" "${first}-$((first + 65535))" "$1"
        fi
    done
}
if named subordinate-ids; then
    subordinate_ids "$who"
fi

# The DMA-BUFs the graphics tests make of memory, as a client without a GPU
# does, come from /dev/udmabuf, which Debian gives the kvm group, and
# systemd's own 70-uaccess.rules the user at the seat from the next login.
# Given to the person at once.
if named /dev/udmabuf; then
    setfacl -m "u:${who}:rw" /dev/udmabuf
fi

# The flakes stage's places (crate atomos-ci, flakes::conditions::Place):
# tmpfs, XFS and ext4, each a file system of its own mounted at boot by a
# mount unit of its own, mode 1777 as /tmp is, so that every user's run
# makes its own directory on it and removes none of another's. XFS and ext4
# each on a file of 8 GiB, sparse, through a loop device: root alone may
# mount a block device's file system, so the machine lays them, once; an
# image made before is left as it is. tmpfs beside them, at most a quarter
# of the memory, not /dev/shm: a path below /dev is where the kernel names
# its disks, which the installer's tests' disk files must not be. Each path
# is short: a test's sockets below the run's directory on it must fit an
# address (the stage's TEMPORARY_LENGTH).
if named flakes-file-systems; then
    mkdir -p /var/lib/atomos-flakes
    for kind in tmpfs xfs ext4; do
        image=/var/lib/atomos-flakes/$kind.img
        place=/srv/flakes-$kind
        unit=$(systemd-escape --path --suffix=mount "$place")
        if [ "$kind" = tmpfs ]; then
            what=tmpfs
            options=nodev,nosuid,size=25%,mode=1777
        else
            what=$image
            options=loop,nodev,nosuid
            # Made beside its name and named once its file system is on
            # it, so that a run stopped before -- mkfs.xfs not there yet --
            # leaves no image that never mounts; made anew over what such a
            # run began.
            if [ ! -e "$image" ]; then
                truncate -s 8G "$image.new"
                if [ "$kind" = xfs ]; then
                    mkfs.xfs -q -f "$image.new"
                else
                    mkfs.ext4 -q -F "$image.new"
                fi
                mv "$image.new" "$image"
            fi
        fi
        mkdir -p "$place"
        cat > "/etc/systemd/system/$unit" <<UNIT
# atomos: the flakes stage's $kind place (ci/host-setup.sh, ci/tools.tsv's flakes-file-systems).
[Unit]
Description=The flakes stage's place of $kind

[Mount]
What=$what
Where=$place
Type=$kind
Options=$options

[Install]
WantedBy=local-fs.target
UNIT
        systemctl daemon-reload
        systemctl enable --now "$unit"
        chmod 1777 "$place"
    done
fi

# perf may profile one's own processes, the kernel's own default; Debian's
# 3 forbids even that (measurement 0123, by hand).
if named perf-events; then
    echo 'kernel.perf_event_paranoid = 2' > /etc/sysctl.d/60-atomos-perf.conf
    sysctl -p /etc/sysctl.d/60-atomos-perf.conf
fi

# The data waiting to be written back to the disks bounded in bytes
# (measurement 0501): at most 4 GiB, written from 1 GiB on, a second or two
# of a build VM's work disks. The kernel's default bounds it by a share of
# the free memory and the page cache, which falls to nought as a tier's
# guests fill the host, and every writer then waits; the CI's driver keeps
# the ceiling free beside the guests (atomos_ci::admission::room).
if named dirty-ceiling; then
    printf '%s\n' 'vm.dirty_bytes = 4294967296' 'vm.dirty_background_bytes = 1073741824' \
        > /etc/sysctl.d/60-atomos-dirty.conf
    sysctl -p /etc/sysctl.d/60-atomos-dirty.conf
fi

# A gate host's slots (--slots <count>): <count> Unix users, lane01 to
# lane<count> (two digits at least: lane01, lane99, lane100), each the user
# of one gate that runs on the machine beside others, so that the kernel
# keeps every gate's processes from every other gate: kill(2) and a write
# to another's files need the other's user or a capability no slot has.
# Each slot
#  - is in the group lanes, and in kvm where the machine has it: /dev/kvm is
#    the kvm group's (the QEMU tests). The group lanes
#    grants nothing of this machine's own: it is what the slots share, for a
#    gate host's shared work directories -- a directory of the group lanes,
#    mode 1775, where every slot makes its own entries and removes none of
#    another's (the build VMs' /srv/work; their coordination makes them);
#  - has subordinate IDs of its own (the build sandbox, decision 0055);
#  - lingers: its user manager runs with no login, so that a gate run as a
#    unit of it outlives the connection that started it;
#  - builds with the person's toolchain and cargo programs, read-only:
#    RUSTUP_HOME is the person's, and the person's cargo programs are on its
#    PATH (~/.cargo/env, which a gate sources); cargo's own home is the
#    slot's, with its crate registry, its locks and its cache, filled by its
#    own fetches -- the workspace's 310 crates in 4.4 s, measured on
#    2026-12-22 -- but for the index entries of the crates adopted code
#    follows, which no fetch of the workspace's brings (below); the build
#    VMs' own tools, not this script, replace the registry there by one
#    store of crates.io's crates that every slot's home names, filled
#    beside the two tables they write (CONTRIBUTING.md §2, roadmap M0.675);
#  - judges against the person's advisory snapshot, read-only: each entry of
#    the person's ~/.cargo/advisory-dbs -- the database's copy, its stamp and
#    the index entries the yanked check reads, all refreshed together
#    (`cargo xtask schedule run advisory-snapshot`) -- is linked into the slot's own, where cargo
#    deny and cargo audit take their locks, so that the one refresh serves
#    every slot;
#  - fuzzes with the person's AFL++, built by cargo afl, linked read-only.
# What a slot links it reaches: each directory between the person's home and
# a linked place that the slot cannot pass is made passable for it alone --
# searchable, not readable, an entry for the slot user (the build sandbox
# leaves every supplementary group, atomos-engine, decision 0055) -- and the
# slot then proves it reaches each.
# Root acts on the person's paths and the system's alone: everything inside a
# slot's home is done by the slot itself, which follows no link but its own.
# No slot is told that another user's checkout is safe (safe.directory): a
# checkout a slot's gate reads is its own, Git directory and all, as
# ci/revision.py demands.
# Idempotent: a slot made before is brought to this state again.

# passable <slot> <path>: each directory from the person's home down to <path>
# searchable for <slot>.
passable() {
    local dir=$person_home rest=${2#"$person_home"/} name
    while :; do
        runuser -u "$1" -- test -x "$dir" || setfacl -m "u:${1}:x" "$dir"
        [ -n "$rest" ] || break
        name=${rest%%/*}
        [ "$name" = "$rest" ] && rest="" || rest=${rest#*/}
        dir=$dir/$name
        [ -d "$dir" ] || break
    done
}

# What a slot does in its own home, as itself: <rustup home> <cargo home>
# <data home> <person> <slot>.
# shellcheck disable=SC2016 # expanded by the slot's shell
slot_home='
set -euo pipefail
rustup_home=$1 cargo=$2 data=$3 person=$4 slot=$5
mkdir -p ~/.cargo/advisory-dbs ~/.local/share
{
    printf "# Written by ci/host-setup.sh for the gate slot %s: the toolchain and the\n" "$slot"
    printf "# cargo programs of %s, read-only; cargo'"'"'s own home is this slot'"'"'s.\n" "$person"
    printf "export RUSTUP_HOME=%q\n" "$rustup_home"
    printf "case \":\$PATH:\" in\n    *:%q:*) ;;\n" "$cargo/bin"
    printf "    *) export PATH=%q:\"\$PATH\" ;;\nesac\n" "$cargo/bin"
} > ~/.cargo/env
grep -qxF ". \"\$HOME/.cargo/env\"" ~/.profile 2>/dev/null \
    || printf "%s\n" ". \"\$HOME/.cargo/env\"" >> ~/.profile
# The snapshot'"'"'s entries, each linked; links to entries no longer there
# removed. A link replaces a link, never goes into a directory of the same
# name (-T): such a directory, the slot'"'"'s own making, is left and said.
find ~/.cargo/advisory-dbs -mindepth 1 -maxdepth 1 -type l -delete
for entry in "$cargo"/advisory-dbs/*; do
    [ -e "$entry" ] || continue
    case "${entry##*/}" in *.lock) continue ;; esac
    ln -sfnT "$entry" ~/.cargo/advisory-dbs/"${entry##*/}" \
        || echo "host-setup: $slot'"'"'s ${entry##*/} is not a link; left as it is" >&2
done
if [ -d "$data/afl.rs" ]; then
    ln -sfnT "$data/afl.rs" ~/.local/share/afl.rs \
        || echo "host-setup: $slot'"'"'s afl.rs is not a link; left as it is" >&2
fi
# What it uses, reached: the toolchain'"'"'s and the programs'"'"' places passed
# through, what it links read as well.
for place in "$rustup_home" "$cargo/bin"; do
    [ -x "$place" ] || { echo "host-setup: $slot cannot pass $place" >&2; exit 1; }
done
for place in ~/.cargo/advisory-dbs/* ~/.local/share/afl.rs; do
    [ -L "$place" ] || continue
    [ -r "$place" ] && { [ ! -d "$place" ] || [ -x "$place" ]; } \
        || { echo "host-setup: $slot cannot read $place" >&2; exit 1; }
done
'

# shellcheck disable=SC2016 # expanded by the person's shell
if [ "$slots" -gt 0 ]; then
    person_home=$(getent passwd "$who" | cut -d: -f6)
    person_cargo=$(runuser -l "$who" -c 'printf %s "${CARGO_HOME:-$HOME/.cargo}"')
    person_rustup=$(runuser -l "$who" -c 'printf %s "${RUSTUP_HOME:-$HOME/.rustup}"')
    person_data=$(runuser -l "$who" -c 'printf %s "${XDG_DATA_HOME:-$HOME/.local/share}"')
    # The slots' way to the person's places is opened with setfacl (passable,
    # above): its row is set up with them, or the machine has it already.
    if ! command -v setfacl >/dev/null; then
        echo "host-setup: --slots needs setfacl, which this machine lacks: name the row of ci/tools.tsv that installs it as well" >&2
        exit 1
    fi
    getent group lanes >/dev/null || groupadd --system lanes
    refused=()
    groups=lanes
    if getent group kvm >/dev/null; then groups=lanes,kvm; fi
    for number in $(seq 1 "$slots"); do
        slot=$(printf 'lane%02d' "$number")
        if id -u "$slot" >/dev/null 2>&1; then
            usermod --append --groups "$groups" "$slot"
        else
            useradd --create-home --shell /bin/bash --user-group --groups "$groups" \
                --comment "atomos gate slot $number" "$slot"
        fi
        subordinate_ids "$slot"
        loginctl enable-linger "$slot"
        for place in "$person_rustup" "$person_cargo/bin" "$person_cargo/advisory-dbs" "$person_data/afl.rs"; do
            if [ -e "$place" ] && [ "${place#"$person_home"/}" != "$place" ]; then
                passable "$slot" "$place"
            fi
        done
        # A slot whose home refuses it (a link of its own making where an entry
        # is due) is said and left; the others are set up all the same.
        runuser -u "$slot" -- bash -c "$slot_home" slot-home \
            "$person_rustup" "$person_cargo" "$person_data" "$who" "$slot" \
            || refused+=("$slot")
    done
    if [ "${#refused[@]}" -gt 0 ]; then
        echo "host-setup: the slot(s) ${refused[*]} could not be set up in their homes (above)" >&2
        exit 1
    fi
fi

echo "host-setup: done"
