#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
#
# What needs root of what a machine needs to develop and test atomos, from
# the one list, ci/tools.tsv (decision 0200): its Debian packages, Vale,
# ProVerif, the person's subordinate IDs, udmabuf, perf, the bound of the
# data waiting to be written and vgem's render node. `cargo xtask setup`
# runs it where the machine lacks any of them, naming the rows it lacks --
# of the stages `--for` names, or of every stage -- and installs the list's
# cargo programs itself, as the person; run by hand, once, as root, it sets up
# every row, those of measurements done by hand (`by-hand`) among them,
# which no stage asks for:
#
#     sudo bash ci/host-setup.sh [--slots <count> [--runs <name>,...]] [<name> ...]
#
# --slots <count> makes the machine a gate host that runs up to <count>
# gates at once, each as a Unix user of its own, and --runs the run
# accounts of the roles named beside them (below, "A gate host's
# accounts"); the rows named, or every row, are set up as without it.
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
# The gate slots asked for: none, or 1 to 999 (lane01 to lane99 are named
# with two digits, lane100 and on with three, as the coordination's tools
# read them), and the run accounts of roles beside them: each name a
# lower-case word that is no slot's.
slots=0
runs=()
# The keeper accounts, by what each alone does (below), and the names a run
# account of --runs may not take: the keepers', the candidate stage's, the
# runs' group's, root's and the person's.
keepers=(toolchain toolbuild advisories releases crates)
kept=" ${keepers[*]} candidate lanes root ${SUDO_USER:-} "
if [ "${1:-}" = --slots ]; then
    slots=${2:-}
    case "$slots" in
        [1-9] | [1-9][0-9] | [1-9][0-9][0-9]) ;;
        *)
            echo "host-setup: --slots takes a count from 1 to 999, not '$slots'" >&2
            exit 1
            ;;
    esac
    shift 2
    if [ "${1:-}" = --runs ]; then
        IFS=, read -ra runs <<<"${2:-}"
        # None named is one empty name, refused below.
        [ "${#runs[@]}" -gt 0 ] || runs=("")
        declare -A named_once=()
        for name in "${runs[@]}"; do
            case "$name" in
                lane[0-9]* | "" | *[!a-z0-9]* | [!a-z]*)
                    echo "host-setup: --runs takes lower-case words, a letter first, none a slot's name, not '$name'" >&2
                    exit 1
                    ;;
            esac
            case "$kept" in
                *" $name "*)
                    echo "host-setup: --runs takes no name the setup keeps for another account or group, not '$name'" >&2
                    exit 1
                    ;;
            esac
            if [ -n "${named_once[$name]:-}" ]; then
                echo "host-setup: --runs names '$name' twice" >&2
                exit 1
            fi
            named_once[$name]=1
        done
        shift 2
    fi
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

# not_plain <name>: why the account of that name, where there is one, is no
# plain run account -- one of the system's (below UID_MIN or above UID_MAX,
# nobody among them), one that may use sudo, or one in the person's group --
# or why the name is taken where there is none: a group's; nothing where it
# is plain or free.
not_plain() {
    local uid groups
    if ! uid=$(id -u "$1" 2>/dev/null); then
        if getent group "$1" >/dev/null; then echo "a group's name"; fi
        return 0
    fi
    if [ "$uid" -lt "$uid_min" ] || [ "$uid" -gt "$uid_max" ]; then
        echo "a system account"
    elif LC_ALL=C sudo -l -U "$1" 2>/dev/null | grep ' may run the following commands' >/dev/null; then
        echo "an account that may use sudo"
    else
        groups=" $(id -nG "$1") "
        case "$groups" in *" $person_group "*) echo "in the person's group $person_group" ;; esac
    fi
}
# A gate host's run accounts (below), each refused where its name is taken
# by no plain one -- before anything is made, so that none is taken over.
if [ "$slots" -gt 0 ]; then
    person_group=$(id -gn "$who")
    uid_min=$(awk '$1 == "UID_MIN" { print $2 }' /etc/login.defs 2>/dev/null)
    uid_max=$(awk '$1 == "UID_MAX" { print $2 }' /etc/login.defs 2>/dev/null)
    uid_min=${uid_min:-1000} uid_max=${uid_max:-60000}
    run_names=(candidate "${runs[@]}")
    for number in $(seq 1 "$slots"); do run_names+=("$(printf 'lane%02d' "$number")"); done
    unplain=()
    for name in "${run_names[@]}"; do
        why=$(not_plain "$name")
        [ -z "$why" ] || unplain+=("$name ($why)")
    done
    if [ "${#unplain[@]}" -gt 0 ]; then
        echo "host-setup: ${unplain[*]}: no plain run account, and none is taken over; nothing was set up" >&2
        exit 1
    fi
fi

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
# A package the list pins (its version column) is the host's drawer of
# every machine's 3D screen, whose version moves the bytes a reference
# picture is held to. It is installed as `<name>=<version>` from Debian's
# archive as snapshot.debian.org keeps it at one fixed date, [snapshot]
# below, and held there by APT's pinning alone, no hold: Debian keeps only
# the newest version in a suite, so a pin that has fallen behind it is
# still there to install on a new machine, and unattended-upgrades, which
# runs daily on the build VMs from Debian's suite and its security suite
# (their /etc/apt/apt.conf.d, read 2026-12-30), does not move it. The
# snapshot is a source of its own, limited by the preferences to exactly
# the pinned versions: every package of the source package a pinned row is
# built from, at that row's version -- a pinned package's siblings ask for
# each other at the very same version (Mesa's libgbm1 and
# mesa-libgallium, QEMU's emulator and its common files) -- at a
# priority over Debian's own suites that also moves a machine back to the
# pin, and nothing else from it at all. Its Release file is checked with
# Debian's archive key as any other source's; only its Valid-Until is not
# asked of it, of this one source alone: a snapshot's Release keeps the
# day it was signed, and a fixed date is what is wanted of it. The pin
# does not grow old in silence: the upstream watch says a row whose
# version Debian's suite has passed, in 14 days, and a security update of
# QEMU or Mesa in 3 (`cargo xtask schedule run upstream-watch`). Moving it
# is one commit: the date, the rows of the sources it moves, and the
# references blessed again.
# The date: the newest of Debian's trixie when the rows were last moved,
# 2026-12-30. Checked on a build VM that day, as an unprivileged user,
# with apt-get's own state in a scratch directory: the snapshot's signed
# InRelease of trixie (its Date 2026-11-21, Debian 13's point release)
# read and checked with the archive's key, its index holding every pinned
# version exactly, and the preferences below giving those versions 1001,
# everything else of the snapshot -1.
snapshot=20261230T000000Z
packages=()
pinned=()
while IFS=$'\t' read -r package version; do
    named "$package" || continue
    if [ "$version" = - ]; then
        packages+=("$package")
    else
        packages+=("$package=$version")
        pinned+=("$package=$version")
    fi
done < <(awk -F '\t' '$1 == "package" { print $2 "\t" $3 }' "$here/tools.tsv")
if [ "${#pinned[@]}" -gt 0 ]; then
    # Where APT reads its sources and preferences, as its configuration
    # says it.
    apt_etc=
    eval "$(apt-config shell apt_etc Dir::Etc/d)"
    cat >"${apt_etc}sources.list.d/atomos-pinned.sources" <<SOURCE
Types: deb
URIs: https://snapshot.debian.org/archive/debian/$snapshot/
Suites: trixie
Components: main
Signed-By: /usr/share/keyrings/debian-archive-keyring.gpg
Check-Valid-Until: no
SOURCE
    preferences="${apt_etc}preferences.d/atomos-pinned"
    printf 'Package: *\nPin: origin "snapshot.debian.org"\nPin-Priority: -1\n' >"$preferences"
    env DEBIAN_FRONTEND=noninteractive apt-get update
    # Each pinned row's source package, as the archive says it, once: its
    # packages pinned at the row's version, which the list's rows of one
    # source share.
    declare -A stanza=()
    for row in "${pinned[@]}"; do
        shown=$(apt-cache show "$row")
        source=$(awk '/^Source: / { print $2; exit }' <<<"$shown")
        source=${source:-${row%%=*}}
        [ -z "${stanza[$source]:-}" ] || continue
        stanza[$source]=1
        printf '\nPackage: src:%s\nPin: version %s\nPin-Priority: 1001\n' \
            "$source" "${row#*=}" >>"$preferences"
    done
    # A row an earlier setup held (apt-mark hold, until 2026-12-30) is let
    # go: the pinning holds it now, and a moved row is installed over it.
    apt-mark unhold "${pinned[@]%%=*}"
fi
if [ "${#packages[@]}" -gt 0 ]; then
    env DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        --allow-downgrades "${packages[@]}"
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
# On a gate host they are the keeper accounts advisories' and releases',
# and the schedule's program root's (below, "A gate host's accounts"):
# nothing is built as the person there.
[ "$slots" -gt 0 ] || runuser -l "$who" -c \
    "export XDG_RUNTIME_DIR=/run/user/$(id -u "$who") \
     && cd $(printf '%q' "$checkout") \
     && if command -v cargo-deny >/dev/null && command -v cargo-audit >/dev/null; then \
            cargo xtask schedule run --checkout . advisory-snapshot; \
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

# The render node every machine with a screen is drawn on: QEMU draws the
# guest's 3D through virglrenderer with Mesa's llvmpipe, on vgem's node, a
# render node with no hardware behind it, so that a picture's pixels are
# the pinned drawer's on every host (vgemroute, 2026-12-24). vgem needs a
# kernel with DRM. Debian's cloud kernel, which the build VMs' image boots,
# has none (no CONFIG_DRM); Debian's generic kernel builds vgem as a module,
# and the list's package of it keeps it following Debian's updates. So the
# generic kernel is the one kernel, and the cloud kernel goes: with one
# kernel, GRUB's default needs no pinning. Debian refuses to remove the
# kernel that runs (linux-base's question removing-running-kernel, whose
# default, taken where nobody is asked, aborts), so on the cloud kernel nothing is
# removed and the run fails at its end, saying so: the machine is started
# once on the generic kernel and this is run again. There, the cloud
# kernel's packages -- its image, its headers and their metapackages -- are
# purged, where the generic kernel's metapackage holds the generic kernel
# (else apt's autoremove could take the one kernel left), and GRUB's menu is
# written again where their removal left it naming them. vgem is loaded at
# every boot (modules-load.d) and now. Its node is the group render's, mode
# 0660 (systemd's 50-udev-default.rules): the person is in render, and so is
# every run account of a gate host (below). Idempotent: a second run on the
# generic kernel finds nothing to purge and writes the same.
cloud_kernel=""
if named render-node; then
    usermod --append --groups render "$who"
    running=$(uname -r)
    case "$running" in
        *-cloud-amd64) cloud_kernel=$running ;;
        *)
            if installed linux-image-amd64; then
                # shellcheck disable=SC2016 # dpkg-query's own format, not the shell's
                mapfile -t cloud < <(dpkg-query -W -f='${db:Status-Status} ${Package}\n' \
                    'linux-image-*cloud-amd64' 'linux-headers-*cloud-amd64' 2>/dev/null \
                    | awk '$1 != "not-installed" { print $2 }')
                if [ "${#cloud[@]}" -gt 0 ]; then
                    env DEBIAN_FRONTEND=noninteractive apt-get purge -y "${cloud[@]}"
                fi
                if [ -f /boot/grub/grub.cfg ] && grep -q -e '-cloud-amd64' /boot/grub/grub.cfg; then
                    update-grub
                fi
            else
                echo "host-setup: Debian's generic kernel's metapackage is not installed, so no cloud kernel is removed: set up its row of the list with this one" >&2
            fi
            printf '%s\n' \
                '# atomos (ci/host-setup.sh): vgem, the render node every test machine with a screen is drawn on.' \
                vgem > /etc/modules-load.d/atomos-vgem.conf
            modprobe vgem
            ;;
    esac
fi

# On a gate host, a process may trace -- or read and write the memory of --
# its own descendants alone (Yama's ptrace_scope 1; Debian's kernel starts
# at 0): a run's verdict is the exit of its runner, an ancestor of every
# test and build script the run starts, which none of them may steer, nor
# a process of another run of the same account (attack-r14-1). A person's
# own machine keeps its setting: its debugger is the person's.
if named ptrace-scope && [ "$gate_host" = yes ]; then
    echo 'kernel.yama.ptrace_scope = 1' > /etc/sysctl.d/60-atomos-ptrace.conf
    sysctl -p /etc/sysctl.d/60-atomos-ptrace.conf
fi

# A gate host's accounts (--slots <count>, --runs <name>,...). No run on a
# gate host holds root or writes what another run compiles with (attack-r10,
# 2026-12-29: a build script run as the person there could change the
# toolchain every slot compiled with, the cargo programs that make the
# verdicts and the release's package, and -- through the person's sudo --
# anything). So every run is an account of its own, and the toolchain and
# the cargo programs are root's:
#  - the run accounts: the slots lane01 to lane<count> (two digits at least,
#    three at most: lane01, lane99, lane100), each one lane's at a time, and
#    the accounts --runs names, each one role's (the fleet's QA, research,
#    coordinator, the release lane's tests and its build), and candidate,
#    the candidate stage's (CONTRIBUTING §10): it reads the toolchain
#    snapshot and writes none of it, and leaves its word in a place of its
#    own beside it, /opt/atomos/rustup/atomos-candidate, which the keeper
#    releases reads. An account there before is taken only where it is a
#    plain one: none of the system's, none that may use sudo, none in the
#    person's group -- refused otherwise, before anything is made. Each is
#    in the group lanes, and in kvm and render where the machine has them:
#    /dev/kvm is the kvm group's, vgem's render node the render group's
#    (the QEMU tests). The group lanes grants nothing of this machine's
#    own: it is what the runs share, for a gate host's shared work
#    directories -- a directory of the group lanes,
#    mode 1775, where every run makes its own entries and removes none of
#    another's (the build VMs' /srv/work; their coordination makes them).
#    Each has subordinate IDs of its own (the build sandbox, decision 0055)
#    and lingers: its user manager runs with no login, so that a run as a
#    unit of it outlives the connection that started it. None is in the
#    person's group or may use sudo;
#  - the keeper accounts, each running one fixed thing and nothing else, so
#    that what one does cannot reach what another makes: toolchain runs
#    rustup's install of a release into a staging home; toolbuild compiles
#    a pinned cargo program, AFL++'s runtime and the schedule's program
#    (`cargo xtask schedule install --into`); advisories keeps the advisory
#    snapshot and releases the toolchain snapshot, each by its own timer of the
#    schedule's program, root's copy in its home -- releases also holds
#    a release rustup installed to its signed record before it is moved
#    in; crates fills the crates' store. None logs in, none is in lanes;
#  - root's places, which every account reads and none writes: rustup,
#    Debian's package (/usr/bin/rustup and its proxies, signed by Debian),
#    the toolchains in /opt/atomos/rustup (RUSTUP_HOME), develop's cargo
#    programs in /opt/atomos/cargo/bin, each pinned program in
#    /opt/atomos/pins/<name>-<version>, AFL++'s runtime in /opt/atomos/afl.rs,
#    the schedule's program the timers run in the snapshot keepers' homes,
#    with the verifier the toolchain snapshot's refresh believes Rust's
#    release by beside it (`schedule install --into` lays both, as
#    `schedule install` does for the person). What is put there is built by a keeper account
#    in a job of its own, copied by root into a tree of root's, and only
#    then moved in: a release only once the schedule's program has held
#    rustup's install of it to its signed record (`validate schedule
#    --release <release> toolchain-snapshot`, M0.381), and the program with its
#    verifier before any refresh, since a new machine has no verifier
#    before -- so that no build script runs as root and none writes a place
#    another compiles with. The coordination's root helper does those
#    steps; this script makes the accounts and the places, empty;
#  - /etc/atomos/build.env names them for every run (RUSTUP_HOME, PATH),
#    root's: a run sources it, and no account's own file says where its
#    compiler is;
#  - /etc/atomos/accounts says who is who ("admin", "run", "keeper"), root's,
#    read by the root helper, which acts for no account it does not name.
# What a run account reaches of the snapshots it links in its own home (the
# advisory snapshot's entries, where cargo deny and cargo audit take their
# locks; AFL++'s runtime), made by the account itself, which follows no link
# but its own; what the person's layout before gave it -- ~/.cargo/env,
# naming the person's toolchain, its line in ~/.profile, and its way through
# the person's home to that toolchain (ACL entries) -- is taken away. No account is told that another's checkout is safe
# (safe.directory): a checkout a run reads is its own, Git directory and
# all, as ci/revision.py demands.
# Cargo's own home is each run account's, its crate registry among it; the
# build VMs' own tools, not this script, replace the registry there by one
# store of crates.io's crates that every run account's home names, filled
# beside the two tables they write (CONTRIBUTING.md §2, roadmap M0.675).
# Idempotent: an account made before is brought to this state again.

advisories_home=/var/lib/atomos/advisories

# What a run account does in its own home, as itself: <advisories' home>.
# shellcheck disable=SC2016 # expanded by the account's shell
run_home='
set -euo pipefail
dbs=$1/.cargo/advisory-dbs
mkdir -p ~/.cargo/advisory-dbs ~/.local/share
grep -qxF ". /etc/atomos/build.env" ~/.profile 2>/dev/null \
    || printf "%s\n" ". /etc/atomos/build.env" >> ~/.profile
rm -f ~/.cargo/env
sed -i "/^\. \"\$HOME\/\.cargo\/env\"\$/d" ~/.profile
# The snapshot'"'"'s entries, each linked; links to entries no longer there
# removed. A link replaces a link, never goes into a directory of the same
# name (-T): such a directory, the account'"'"'s own making, is left and said.
find ~/.cargo/advisory-dbs -mindepth 1 -maxdepth 1 -type l -delete
for entry in "$dbs"/*; do
    [ -e "$entry" ] || continue
    case "${entry##*/}" in *.lock) continue ;; esac
    ln -sfnT "$entry" ~/.cargo/advisory-dbs/"${entry##*/}" \
        || echo "host-setup: $(id -un)'"'"'s ${entry##*/} is not a link; left as it is" >&2
done
ln -sfnT /opt/atomos/afl.rs ~/.local/share/afl.rs \
    || echo "host-setup: $(id -un)'"'"'s afl.rs is not a link; left as it is" >&2
'

# run_account <name> <comment>: the run account made, or brought to this
# state again.
run_account() {
    if id -u "$1" >/dev/null 2>&1; then
        usermod --append --groups "$groups" "$1"
    else
        useradd --create-home --shell /bin/bash --user-group --groups "$groups" \
            --comment "$2" "$1"
    fi
    subordinate_ids "$1"
    loginctl enable-linger "$1"
    printf 'run %s\n' "$1" >> /etc/atomos/accounts.new
    # An account whose home refuses it (a link of its own making where an
    # entry is due) is said and left; the others are set up all the same.
    runuser -u "$1" -- bash -c "$run_home" run-home "$advisories_home" || refused+=("$1")
    # The way to the person's toolchain the layout before opened for a
    # slot, from the person's home itself on.
    local dir
    for dir in "" .rustup .cargo .cargo/bin .cargo/advisory-dbs .local .local/share .local/share/afl.rs; do
        [ ! -d "$person_home${dir:+/$dir}" ] || ! command -v setfacl >/dev/null \
            || setfacl -x "u:$1" "$person_home${dir:+/$dir}" 2>/dev/null || true
    done
}

# keeper_account <name>: the keeper account made, its home under
# /var/lib/atomos, no login.
keeper_account() {
    if ! id -u "$1" >/dev/null 2>&1; then
        useradd --system --user-group --home-dir "/var/lib/atomos/$1" --shell /usr/sbin/nologin \
            --comment "atomos keeper $1" "$1"
    fi
    # The snapshot keepers' homes are root's (below); every other keeper's
    # its own.
    case $1 in
        advisories | releases) ;;
        *) install -d -o "$1" -g "$1" -m 0700 "/var/lib/atomos/$1" ;;
    esac
    printf 'keeper %s\n' "$1" >> /etc/atomos/accounts.new
}

if [ "$slots" -gt 0 ]; then
    getent group lanes >/dev/null || groupadd --system lanes
    refused=()
    groups=lanes
    if getent group kvm >/dev/null; then groups=lanes,kvm; fi
    if getent group render >/dev/null; then groups=$groups,render; fi
    # Who is who, written whole and renamed into place.
    install -d -o root -g root -m 0755 /etc/atomos /var/lib/atomos
    person_home=$(getent passwd "$who" | cut -d: -f6)
    printf 'admin %s\n' "$who" > /etc/atomos/accounts.new
    for name in "${keepers[@]}"; do keeper_account "$name"; done
    # rustup, Debian's: its proxies root's, in /usr/bin. It conflicts with
    # Debian's own cargo and rustc: a machine that has them is refused, not
    # changed (a gate host only gains packages).
    if ! installed rustup; then
        apt-cache show rustup >/dev/null 2>&1 || apt-get update -q
        if apt-get install -s -y --no-install-recommends rustup | grep '^Remv '; then
            echo "host-setup: Debian's rustup would remove the package(s) above; the accounts are not set up" >&2
            exit 1
        fi
        DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends rustup
    fi
    # Root's places, and the toolchain snapshot's own directory in
    # RUSTUP_HOME, the keeper releases' alone.
    install -d -o root -g root -m 0755 /opt/atomos /opt/atomos/rustup /opt/atomos/rustup/toolchains \
        /opt/atomos/cargo /opt/atomos/cargo/bin /opt/atomos/pins /opt/atomos/afl.rs /opt/atomos/crates
    install -d -o releases -g releases -m 0755 /opt/atomos/rustup/atomos-toolchain-snapshot
    # rustup's settings in root's home, written once by Debian's rustup
    # itself: a proxy run by an account that finds none writes them, which
    # it may not there, and so refuses every compile.
    [ -f /opt/atomos/rustup/settings.toml ] \
        || env -i PATH=/usr/bin:/bin HOME=/root RUSTUP_HOME=/opt/atomos/rustup rustup set profile minimal
    # The snapshot keepers' homes are root's: the schedule's program and its
    # timer's units are root's to lay; what each keeps is its own. Each
    # reads root's toolchains and programs by root's links.
    for name in advisories releases; do
        home=/var/lib/atomos/$name
        install -d -o root -g root -m 0755 "$home" "$home/.local" "$home/.local/libexec" \
            "$home/.local/libexec/atomos" "$home/.config" "$home/.config/systemd" "$home/.config/systemd/user"
        install -d -o "$name" -g "$name" -m 0755 "$home/.cargo"
        install -d -o "$name" -g "$name" -m 0700 "$home/.local/state" "$home/.cache"
        ln -sfnT /opt/atomos/rustup "$home/.rustup"
        runuser -u "$name" -- ln -sfnT /opt/atomos/cargo/bin "$home/.cargo/bin"
        loginctl enable-linger "$name"
    done
    # Inside the keeper's own .cargo, made by the keeper: root follows no link of its making.
    runuser -u advisories -- mkdir -p "$advisories_home/.cargo/advisory-dbs"
    # shellcheck disable=SC2016 # expanded by the shell that sources it
    {
        printf '# Written by ci/host-setup.sh: the toolchain and the cargo programs of this\n'
        printf '# gate host, root'"'"'s; every run reads them, none writes them.\n'
        printf 'export RUSTUP_HOME=/opt/atomos/rustup\n'
        printf 'case ":$PATH:" in\n    *:/opt/atomos/cargo/bin:*) ;;\n'
        printf '    *) export PATH=/opt/atomos/cargo/bin:"$PATH" ;;\nesac\n'
    } > /etc/atomos/build.env.new
    mv /etc/atomos/build.env.new /etc/atomos/build.env
    for number in $(seq 1 "$slots"); do
        run_account "$(printf 'lane%02d' "$number")" "atomos gate slot $number"
    done
    for name in "${runs[@]}"; do
        run_account "$name" "atomos runs of $name"
    done
    run_account candidate "atomos candidate stage"
    # The candidate stage's own place beside the toolchain snapshot.
    install -d -o candidate -g "$(id -gn candidate)" -m 0755 /opt/atomos/rustup/atomos-candidate
    mv /etc/atomos/accounts.new /etc/atomos/accounts
    if [ "${#refused[@]}" -gt 0 ]; then
        echo "host-setup: the account(s) ${refused[*]} could not be set up in their homes (above)" >&2
        exit 1
    fi
fi

# On the cloud kernel the render node is not made (above): said last, with
# the generic kernels installed beside it, the one to start once.
if [ -n "$cloud_kernel" ]; then
    generic=()
    for image in /boot/vmlinuz-*; do
        case "${image#/boot/vmlinuz-}" in
            *-cloud-amd64 | '*') ;;
            *) generic+=("${image#/boot/vmlinuz-}") ;;
        esac
    done
    if [ "${#generic[@]}" -eq 0 ]; then
        beside="no other kernel is installed beside it: set up the list's row of Debian's generic kernel with this one, then"
    else
        beside="Debian's generic kernel is installed beside it (${generic[*]}):"
    fi
    echo "host-setup: the running kernel, $cloud_kernel, is Debian's cloud kernel, which has no DRM, so vgem's render node is not made; $beside start the machine once on the generic kernel -- its entry under GRUB's advanced options, chosen for the next boot alone by grub-reboot -- and run this again, which removes the cloud kernel, so that the generic kernel is the one GRUB starts, and loads vgem" >&2
    exit 1
fi

echo "host-setup: done"
