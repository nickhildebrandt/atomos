# SPDX-License-Identifier: Apache-2.0
#
# A virtual machine from a distribution's own cloud image, for the scripts
# that test atomos on a machine as its users have one: ci/release-install.sh
# (a release installed on Debian 13 as its INSTALL.txt says) and
# ci/readme-install.sh (atomos built, packaged and installed on Debian 13 as
# the README says). Sourced, not run. Until 1.0 Debian 13 is the one system
# atomos supports (decision 0069); the machine is written for any
# distribution's cloud image, as it was when the other distributions were
# tested too (roadmap M15.8).
#
#   debian_13_image <images>
#       the path of the pinned Debian 13 image in <images>, checked against
#       its SHA-256. Returns 2, with the command that fetches and checks it,
#       where it is not there or not the image pinned: nothing is
#       downloaded here (docs/downloads.md).
#   cloud_machine_boot <name> <image> <directory> <runs within> <booted within>
#       boots a machine over <image> -- a disk of its own over it, a key and
#       a host key made for the run, cloud-init's seed with the one account
#       `t`, who may sudo -- which is stopped after <runs within> seconds
#       whatever it is doing, and waits at most <booted within> seconds for
#       ssh, and as long again for cloud-init to have finished without a
#       failure. Its processors, memory and disk are CLOUD_CPUS,
#       CLOUD_MEMORY and CLOUD_DISK where the caller sets them -- 4, 8G and
#       40G where it does not. Sets CLOUD_SSH and
#       CLOUD_SCP (arrays; scp's target is t@127.0.0.1:) and CLOUD_QEMU (the
#       pid). Returns 1, the machine stopped, where it did not come up; its
#       serial console is <directory>/serial.log.
#   cloud_machine_stop
#       powers it off, and stops it where it does not go within a minute.
#
# Each machine is new: nothing is kept between runs but the image.

# Debian 13's generic cloud image of 2026-12-09, by its SHA-256; Debian
# publishes its SHA-512 beside it, which it was checked against when pinned.
# One pin for every script that boots it.
DEBIAN_13_IMAGE="debian-13-genericcloud-amd64-20261209-2687.qcow2"
DEBIAN_13_IMAGE_SHA256="003af4aaabaa9d85652a235b56ee2a15c8cfc2eb8f2c933d4d4223358e7e0bf0"
DEBIAN_13_IMAGE_URL="https://cloud.debian.org/images/cloud/trixie/20261209-2687/$DEBIAN_13_IMAGE"

debian_13_image() {
    local base="$1/$DEBIAN_13_IMAGE"
    if [ ! -f "$base" ] || ! printf '%s  %s\n' "$DEBIAN_13_IMAGE_SHA256" "$base" | sha256sum --check --status; then
        printf '%s: %s is not there, or not the image pinned\n' "$(basename "$0" .sh)" "$base" >&2
        echo "  -> curl -fLo '$base' '$DEBIAN_13_IMAGE_URL' && echo '$DEBIAN_13_IMAGE_SHA256  $base' | sha256sum --check" >&2
        return 2
    fi
    printf '%s\n' "$base"
}

# A port on the loopback for QEMU's forward, drawn as
# atomos_testkit_network::listening::candidate draws one (CONTRIBUTING §5d rule 37):
# at random among the unprivileged ports outside the kernel's own range
# (ip_local_port_range), which no socket bound to port 0 and no outgoing
# connection is given meanwhile, however long QEMU takes to bind it; among
# all unprivileged ports where the range leaves none. A candidate, never a
# reservation -- a program may hold it by its number -- so QEMU is proven to
# hold it (holds_port).
candidate_port() {
    local low high first=1024 top below above outside index
    read -r low high </proc/sys/net/ipv4/ip_local_port_range
    if [ -r /proc/sys/net/ipv4/ip_unprivileged_port_start ]; then
        read -r first </proc/sys/net/ipv4/ip_unprivileged_port_start
    fi
    [ "$first" -ge 1 ] || first=1
    below=$((low > first ? low - first : 0))
    top=$((high > first - 1 ? high : first - 1))
    above=$((65535 - top))
    outside=$((below + above))
    if [ "$outside" -eq 0 ]; then
        printf '%s\n' "$((first + SRANDOM % (65536 - first)))"
        return
    fi
    index=$((SRANDOM % outside))
    if [ "$index" -lt "$below" ]; then
        printf '%s\n' "$((first + index))"
    else
        printf '%s\n' "$((top + 1 + index - below))"
    fi
}

# Whether process $1 and its children hold TCP port $2 of the loopback, as
# atomos_testkit_network::listening proves a test's server's: they are in this
# script's network namespace, every socket listening on the port there that
# takes a connection to 127.0.0.1 is one of their descriptors, and there is
# one. A socket takes it bound to 127.0.0.1 or 0.0.0.0, to either mapped
# into IPv6, or to the IPv6 wildcard without IPV6_V6ONLY, which ss shows as
# `*` and the kernel's socket diagnostics, which ss reads, say; one at
# another address -- `[::]` IPv6's alone, `[::1]`, another of the
# loopback's -- is nobody's concern. `timeout` runs QEMU as its child, so
# the children are looked at too: a child in a network namespace of its own
# holds no port of this one's, and is passed over -- a test runner's other
# test programs are children of the runner too, some in a network of their
# own -- while process $1 there proves nothing.
holds_port() {
    local pid namespace local_address details inode taking=0 holders=() owned=()
    mapfile -t holders < <(printf '%s\n' "$1"; cat "/proc/$1/task/"*/children 2>/dev/null | tr ' ' '\n')
    for pid in "${holders[@]}"; do
        # A process ending shows its namespace to nobody, and holds nothing.
        namespace="$(readlink "/proc/$pid/ns/net")" || continue
        if [ "$namespace" != "$(readlink /proc/self/ns/net)" ]; then
            [ "$pid" != "$1" ] || return 1
            continue
        fi
        mapfile -t -O "${#owned[@]}" owned < <(find "/proc/$pid/fd" -lname 'socket:\[*\]' -printf '%l\n' 2>/dev/null)
    done
    while read -r _ _ _ local_address _ details; do
        case "$local_address" in
            127.0.0.1:* | 0.0.0.0:* | '[::ffff:127.0.0.1]':* | '[::ffff:0.0.0.0]':* | '*':*) ;;
            *) continue ;;
        esac
        inode="$(grep -oE '(^| )ino:[0-9]+' <<<"$details" | cut -d: -f2)"
        case " ${owned[*]} " in
            *" socket:[$inode] "*) taking=1 ;;
            *) return 1 ;;
        esac
    done < <(ss -H -l -t -n -e "sport = :$2")
    [ "$taking" -eq 1 ]
}

# A directory of this user's alone, made so: the images and every machine's
# disk, keys and seed are in it, and /var/tmp is everybody's. One that is
# there already is made private if it is this user's, and refused if it is
# anybody else's -- what is checked against its pin there stays what is
# booted.
private_directory() {
    install -d -m 700 "$1"
    if [ "$(stat -c %u "$1")" != "$(id -u)" ] || [ -n "$(find "$1" -maxdepth 0 -perm /022)" ]; then
        printf '%s: %s is not this user'"'"'s alone (owner %s, mode %s)\n' \
            "$(basename "$0" .sh)" "$1" "$(stat -c %U "$1")" "$(stat -c %a "$1")" >&2
        exit 2
    fi
}

cloud_machine_boot() {
    local name="$1" base="$2" dir="$3" within="$4" booted="$5"
    if [ -d "$dir" ]; then
        rm -rf -- "${dir:?}"
    fi
    mkdir -p "$dir/seed"
    ssh-keygen -q -t ed25519 -N '' -C "atomos-$name" -f "$dir/key"
    # The machine's own host key, made here too and handed to it in the
    # seed: ssh then knows whom it should meet on the forwarded port, and
    # anything else answering there is refused. The machine keeps the name
    # its image gives it: setting one is all cloud-init fails at on Fedora
    # 43, and `cloud-init status` is held to having failed at nothing.
    ssh-keygen -q -t ed25519 -N '' -C "atomos-$name-host" -f "$dir/host"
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
    # Started again on another port where QEMU ends before it holds the one
    # it was given: taken in between, by another test's server. Each attempt
    # boots a disk of its own over the image -- one a stopped attempt's
    # guest began to write is no first boot -- and says what QEMU said after
    # the attempts before it.
    local port attempt held=0
    : >"$dir/qemu.out"
    for attempt in 1 2 3 4 5; do
        port="$(candidate_port)"
        rm -f -- "$dir/disk.qcow2"
        qemu-img create -q -f qcow2 -F "$format" -b "$base" "$dir/disk.qcow2" "${CLOUD_DISK:-40G}"
        printf '%s: attempt %s, port %s\n' "$(basename "$0" .sh)" "$attempt" "$port" >>"$dir/qemu.out"
        # Under QEMU's own system call filter, as every machine atomos
        # starts (STD-SEC-46): atomos_qemu::machine::SANDBOX, word for word.
        timeout "$within" qemu-system-x86_64 \
            -sandbox on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny \
            -machine q35,accel=kvm -cpu host -m "${CLOUD_MEMORY:-8G}" -smp "${CLOUD_CPUS:-4}" \
            -display none -monitor none -serial "file:$dir/serial.log" \
            -drive "file=$dir/disk.qcow2,if=virtio" \
            -drive "file=$dir/seed.iso,media=cdrom,readonly=on" \
            -netdev "user,id=net,hostfwd=tcp:127.0.0.1:$port-:22" \
            -device virtio-net-pci,netdev=net >>"$dir/qemu.out" 2>&1 &
        CLOUD_QEMU=$!
        local holding=$((SECONDS + 60))
        while [ "$SECONDS" -lt "$holding" ] && kill -0 "$CLOUD_QEMU" 2>/dev/null; do
            if holds_port "$CLOUD_QEMU" "$port"; then
                held=1
                break 2
            fi
            sleep 0.1
        done
        kill "$CLOUD_QEMU" 2>/dev/null || true
        wait "$CLOUD_QEMU" 2>/dev/null || true
        printf '%s: attempt %s: QEMU held no port %s of its own\n' \
            "$(basename "$0" .sh)" "$attempt" "$port" >&2
    done
    if [ "$held" -eq 0 ]; then
        return 1
    fi
    printf '[127.0.0.1]:%s %s\n' "$port" "$(cut -d' ' -f1-2 "$dir/host.pub")" >"$dir/known_hosts"
    CLOUD_SSH=(ssh -q -i "$dir/key" -p "$port" -o BatchMode=yes -o ConnectTimeout=5
        -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$dir/known_hosts" t@127.0.0.1)
    CLOUD_SCP=(scp -q -i "$dir/key" -P "$port" -o BatchMode=yes
        -o StrictHostKeyChecking=yes -o UserKnownHostsFile="$dir/known_hosts")

    local deadline=$((SECONDS + booted)) up=0
    while [ "$SECONDS" -lt "$deadline" ] && kill -0 "$CLOUD_QEMU" 2>/dev/null; do
        if "${CLOUD_SSH[@]}" true 2>/dev/null; then
            up=1
            break
        fi
        sleep 5
    done
    if [ "$up" -eq 0 ] \
        || ! "${CLOUD_SSH[@]}" "timeout $booted cloud-init status --wait" >"$dir/cloud-init.out" 2>&1; then
        kill "$CLOUD_QEMU" 2>/dev/null || true
        wait "$CLOUD_QEMU" 2>/dev/null || true
        return 1
    fi
}

cloud_machine_stop() {
    "${CLOUD_SSH[@]}" "sudo poweroff" 2>/dev/null || true
    local stopped=$((SECONDS + 60))
    while [ "$SECONDS" -lt "$stopped" ] && kill -0 "$CLOUD_QEMU" 2>/dev/null; do
        sleep 2
    done
    kill "$CLOUD_QEMU" 2>/dev/null || true
    wait "$CLOUD_QEMU" 2>/dev/null || true
}
