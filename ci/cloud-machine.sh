# SPDX-License-Identifier: Apache-2.0
#
# A virtual machine from a distribution's own cloud image, for the script
# that tests atomos on a machine as its users have one: ci/release-install.sh
# (a release installed on Debian 13 as its INSTALL.txt says). Sourced, not
# run. Until 1.0 Debian 13 is the one system atomos supports (decision 0069);
# the machine is written for any distribution's cloud image, as it was when
# the other distributions were tested too (roadmap M15.8).
#
#   cloud_machine_boot <name> <image> <directory> <runs within> <booted within>
#       boots a machine over <image> -- a disk of its own over it, a key and
#       a host key made for the run, cloud-init's seed with the one account
#       `t`, who may sudo -- which is stopped after <runs within> seconds
#       whatever it is doing, and waits at most <booted within> seconds for
#       ssh, and as long again for cloud-init to have finished without a
#       failure. Sets CLOUD_SSH and
#       CLOUD_SCP (arrays; scp's target is t@127.0.0.1:) and CLOUD_QEMU (the
#       pid). Returns 1, the machine stopped, where it did not come up; its
#       serial console is <directory>/serial.log.
#   cloud_machine_stop
#       powers it off, and stops it where it does not go within a minute.
#
# Each machine is new: nothing is kept between runs but the image.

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
    qemu-img create -q -f qcow2 -F "$format" -b "$base" "$dir/disk.qcow2" 40G
    local port
    port="$(free_port)"
    printf '[127.0.0.1]:%s %s\n' "$port" "$(cut -d' ' -f1-2 "$dir/host.pub")" >"$dir/known_hosts"
    timeout "$within" qemu-system-x86_64 \
        -machine q35,accel=kvm -cpu host -m 8G -smp 4 \
        -display none -monitor none -serial "file:$dir/serial.log" \
        -drive "file=$dir/disk.qcow2,if=virtio" \
        -drive "file=$dir/seed.iso,media=cdrom,readonly=on" \
        -netdev "user,id=net,hostfwd=tcp:127.0.0.1:$port-:22" \
        -device virtio-net-pci,netdev=net >"$dir/qemu.out" 2>&1 &
    CLOUD_QEMU=$!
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
