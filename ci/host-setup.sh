#!/bin/bash
# SPDX-License-Identifier: Apache-2.0
#
# What the machine that builds and tests atomos needs beyond Debian's
# defaults, installed in one run. Run it once, as root:
#
#     sudo bash ci/host-setup.sh
#
# It touches nothing of the machine's network: every measurement and test
# runs in a network namespace of its own or in a virtual machine, never in
# the host's, so no rule for sudo is needed for them either.
set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
    echo "host-setup: run it as root: sudo bash $0" >&2
    exit 1
fi
# Whom the device access below is for: the user who ran sudo.
who=${SUDO_USER:?run it through sudo, so it knows whose machine it is}

# The answers Debian's packages would ask for take their defaults: tshark's
# dumpcap stays root's, iperf3 runs no daemon. OVMF's variable stores are
# read by the tests of atomos's own writer of them (roadmap M0.47). swtpm is
# the TPM of every machine the tests start (decision 0063), swtpm-tools'
# swtpm_setup manufactures it as a PC's TPM is, and the unit tests of
# atomos-testkit and atomos test start both, so the mechanism stage
# requires them; with tpm2-tools and Debian's stub
# from systemd-boot-efi, it holds the signed PCR policy of an image to a TPM
# that opens what is sealed to it (decision 0065). socat carries each
# connection a machine opens to its update address to the test's server
# (decision 0067). dpkg-dev's
# dpkg-shlibdeps reads the release package's dependencies from the command
# line's ELF, and mmdebstrap lays the new Debian 13 the package is installed
# on and lintian runs in (decision 0069); ci/package-check.sh reads the
# package's members with xz. acl's setfacl gives the user vhost-net below.
# acl and xz-utils are not among what a minimal Debian 13 installs. mandoc
# and groff read the manual pages atomos writes (decision 0071); Graphviz
# draws the manual's diagrams (decision 0087, ci/manual-diagrams.sh). socat
# is the dyndns oracle's TLS client as well; busybox the root the build
# sandbox's tests and the policy's run in (atomos-engine's tests/sandbox.rs,
# atomos-modules' tests/policy.rs), which fail without it; protoc, Google's own protobuf
# runtime, the oracle of the OpenTelemetry requests atomos-node writes
# (decision 0122). efibootmgr's efibootdump reads back the firmware's boot
# entry atomos writes beside another system
# (decision 0061). The atomos Desktop (decisions 0103, 0104): GTK 4,
# libadwaita and GtkSourceView to build against, MPFR, MPC and GMP for the
# Calculator's numbers (decision 0106), VTE for the Console's terminal
# (roadmap M22.24); Weston's headless compositor and a
# bus daemon its UI tests draw and register on, the one font family their
# reference pictures are drawn in, and the Adwaita icons; msgfmt and
# glib-compile-schemas, the oracles of atomos-gettext and of a compiled
# schema fixture; xmllint, libxml2's reader, which strips the Clocks' icons
# and reads the JUnit report `atomos test` writes (decision 0156); and
# Debian's GNOME Calculator, the Calculator's oracle and
# the measure its start-up is compared with. The desktop's compositor
# (decision 0113): libEGL, libGLESv2 and libgbm to link against -- no
# libdrm, which nothing links: atomos-syscall makes the KMS requests itself
# (decision 0157) --
# Mesa's EGL and its drivers -- llvmpipe where there is no GPU -- to draw
# with, and Valgrind's memcheck, which the graphics crate's foreign calls
# are run under. Its input (D-3): libinput and libudev to read the seat's
# devices through, xkbcommon and XKB's data to compile keymaps with. The
# kernel's UAPI headers (linux-libc-dev), which atomos-syscall's DRM layout
# tests hold its declarations to (decision 0157). The Public Suffix List,
# whose suffixes atomos-dhcp refuses as search domains, read by its tests as
# an image reads it (decision 0137). Linux-PAM, which the login daemon
# authenticates through (DQ-12), to link against.
env DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    libgtk-4-dev libadwaita-1-dev libgtksourceview-5-dev libvte-2.91-gtk4-dev \
    libmpfr-dev libmpc-dev libgmp-dev \
    libegl-dev libgles-dev libgbm-dev libegl-mesa0 libgl1-mesa-dri valgrind \
    libinput-dev libudev-dev libxkbcommon-dev xkb-data linux-libc-dev libpam0g-dev \
    weston dbus-daemon fonts-dejavu-core adwaita-icon-theme \
    gettext libglib2.0-bin libxml2-utils gnome-calculator \
    libssl-dev liblzma-dev libzstd-dev zlib1g-dev \
    libbz2-dev \
    libjemalloc-dev pkg-config uidmap \
    dosfstools fdisk mtools efibootmgr \
    iperf3 netsniff-ng conntrack tcpdump tshark nghttp2-client hyperfine \
    linux-perf \
    ssh-audit bind9-utils wireguard-tools python3-virt-firmware protobuf-compiler ovmf \
    chromium swtpm swtpm-tools tpm2-tools systemd-boot-efi socat \
    cargo-mutants dpkg-dev mmdebstrap mandoc groff graphviz xz-utils acl \
    publicsuffix busybox

# The Sound Recorder (decision 0111): GStreamer to build against, and the
# plugins its tests record, encode, decode and play with -- the base and
# good sets (Vorbis, Opus, FLAC, MP3, level, encodebin, playbin3) and the
# PulseAudio protocol's source, which records on the image as on the host.
env DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    libgstreamer1.0-dev libgstreamer-plugins-base1.0-dev \
    gstreamer1.0-plugins-base gstreamer1.0-plugins-good gstreamer1.0-pulseaudio

# The Camera (decision 0223): GTK's paintable sink, which every viewfinder
# draws through, PipeWire's GStreamer elements -- the device provider and
# the source the Camera reaches its cameras by -- and PipeWire itself, whose
# daemon (and pw-link, of pipewire-bin) the window test of the PipeWire path
# starts on a runtime directory of its own. Without recommends: no
# WirePlumber, no session of PipeWire's. Where this setup brings PipeWire to
# the machine, its user units are masked, as on the gate machines, so that
# no test leans on a session daemon; a machine that had PipeWire before --
# a desktop's sound -- keeps its session.
pipewire_before=$(dpkg-query -W -f='${Status}' pipewire 2>/dev/null || true)
env DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    gstreamer1.0-gtk4 gstreamer1.0-pipewire pipewire
if [ "$pipewire_before" != "install ok installed" ]; then
    systemctl --global mask pipewire.socket pipewire.service
fi

# cargo-deb, which makes the release's Debian package, is not one of
# Debian's: the version ci/release-package.sh is held to, from crates.io with
# its own lock, into the user's cargo (decision 0069). Compiled in the
# checkout, by the release of Rust its rust-toolchain.toml pins, which
# rustup installs there if it is not yet: Debian's rustup configures no
# default toolchain, and in the user's home `cargo` would have none to run.
# cargo install reads no configuration of the checkout's own.
checkout=$(cd "$(dirname "$0")/.." && pwd)
runuser -l "$who" -c \
    "cd $(printf '%q' "$checkout") && cargo install --locked cargo-deb --version 3.8.0"

# The checks' cargo tools, none of them Debian's at a version the checks
# are held to, installed the same way: cargo-deny and cargo-audit for the
# deps stage's licences, bans and advisories, cargo-machete for its unused
# dependencies, cargo-llvm-cov for the coverage stage, cargo-afl for the
# fuzz stage, with the AFL++ it builds once. ci/run-all.sh fails a check
# whose tool is missing rather than skip it (CONTRIBUTING §10), and its
# contract stage holds this list to the tools its stages run
# (check_host_tools).
runuser -l "$who" -c \
    "cd $(printf '%q' "$checkout") \
     && cargo install --locked cargo-deny --version 0.20.2 \
     && cargo install --locked cargo-audit --version 0.22.2 \
     && cargo install --locked cargo-machete --version 0.9.2 \
     && cargo install --locked cargo-llvm-cov --version 0.9.1 \
     && cargo install --locked cargo-afl --version 0.18.2 \
     && cargo afl config --build"

# Vale, which Debian does not package, at the version and hash the manual's
# style check is pinned to (decision 0073).
bash "$(dirname "$0")/install-vale.sh" /usr/local

# The build sandbox maps a range of subordinate ids through newuidmap and
# newgidmap (decision 0055): 65536 of each for the user, past every range
# given already, where the user has none -- Debian's adduser gives every
# account it makes one, an older account may lack it.
for kind in uid gid; do
    if ! grep -q "^${who}:" "/etc/sub${kind}"; then
        first=$(awk -F: 'BEGIN { end = 100000 } $2 + $3 > end { end = $2 + $3 } END { print end }' \
            "/etc/sub${kind}")
        usermod "--add-sub${kind}s" "${first}-$((first + 65535))" "$who"
    fi
done

# The virtual 10 GbE links between test machines are fast only with the
# kernel's vhost-net, which Debian gives the kvm group alone. Given to the
# user at the seat, as /dev/kvm already is, it needs no group and no new
# login.
# The node exists before its module is loaded -- a static node, made at boot
# so that opening it loads the module -- and udev has no device to apply a
# rule to until then: static_node gives the static node the tag as well.
cat > /etc/udev/rules.d/70-atomos-vhost-net.rules <<'EOF'
# atomos: the user at the seat may use vhost-net, as they may use /dev/kvm.
KERNEL=="vhost-net", TAG+="uaccess", OPTIONS+="static_node=vhost-net"
EOF
udevadm control --reload
# At once, for this session; the rule keeps it after a reboot.
setfacl -m "u:${who}:rw" /dev/vhost-net

# perf may profile one's own processes, the kernel's own default; Debian's
# 3 forbids even that.
echo 'kernel.perf_event_paranoid = 2' > /etc/sysctl.d/60-atomos-perf.conf
sysctl -p /etc/sysctl.d/60-atomos-perf.conf

echo "host-setup: done"
