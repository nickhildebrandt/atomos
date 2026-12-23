<!-- Written by `cargo xtask` from ci/tools.tsv (decision 0200); not edited by hand: ATOMOS_BLESS=1 cargo test -p atomos-ci --test tools writes it again. -->

# The host's tools

Everything a machine needs to develop and test atomos, from the one list [`ci/tools.tsv`](../ci/tools.tsv). On a Debian 13 machine, with Git, a C compiler and rustup:

```sh
sudo apt install git build-essential rustup
cargo xtask setup
```

`cargo xtask setup` installs what the machine lacks: the packages, Vale, the devices' access and the settings through `ci/host-setup.sh`, as root, the one part that needs it, and the programs cargo installs as the person, at the versions pinned below. `cargo xtask setup --check` only says what is missing. `--for` names the stages or groups to set up for -- `--for package` what building and packaging atomos needs, as the README does -- and none, every stage. Every run of `cargo xtask ci` looks first at what its stages need, and starts no job on a machine that lacks any of it. A device only the machine can offer is said by the setup, and the stages that need it do not start without it.

The stages are named as `cargo xtask ci --list` names them, or by a group: `all`, every stage; `compile`, every stage that compiles; `workspace`, those that compile every crate, the atomos Desktop's among them -- clippy, docbuild, replay, affected, mechanism, coverage, flakes, fuzz and mutation; `tests`, those that run the crates' tests -- affected, mechanism, coverage, flakes and mutation.

## Debian's packages

| Name | Version | Stages | Why |
| --- | --- | --- | --- |
| `git` | Debian 13's | all | the tree, its index and its history are read through Git |
| `python3` | Debian 13's | all | the stages not yet ported run their checks in Python (ci/*.py) |
| `curl` | Debian 13's | all | Vale and the toolchain's release are fetched with it |
| `build-essential` | Debian 13's | all | the C compiler and linker every Rust program is linked by, the driver's own among them |
| `coreutils` | Debian 13's | secrets, bench | the secrets stage's digest of every finding, one sha256sum over them all: the driver chooses no cryptography of its own (CONTRIBUTING section 4); and df, by which the bench reads the room on the disk it writes into before it lays anything out (roadmap M15.49) |
| `pkg-config` | Debian 13's | compile | every -sys crate asks it for Debian's library (CONTRIBUTING section 3) |
| `libssl-dev` | Debian 13's | compile, deps | OpenSSL, the one cryptography library (section 4), which atomos-cryptography links, and whose headers atomos-openssl's binding is generated from again in the deps stage (decision 0261) |
| `libgtk-4-dev` | Debian 13's | workspace, effect, package, bench | GTK 4, which the atomos Desktop is built on (decision 0104) |
| `libadwaita-1-dev` | Debian 13's | workspace, effect, package, bench | libadwaita, the GNOME widgets the atomos Desktop is built of (decision 0104) |
| `libgtksourceview-5-dev` | Debian 13's | workspace, effect, package, bench | GtkSourceView, the Calculator's display (decision 0104) |
| `libvte-2.91-gtk4-dev` | Debian 13's | workspace, effect, package, bench | VTE, the Console's terminal (roadmap M22.24) |
| `libpam0g-dev` | Debian 13's | compile | Linux-PAM, which atomos-syscall's pam module links, so every program's link asks for it; the login daemon authenticates through it (DQ-12) |
| `libmpfr-dev` | Debian 13's | workspace, effect, package, bench | MPFR, the Calculator's floating-point numbers (decision 0131) |
| `libmpc-dev` | Debian 13's | workspace, effect, package, bench | MPC, the Calculator's complex numbers (decision 0131) |
| `libgmp-dev` | Debian 13's | workspace, effect, package, bench | GMP, the Calculator's integers and fractions (decision 0131) |
| `libgiac-dev` | Debian 13's | workspace | Giac, the computer algebra the Calculator's algebra is computed by in a helper process, which atomos-giac links and its tests ask (decision 0204) |
| `libegl-dev` | Debian 13's | workspace, effect, package, bench | EGL, which the compositor draws through (decision 0113) |
| `libgles-dev` | Debian 13's | workspace, effect, package, bench | GLES, which the compositor draws with (decision 0113) |
| `libgbm-dev` | Debian 13's | workspace, effect, package, bench | GBM, the compositor's scanout buffers (decision 0113) |
| `libinput-dev` | Debian 13's | workspace, effect, package, bench | libinput, the compositor's keyboards, mice and touchpads (block D-3) |
| `libudev-dev` | Debian 13's | workspace, effect, package, bench | libudev, the seat's devices the compositor reads through libinput (block D-3) |
| `libxkbcommon-dev` | Debian 13's | workspace, effect, package, bench | xkbcommon, the compositor's keymaps (block D-3) |
| `liblzma-dev` | Debian 13's | compile | liblzma, the one LZMA (decision 0039) |
| `libzstd-dev` | Debian 13's | compile | libzstd, which images and the cache are compressed with (decision 0039) |
| `zlib1g-dev` | Debian 13's | compile | zlib, deflate for DB-IP's database and the Archive Manager (decision 0039) |
| `libbz2-dev` | Debian 13's | workspace, effect, package, bench | libbz2, the Archive Manager's .bz2 (decision 0114) |
| `libjemalloc-dev` | Debian 13's | compile | jemalloc, the allocator atomos links (decision 0039) |
| `libgstreamer1.0-dev` | Debian 13's | workspace, effect, package, bench | GStreamer, the Sound Recorder's capture, playback and decoding (decision 0111) |
| `libgstreamer-plugins-base1.0-dev` | Debian 13's | workspace, effect, package, bench | GStreamer's encoding profiles and discoverer, the Sound Recorder's (decision 0111) |
| `uidmap` | Debian 13's | tests, effect, measurements, bench | newuidmap and newgidmap, which map the build sandbox's subordinate IDs (section 15.4) |
| `libegl-mesa0` | Debian 13's | tests | Mesa's EGL, which the compositor's tests draw with where there is no GPU (decision 0113) |
| `libgl1-mesa-dri` | Debian 13's | tests | Mesa's drivers, llvmpipe among them (decision 0113) |
| `libclang1-19` | Debian 13's | deps, tests | libclang, which bindgen reads Mesa's gbm.h with when atomos-graphics' declarations of libgbm are held to it (decision 0113), and OpenSSL's headers with when atomos-openssl's binding is generated again (decision 0261) |
| `libclang-common-19-dev` | Debian 13's | tests | clang's own headers, stddef.h and stdint.h among them, which gbm.h includes when bindgen reads it (decision 0113) |
| `valgrind` | Debian 13's | tests | memcheck, which the graphics crate's foreign calls run under (decision 0113) |
| `xkb-data` | Debian 13's | tests | XKB's data, which the compositor's keymaps are compiled from (block D-3) |
| `weston` | Debian 13's | tests | the headless compositor the atomos Desktop's UI tests draw on (decision 0104) |
| `dbus-daemon` | Debian 13's | tests | Debian's reference broker, the oracle atomos-bus's differential tests hold the broker to (decision 0228); every other test meets atomos's own broker; and the private buses the program behaviour catalogue reads the names a program takes on (roadmap M3.165) |
| `dbus-bin` | Debian 13's | tests | dbus-monitor, which watches the program behaviour catalogue's private buses for the names a program takes (roadmap M3.165) |
| `strace` | Debian 13's | tests | what a program attempts -- the clock, netfilter and link writes, /proc/sys, the watchdog and TPM devices -- which the program behaviour catalogue records by its trace (roadmap M3.165) |
| `fonts-dejavu-core` | Debian 13's | tests | the one font family the UI tests' reference pictures are drawn in (decision 0104) |
| `adwaita-icon-theme` | Debian 13's | tests | the icons the UI tests' reference pictures show (decision 0104) |
| `gettext` | Debian 13's | tests | msgfmt, the oracle of atomos-gettext (decision 0105) |
| `libglib2.0-bin` | Debian 13's | tests, bench | glib-compile-schemas, the oracle of a compiled schema fixture (decision 0104) |
| `dconf-gsettings-backend` | Debian 13's | tests | gsettings over GLib's dconf back end, the oracle of every setting the portal reads from a person's dconf database (decision 0227) |
| `libxml2-utils` | Debian 13's | tests | xmllint, libxml2's reader: the oracle of the JUnit report atomos test writes, in its unit tests and the QEMU test of a project's run, and what strips the Clocks' icons in their oracle (decision 0156) |
| `cups-ipp-utils` | Debian 13's | tests | ipptool and its IPP suites, the oracle the IPP printer simulator and the print service are held to (decision 0249, roadmap M12.76); a test tool of the build machines alone, nothing of it in an image |
| `cups-client` | Debian 13's | tests | lp and lpstat, libcups's own programs, which print to the print service from a container as a person's development environment does (decision 0249); a test tool of the build machines alone, nothing of it in an image |
| `linux-libc-dev` | Debian 13's | tests | the kernel's UAPI headers, which atomos-syscall's DRM layout tests hold its declarations to (decision 0157) |
| `gnome-calculator` | Debian 13's | tests | GNOME Calculator, the Calculator's oracle and the measure its start-up is compared with (decision 0106) |
| `gstreamer1.0-plugins-base` | Debian 13's | tests | Vorbis, Opus, encodebin and playbin3, which the Sound Recorder's tests record and play with (decision 0111) |
| `gstreamer1.0-plugins-good` | Debian 13's | tests | FLAC, MP3 and level, which the Sound Recorder's tests record and measure with (decision 0111) |
| `gstreamer1.0-pulseaudio` | Debian 13's | tests | the PulseAudio protocol's source, which records on the image as on the host (decision 0111) |
| `gstreamer1.0-gtk4` | Debian 13's | tests | GTK's paintable sink, which every viewfinder of the Camera draws through (decision 0223) |
| `gstreamer1.0-pipewire` | Debian 13's | tests | PipeWire's GStreamer elements, the device provider and the source the Camera reaches its cameras by (decision 0223) |
| `pipewire` | Debian 13's | tests | PipeWire's daemon, pw-link and pw-cli, which the Camera's window test of the PipeWire path, the Settings' Sound tests and the Sound Recorder's window test of the socket-started server start on a runtime directory of their own, the latter two with the daemon's PulseAudio module (decision 0241), not the pipewire-pulse package; where the setup brings it, its user units are masked (decision 0223) |
| `dosfstools` | Debian 13's | tests | mkfs.fat and fsck.fat, the oracles of atomos's own FAT32 (atomos-init) |
| `fdisk` | Debian 13's | tests | sfdisk, the oracle of the partition tables atomos writes (atomos-image) |
| `mtools` | Debian 13's | tests | mdir and mtype, which read back the ESP atomos writes (atomos-image) |
| `efibootmgr` | Debian 13's | tests | efibootdump, which reads back the firmware's boot entry atomos writes beside another system (decision 0061) |
| `iperf3` | Debian 13's | tests | the network's throughput, measured by the network oracles |
| `netsniff-ng` | Debian 13's | tests | trafgen, the floods the firewall's oracles send |
| `conntrack` | Debian 13's | tests | the kernel's connection tracker, read by the threat feeds' oracles (decision 0092) |
| `tcpdump` | Debian 13's | tests | the packets the network oracles capture |
| `tshark` | Debian 13's | tests | the packets the network oracles dissect |
| `nghttp2-client` | Debian 13's | tests | nghttp, the HTTP/2 client of the ingress oracles |
| `hyperfine` | Debian 13's | tests | the start-up times the desktop's measurements compare |
| `linux-perf` | Debian 13's | tests | perf, which the measurements profile with |
| `openssh-client` | Debian 13's | mechanism, effect | ssh and ssh-keygen: the admin key's oracle (ssh-keygen), the acceptance tests' connection to a machine under test, and cargo xtask hardware, which copies the hardware harness to the test laptop over ssh and starts it there (decision 0263) |
| `ssh-audit` | Debian 13's | tests | the SSH server's algorithms, held to the policy by an oracle |
| `bind9-utils` | Debian 13's | tests | dig and delv, the resolver's oracles |
| `wireguard-tools` | Debian 13's | tests | wg, the WireGuard oracles' peer |
| `python3-virt-firmware` | Debian 13's | tests | the reader of OVMF's variable stores atomos's writer is held to (roadmap M0.47) |
| `protobuf-compiler` | Debian 13's | tests | protoc, the oracle of the OpenTelemetry requests atomos-node writes (decision 0122) |
| `ovmf` | Debian 13's | tests, effect, measurements, readme, bench | the firmware built for Secure Boot every machine a test starts boots on (decision 0063) |
| `chromium` | Debian 13's | tests, docbuild | the kiosk's browser, the kiosk module's oracle (Q-109), and the browser the manual's width, colours and diagrams are checked in (Q-503) |
| `swtpm` | Debian 13's | tests, effect, measurements, readme, bench | the TPM of every machine a test starts, which atomos-testkit's unit tests start too (decision 0063) |
| `swtpm-tools` | Debian 13's | tests, effect, measurements, readme, bench | swtpm_setup, which manufactures a machine's TPM as a PC's (decision 0063, Q-343) |
| `tpm2-tools` | Debian 13's | tests | the TPM's oracle for the signed PCR policy of an image (decision 0065) |
| `openssl` | Debian 13's | tests, bench | OpenSSL's command, with which the release's signer signs and its lane verifies, and their tests make keys of their own (decision 0115); and the signing keys of the examples' machines the bench builds, made as `atomos init` makes them (roadmap M15.49) |
| `systemd-boot-efi` | Debian 13's | tests | Debian's stub, which the signed PCR policy is held to (decision 0065) |
| `socat` | Debian 13's | tests, effect, measurements | the dyndns oracle's TLS client, and the relay of a machine's connection to the test's update server (decision 0067) |
| `busybox-static` | Debian 13's | tests | the root the build sandbox's tests and the policy's run in (atomos-engine's tests/sandbox.rs, atomos-modules' tests/policy.rs), which holds no library: this package's /usr/bin/busybox is linked statically, as the preflight checks; Debian's busybox, linked dynamically, would replace it |
| `publicsuffix` | Debian 13's | tests | the Public Suffix List, whose suffixes atomos-dhcp refuses as search domains, read by its tests as an image reads it (decision 0137) |
| `mandoc` | Debian 13's | tests | reads the manual pages atomos writes (decision 0071) |
| `groff` | Debian 13's | tests | reads the manual pages atomos writes (decision 0071) |
| `acl` | Debian 13's | tests, effect, measurements, bench | setfacl, which gives the person vhost-net and udmabuf in ci/host-setup.sh |
| `qemu-system-x86` | Debian 13's | effect, measurements, readme, bench | the hypervisor every acceptance test starts its machines on (section 15.9) |
| `dbus-user-session` | Debian 13's | effect, measurements | the person's own bus, over which a run of acceptance tests asks the person's service manager for the scope its control groups are laid in (atomos_ci::control_groups) |
| `clang-19` | Debian 13's | deps | clang -E, which says which header defines each macro of atomos-openssl's binding when it is generated again (decision 0261) |
| `clang-tools-19` | Debian 13's | deps | c-index-test, which says which header declares each item of atomos-openssl's binding when it is generated again (decision 0261) |
| `graphviz` | Debian 13's | docbuild, package, bench | dot, which draws the manual's diagrams, in docbuild and in the manual the package carries (decision 0087) |
| `util-linux` | Debian 13's | replay | prlimit, which ends each fuzz target the replay runs past its bound of the processor (CONTRIBUTING section 7) |
| `dpkg-dev` | Debian 13's | package | dpkg-shlibdeps, which reads the release package's dependencies from the command line's ELF (decision 0069) |
| `mmdebstrap` | Debian 13's | package | the new Debian 13 the release package is installed on and lintian runs in (decision 0069) |
| `xz-utils` | Debian 13's | package | xz, which ci/package-check.sh reads the package's members with (decision 0069) |
| `diffoscope-minimal` | Debian 13's | package | diffoscope, whose report on the first artefact two builders made differently the release VM keeps when a release is refused, in a unit of its own and never where the key is; the archives through libarchive, the programs through build-essential's binutils (decision 0115) |

## Programs cargo installs

| Name | Version | Stages | Why |
| --- | --- | --- | --- |
| `cargo-deny` | 0.20.2 | deps, tests | licences, bans, duplicates and advisories (CONTRIBUTING section 4); the deps stage's tests judge its constructions by it |
| `cargo-audit` | 0.22.2 | deps | known vulnerabilities (CONTRIBUTING section 4) |
| `cargo-machete` | 0.9.2 | deps | unused dependencies (CONTRIBUTING section 4) |
| `cargo-llvm-cov` | 0.9.1 | coverage | every line's coverage (CONTRIBUTING section 7) |
| `bindgen-cli` | 0.73.2 | deps, tests | bindgen, the version roadmap M4.94 pins: it generates atomos-openssl's binding again in the deps stage, held to the committed one byte for byte (decision 0261), and atomos-graphics' declarations of libgbm are held to it, generated from gbm.h in its test (decision 0113) |
| `cargo-afl` | 0.18.2 | fuzz | the fuzz targets, built with AFL's instrumentation (decision 0059) |
| `cargo-mutants` | 27.1.0 | mutation | the mutants of the code, the router VM's, installed as the person there, who has no root (decision 0059) |
| `cargo-deb` | 3.8.0 | package | the release's Debian package (decision 0069) |

## Programs a script installs

| Name | Version | Stages | Why |
| --- | --- | --- | --- |
| `vale` | 3.31.0 | docs, docbuild | the manual's style (decision 0073), installed by ci/install-vale.sh, which Debian does not package |

## Devices

| Name | Version | Stages | Why |
| --- | --- | --- | --- |
| `/dev/kvm` | -- | effect, measurements, readme, bench | every acceptance test's machines run under KVM (section 15.9) |
| `/dev/vhost-net` | -- | effect, measurements, bench | the virtual 10 GbE links between test machines are fast only with vhost-net |
| `/dev/udmabuf` | -- | tests | the DMA-BUFs the compositor's, the importer's and the protocol's tests make of memory, as a client without a GPU does (decision 0113) |

## Settings

| Name | Version | Stages | Why |
| --- | --- | --- | --- |
| `subordinate-ids` | -- | tests, effect, measurements, bench | a range of 65536 subordinate IDs the build sandbox maps (decision 0055) |
| `perf-events` | -- | tests | perf may profile the person's own processes, the kernel's own default; Debian's 3 forbids it |
