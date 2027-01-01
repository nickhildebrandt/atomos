// SPDX-License-Identifier: Apache-2.0

//! `apt` — the one place a Debian package is installed.
//!
//! The base module [§5a] names, and the only one that runs somebody else's
//! program. §3's ban is about atomos's own build process needing a program on
//! the operator's machine; installing a package means running `dpkg` and the
//! maintainer scripts the packages carry, and there is no version of that
//! which does not. [§15.5] grants it under five conditions, and this module is
//! where all five are kept, the sandbox keeping the last two with it:
//!
//! | | |
//! | --- | --- |
//! | **Where** | In the [build sandbox](../../../docs/build/sandbox.md), never in the builder's own process |
//! | **Which binary** | `/usr/bin/dpkg` from the image being built, by absolute path, never from a `PATH` |
//! | **Network** | None but the sandbox's own loopback: every package is fetched by the build, held to the verified index's hash, and handed over |
//! | **Environment** | Fixed here: non-interactive, no prompts; and by the sandbox for every program action: `TZ=UTC`, `LANG` and `LC_ALL` `C.UTF-8` |
//! | **Confinement** | The sandbox's for every program action (roadmap M15.93, `atomos_confinement::program`): `no_new_privs`, limits of data, a file's size and processes, a Landlock domain over the tree that makes no device, the seccomp deny filter; what a program leaves running ends with it |
//!
//! The module keeps its name for the plans and records that say it; apt
//! itself runs on no path ([decision 0055], Q-375).
//!
//! ## Who does what
//!
//! **The extractor** -- the engine's, reached through
//! [`atomos_modulekit::packages`] -- works out which packages, from the
//! indexes the build verified at the lock list's state of the archive,
//! fetches them, holds each to its SHA-256, keeps them in the content-addressed
//! cache, and puts them in the order dpkg needs. **dpkg installs them**, every
//! one, maintainer scripts and triggers included. Between the two, the
//! extractor lays one thing itself: the files of the essential packages into
//! a tree that has nothing yet, so that dpkg has a shell, a C library and
//! itself to run with -- as debootstrap and mmdebstrap do ([`lay`]).
//!
//! ## What this module decides, and no caller can
//!
//! - **The root is Debian's own.** Every image's first package step is this
//!   module's: Debian's essential and required packages, and what they
//!   need -- the set debootstrap's `minbase` installs -- laid and installed
//!   at the archive's state, before any other step installs anything
//!   ([`ROOT`]). No OCI image is any part of an image (Q-400).
//! - **Only what is asked for, and what it needs.** `Depends` and
//!   `Pre-Depends`, never `Recommends` or `Suggests`: every package is attack
//!   surface (§12), and room in each of the two slots its system is written
//!   to (decision 0061).
//! - **Nothing is interactive.** `DEBIAN_FRONTEND=noninteractive`, because a
//!   build that stops on a question hangs in somebody's pipeline at three in
//!   the morning.
//! - **No service starts in the sandbox.** `POLICY` answers every
//!   `invoke-rc.d` and `deb-systemd-invoke` of a maintainer script with
//!   "not now" while dpkg runs, and is gone again before the step ends: no
//!   step's result, so no image, holds it (M15.30).
//! - **A plain package brings programs; a service runs only through a
//!   module** (Q-398), said in the image's preset
//!   ([`crate::systemd::presets`]): an `enable` line for each unit a module
//!   runs, and `disable *` last. The root's step writes the root's own lines
//!   before its packages are installed ([`ROOT_UNITS`]), and after every run
//!   of dpkg the preset is applied to the units that run's packages ship, as
//!   `systemctl preset` applies it -- whoever asked for the package, a unit a
//!   maintainer script enabled and no line enables loses its links; a module
//!   that runs a unit decides and enables it after its install
//!   (`crate::systemd::presets::enable`).
//! - **Nothing made for one machine ships.** A key, a certificate or an
//!   identity a maintainer script makes as it is installed is made in the
//!   sandbox, and would be the same on every machine built from the
//!   configuration. After every run, whichever module or `packages` list
//!   asked for the package, the catalogue in [`crate::machine_unique`] takes
//!   it out and puts in its place what the machine needs: a unit that makes
//!   the machine's own at its start, where a package's programs expect it.
//!
//! ## Where a later step fits
//!
//! The root is assembled in one place, [`lay`], and every install after it
//! in [`install`]. A step that takes the package tooling itself out of the
//! finished tree -- dpkg, debconf, perl-base, apt -- belongs after the last
//! package step and before the audit, as a step of this module's own: what
//! it removes is what [`lay`] installed.
//!
//! [§5a]: ../../../CONTRIBUTING.md
//! [§15.5]: ../../../CONTRIBUTING.md
//! [decision 0055]: ../../../docs/decisions/0055-packages-extracted-and-installed-by-dpkg.md

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::sync::LazyLock;

use atomos_config::expectations::blocklist;
use atomos_config::schema::Config;
use atomos_debian::status;
use atomos_fnmatch::Flags;
use atomos_journal::entry::FieldName;
use atomos_modulekit::build::Build;
use atomos_modulekit::effects::Place;
use atomos_modulekit::facility::Facility;
use atomos_modulekit::material::Generated;
use atomos_modulekit::module::{Error, Legacy, Module, ModuleId};
use atomos_modulekit::packages::{BUILT, Built, Installation, Variant};
use atomos_modulekit::rootfs::{Content, Entry, Rootfs};
use atomos_modulekit::sandbox::Refusal;
use atomos_modulekit::step::Step;
use atomos_modulekit::upstream::{Archive, Release, Upstream};

use crate::deb;
use crate::systemfile::{self, SystemFile};

/// The name the configuration and the build log use.
pub const ID: ModuleId = ModuleId::new("apt");

/// Every component Debian has: the indexes of all four are read, so a
/// package of any of them can be installed -- every image carries the
/// proprietary parts its hardware needs (D-20261229-1147-10).
const COMPONENTS: &str = "main contrib non-free non-free-firmware";

/// Where the packages come from: Debian's archive, by its name below the
/// root every mirror serves -- what a build asks first, and `atomos
/// doctor`'s build role asks whether it answers. Which host serves it is
/// the build machine's fact, never the project's (decision 0357).
pub const ARCHIVE: &str = "debian";

/// And where the security updates do, which is a different archive rather than
/// a suite of the first one: taken from Debian's own network, never raced.
pub const SECURITY: &str = "debian-security";

/// The keys the archive is checked against: Debian's archive keyring, as the
/// `debian-archive-keyring` package of the release ships it, carried by this
/// module -- never a key that arrived with what it checks (§13).
const KEYRING: &[u8] = include_bytes!("../data/debian-archive-keyring.pgp");

/// The policy a maintainer script asks before it starts, stops or restarts a
/// service, as Debian's `invoke-rc.d` and `deb-systemd-invoke` read it
/// (`README.policy-rc.d` of `init-system-helpers`).
///
/// Debian's own installers lay the same file while they install: a package
/// with an init script and no running systemd -- the sandbox is no running
/// system -- would otherwise start its daemon in the middle of the build.
/// Until 2026-12-13 Docker's `debian:trixie-slim` carried one, and atomos
/// relied on it without saying so (measurement 0091, M15.30); it shipped, too,
/// so that every `invoke-rc.d` on a machine was refused. This one is written
/// before every run of dpkg and taken away after it, in the same step: no
/// step's result holds it.
const POLICY: &str = "/usr/sbin/policy-rc.d";

/// What it says: 101, "action forbidden by policy", for everything.
const POLICY_SAYS: &str = "\
#!/bin/sh
# Written by atomos while dpkg runs in the build sandbox, and taken away after
# it: a service starts on the machine, never while its image is built.
exit 101
";

/// What is taken out again afterwards.
///
/// None of it is part of a system with no package manager: the index is read
/// by nothing, the archives were already unpacked, and the logs are a record
/// of the build rather than of the machine.
///
/// `/var/cache/man` is the same shape as `/var/cache/ldconfig` below: an index
/// of a tree that will not exist again, built inside the sandbox, and `man`
/// finds a page without it.
///
/// `/var/cache/ldconfig` is there for a sharper reason, and a test found it:
/// `ldconfig`'s auxiliary cache records the **inode numbers and timestamps** of
/// the libraries it scanned, which on a build machine are the numbers of a
/// temporary sandbox that will not exist again. Two installations of the same
/// package a second apart produced two different files, which made every image
/// differ from the last one for a reason nobody could see (§13). `ldconfig`
/// rebuilds it on the target when it needs it.
///
/// `/var/cache/debconf` is the answers `dpkg` asked for while installing, and
/// two copies of a one-and-a-half-megabyte template database — the live one and
/// the `-old` one beside it. Nothing on a machine with no interactive package
/// management reads either, and `debconf` makes what it needs again if anything
/// ever does.
///
/// The dashed account files are what `useradd` leaves when a package's script
/// creates a service account: `/etc/passwd-` and its three siblings are the
/// previous contents of files this project writes itself, which makes them a
/// record of the build rather than part of the machine.
///
/// The directories among them are the packages' own — `libc-bin`, `man-db`
/// and `debconf` ship them — so they stay, and what is in them goes (§12a,
/// Q-055): every file and link, and no directory.
const EMPTIED: &[&str] = &[
    "/var/cache/ldconfig",
    "/var/cache/man",
    "/var/cache/debconf",
];

/// The rest of it: files no package ships, which go whole. The logs no
/// package ships go as well, by [`logs_no_package_ships`].
const NOT_SHIPPED: &[&str] = &[
    "/etc/passwd-",
    "/etc/group-",
    "/etc/shadow-",
    "/etc/gshadow-",
    BUILT,
    POLICY,
];

/// The one log file no package ships that stays: `wtmp.db`, `sshd`'s through
/// libwtmpdb, the named exception (CONTRIBUTING §12d).
const A_LOG_THAT_STAYS: &str = "/var/log/wtmp.db";

/// The logs `dpkg`, `update-alternatives` and `fontconfig` keep of their own,
/// which are links to `/dev/null` in every image: everything logs to the
/// journal (the owner's rule, 2026-10-17), and none of them can be told to.
///
/// `dpkg`'s is named in Debian's `/etc/dpkg/dpkg.cfg`, which `dpkg` reads
/// *after* every file in `dpkg.cfg.d` -- so no file of ours can move it, and
/// changing Debian's is §12a's to forbid. `update-alternatives` takes its log
/// from nothing but its command line, which maintainer scripts write; and
/// `fontconfig`'s script sends what `fc-cache` prints into its file by a
/// redirection of its own -- found by the acceptance test, in a kiosk's image.
/// Each opens the file to write into it and follows a link, so a link to
/// `/dev/null` is a log of nothing, on the target and in the sandbox alike.
/// What `dpkg` did reaches the journal by its status logger instead
/// (`DPKG_SETTINGS`). The price is `fc-cache`'s words on a failure: the step
/// still fails, with `fontconfig`'s own message, and they are not kept.
///
/// Made before the first install and again after every one, so that nothing
/// a package does leaves a file there.
const TO_NOWHERE: &[&str] = &[
    "/var/log/dpkg.log",
    "/var/log/alternatives.log",
    "/var/log/fontconfig.log",
];

/// Where a log of nothing points.
const NOWHERE: &str = "/dev/null";

/// What the image does not carry, because the target makes it itself.
///
/// `/var/log/journal` arrives as a side effect: a package with a `tmpfiles.d`
/// snippet makes dpkg run `systemd-tmpfiles --create`, which creates the
/// journal directory **and puts an ACL on it** — the default access entry that
/// lets `adm` read the journal.
///
/// squashfs cannot store an ACL: it keeps an attribute's prefix as a number
/// and has one for `user.`, `trusted.` and `security.` only. The packer refuses
/// rather than dropping it, which is right ([Q-023](../../../docs/QUESTIONS.md))
/// — an image quietly missing an access rule is worse than a build that stops.
///
/// So the directory is not shipped, which is where it always belonged: a
/// persistent journal inside a read-only image is a contradiction, and one in
/// the writable layer, which is in memory, is a log that dies with the
/// machine. On the target it is the journal's dataset on the state pool,
/// mounted there, or nothing at all and the journal in memory
/// (`crate::journal`).
const CREATED_ON_THE_TARGET: &[&str] = &["/var/log/journal"];

/// What the root keeps running of what its own packages enable: the one
/// unit of a package that is not systemd's -- whose own are the unit
/// builder's, `crate::systemd::OWN` -- written into the preset by the root's
/// step before its packages are installed, so that what they enable is
/// applied against it (Q-398).
///
/// `fstrim.timer` trims, once a week, every mounted filesystem that takes a
/// discard; it is kept as Debian enables it, for the data partition. The
/// rest of what the root's packages enable is disabled by the preset's last
/// line: `apt-daily.timer`, `apt-daily-upgrade.timer` and
/// `dpkg-db-backup.timer`, which administer a machine that updates by being
/// replaced, and leave the image with the package tooling (Q-402); and
/// e2fsprogs' `e2scrub_all.timer` and `e2scrub_reap.service`, which scrub
/// and reap LVM snapshots no atomos machine has.
pub const ROOT_UNITS: [crate::systemd::presets::Shipped; 1] = [crate::systemd::presets::Shipped {
    unit: "fstrim.timer",
    because: "the blocks freed on the data partition are told to its disk once a week",
}];

/// The units of [`ROOT_UNITS`].
const ROOT_UNIT_NAMES: [&str; 1] = crate::systemd::presets::units_of(&ROOT_UNITS);

/// Where this project says how `dpkg` installs a package.
const DPKG_CONFIGURATION: &str = "/etc/dpkg/dpkg.cfg.d/99-atomos";

/// And how `apt` fetches one.
const APT_CONFIGURATION: &str = "/etc/apt/apt.conf.d/99-atomos.conf";

/// What `dpkg` leaves out of a package, and what it keeps.
///
/// The numbers are high so that this file has the last word in a directory read
/// in alphabetical order.
const DPKG_SETTINGS: &str = "\
# How dpkg installs a package on a machine this project built: written by
# atomos before the first package is installed (Q-055).

# No fsync of what is unpacked. Every package is installed into a sandbox that
# is thrown away and then read back as data, so durability of the sandbox's
# filesystem buys nothing at all. (dpkg still syncs its own database; the
# sandbox's overlay makes those calls no-ops -- measurement 0091.)
force-unsafe-io

# What dpkg does -- each package as it is unpacked, configured or removed --
# goes to the journal, as everything does; the versions are in its database.
# Its own log file is named in Debian's dpkg.cfg, which dpkg reads after this
# one, so that file is a link to /dev/null instead. Where there is no journal,
# as in the build's sandbox, the record goes nowhere: the build's log has what
# dpkg printed.
status-logger \"systemd-cat --identifier=dpkg 2>/dev/null || exec cat >/dev/null\"

# Every package's translations are kept: a machine speaks the language of
# its locale, and the atomos Desktop is always fully translated (decision
# 0105; the owner, 2026-12-20, which reversed Q-055's no translations).

# Packaging metadata that means something to a Debian developer and nothing on
# a machine that will never build a package.
path-exclude /usr/share/lintian/overrides/*
path-exclude /usr/share/linda/*

# Documentation for desktops this image does not have.
path-exclude /usr/share/doc/kde/HTML/*/*
path-exclude /usr/share/gnome/help/*/*
path-exclude /usr/share/omf/*/*-*.emf

# Scripts of packages that stay, which no atomos machine runs: no shell
# program ships (the owner, D-20261223-0745). Each package keeps the rest.

# The packages' SysV init scripts (chrony, console-setup, dbus, kea, procps,
# smartmontools, ssh, unbound, x11-common and every other), and
# sysvinit-utils' interpreter of them: an atomos machine runs none. A
# service runs only through a module, by a unit (Q-398), and systemd 263
# reads no init script at all; on systemd 257 a unit of the script's name
# hides it, and a package whose service only a script starts would start
# by its rc?.d links past Q-398. debhelper's maintainer scripts call
# update-rc.d and invoke-rc.d only where the script is there, so no rc?.d
# link is made either. The directory stays, empty.
path-exclude /etc/init.d/*
path-exclude /usr/lib/init/init-d-script

# The AppArmor profiles Debian's packages ship (unbound's, chrony's,
# tcpdump's, man-db's and the others), and their local additions: a system
# service's profile is compiled from its manifest and laid by atomos, under
# its unit's name (roadmap M4.9, Q-576), and a package's own would confine
# its program by path beside it, or name it and confine nothing. The
# directory stays, for atomos's own.
path-exclude /etc/apparmor.d/*

# base-files' scripts of the message of the day: Debian's pam_motd runs
# them through a shell, as root, at every SSH login, wherever the
# directory is. All they print is the kernel's release, which the image
# fixes; the static /etc/motd is still shown, the greeting the identity
# module writes.
path-exclude /etc/update-motd.d
path-exclude /etc/update-motd.d/*

# base-files' login banners: agetty shows /etc/issue above a console's
# login, and no image has one (D-20261226-1715); /etc/issue.net is shown
# only where sshd is given it as its banner, and no image is (roadmap
# M4.235).
path-exclude /etc/issue
path-exclude /etc/issue.net

# x11-common's scripts of an X session, and xinit's and the input methods'
# beside them: only an X display manager or xinit runs them, and no atomos
# machine has an X server. A desktop's session is atomos's own compositor,
# which the greeter starts. x11-common's data stays: rgb.txt, app-defaults,
# Xresources.
path-exclude /etc/X11/Xsession
path-exclude /etc/X11/Xsession.d/*
path-exclude /etc/X11/Xsession.options
path-exclude /etc/X11/Xreset
path-exclude /etc/X11/Xreset.d/*
path-exclude /etc/X11/xinit/*

# Units no module runs, of work atomos does another way: not unpacked, rather
# than unpacked and left disabled by the image's preset (the coordinator,
# 2026-12-23). man-db's index is made with the image, and nothing changes the
# pages of a read-only one after; a pool is scrubbed and trimmed by atomos's
# own timers, atomos-scrub-<pool> and atomos-trim-<pool>. OpenZFS's units are
# only in an image with pools, the one its package goes into.
path-exclude /usr/lib/systemd/system/man-db.service
path-exclude /usr/lib/systemd/system/man-db.timer
path-exclude /usr/lib/systemd/system/zfs-scrub@.service
path-exclude /usr/lib/systemd/system/zfs-scrub-weekly@.timer
path-exclude /usr/lib/systemd/system/zfs-scrub-monthly@.timer
path-exclude /usr/lib/systemd/system/zfs-trim@.service
path-exclude /usr/lib/systemd/system/zfs-trim-weekly@.timer
path-exclude /usr/lib/systemd/system/zfs-trim-monthly@.timer

# alsa-utils' udev rule, which writes a note through a shell as an HD-audio
# card appears and restores each card's stored state, and its two units of
# that state, with their links: an atomos machine keeps no mixer state
# across a boot -- its writable layer is memory -- and the drivers module's
# own rule sets each card to its initial state as it appears (M4.165,
# measurement 0405). The person's levels are WirePlumber's.
path-exclude /usr/lib/udev/rules.d/90-alsa-restore.rules
path-exclude /usr/lib/systemd/system/alsa-restore.service
path-exclude /usr/lib/systemd/system/alsa-state.service
path-exclude /usr/lib/systemd/system/sound.target.wants/alsa-restore.service
path-exclude /usr/lib/systemd/system/sound.target.wants/alsa-state.service

# PipeWire's, WirePlumber's and the PulseAudio server's units for a
# person's own service manager, and PipeWire's filter chain beside them,
# which Debian enables for every person and nothing configures a chain of:
# the system's manager runs the sound stack as each person, one unit of
# atomos's for each program in the person's session slice (the media
# module, D-20261223-0822), so that one unit runs each program and the
# person's manager runs none. Without their files, their packages' scripts
# enable nothing.
path-exclude /usr/lib/systemd/user/pipewire*
path-exclude /usr/lib/systemd/user/wireplumber*
path-exclude /usr/lib/systemd/user/filter-chain.service

# Files of packages that stay which no atomos machine runs, or whose work
# atomos does itself (the owner, D-20261226-1707). Each package keeps the
# rest.

# pppd's scripts and the directories Debian's scripts run behind them, with
# every package's hook in them (ppp's, chrony's): pppd runs ip-pre-up,
# ip-up, ip-down, ipv6-up and ipv6-down only where they exist, and it is no
# error where they do not (pppd(8), SCRIPTS). NetworkManager's plugin in
# pppd takes the session's addresses, routes and name servers itself.
path-exclude /etc/ppp/ip-*
path-exclude /etc/ppp/ipv6-*

# The hooks of ifupdown, ifplugd and pm-utils, which no image carries --
# NetworkManager brings every link up, and the service manager suspends --
# with every package's hook in them (wpasupplicant's, chrony's), and
# wpasupplicant's roaming of ifupdown behind its hooks: the scripts they
# run, the library those read and the program only they call, with its
# manual page.
path-exclude /etc/network/if-*.d
path-exclude /etc/network/if-*.d/*
path-exclude /etc/ifplugd
path-exclude /etc/ifplugd/*
path-exclude /usr/lib/pm-utils
path-exclude /usr/lib/pm-utils/*
path-exclude /etc/wpa_supplicant/ifupdown.sh
path-exclude /etc/wpa_supplicant/action_wpa.sh
path-exclude /etc/wpa_supplicant/functions.sh
path-exclude /usr/sbin/wpa_action
path-exclude /usr/share/man/*/wpa_action.8.gz

# Bluetooth, which atomos 1.0 has none of (decision 0406), as a package
# that stays still brings it: network-manager's Bluetooth device plugin,
# which NetworkManager loads only where its file is. BlueZ's library,
# libbluetooth3's, stays whole: another package an image may take links it
# (brltty, for one), and with no Bluetooth in the kernel it reaches
# nothing.
path-exclude /usr/lib/x86_64-linux-gnu/NetworkManager/*/libnm-device-plugin-bluetooth.so

# The firmware of Bluetooth controllers, which no driver of an image loads
# (decision 0406), shipped beside the Wi-Fi cards' in their packages and
# in the general firmware: Intel's (btintel) in firmware-iwlwifi,
# Realtek's (btrtl) in firmware-realtek, MediaTek's (btmtk) in
# firmware-mediatek, Qualcomm's (btqca) and Atheros' AR3011 and AR3012
# (ath3k) in firmware-atheros, TI's WiLink scripts (hci_ll) in
# firmware-ti-connectivity, and Broadcom's patches (btbcm) and NXP's
# (btnxpuart) in firmware-misc-nonfree. A file a Wi-Fi driver names as
# well stays: MediaTek's MT7663 patch, and Marvell's combined firmware
# under mrvl/, which one chip's Wi-Fi and Bluetooth both load.
path-exclude /usr/lib/firmware/intel/ibt-*
path-exclude /usr/lib/firmware/rtl_bt
path-exclude /usr/lib/firmware/rtl_bt/*
path-exclude /usr/lib/firmware/mediatek/*BT_RAM_CODE_*
path-exclude /usr/lib/firmware/mediatek/mt7622pr2h.bin
path-exclude /usr/lib/firmware/mediatek/mt7668pr2h.bin
path-exclude /usr/lib/firmware/qca
path-exclude /usr/lib/firmware/qca/*
path-exclude /usr/lib/firmware/ar3k
path-exclude /usr/lib/firmware/ar3k/*
path-exclude /usr/lib/firmware/ath3k-1.fw
path-exclude /usr/lib/firmware/ti-connectivity/TIInit_*
path-exclude /usr/lib/firmware/brcm/*.hcd
path-exclude /usr/lib/firmware/nxp/uart*
path-exclude /usr/lib/firmware/nxp/helper_uart_*

# wireguard-tools' wg-quick, a bash script, with its units, its manual
# page and its completion: a tunnel is NetworkManager's connection. No
# product image installs wireguard-tools; the prober's image, the test
# world's device, does and runs only wg.
path-exclude /usr/bin/wg-quick
path-exclude /usr/lib/systemd/system/wg-quick@.service
path-exclude /usr/lib/systemd/system/wg-quick.target
path-exclude /usr/share/man/*/wg-quick.8.gz
path-exclude /usr/share/bash-completion/completions/wg-quick

# systemd-networkd, its generator and its wait, which no image starts:
# NetworkManager configures every link (decisions 0032 and 0121). Their
# programs and units, networkd's client, bus and polkit files, its settings
# and the networks Debian ships for it, with their manual pages and
# completions, go; with the units, the credentials they would import
# (decision 0337). The links udev reads beside them (*.link) stay, and so
# do networkd's account and its runtime directories, which systemd's own
# script makes at the install.
path-exclude /usr/lib/systemd/systemd-network*
path-exclude /usr/lib/systemd/system/systemd-network*
path-exclude /usr/lib/systemd/network/*.network
path-exclude /usr/lib/systemd/network/*.network.example
path-exclude /usr/bin/networkctl
path-exclude /etc/systemd/networkd.conf
path-exclude /usr/share/dbus-1/system.d/org.freedesktop.network1.conf
path-exclude /usr/share/dbus-1/system-services/org.freedesktop.network1.service
path-exclude /usr/share/polkit-1/actions/org.freedesktop.network1.policy
path-exclude /usr/share/polkit-1/rules.d/systemd-networkd.rules
path-exclude /usr/share/man/*/networkctl.1.gz
path-exclude /usr/share/man/*/systemd-networkd.8.gz
path-exclude /usr/share/man/*/systemd-networkd.service.8.gz
path-exclude /usr/share/man/*/systemd-networkd-wait-online.8.gz
path-exclude /usr/share/man/*/systemd-networkd-wait-online.service.8.gz
path-exclude /usr/share/man/*/systemd-networkd-wait-online@.service.8.gz
path-exclude /usr/share/man/*/systemd-network-generator.8.gz
path-exclude /usr/share/man/*/systemd-network-generator.service.8.gz
path-exclude /usr/share/man/*/networkd.conf.5.gz
path-exclude /usr/share/man/*/networkd.conf.d.5.gz
path-exclude /usr/share/man/*/systemd.network.5.gz
path-exclude /usr/share/man/*/systemd.netdev.5.gz
path-exclude /usr/share/man/*/org.freedesktop.network1.5.gz
path-exclude /usr/share/bash-completion/completions/networkctl
path-exclude /usr/share/zsh/vendor-completions/_networkctl

# systemd's System V compatibility: the generator that makes a unit of an
# init script, and the helper systemctl hands one to. No image has an init
# script (above).
path-exclude /usr/lib/systemd/system-generators/systemd-sysv-generator
path-exclude /usr/lib/systemd/systemd-sysv-install
path-exclude /usr/share/man/*/systemd-sysv-generator.8.gz

# systemd's debug shell, a root shell on tty9 without a password, which no
# atomos machine starts: the unit's file goes, and the hardening's mask of
# it and its claim stay as a second wall (decision 0337; the coordinator,
# 2026-12-26). A mask needs no file of the unit to hold.
path-exclude /usr/lib/systemd/system/debug-shell.service

# systemd-userdbd's part of sshd's configuration, its link in OpenSSH's own
# directory and the line of systemd-tmpfiles that lays the link again at
# every boot: it has sshd ask the user database for a person's keys, as
# root, read before the ssh module's policy, which keeps each account's
# keys in one file the image writes (decision 0317). The package's
# multiplexer stays, which every program asks for an account.
path-exclude /etc/ssh/sshd_config.d/20-systemd-userdb.conf
path-exclude /usr/lib/systemd/sshd_config.d/20-systemd-userdb.conf
path-exclude /usr/lib/tmpfiles.d/20-systemd-userdb.conf

# The example scripts of the packages' documentation -- each file whose
# first line names its interpreter, by its path or by a pattern that names
# such files alone in its package -- which teach how to set a machine up
# by hand, where an atomos machine is set up by its project. The rest of
# each package's documentation stays, its other examples too: nftables'
# rulesets and chrony's settings are read, not run.
path-exclude /usr/share/doc/adduser/examples/adduser.local
path-exclude /usr/share/doc/ca-certificates/examples/ca-certificates-local/debian/postrm
path-exclude /usr/share/doc/ca-certificates/examples/ca-certificates-local/debian/rules
path-exclude /usr/share/doc/mawk/examples/*
path-exclude /usr/share/doc/nftables/examples/ct_helpers.nft
path-exclude /usr/share/doc/nftables/examples/load_balancing.nft
path-exclude /usr/share/doc/nftables/examples/nat.nft
path-exclude /usr/share/doc/nftables/examples/overview.nft
path-exclude /usr/share/doc/nftables/examples/secmark.nft
path-exclude /usr/share/doc/nftables/examples/sets_and_maps.nft
path-exclude /usr/share/doc/nftables/examples/sysvinit/nftables.init
path-exclude /usr/share/doc/nftables/examples/workstation.nft
path-exclude /usr/share/doc/passwd/examples/passwd.expire.cron
path-exclude /usr/share/doc/ppp/examples/popp
path-exclude /usr/share/doc/ppp/examples/scripts/autopppd
path-exclude /usr/share/doc/ppp/examples/scripts/ipv6-down.sample
path-exclude /usr/share/doc/ppp/examples/scripts/ipv6-up.sample
path-exclude /usr/share/doc/ppp/examples/scripts/lcp_rtt_dump
path-exclude /usr/share/doc/ppp/examples/scripts/lcp_rtt_exporter
path-exclude /usr/share/doc/ppp/examples/scripts/plog
path-exclude /usr/share/doc/ppp/examples/scripts/poff
path-exclude /usr/share/doc/ppp/examples/scripts/pon
path-exclude /usr/share/doc/ppp/examples/userscripts-down
path-exclude /usr/share/doc/ppp/examples/userscripts-up
path-exclude /usr/share/doc/smartmontools/examples/Example*
path-exclude /usr/share/doc/socat/examples/*
path-exclude /usr/share/doc/util-linux/examples/getopt-example.bash
path-exclude /usr/share/doc/wireguard-tools/examples/dns-hatchet/apply.sh
path-exclude /usr/share/doc/wireguard-tools/examples/extract-handshakes/extract-handshakes.sh
path-exclude /usr/share/doc/wireguard-tools/examples/json/wg-json
path-exclude /usr/share/doc/wireguard-tools/examples/ncat-client-server/client-quick.sh
path-exclude /usr/share/doc/wireguard-tools/examples/ncat-client-server/client.sh
path-exclude /usr/share/doc/wireguard-tools/examples/ncat-client-server/server.sh
path-exclude /usr/share/doc/wireguard-tools/examples/reresolve-dns/reresolve-dns.sh
path-exclude /usr/share/doc/wireguard-tools/examples/synergy/synergy-client.sh
path-exclude /usr/share/doc/wireguard-tools/examples/synergy/synergy-server.sh

# Helpers no program of an image calls. OpenSSH's session clean-up, which
# only the example unit of its documentation runs; OpenSSL's Perl scripts of a certificate
# authority and a timestamp client, with their manual pages; libgcrypt's
# clean-up of stale libraries, which its package runs at an upgrade alone,
# and an image is installed whole (Q-319); groff's font generator, run by
# the makefile beside it when the PostScript fonts are made anew.
path-exclude /usr/lib/openssh/ssh-session-cleanup
path-exclude /usr/lib/ssl/misc
path-exclude /usr/lib/ssl/misc/*
path-exclude /usr/share/man/*/CA.pl.1ssl.gz
path-exclude /usr/share/man/*/tsget.1ssl.gz
path-exclude /usr/share/libgcrypt20
path-exclude /usr/share/libgcrypt20/*
path-exclude /usr/share/groff/*/font/devps/generate/afmname

# pam_namespace's script and its helper with the helper's unit: the module
# runs the script only for a directory its settings do not mark `noinit`,
# and every line atomos writes does (the memory module); the unit has no
# [Install], and only the package's script starts it, where systemd runs,
# which it does not in the build. The module itself stays.
path-exclude /etc/security/namespace.init
path-exclude /usr/sbin/pam_namespace_helper
path-exclude /usr/lib/systemd/system/pam_namespace.service

# man-db's cron jobs, where no image has cron: its index is made with the
# image, as above.
path-exclude /etc/cron.daily/man-db
path-exclude /etc/cron.weekly/man-db

# The packages' hooks of reportbug, which no image carries.
path-exclude /usr/share/bug
path-exclude /usr/share/bug/*

# The text logins on a console, systemd's: no atomos machine has one on any
# console -- a virtual terminal, a serial line, a hypervisor's console -- and
# is administered by SSH (the owner, D-20261226-1715). The getty generator
# that would start them is masked, logind starts none, and the units are
# not unpacked: the login on a virtual terminal and its alias, the serial
# line's, the console's and a container's, and Debian's that starts five
# where the bus is missing, with its link. And the target they are ordered
# before, Login Prompts by its description, which a boot would announce
# reached with no login there: in systemd 257's units only the logins name
# it and its forerunner, so both go with their directory of wants and the
# link that pulls the target in (roadmap M4.235).
path-exclude /usr/lib/systemd/system/getty@.service
path-exclude /usr/lib/systemd/system/autovt@.service
path-exclude /usr/lib/systemd/system/serial-getty@.service
path-exclude /usr/lib/systemd/system/console-getty.service
path-exclude /usr/lib/systemd/system/container-getty@.service
path-exclude /usr/lib/systemd/system/getty-static.service
path-exclude /usr/lib/systemd/system/getty.target.wants/getty-static.service
path-exclude /usr/lib/systemd/system/getty.target
path-exclude /usr/lib/systemd/system/getty-pre.target
path-exclude /usr/lib/systemd/system/getty.target.wants
path-exclude /usr/lib/systemd/system/multi-user.target.wants/getty.target

# And systemd's two other programs that would hold a console, which no atomos
# machine runs (the coordinator, 2026-12-27, on D-20261226-1715): its
# first-boot questions, which would ask for root's password on it were their
# condition ever met, and its storage target mode, which exports every disk
# over NVMe-TCP without authentication once anything reaches its target --
# each program, its unit, its link and its target.
path-exclude /usr/bin/systemd-firstboot
path-exclude /usr/lib/systemd/system/systemd-firstboot.service
path-exclude /usr/lib/systemd/system/sysinit.target.wants/systemd-firstboot.service
path-exclude /usr/lib/systemd/systemd-storagetm
path-exclude /usr/lib/systemd/system/systemd-storagetm.service
path-exclude /usr/lib/systemd/system/storage-target-mode.target

# And what is deliberately **kept**, against the answer of Docker's slim
# images: /usr/share/doc, /usr/share/man and /usr/share/info. An atomos machine is one
# where `man nft` works for somebody sitting at the console at three in the
# morning, and a few megabytes is not a reason to take that away.
";

/// What [`DPKG_SETTINGS`] is followed by: the kernel modules every image
/// blocks are not unpacked at all (`atomos_config::expectations::blocklist`, the owner,
/// 2026-12-20). Where the module tree is, under any release, and whatever
/// directory of it the module is in: dpkg's `*` takes a `/` as well.
const DPKG_BLOCKED_MODULES: &str = "\
# Kernel modules no atomos machine loads are not shipped either: dpkg leaves
# their files out of the kernel's package, and the kernel's postinst runs
# depmod over what it did unpack (the owner, 2026-12-20; Q-064, Q-074). The
# kernel refuses each by name as well, as defence in depth: module_blacklist=
# on its command line.
";

/// What follows the blocked modules: the bus policies of packages whose
/// names atomos's own policy covers whole.
const DPKG_REPLACED_BUS_POLICIES: &str = "\
# A package's policy for a name on the system bus that atomos's own policy
# covers whole is not unpacked: the bus merges every policy file into one
# set of rules and applies a group's or a user's after the default
# context's, so a package's grant would override atomos's denial.
# wpasupplicant's lets the group netdev call the supplicant; atomos's lets
# what drives the radio alone call it (decision 0243, point 9).
";

/// What [`DPKG_SETTINGS`] says next: the programs Debian ships set-user-ID,
/// set-group-ID or with file capabilities that nothing on an atomos machine
/// calls are not unpacked, with their manual pages and shell completions
/// ([`NO_CALLER`]).
const DPKG_NO_CALLER: &str = "\
# Programs Debian ships set-user-ID, set-group-ID or with file capabilities
# that nothing on an atomos machine calls are not shipped either (decision
# 0325): changing one's own name, shell, group, password or its ageing,
# host-based SSH authentication, D-Bus's activation helper for services
# systemd does not start, GStreamer's PTP clock. No file an image keeps
# raises a privilege; the build lays every other without the bits.
";

/// The programs with no caller on an atomos machine that a Debian package
/// ships set-user-ID, set-group-ID or with file capabilities (decision 0325,
/// roadmap M4.127), each with the paths that go with it: its other name,
/// its manual pages in every language (dpkg's `*` takes a `/` as well), its
/// shell completion and its PAM service, a configuration file dpkg leaves
/// out as any other.
///
/// - `su` (util-linux): root's claims open a login through `runuser`, and
///   no account has a password another could give;
/// - `passwd`, `chfn`, `chsh`, `gpasswd`, `chage`, `expiry` (passwd): no
///   account has a password or an expiry to change or read, and an
///   account's name, shell and groups are the project's to declare;
/// - `newgrp` and `sg` (login): no group has a password;
/// - `ssh-keysign` (openssh-client): host-based authentication is off;
/// - `dbus-daemon-launch-helper` (dbus): every service of the system bus is
///   started by systemd, which the image's audit holds;
/// - `gst-ptp-helper` (libgstreamer1.0-0): nothing asks for GStreamer's PTP
///   clock; its package's script gives it capabilities only where it is.
const NO_CALLER: &[&str] = &[
    "/usr/bin/su",
    "/usr/share/man/*/su.1.gz",
    "/usr/share/bash-completion/completions/su",
    "/etc/pam.d/su",
    "/etc/pam.d/su-l",
    "/usr/bin/passwd",
    "/usr/share/man/*/passwd.1.gz",
    "/etc/pam.d/passwd",
    "/usr/bin/chfn",
    "/usr/share/man/*/chfn.1.gz",
    "/etc/pam.d/chfn",
    "/usr/bin/chsh",
    "/usr/share/man/*/chsh.1.gz",
    "/etc/pam.d/chsh",
    "/usr/bin/gpasswd",
    "/usr/share/man/*/gpasswd.1.gz",
    "/usr/bin/chage",
    "/usr/share/man/*/chage.1.gz",
    "/usr/bin/expiry",
    "/usr/share/man/*/expiry.1.gz",
    "/usr/bin/newgrp",
    "/usr/share/man/*/newgrp.1.gz",
    "/usr/share/bash-completion/completions/newgrp",
    "/usr/bin/sg",
    "/usr/share/man/*/sg.1.gz",
    "/usr/lib/openssh/ssh-keysign",
    "/usr/share/man/*/ssh-keysign.8.gz",
    "/usr/lib/dbus-1.0/dbus-daemon-launch-helper",
    "/usr/lib/*/gstreamer1.0/gstreamer-1.0/gst-ptp-helper",
];

/// What follows the set-user-ID programs with no caller: OpenSSL's
/// configuration, which atomos writes whole ([`crate::openssl`]).
const DPKG_REPLACED_OPENSSL: &str = "\
# OpenSSL's configuration file, and Debian's link to it where its libssl
# reads it, are atomos's: one policy every program on the machine starts
# its TLS from, written from the cryptography standard (its section 3.5).
# The openssl package's own would take the policy back.
";

/// What follows OpenSSL's configuration: PAM's fallback service, which
/// atomos writes whole (`crate::memory`).
const DPKG_REPLACED_PAM_FALLBACK: &str = "\
# PAM's fallback service, read for every service without a stack of its
# own, is atomos's: it refuses, and says so (roadmap M4.353). Debian's, of
# libpam-runtime, would take a password by pam_unix for each such service.
";

/// What follows PAM's fallback service, before [`NOT_UNPACKED`].
const DPKG_REPLACED_UNITS: &str = "\
# A package's units, its System V script, and the helpers only they run,
# where atomos runs the service under a unit of its own: one description per
# program, and one unit of it in an image (the owner, 2026-12-23 07:20).
";

/// What of a package is not unpacked because a module runs its service under
/// a unit of its own: Unbound's (the `unbound` module's), as the resolver's
/// claim asks the running machine
/// ([`atomos_config::expectations::RESOLVER_NOT_UNPACKED`]). The package's
/// script still asks `deb-systemd-helper` to enable both of its units at the
/// install, before the module writes its own: it finds neither, says so once
/// each on the install's error output, which the script passes over, and
/// records nothing -- the build has nothing to take back; and it runs
/// `update-rc.d` only where the System V script is there (measurement 0225).
const NOT_UNPACKED: [&str; 5] = atomos_config::expectations::RESOLVER_NOT_UNPACKED;

/// What follows a package's replaced units: NetworkManager's script runner,
/// whose work atomos does itself ([`RUNNER_NOT_UNPACKED`]).
const DPKG_SCRIPT_RUNNER: &str = "\
# NetworkManager's script runner, nm-dispatcher, with its unit, the system
# bus's file that starts it by its name, its bus policy and its manual page:
# it runs, as root, the scripts packages put in NetworkManager's
# dispatcher.d, and no package the modules install puts one there -- the
# last were chrony's, and atomos keeps the time itself. NetworkManager asks
# for it over the bus at every change of a network all the same; with no
# file for the name, the bus answers at once that nothing provides it, and
# asks systemd nothing. What atomos does itself may leave the image (the
# owner, 2026-12-26 17:07).
";

/// What of `AppArmor`'s package dpkg is told (roadmap M4.9): the ABI the
/// profiles are written against taken back from `/etc/apparmor.d`'s filter,
/// and the rest of the package but what an image keeps of it
/// ([`crate::hardening::APPARMOR_KEPT`]) left out, each by its name
/// ([`crate::hardening::APPARMOR_NOT_UNPACKED`]).
const DPKG_APPARMOR: &str = "\
# AppArmor's own package, on an image where a system service's profile is
# enforced (roadmap M4.9; the coordinator, 2026-12-29): the parser, which the
# profiles' loader runs, the ABI the profiles are written against, and the
# functions its maintainer script reads as it configures the package. Its
# unit and the script it runs, which load every profile of the directory,
# its tools, the parser's settings, the features it would compile for
# without a kernel and its crash reporter's hook are not unpacked: the
# enforced profiles are loaded by one unit of atomos's own, compiled for the
# running kernel's features with the parser's defaults. The ABI's directory
# is taken back by its own name: dpkg keeps an excluded directory for an
# included path beneath it only where the include's text up to its first
# wildcard begins with the directory's, which `abi/4.0`'s does not, and the
# ABI's unpacking failed for want of it (2026-12-29).
path-include /etc/apparmor.d/abi
path-include /etc/apparmor.d/abi/4.0
";

/// What of `network-manager` is not unpacked: its script runner, as the
/// running machine's claims ask it
/// ([`atomos_config::expectations::DISPATCHER_NOT_UNPACKED`]). dpkg still
/// finishes the package, its script run (the `apt` test installs it), and
/// whatever the script enabled the image's preset decides, as for every
/// package (Q-398). NetworkManager's own unit names the runner in `Also=`,
/// which enables nothing that has no file.
const RUNNER_NOT_UNPACKED: [&str; 5] = atomos_config::expectations::DISPATCHER_NOT_UNPACKED;

/// What follows NetworkManager's script runner ([`RUNNER_NOT_UNPACKED`]),
/// before [`CLIENT_NOT_UNPACKED`].
const DPKG_REPLACED_CLIENTS: &str = "\
# A package's client of its daemon, where atomos's own client speaks the
# daemon's protocol: one client per protocol, and no program in an image
# that only stood in for it (decision 0313).
";

/// What of a package is not unpacked because atomos's own client speaks its
/// daemon's protocol: Debian's `unbound-control`, its certificates' script
/// and munin's plugin that runs it, as the resolver's claim asks the
/// running machine
/// ([`atomos_config::expectations::RESOLVER_CONTROL_NOT_UNPACKED`]). The
/// package's scripts start neither; the manual pages stay, as every
/// package's do.
const CLIENT_NOT_UNPACKED: [&str; 3] = atomos_config::expectations::RESOLVER_CONTROL_NOT_UNPACKED;

/// Everything dpkg is told: [`DPKG_SETTINGS`], then a `path-exclude` for
/// each blocked kernel module, one for each package's bus policy that
/// atomos's own replaces, one for each of [`NO_CALLER`], one for OpenSSL's
/// configuration and Debian's link to it, which atomos writes
/// ([`crate::openssl`]), one for PAM's fallback service, which atomos writes
/// too ([`DPKG_REPLACED_PAM_FALLBACK`]), one for each path of a package a
/// module's own unit takes the place of ([`NOT_UNPACKED`]), one for each of
/// NetworkManager's script runner ([`RUNNER_NOT_UNPACKED`]), `AppArmor`'s
/// ([`DPKG_APPARMOR`]), and one for each of a package's client atomos's own
/// client takes the place of ([`CLIENT_NOT_UNPACKED`]).
fn dpkg_settings() -> String {
    let mut settings = format!("{DPKG_SETTINGS}\n{DPKG_BLOCKED_MODULES}");
    for name in blocklist::names() {
        let _ = writeln!(settings, "path-exclude {MODULE_TREE}/*/{name}.ko*");
    }
    let _ = write!(
        settings,
        "\n{DPKG_REPLACED_BUS_POLICIES}path-exclude {}\n",
        crate::drivers::DEBIAN_S_SUPPLICANT_POLICY
    );
    let _ = write!(settings, "\n{DPKG_NO_CALLER}");
    for path in NO_CALLER {
        let _ = writeln!(settings, "path-exclude {path}");
    }
    settings.push('\n');
    settings.push_str(DPKG_REPLACED_OPENSSL);
    for path in [crate::openssl::CONFIGURATION, crate::openssl::DEBIAN_S_LINK] {
        let _ = writeln!(settings, "path-exclude {path}");
    }
    let _ = write!(
        settings,
        "\n{DPKG_REPLACED_PAM_FALLBACK}path-exclude {}\n",
        atomos_config::expectations::PAM_FALLBACK
    );
    settings.push('\n');
    settings.push_str(DPKG_REPLACED_UNITS);
    for path in NOT_UNPACKED {
        let _ = writeln!(settings, "path-exclude {path}");
    }
    let _ = write!(settings, "\n{DPKG_SCRIPT_RUNNER}");
    for path in RUNNER_NOT_UNPACKED {
        let _ = writeln!(settings, "path-exclude {path}");
    }
    let _ = write!(settings, "\n{DPKG_APPARMOR}");
    for path in crate::hardening::APPARMOR_NOT_UNPACKED {
        let _ = writeln!(settings, "path-exclude {path}");
    }
    settings.push('\n');
    settings.push_str(DPKG_REPLACED_CLIENTS);
    for path in CLIENT_NOT_UNPACKED {
        let _ = writeln!(settings, "path-exclude {path}");
    }
    settings
}

/// [`dpkg_settings`], worked out once: what [`left_out`] reads for every
/// path the extractor laid.
static DPKG_SAID: LazyLock<String> = LazyLock::new(dpkg_settings);

/// Where a kernel's modules are, by its release, as the trixie kernel ships
/// them.
pub(crate) const MODULE_TREE: &str = "/usr/lib/modules";

/// What turns off the cron half of the daily package update, past the point
/// where it already stops, for as long as the root holds `apt` -- a required
/// package, which nothing here runs.
///
/// `/etc/cron.daily/apt-compat` and `/etc/cron.daily/dpkg` are files the
/// `apt` and `dpkg` packages ship, and §12a says nothing a package ships is
/// deleted. Both end at once on a machine systemd runs, which every machine
/// this builds is — so they are inert even the day somebody installs `cron`.
/// Past that check `apt-compat` would read `APT::Periodic`, and every one of
/// those keys is zero here; `dpkg`'s reads nothing, and would back up a
/// database that is in a read-only image.
///
/// Neutralised rather than deleted, which is the pattern everywhere: a file that
/// was removed leaves an image that no longer matches the packages it says it
/// holds, and the reason it went is nowhere near where it was
/// ([Q-057](../../../docs/QUESTIONS.md)).
const APT_SETTINGS: &str = "\
// How apt would behave on a machine this project built. Written by atomos
// (Q-055); apt runs on no path of the build's, and nothing on the machine
// runs it either.

// No log of apt's own: everything logs to the journal.
Dir::Log::Terminal \"\";
Dir::Log::History \"\";
Dir::Log::Planner \"\";

// Nothing periodic. The cron script the apt package ships is still there --
// nothing a package ships is deleted (§12a) -- and ends at once where systemd
// runs; past that it reads these keys, and zero is what it treats as
// \"never\". An image updates by being replaced, so a daily fetch could
// achieve nothing even if there were somewhere to put the result.
APT::Periodic::Enable \"0\";
APT::Periodic::Update-Package-Lists \"0\";
APT::Periodic::Download-Upgradeable-Packages \"0\";
APT::Periodic::Unattended-Upgrade \"0\";
APT::Periodic::AutocleanInterval \"0\";
";

/// A binary package's name, as Debian policy (5.6.1) has one -- and so never
/// empty: what the package facility is handed, made only by
/// [`Package::named`], which refuses anything else before a step runs into
/// it as an index that names no such package.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Package(String);

/// The packages no image carries, each with why: what atomos does itself,
/// whose tools in an image would be a second way beside its own.
pub const REFUSED: &[(&str, &str)] = &[(
    "tpm2-tools",
    "the TPM is reached through atomos's own binding of the TPM Software Stack, atomos-tss2, \
     behind atomos_cryptography::tpm (decision 0422; roadmap M3.309), never by its tools",
)];

impl Package {
    /// The package named `name`.
    ///
    /// # Errors
    ///
    /// [`Error::Unsupported`] for a name Debian's policy does not allow, the
    /// empty one first among them, and for a package no image carries
    /// ([`REFUSED`]): what the caller derived it from is wrong, and the
    /// build stops there, naming it.
    pub fn named(name: &str) -> Result<Self, Error> {
        if let Some((_, why)) = REFUSED.iter().find(|(refused, _)| *refused == name) {
            return Err(Error::Unsupported {
                module: ID,
                problem: format!("installing {name:?}: no image carries it -- {why}"),
            });
        }
        if atomos_debian::name::allowed(name) {
            return Ok(Self(name.to_owned()));
        }
        Err(Error::Unsupported {
            module: ID,
            problem: format!(
                "installing {name:?}: not a Debian package name -- at least two characters of \
                 a-z, 0-9, plus, hyphen and dot, starting with a letter or digit"
            ),
        })
    }

    /// The name, as the archive's index has it.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// What a caller asks for.
///
/// The rich face (§5b): the packages, and room for what a package module will
/// need next — holding a version back, taking something out — without a caller
/// ever being able to ask for the standards above to be dropped.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Request {
    /// What to install, by name. Sorted and deduplicated before anything runs,
    /// so that two configurations asking for the same set do the same work.
    packages: Vec<Package>,
}

impl Request {
    /// A request for the packages `names` name: none, one, or many.
    ///
    /// # Errors
    ///
    /// As [`Package::named`], for the first name that is none.
    pub fn of<Name: AsRef<str>>(names: impl IntoIterator<Item = Name>) -> Result<Self, Error> {
        let packages = names
            .into_iter()
            .map(|name| Package::named(name.as_ref()))
            .collect::<Result<_, _>>()?;
        Ok(Self { packages })
    }

    /// What `step` declared it installs ([`installing`]), as its run asks
    /// for it: the names the plan looked up in the archive's index before any
    /// step ran (Q-090), and never a second list beside them that could say
    /// something else.
    ///
    /// # Errors
    ///
    /// As [`Request::of`].
    pub fn declared(step: &Step) -> Result<Self, Error> {
        Self::of(&step.installs)
    }

    /// The packages asked for, as they were asked.
    #[must_use]
    pub fn packages(&self) -> &[Package] {
        &self.packages
    }
}

/// A step that installs packages, as the plan sees it (Q-106).
///
/// It runs programs, and a program can write anywhere. What those programs
/// read of other steps' work is declared rather than watched -- nothing short
/// of tracing them could see it -- and it is two things: the release, and
/// dpkg's status, which the extractor reads to know what is installed
/// already. Not the account databases: a package that adds a system user
/// reads them to choose its ids, and what it reads there is the base's and
/// the packages' own -- the accounts' composer adds every declared account
/// after the last program has run (roadmap M3.207). Not the files
/// other steps write for the machine: a package's scripts do not read the
/// machine's name or its timezone, and taking them to would put every cheap
/// step an operator edits in front of every expensive one.
///
/// And which packages it installs, by name, so that every name of every step
/// is looked up in the archive's index before any step runs (Q-090). A step
/// that installs something it did not name here installs it unchecked, which
/// the contract test in `tests/installs.rs` refuses for every module.
///
/// And how much dpkg's runs may write besides what the packages weigh,
/// which the engine adds (Q-308): [`crate::rooms::INSTALLS`]. A step that
/// runs more than dpkg says its own room after this.
#[must_use]
pub fn installing<Name: Into<String>>(
    step: Step,
    packages: impl IntoIterator<Item = Name>,
) -> Step {
    ["usr/lib/os-release", status::RELATIVE].into_iter().fold(
        step.writes_anything()
            .bounded(crate::rooms::INSTALLS)
            .installs(packages),
        |step, path| step.reads(Place::path(path)),
    )
}

/// Install packages into the image.
///
/// The interface other modules call (§5a). The extractor works out what
/// installing them into the image installs -- each package not there yet,
/// or there older than the indexes name, and what it needs -- fetches it and
/// orders it; dpkg installs it, in the sandbox.
///
/// # Errors
///
/// [`Error::Sandboxed`] if the extractor or dpkg refused or there was nowhere
/// to run it, [`Error::Tree`] if the image would not take this module's files.
pub fn install(build: &mut Build<'_>, request: &Request) -> Result<(), Error> {
    let mut packages: Vec<String> = request
        .packages
        .iter()
        .map(|package| package.as_str().to_owned())
        .collect();
    packages.sort_unstable();
    packages.dedup();
    if packages.is_empty() {
        return Ok(());
    }
    as_the_packages(build, Doing::Installing(&packages))
}

/// Lay a root filesystem of `variant` into the tree `build` holds, which has
/// nothing yet: the Debian packages the variant starts from, and what they
/// need, at the archive's state ([`ROOT`]) -- [`Variant::Required`] what
/// every image starts from, and every environment a recipe is built in
/// (decision 0056, Q-400); [`Variant::Essential`] the least a Debian
/// environment is laid of (`atomos_engine::environment`).
///
/// The extractor lays the essential packages' files, as their `data.tar`
/// has them less what dpkg's filters leave out (`DPKG_SETTINGS`), so that
/// dpkg can run at all; dpkg then installs those same
/// packages over them in one call that takes no dependency for granted --
/// each one's files are there -- and the rest in batches after them. What
/// the extractor laid that dpkg did not install -- nothing, for a set dpkg
/// installs whole -- is taken away again: the root is dpkg's.
///
/// # Errors
///
/// As [`install`].
pub fn lay(build: &mut Build<'_>, variant: Variant) -> Result<(), Error> {
    as_the_packages(build, Doing::Laying(variant))
}

/// Lay an environment into the tree `build` holds, which has nothing yet:
/// Debian's root of `variant` ([`lay`]) with `packages` installed into it
/// ([`install`]) -- a Debian environment (`atomos_modulekit::facility::Lay`):
/// what atomos's own image programs are built in (decision 0045), and what a
/// recipe of the build facility is built in (decision 0056). Never an
/// image's: an image's root is its own step's, and what it installs each
/// module's.
///
/// # Errors
///
/// A name that is no package's ([`Request::of`]), and as [`install`].
pub fn lay_environment(
    build: &mut Build<'_>,
    variant: Variant,
    packages: &[String],
) -> Result<(), Error> {
    lay(build, variant)?;
    install(build, &Request::of(packages)?)
}

/// A Debian environment with `named` installed, laid by
/// [`lay_environment`] -- the one store's copy, where an earlier build kept
/// one of the same packages ([`Facility::kept_environment`]), kept under
/// this module's epoch: what OpenZFS's and the XDP program's recipes are
/// built in, and the sysroot's part of the base line
/// (`atomos-manual-build`).
///
/// # Errors
///
/// As [`Facility::kept_environment`].
pub fn kept_environment(
    facility: &dyn Facility,
    named: &[String],
) -> Result<(Rootfs, atomos_modulekit::facility::Made), Error> {
    facility.kept_environment((named, &[(ID, crate::epochs::of(ID))]), &lay_environment)
}

/// A package atomos built itself (decision 0056): its bytes, what its
/// control file says it is, and the source it was built from.
///
/// Made only by [`Local::written`], from the very [`deb::Control`] its
/// control file is written from: the name, version and architecture the
/// build's record names it by are what dpkg reads in it, and its file name
/// follows from them -- never the other way round.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Local {
    /// `Package`, as its control file gives it.
    name: String,
    /// `Version`, as its control file gives it, the epoch included.
    version: String,
    /// `Architecture`, as its control file gives it.
    architecture: String,
    /// The package.
    deb: Vec<u8>,
    /// The address of the source it was built from, which the module that
    /// built it pins by its digest: what the build's record names it by, in
    /// place of an address in the archive.
    source: String,
}

impl Local {
    /// The package [`deb::written`] makes of `control`, `scripts` and
    /// `tree`, dated `mtime`, built from `source`.
    ///
    /// # Errors
    ///
    /// As [`deb::written`].
    pub fn written(
        (control, scripts): (&deb::Control, &deb::Scripts),
        tree: &Rootfs,
        mtime: u64,
        source: impl Into<String>,
    ) -> Result<Self, deb::Error> {
        Ok(Self {
            deb: deb::written(control, scripts, tree, mtime)?,
            name: control.package.clone(),
            version: control.version.clone(),
            architecture: control.architecture.clone(),
            source: source.into(),
        })
    }

    /// Its file name, as dpkg names one:
    /// `<name>_<version>_<architecture>.deb`, the version without its epoch.
    #[must_use]
    pub fn file(&self) -> String {
        let version = self
            .version
            .split_once(':')
            .map_or(self.version.as_str(), |(_, upstream)| upstream);
        format!("{}_{version}_{}.deb", self.name, self.architecture)
    }

    /// The package's bytes.
    #[must_use]
    pub fn deb(&self) -> &[u8] {
        &self.deb
    }
}

/// Install a package atomos built, as Debian's are installed: by dpkg, in the
/// sandbox, under the standards above, its maintainer scripts run and the
/// file it came in taken away again. What it depends on is the caller's to
/// have installed first, by [`install`], so that every package from the
/// archive is one a verified index names. What the build's record names it
/// by -- its name, version and architecture as its control file gives them,
/// the SHA-256 of its file and the source it was built from -- is noted
/// beside the image ([`Rootfs::note_built`]), as no index names it (Q-084).
///
/// # Errors
///
/// [`Error::Unsupported`] for a package that names no source, and as
/// [`install`].
pub fn install_local(build: &mut Build<'_>, local: &Local) -> Result<(), Error> {
    if local.source.is_empty() {
        return Err(Error::Unsupported {
            module: ID,
            problem: format!(
                "{}, which atomos built, names no source it was built from",
                local.file()
            ),
        });
    }
    as_the_packages(build, Doing::Unpacking(local))?;
    build.image.note_built(Built {
        name: local.name.clone(),
        version: local.version.clone(),
        architecture: local.architecture.clone(),
        sha256: atomos_hexadecimal::encode(atomos_cryptography::digest::content(&local.deb)),
        source: local.source.clone(),
    });
    Ok(())
}

/// What dpkg is asked to do.
#[derive(Debug, Clone, Copy)]
enum Doing<'a> {
    /// Lay a root of this variant: [`lay`].
    Laying(Variant),
    /// Install these, sorted and each once.
    Installing(&'a [String]),
    /// Install this package atomos built.
    Unpacking(&'a Local),
}

impl Doing<'_> {
    /// What it is, as a message says it.
    fn said(self) -> String {
        match self {
            Self::Laying(Variant::Essential) => {
                "laying the root: Debian's essential packages".to_owned()
            }
            Self::Laying(Variant::Required) => {
                "laying the root: Debian's essential and required packages".to_owned()
            }
            Self::Installing(packages) => format!("installing {}", packages.join(", ")),
            Self::Unpacking(local) => {
                format!("installing {BUILT}/{}, which atomos built", local.file())
            }
        }
    }
}

/// [`with_dpkg`], with what it writes recorded as the packages' side of the
/// step rather than as the calling module's.
fn as_the_packages(build: &mut Build<'_>, doing: Doing<'_>) -> Result<(), Error> {
    // What this does -- the package manager's configuration, the sandbox, the
    // residue it tidies afterwards -- is the packages' side of the step, which
    // every module that installs anything shares. What the calling module
    // writes itself is what it answers for (§11c), and that stays recorded.
    let before = build.image.by_modules().clone();
    let done = with_dpkg(build, doing);
    build.image.by_modules_as_before(before);
    done
}

/// What it says at debug as it runs dpkg, what for in its [`DPKG_WORK`]
/// field.
const DPKG_RUN: &str = "dpkg run";

/// What dpkg is run for: laying the root, or installing packages.
const DPKG_WORK: FieldName = FieldName::new("ATOMOS_DPKG_WORK");

/// A path of the image, taken away or out.
const PATH: FieldName = FieldName::new("ATOMOS_PATH");

/// Why a path of the image was taken away.
const REASON: FieldName = FieldName::new("ATOMOS_REASON");

/// Run dpkg for `doing`, with every write recorded as a module's.
fn with_dpkg(build: &mut Build<'_>, doing: Doing<'_>) -> Result<(), Error> {
    atomos_journal::event!(
        Debug,
        fields = &[(DPKG_WORK, doing.said().as_str())],
        DPKG_RUN
    );
    let refused = |refusal: Refusal| Error::sandboxed(ID, doing.said(), refusal);
    // Where the tree is before anything of this run is laid: what changed
    // after it of the units' directory is the units this run's packages
    // ship -- the essential ones the extractor lays for the root among
    // them, which dpkg then installs over unchanged.
    let before = build.image.mark();
    // Before anything runs: how a package is installed is this project's
    // decision, and a `path-exclude` that is not there yet when dpkg runs
    // has not decided what a package contains.
    settings(build)?;
    // The vendors' `tmpfiles.d` files no image applies, left out by
    // systemd's own way before any package brings them -- and before any
    // package's script runs `systemd-tmpfiles --create` (`crate::tmpfiles::mask`).
    crate::tmpfiles::mask(build.image)?;

    // What the image holds at every path anybody is guarding, before somebody
    // else's software is let near it. See `taken`.
    let ours = guarded(build);

    // dpkg reaches no network (§15.5). The extractor says what to install,
    // the build fetches each file, held to the hash the verified index
    // names, and hands it over where dpkg is told to look: the dpkg step's,
    // which alone runs dpkg. For the root, the essential packages' files
    // are laid first -- less what dpkg's own filters keep out of a package
    // it unpacks.
    let installation = match doing {
        Doing::Unpacking(local) => Installation::built(build, &local.file(), &local.deb),
        Doing::Installing(names) => Installation::resolved(build, names),
        Doing::Laying(variant) => Installation::root(build, variant),
    }
    .map_err(refused)?;
    filtered(build.image, installation.laid())?;
    // dpkg's database, empty, where there is none yet -- before the root's
    // first run, as debootstrap begins one: no package ships it.
    if !build.image.exists(status::PATH) {
        build
            .image
            .write(status::PATH, b"", 0o644)
            .map_err(|source| Error::tree(ID, format!("writing {}", status::PATH), source))?;
    }
    // What the root keeps running of what its packages enable, said before
    // they are installed, so that it is what their units are applied
    // against: systemd's own, and the root's (Q-398).
    if matches!(doing, Doing::Laying(_)) {
        for shipped in &crate::systemd::OWN {
            crate::systemd::presets::decide_shipped(build.image, crate::systemd::ID, shipped)?;
        }
        for shipped in &ROOT_UNITS {
            crate::systemd::presets::decide_shipped(build.image, ID, shipped)?;
        }
    }
    // No service starts while dpkg runs, and nothing of it stays (M15.30).
    build
        .image
        .write(POLICY, POLICY_SAYS.as_bytes(), 0o755)
        .map_err(|source| Error::tree(ID, format!("writing {POLICY}"), source))?;
    // The image is what dpkg left, and what changed is what the filesystem it
    // ran on recorded -- so that the step's cached layer holds what this
    // step did and not a copy of a root filesystem.
    // Every package the step asks for may be installed already: then dpkg
    // is asked that none is half-installed, which is what the step stands
    // on, and the step has run its program as every package step does.
    #[expect(
        clippy::disallowed_methods,
        reason = "the package module alone runs the dpkg step, around it the standards every install keeps (§15.5, §7a rule 17)"
    )]
    let installed = installation.installed(build.sandbox, build.image);
    installed.map_err(refused)?;
    // What the extractor laid is dpkg's now, or goes.
    not_installed(build.image, installation.laid())?;

    // A plain package brings programs, and a service runs only through a
    // module (Q-398): the preset applied to the units this run's packages
    // ship, as `systemctl preset` applies it, whoever asked for the
    // packages -- what a script enabled and no line enables loses its
    // links. A module that runs a unit decides and enables it after its
    // install.
    let changed = changed_since(build.image, before)?;
    let shipped = shipped_since(build.image, &changed);
    crate::systemd::presets::apply(build.image, &shipped)?;
    // And what a script enabled for every person's service manager, where
    // the image has no preset: taken back, a module enabling what it runs.
    crate::systemd::presets::take_back_for_people(build.image, &changed)?;

    // What a maintainer script made for the machine it believed it was on
    // -- a key, a certificate, an identity -- it made for the sandbox, which
    // is not a machine: the same in every image built from this
    // configuration. Taken out after every run, whoever asked for the
    // package, and what the machine needs of it made there at its start
    // (`crate::machine_unique`).
    crate::machine_unique::forget(build.image)?;

    logs_no_package_ships(build.image)?;
    for path in NOT_SHIPPED.iter().chain(CREATED_ON_THE_TARGET) {
        build
            .image
            .remove(path)
            .map_err(|source| Error::tree(ID, format!("taking {path} back out"), source))?;
    }
    for directory in EMPTIED {
        empty(build.image, directory)?;
    }
    to_nowhere(build.image)?;

    // Last, so that what this module takes back out is not reported as
    // something a package put there: the question nobody was asking until a
    // keymap disappeared.
    taken(build, &ours, doing)
}

/// What a run changed: the paths changed in `image` since `before`, as the
/// image keys them.
///
/// # Errors
///
/// [`Error::Unsupported`] for a mark of another tree, of which nothing can
/// be said.
fn changed_since(
    image: &Rootfs,
    before: atomos_modulekit::rootfs::Mark,
) -> Result<BTreeSet<String>, Error> {
    image.since(before).ok_or_else(|| Error::Unsupported {
        module: ID,
        problem: "the tree dpkg ran on is not the one the units were looked at in".to_owned(),
    })
}

/// The units a run decides: each unit file in the vendor's directory --
/// not in one below it -- among `changed`, the paths the run changed, and
/// each unit a link under `/etc/systemd/system` made since points at, by its
/// file's name, as `systemctl preset` is handed them.
fn shipped_since(image: &Rootfs, changed: &BTreeSet<String>) -> BTreeSet<String> {
    let vendor = format!("{}/", crate::systemd::PACKAGED.trim_start_matches('/'));
    // A unit's file or a link to one, not a drop-in's directory, and not
    // what dpkg left out of a package.
    let a_unit = |path: &String| {
        image
            .entries()
            .get(path)
            .is_some_and(|entry| !matches!(entry.content, Content::Directory))
    };
    let shipped = changed
        .iter()
        .filter(|path| a_unit(path))
        .filter_map(|path| path.strip_prefix(&vendor))
        .filter(|name| !name.contains('/') && name.contains('.'))
        .map(str::to_owned);
    // And the units a link made since names, whoever shipped them: a
    // script that enables a unit another package brought, before or in
    // this run, has its link decided as well. By what the link points at,
    // a unit's file; a mask is no link that starts anything.
    let links = format!("{}/", crate::systemd::DIRECTORY.trim_start_matches('/'));
    let linked = changed
        .iter()
        .filter(|path| path.starts_with(&links))
        .filter_map(
            |path| match image.entries().get(path).map(|entry| &entry.content) {
                Some(Content::Symlink(target)) if target != "/dev/null" => {
                    target.rsplit('/').next().map(str::to_owned)
                }
                _ => None,
            },
        );
    shipped.chain(linked).collect()
}

/// Take away what the extractor laid that dpkg's filters -- the
/// `path-exclude` and `path-include` lines of [`dpkg_settings`] -- keep out
/// of a package, before dpkg runs: dpkg leaves out of what it unpacks what
/// they exclude, but leaves a file already there as it is, and lists it as
/// the package's all the same. A directory goes only where nothing is left in
/// it, as dpkg keeps one an included file is in.
fn filtered(image: &mut Rootfs, laid: &[String]) -> Result<(), Error> {
    let out: Vec<&String> = laid
        .iter()
        .filter(|path| left_out(&format!("/{path}")))
        .collect();
    taken_away(image, out, "left out of a package by dpkg's filters")
}

/// What it says at debug of each path it takes away ([`taken_away`]), the
/// path in its [`PATH`] field and why in its [`REASON`] field.
const PACKAGE_PATH_TAKEN_AWAY: &str = "a path taken away";

/// Take `paths` out of `image`, the deepest first, so that a directory is
/// empty by the time it is looked at: a directory only where nothing is left
/// in it, and a path that is not there passed over. `why` is said of each.
#[expect(
    clippy::disallowed_methods,
    reason = "what dpkg's filters keep out of a package, or no package installs, is taken away as the package manager would leave it, systemd's directories included (ci/owners.tsv)"
)]
fn taken_away(image: &mut Rootfs, mut paths: Vec<&String>, why: &str) -> Result<(), Error> {
    paths.sort_by_key(|path| std::cmp::Reverse(path.matches('/').count()));
    for path in paths {
        let under = format!("{path}/");
        let occupied = image
            .entries()
            .range(under.clone()..)
            .next()
            .is_some_and(|(next, _)| next.starts_with(&under));
        if occupied || !image.entries().contains_key(path) {
            continue;
        }
        atomos_journal::event!(
            Debug,
            fields = &[(PATH, format!("/{path}").as_str()), (REASON, why)],
            PACKAGE_PATH_TAKEN_AWAY
        );
        // In or above systemd's directories or the kernel's, which no
        // module's removal reaches, what dpkg would have left out goes as
        // dpkg leaves it out: the package manager's work, not a module's
        // decision.
        match image.remove(&format!("/{path}")) {
            Err(atomos_modulekit::rootfs::Error::Reserved { .. }) => image
                .undergo(std::slice::from_ref(path), Vec::new())
                .map(|()| 0),
            removed => removed,
        }
        .map_err(|source| Error::tree(ID, format!("taking /{path} away"), source))?;
    }
    Ok(())
}

/// Whether dpkg, under the filters this module writes
/// (`/etc/dpkg/dpkg.cfg.d/99-atomos`), leaves `path` -- absolute, as dpkg
/// names one -- out of a package it unpacks: the last of its filters that
/// matches decides, by `fnmatch(3)` with no flags (`atomos_fnmatch`), whose
/// `*` takes a `/` too, and a path none matches is kept (`dpkg(1)`,
/// `--path-exclude`). What `dpkg --verify` says is missing from a root this
/// module laid is such a path, and only such a one.
#[must_use]
pub fn left_out(path: &str) -> bool {
    DPKG_SAID
        .lines()
        .filter_map(|line| {
            line.strip_prefix("path-exclude ")
                .map(|glob| (glob, true))
                .or_else(|| line.strip_prefix("path-include ").map(|glob| (glob, false)))
        })
        .rfind(|(glob, _)| {
            atomos_fnmatch::matches_bytes(glob.as_bytes(), path.as_bytes(), Flags::NONE)
        })
        .is_some_and(|(_, excluded)| excluded)
}

/// Take away what the extractor laid and no package's list names once dpkg
/// has run: a directory only where nothing is left in it. dpkg installs
/// every package laid, so for a root this is nothing -- said in code, so
/// that what an image holds is what dpkg's database says it holds.
fn not_installed(image: &mut Rootfs, laid: &[String]) -> Result<(), Error> {
    if laid.is_empty() {
        return Ok(());
    }
    let listed: BTreeSet<String> = image
        .entries()
        .iter()
        .filter(|(path, _)| {
            path.strip_prefix(SHIPPED_LISTS)
                .and_then(|name| name.strip_suffix(".list"))
                .is_some_and(|package| !package.contains('/'))
        })
        .filter_map(|(_, entry)| match &entry.content {
            Content::File(list) => std::str::from_utf8(list).ok(),
            _ => None,
        })
        .flat_map(str::lines)
        .map(|line| line.trim_start_matches('/').to_owned())
        .collect();
    let unlisted: Vec<&String> = laid.iter().filter(|path| !listed.contains(*path)).collect();
    taken_away(image, unlisted, "laid for dpkg and installed by no package")
}

/// Where every package keeps the list of the files it ships.
const SHIPPED_LISTS: &str = "var/lib/dpkg/info/";

/// Where logs are kept, which on this machine is the journal's alone.
const LOGS: &str = "var/log/";

/// What it says at debug of each log file no package ships that it takes
/// out ([`logs_no_package_ships`]), the file in its [`PATH`] field.
const LOG_FILE_TAKEN_OUT: &str = "a log file no package ships taken out";

/// Take out every file under `/var/log` that no package ships: what a
/// maintainer script made there at install. Among them the three login
/// records `base-files`' script makes (Q-145), `wtmp`, `btmp` and `lastlog`
/// -- what writes them, `agetty`, `login`, `systemd-update-utmp`, writes only
/// into a file that is there -- and nginx-common's `access.log` and
/// `error.log`, empty, for a daemon that on this machine logs to the journal
/// (found on the test laptop, 2026-12-09). Everything logs to the journal
/// (CONTRIBUTING §12d), and a file beside it is a log nobody keeps, or a
/// record of the sandbox. A file a package ships stays (§12a), and so do the
/// links of [`TO_NOWHERE`], which are no files, and [`A_LOG_THAT_STAYS`].
fn logs_no_package_ships(image: &mut Rootfs) -> Result<(), Error> {
    let shipped: BTreeSet<&str> = image
        .entries()
        .iter()
        .filter(|(path, _)| {
            path.strip_prefix(SHIPPED_LISTS)
                .and_then(|name| name.strip_suffix(".list"))
                .is_some_and(|package| !package.contains('/'))
        })
        .filter_map(|(_, entry)| match &entry.content {
            Content::File(list) => std::str::from_utf8(list).ok(),
            _ => None,
        })
        .flat_map(str::lines)
        .collect();
    let made: Vec<String> = image
        .entries()
        .iter()
        .filter(|(path, entry)| {
            path.starts_with(LOGS)
                && matches!(entry.content, Content::File(_))
                && !shipped.contains(format!("/{path}").as_str())
                && format!("/{path}") != A_LOG_THAT_STAYS
        })
        .map(|(path, _)| format!("/{path}"))
        .collect();
    for path in made {
        atomos_journal::event!(Debug, fields = &[(PATH, path.as_str())], LOG_FILE_TAKEN_OUT);
        image
            .remove(&path)
            .map_err(|source| Error::tree(ID, format!("taking {path} back out"), source))?;
    }
    Ok(())
}

/// Say how `dpkg` behaves here, and how `apt` would.
///
/// Before the first install rather than after: a `path-exclude` that is not
/// there when `dpkg` runs has not decided what the package contains.
fn settings(build: &mut Build<'_>) -> Result<(), Error> {
    to_nowhere(build.image)?;
    for (path, contents) in [
        (DPKG_CONFIGURATION, dpkg_settings()),
        (APT_CONFIGURATION, APT_SETTINGS.to_owned()),
    ] {
        systemfile::install(
            build.image,
            &SystemFile {
                path: path.to_owned(),
                contents,
                because: "how a package is installed is this project's decision (Q-055)".to_owned(),
            },
        )?;
    }
    Ok(())
}

/// Make each of [`TO_NOWHERE`] a link to `/dev/null`, whatever is there.
fn to_nowhere(image: &mut Rootfs) -> Result<(), Error> {
    for path in TO_NOWHERE {
        image
            .remove(path)
            .and_then(|_| image.link(path, NOWHERE))
            .map_err(|source| Error::tree(ID, format!("making {path} a log of nothing"), source))?;
    }
    Ok(())
}

/// What the image holds at every path this build is guarding.
///
/// Both halves of "ours": what earlier steps wrote, which the build records
/// (§12), and what *this* step has written so far — a module that writes a
/// file and then installs a package is the case that started this, and its
/// own file is not in the record yet.
/// Only paths that are **there**: a path an earlier step took away is not one
/// this project is holding, and a package putting something back where we
/// removed something is not a configuration being overwritten.
fn guarded(build: &Build<'_>) -> BTreeMap<String, Entry> {
    build
        .written
        .guarded()
        .into_iter()
        .map(str::to_owned)
        .chain(
            // What modules have written in this step so far -- not what an
            // earlier run of the sandbox in it brought, which is the
            // packages' work rather than a module's decision.
            build
                .image
                .by_modules()
                .iter()
                // A path its module declared replaceable is expected to go,
                // whether an earlier step wrote it or this one did.
                .filter(|path| build.written.permitted_by(path).is_none())
                .cloned(),
        )
        .filter_map(|path| {
            let held = build.image.entries().get(&path)?.clone();
            Some((path, held))
        })
        .collect()
}

/// Refuse a build in which a package replaced one of our files.
///
/// Not a warning: an image whose configuration was quietly overwritten is an
/// image that does something other than what its file says, and the whole
/// point of a build that stops is that somebody finds out while they are still
/// looking at it (§12).
fn taken(build: &Build<'_>, ours: &BTreeMap<String, Entry>, doing: Doing<'_>) -> Result<(), Error> {
    for (path, before) in ours {
        // What this module corrects after every run is this module's own doing
        // and not a package's: the machine identity a maintainer script made,
        // and the things a system with no package manager never reads.
        if corrected(path, before) {
            continue;
        }
        if build.image.entries().get(path) == Some(before) {
            continue;
        }
        // A path this step wrote itself is not in the record; one that is
        // names the module that will be surprised.
        let whose = build.written.guards(path).map_or_else(
            || "this step".to_owned(),
            |module| format!("the {module} module"),
        );

        return Err(Error::Unsupported {
            module: ID,
            problem: format!(
                "{} replaced /{path}, which {whose} wrote. A package that takes one of this \
                 project's files leaves an image that does something other than what its \
                 configuration says, and nothing else would have noticed. Either write what the \
                 package expects to find there, or -- if losing it is genuinely expected -- say \
                 so in that module's `replaceable`, where the next reader will ask why",
                doing.said()
            ),
        });
    }
    Ok(())
}

/// Take every file and link beneath `directory` out, and leave every directory.
fn empty(image: &mut Rootfs, directory: &str) -> Result<(), Error> {
    let files: Vec<String> = image
        .entries()
        .iter()
        .filter(|(path, entry)| beneath(directory, path) && entry.content != Content::Directory)
        .map(|(path, _)| format!("/{path}"))
        .collect();
    for path in files {
        image
            .remove(&path)
            .map_err(|source| Error::tree(ID, format!("emptying {directory}"), source))?;
    }
    Ok(())
}

/// Whether `path`, as the tree names it, lies strictly beneath `root`.
fn beneath(root: &str, path: &str) -> bool {
    path.strip_prefix(root.trim_start_matches('/'))
        .is_some_and(|rest| rest.starts_with('/'))
}

/// Whether this module rewrites or removes a path, which held `before`, after
/// every run.
fn corrected(path: &str, before: &Entry) -> bool {
    let under = |root: &str| path == root.trim_start_matches('/') || beneath(root, path);
    crate::machine_unique::corrects(path)
        || NOT_SHIPPED.iter().any(|root| under(root))
        || TO_NOWHERE.iter().any(|root| under(root))
        || (before.content != Content::Directory && EMPTIED.iter().any(|root| beneath(root, path)))
        || CREATED_ON_THE_TARGET.iter().any(|root| under(root))
}

/// What the one step this module contributes does, as the plan and the
/// build's log say it (Q-375).
pub const ROOT: &str = "Lay the root filesystem: Debian's essential and required packages";

/// The input that tells that step from anything else: there is no other.
const LAYING: &str = "root";

/// The module itself, for the registry.
///
/// One step of its own, in every image: [`ROOT`]. Nothing else in the
/// configuration says "install a package" -- the `packages` block says what
/// a system needs, and that module calls this one (§5a).
#[derive(Debug)]
pub struct Apt;

impl Module for Apt {
    fn id(&self) -> ModuleId {
        ID
    }

    /// What the root keeps running of what its own packages enable:
    /// [`ROOT_UNITS`].
    fn package_units(&self) -> &'static [&'static str] {
        &ROOT_UNIT_NAMES
    }

    /// Debian's archive, as this module installs from it: the release files
    /// of the release atomos builds on, its updates and its security suite,
    /// the indexes of every component for this architecture, and Debian's
    /// archive keyring, which this module carries (§13, Q-079).
    fn upstream(&self) -> Option<Upstream> {
        let suite = atomos_config::debian::RELEASE;
        let indexes: Vec<String> = COMPONENTS
            .split_whitespace()
            .map(|component| format!("{component}/binary-amd64/Packages"))
            .collect();
        let release = |archive: &str, suite: String| Release {
            path: format!("{archive}/dists/{suite}/InRelease"),
            indexes: indexes.clone(),
        };
        Some(Upstream {
            source: format!(
                "Debian's archive: {suite}, {suite}-updates and {suite}-security, for amd64"
            ),
            asking: Ok(Archive {
                keyring: KEYRING.to_vec(),
                releases: vec![
                    release(ARCHIVE, suite.to_owned()),
                    release(ARCHIVE, format!("{suite}-updates")),
                    release(SECURITY, format!("{suite}-security")),
                ],
            }),
        })
    }

    fn legacy(&self) -> Option<&dyn Legacy> {
        Some(self)
    }
}

impl Legacy for Apt {
    /// The root (Q-375): for every configuration, because every image
    /// starts from nothing.
    ///
    /// Before every step of every other module that installs, because each
    /// names this one in its `after` -- calling [`install`] is what makes it
    /// one that has to. And kept, like their results, under the state of the
    /// archive: this module installs, so from this step on a result is kept
    /// under that state as well as its key, and a build at the same state
    /// takes the root from the cache while a new state lays it again. It
    /// installs nothing by name, so no name is looked up for it (Q-090): what
    /// it fetches is held to the verified indexes as every download is.
    fn steps(&self, _: &Config, _: &Generated) -> Result<Vec<Step>, Error> {
        Ok(vec![
            installing(
                Step::new(ID, ROOT, crate::limits::ROOT),
                std::iter::empty::<String>(),
            )
            .with(LAYING, "Debian's essential and required packages"),
        ])
    }

    fn run(&self, step: &Step, build: &mut Build<'_>) -> Result<(), Error> {
        if step.inputs.contains_key(LAYING) {
            return lay(build, Variant::Required);
        }
        Err(Error::Unsupported {
            module: ID,
            problem: format!(
                "a step arrived -- {:?} -- that is not the root, the one step this module \
                 contributes. Packages are asked for through `apt::install`, by the module that \
                 knows why there are any",
                step.summary
            ),
        })
    }
}

#[cfg(test)]
mod tests {
    use atomos_modulekit::rootfs::Rootfs;
    use proptest::strategy::Strategy as _;

    #[test]
    fn dpkg_s_filters_leave_out_what_they_exclude_and_nothing_else() {
        for (path, out) in [
            // Every package's translations, since the owner's decision of
            // 2026-12-20 (decision 0105: the desktop always fully translated).
            ("/usr/share/locale/de/LC_MESSAGES/coreutils.mo", false),
            ("/usr/share/locale/de", false),
            ("/usr/share/locale/all_languages", false),
            ("/usr/share/locale/locale.alias", false),
            // A blocked kernel module, wherever the tree has it; and one
            // whose name only begins like a blocked one's, or is not blocked.
            (
                "/usr/lib/modules/6.12.121+deb13-amd64/kernel/fs/hfs/hfs.ko.xz",
                true,
            ),
            (
                "/usr/lib/modules/6.12.121+deb13-amd64/kernel/sound/firewire/snd-firewire-lib.ko.xz",
                true,
            ),
            ("/usr/lib/modules/6.13.0-amd64/updates/jffs2.ko", true),
            // UDF is shipped, and mounted read-only (Q-636).
            (
                "/usr/lib/modules/6.12.121+deb13-amd64/kernel/fs/udf/udf.ko.xz",
                false,
            ),
            (
                "/usr/lib/modules/6.12.121+deb13-amd64/kernel/fs/hfsplus/hfsplus.ko.xz",
                true,
            ),
            (
                "/usr/lib/modules/6.12.121+deb13-amd64/kernel/fs/squashfs/squashfs.ko.xz",
                false,
            ),
            (
                "/usr/lib/modules/6.12.121+deb13-amd64/kernel/net/smc91x.ko.xz",
                false,
            ),
            (
                "/usr/lib/modules/6.12.121+deb13-amd64/kernel/net/llc/llc.ko.xz",
                false,
            ),
            ("/usr/lib/modules/6.12.121+deb13-amd64/modules.order", false),
            ("/usr/share/lintian/overrides/coreutils", true),
            ("/usr/share/linda/overrides/x", true),
            ("/usr/share/doc/kde/HTML/en/kcontrol", true),
            ("/usr/share/gnome/help/gedit/C", true),
            ("/usr/share/omf/gedit/gedit-C.emf", true),
            ("/usr/share/omf/gedit/gedit.omf", false),
            ("/usr/share/doc/coreutils/copyright", false),
            ("/usr/share/man/man1/ls.1.gz", false),
            ("/usr/share/info/coreutils.info.gz", false),
            ("/usr/bin/ls", false),
            // Unbound's units, its System V script and its helper, whose
            // service its module runs under a unit of its own; its control
            // program and its certificates' script, whose protocol atomos's
            // own client speaks; Unbound itself, its checker, every manual
            // page and its configuration kept.
            ("/usr/lib/systemd/system/unbound.service", true),
            ("/usr/lib/systemd/system/unbound-resolvconf.service", true),
            ("/usr/libexec/unbound-helper", true),
            ("/etc/init.d/unbound", true),
            ("/etc/insserv.conf.d/unbound", true),
            ("/usr/sbin/unbound-control", true),
            ("/usr/sbin/unbound-control-setup", true),
            ("/usr/share/munin/plugins/unbound_munin_", true),
            ("/usr/sbin/unbound", false),
            ("/usr/sbin/unbound-checkconf", false),
            ("/usr/share/man/man8/unbound.8.gz", false),
            ("/usr/share/man/man8/unbound-checkconf.8.gz", false),
            ("/usr/share/man/man8/unbound-control.8.gz", false),
            ("/etc/unbound/unbound.conf", false),
            ("/usr/lib/systemd/system/kea-dhcp4-server.service", false),
            ("/usr/lib/systemd/system/man-db.timer", true),
            ("/usr/lib/systemd/system/man-db.service", true),
            ("/usr/lib/systemd/system/zfs-scrub@.service", true),
            ("/usr/lib/systemd/system/zfs-trim-monthly@.timer", true),
            ("/usr/lib/systemd/system/zfs-zed.service", false),
            ("/usr/lib/systemd/system/fstrim.timer", false),
            // alsa-utils' rule and its two units of a stored mixer state,
            // with their links; alsactl itself, its database of initial
            // states and the rule of the drivers module kept.
            ("/usr/lib/udev/rules.d/90-alsa-restore.rules", true),
            ("/usr/lib/systemd/system/alsa-restore.service", true),
            ("/usr/lib/systemd/system/alsa-state.service", true),
            (
                "/usr/lib/systemd/system/sound.target.wants/alsa-restore.service",
                true,
            ),
            (
                "/usr/lib/systemd/system/sound.target.wants/alsa-state.service",
                true,
            ),
            ("/usr/sbin/alsactl", false),
            ("/usr/share/alsa/init/00main", false),
            ("/etc/udev/rules.d/90-atomos-alsa-init.rules", false),
            // OpenSSL's configuration and Debian's link to it, atomos's
            // (REQ-SEC-247); the trust store and the program beside them
            // the packages'.
            ("/etc/ssl/openssl.cnf", true),
            ("/usr/lib/ssl/openssl.cnf", true),
            ("/etc/ssl/certs/ca-certificates.crt", false),
            ("/usr/lib/ssl/cert.pem", false),
            ("/usr/bin/openssl", false),
            // PAM's fallback service, atomos's (REQ-LOGIN-192); the stacks
            // of the services beside it and libpam-runtime's own the
            // packages'.
            ("/etc/pam.d/other", true),
            ("/etc/pam.d/common-auth", false),
            ("/usr/sbin/pam-auth-update", false),
        ] {
            assert_eq!(super::left_out(path), out, "{path}");
        }
    }

    /// Requirement: no text login on any console (the owner,
    /// D-20261226-1715): every unit of systemd 257's that starts one is left
    /// out, with the target they are ordered before and its forerunner,
    /// which only they name (roadmap M4.235), as are systemd's first-boot
    /// questions and storage target mode; the targets of the system's start
    /// they are pulled in beside, the password agents and the emergency
    /// shell's unit are kept. Technique:
    /// equivalence partitioning of systemd's units -- each login's, its
    /// alias and link, and their neighbours by name. Oracle: the list of
    /// files of Debian's `systemd` 257.13, read from its package, and
    /// dpkg(1)'s filters.
    #[test]
    fn every_text_login_s_unit_is_left_out_and_the_console_s_other_units_kept() {
        for (path, out) in [
            ("/usr/lib/systemd/system/getty@.service", true),
            ("/usr/lib/systemd/system/autovt@.service", true),
            ("/usr/lib/systemd/system/serial-getty@.service", true),
            ("/usr/lib/systemd/system/console-getty.service", true),
            ("/usr/lib/systemd/system/container-getty@.service", true),
            ("/usr/lib/systemd/system/getty-static.service", true),
            (
                "/usr/lib/systemd/system/getty.target.wants/getty-static.service",
                true,
            ),
            ("/usr/lib/systemd/system/getty.target", true),
            ("/usr/lib/systemd/system/getty-pre.target", true),
            ("/usr/lib/systemd/system/getty.target.wants", true),
            (
                "/usr/lib/systemd/system/multi-user.target.wants/getty.target",
                true,
            ),
            ("/usr/lib/systemd/system/multi-user.target", false),
            ("/usr/lib/systemd/system/multi-user.target.wants", false),
            (
                "/usr/lib/systemd/system/multi-user.target.wants/systemd-logind.service",
                false,
            ),
            ("/usr/lib/systemd/system/emergency.service", false),
            (
                "/usr/lib/systemd/system/systemd-ask-password-console.service",
                false,
            ),
            (
                "/usr/lib/systemd/system-generators/systemd-getty-generator",
                false,
            ),
            ("/usr/sbin/agetty", false),
            // systemd's two other programs on a console, which no atomos
            // machine runs, and their neighbours kept.
            ("/usr/bin/systemd-firstboot", true),
            ("/usr/lib/systemd/system/systemd-firstboot.service", true),
            (
                "/usr/lib/systemd/system/sysinit.target.wants/systemd-firstboot.service",
                true,
            ),
            ("/usr/lib/systemd/systemd-storagetm", true),
            ("/usr/lib/systemd/system/systemd-storagetm.service", true),
            ("/usr/lib/systemd/system/storage-target-mode.target", true),
            ("/usr/lib/systemd/system/sysinit.target.wants", false),
            (
                "/usr/lib/systemd/system/sysinit.target.wants/systemd-sysusers.service",
                false,
            ),
            ("/usr/bin/systemd-sysusers", false),
            // systemd's own emergency program stays in the image, run by
            // nothing: atomos-init's drop-in replaces its `ExecStart=`, and
            // a test that takes the drop-in away finds systemd's words
            // again by it (the brief emergencywords's breaker).
            ("/usr/lib/systemd/systemd-sulogin-shell", false),
        ] {
            assert_eq!(super::left_out(path), out, "{path}");
        }
    }

    /// Requirement: roadmap M4.235, base-files' banners above a login are
    /// not unpacked -- no console has a login (D-20261226-1715), and no
    /// image gives sshd a banner -- and their neighbours by name are kept,
    /// `/etc/motd` among them. Technique: equivalence partitioning of
    /// base-files' files, the banners and paths beside them. Oracle: the
    /// list of files of Debian's `base-files` 13.8, read from its package,
    /// and dpkg(1)'s filters.
    #[test]
    fn base_files_banners_above_a_login_are_left_out_and_their_neighbours_kept() {
        for (path, out) in [
            ("/etc/issue", true),
            ("/etc/issue.net", true),
            ("/etc/issue.d", false),
            ("/etc/issue.d/notice.issue", false),
            ("/etc/issue.net.dpkg-new", false),
            ("/etc/motd", false),
            ("/etc/debian_version", false),
        ] {
            assert_eq!(super::left_out(path), out, "{path}");
        }
    }

    /// The scripts no atomos machine runs (the owner, D-20261223-0745),
    /// pattern by pattern: a path inside each is left out, the directory
    /// above it kept -- but the message of the day's, whose being there is
    /// what makes `pam_motd` start a shell -- and a path beside it kept
    /// (technique: equivalence partitioning of paths inside, beside and
    /// above each pattern; oracle: dpkg(1), the last matching filter
    /// decides, and its globs are fnmatch(3)'s with no flags).
    #[test]
    fn the_scripts_no_machine_runs_are_left_out_and_their_neighbours_kept() {
        for (path, out) in [
            // SysV init scripts, every package's, and their interpreter.
            ("/etc/init.d/ssh", true),
            ("/etc/init.d/x11-common", true),
            ("/etc/init.d/.depend.boot", true),
            ("/usr/lib/init/init-d-script", true),
            ("/etc/init.d", false),
            ("/etc/init.d.dpkg-old/ssh", false),
            ("/etc/rc2.d/S01ssh", false),
            ("/etc/initramfs-tools/modules", false),
            ("/usr/lib/init/vars.sh", false),
            ("/usr/lib/systemd/system/ssh.service", false),
            // Every package's AppArmor profile, its local additions and its
            // abstractions; the directory atomos lays its own in kept.
            ("/etc/apparmor.d/usr.sbin.unbound", true),
            ("/etc/apparmor.d/local/usr.sbin.unbound", true),
            ("/etc/apparmor.d/abstractions/base", true),
            ("/etc/apparmor.d", false),
            ("/etc/apparmor.d.dpkg-old/usr.sbin.unbound", false),
            // AppArmor's own package: the ABI the profiles are written
            // against taken back, its others left out; its parser and the
            // functions its maintainer script reads kept, the rest of it
            // left out by name.
            ("/etc/apparmor.d/abi", false),
            ("/etc/apparmor.d/abi/4.0", false),
            ("/etc/apparmor.d/abi/3.0", true),
            ("/etc/apparmor.d/abi/kernel-5.4-vanilla", true),
            ("/usr/sbin/apparmor_parser", false),
            ("/usr/lib/apparmor/rc.apparmor.functions", false),
            ("/etc/apparmor/parser.conf", true),
            ("/usr/sbin/aa-status", true),
            ("/usr/lib/systemd/system/apparmor.service", true),
            ("/usr/share/doc/apparmor/copyright", false),
            // The message of the day's scripts, and their directory.
            ("/etc/update-motd.d", true),
            ("/etc/update-motd.d/10-uname", true),
            ("/etc/update-motd.dynamic", false),
            ("/etc/motd", false),
            ("/etc", false),
            // The X session's scripts; x11-common's data beside them.
            ("/etc/X11/Xsession", true),
            ("/etc/X11/Xsession.d/20x11-common_process-args", true),
            ("/etc/X11/Xsession.d/20dbus_xdg-runtime", true),
            ("/etc/X11/Xsession.options", true),
            ("/etc/X11/Xreset", true),
            ("/etc/X11/Xreset.d/README", true),
            ("/etc/X11/xinit/xinitrc", true),
            ("/etc/X11/xinit/xinput.d/fcitx", true),
            ("/etc/X11/Xsession.d", false),
            ("/etc/X11/Xreset.d", false),
            ("/etc/X11/xinit", false),
            ("/etc/X11", false),
            ("/etc/X11/Xsession.old", false),
            ("/etc/X11/rgb.txt", false),
            ("/etc/X11/app-defaults/Xmessage", false),
            ("/etc/X11/Xresources/x11-common", false),
            ("/etc/X11/xkb", false),
            ("/usr/share/X11/xkb/symbols/de", false),
        ] {
            assert_eq!(super::left_out(path), out, "{path}");
        }
    }

    /// Verifies: REQ-BUILD-718. Technique: partition. Oracle: specification.
    ///
    /// NetworkManager's script runner leaves the image whole, at the paths
    /// `network-manager` 1.52 installs it to, and what is beside it in the
    /// package stays. The classes: each file of the runner, the package's
    /// other files beside them, another package's file in the same
    /// directory, and the directories; the specification is the
    /// requirement read with dpkg(1)'s filters, where the last matching
    /// filter decides. That real dpkg finishes the package so filtered is
    /// the `apt` test's (`what_dpkg_leaves_out_of_packages_that_stay`).
    #[test]
    fn network_manager_s_script_runner_is_left_out_and_its_neighbours_kept() {
        for (path, out) in [
            // The runner, its unit, its bus files and its manual page in
            // every language.
            ("/usr/libexec/nm-dispatcher", true),
            (
                "/usr/lib/systemd/system/NetworkManager-dispatcher.service",
                true,
            ),
            (
                "/usr/share/dbus-1/system-services/org.freedesktop.nm_dispatcher.service",
                true,
            ),
            ("/usr/share/dbus-1/system.d/nm-dispatcher.conf", true),
            ("/usr/share/man/man8/NetworkManager-dispatcher.8.gz", true),
            (
                "/usr/share/man/fr/man8/NetworkManager-dispatcher.8.gz",
                true,
            ),
            // NetworkManager itself, its unit, its privileged helper with its
            // bus policy, its manual page, the scripts' directory, another
            // service's bus file and the directory of such files.
            ("/usr/sbin/NetworkManager", false),
            ("/usr/lib/systemd/system/NetworkManager.service", false),
            ("/usr/lib/systemd/system/nm-priv-helper.service", false),
            ("/usr/libexec/nm-priv-helper", false),
            ("/usr/share/dbus-1/system.d/nm-priv-helper.conf", false),
            ("/usr/share/man/man8/NetworkManager.8.gz", false),
            ("/usr/lib/NetworkManager/dispatcher.d", false),
            (
                "/usr/share/dbus-1/system-services/fi.w1.wpa_supplicant1.service",
                false,
            ),
            ("/usr/share/dbus-1/system-services", false),
        ] {
            assert_eq!(super::left_out(path), out, "{path}");
        }
    }

    /// The paths of the network's scripts and services in
    /// [`the_files_no_machine_runs_are_left_out_and_their_neighbours_kept`]:
    /// pppd's, ifupdown's and its kin's, wg-quick's and networkd's; `true`
    /// where dpkg leaves the path out.
    const NETWORK_PATHS: &[(&str, bool)] = &[
        // pppd's scripts and the directories behind them, every
        // package's hook in them; pppd, its options and its peers kept.
        ("/etc/ppp/ip-up", true),
        ("/etc/ppp/ip-down", true),
        ("/etc/ppp/ip-pre-up", true),
        ("/etc/ppp/ip-pre-up.d", true),
        ("/etc/ppp/ip-up.d", true),
        ("/etc/ppp/ip-up.d/0000usepeerdns", true),
        ("/etc/ppp/ip-up.d/chrony", true),
        ("/etc/ppp/ip-down.d/chrony", true),
        ("/etc/ppp/ipv6-up", true),
        ("/etc/ppp/ipv6-down", true),
        ("/etc/ppp/ipv6-up.d", true),
        ("/etc/ppp/ipv6-down.d", true),
        ("/etc/ppp", false),
        ("/etc/ppp/options", false),
        ("/etc/ppp/peers", false),
        ("/etc/ppp/peers/provider", false),
        ("/etc/ppp/pap-secrets", false),
        ("/usr/sbin/pppd", false),
        ("/usr/lib/pppd/2.5.2/pppoe.so", false),
        // ifupdown's, ifplugd's and pm-utils' hooks, and wpasupplicant's
        // roaming of ifupdown behind them; the supplicant, its client,
        // its units and its manual kept.
        ("/etc/network/if-up.d", true),
        ("/etc/network/if-up.d/wpasupplicant", true),
        ("/etc/network/if-pre-up.d/wpasupplicant", true),
        ("/etc/network/if-down.d/wpasupplicant", true),
        ("/etc/network/if-post-down.d/wpasupplicant", true),
        ("/etc/network/if-up.d/chrony", true),
        ("/etc/network/if-post-down.d/chrony", true),
        ("/etc/ifplugd", true),
        ("/etc/ifplugd/action.d/action_wpa", true),
        ("/usr/lib/pm-utils", true),
        ("/usr/lib/pm-utils/sleep.d/60_wpa_supplicant", true),
        ("/etc/wpa_supplicant/ifupdown.sh", true),
        ("/etc/wpa_supplicant/action_wpa.sh", true),
        ("/etc/wpa_supplicant/functions.sh", true),
        ("/usr/sbin/wpa_action", true),
        ("/usr/share/man/man8/wpa_action.8.gz", true),
        ("/etc/network", false),
        ("/etc/network/interfaces", false),
        ("/etc/wpa_supplicant", false),
        ("/usr/sbin/wpa_supplicant", false),
        ("/usr/sbin/wpa_cli", false),
        ("/usr/share/man/man8/wpa_cli.8.gz", false),
        ("/usr/lib/systemd/system/wpa_supplicant.service", false),
        (
            "/usr/lib/NetworkManager/conf.d/no-mac-addr-change.conf",
            false,
        ),
        // wg-quick, its units, its manual page and its completion; wg's
        // kept.
        ("/usr/bin/wg-quick", true),
        ("/usr/lib/systemd/system/wg-quick@.service", true),
        ("/usr/lib/systemd/system/wg-quick.target", true),
        ("/usr/share/man/man8/wg-quick.8.gz", true),
        ("/usr/share/bash-completion/completions/wg-quick", true),
        ("/usr/bin/wg", false),
        ("/usr/share/man/man8/wg.8.gz", false),
        ("/usr/share/bash-completion/completions/wg", false),
        ("/usr/share/doc/wireguard-tools/README.Debian", false),
        // networkd, its generator and its wait; the links udev reads,
        // the network targets, resolved and udev's own kept.
        ("/usr/lib/systemd/systemd-networkd", true),
        ("/usr/lib/systemd/systemd-networkd-wait-online", true),
        ("/usr/lib/systemd/systemd-network-generator", true),
        ("/usr/lib/systemd/system/systemd-networkd.service", true),
        ("/usr/lib/systemd/system/systemd-networkd.socket", true),
        (
            "/usr/lib/systemd/system/systemd-networkd-wait-online@.service",
            true,
        ),
        (
            "/usr/lib/systemd/system/systemd-networkd-persistent-storage.service",
            true,
        ),
        (
            "/usr/lib/systemd/system/systemd-network-generator.service",
            true,
        ),
        ("/usr/lib/systemd/network/80-container-ve.network", true),
        ("/usr/lib/systemd/network/80-wifi-ap.network.example", true),
        ("/usr/bin/networkctl", true),
        ("/etc/systemd/networkd.conf", true),
        (
            "/usr/share/dbus-1/system.d/org.freedesktop.network1.conf",
            true,
        ),
        (
            "/usr/share/dbus-1/system-services/org.freedesktop.network1.service",
            true,
        ),
        (
            "/usr/share/polkit-1/actions/org.freedesktop.network1.policy",
            true,
        ),
        ("/usr/share/polkit-1/rules.d/systemd-networkd.rules", true),
        ("/usr/share/man/man1/networkctl.1.gz", true),
        ("/usr/share/man/man8/systemd-networkd.8.gz", true),
        ("/usr/share/man/man8/systemd-networkd.service.8.gz", true),
        (
            "/usr/share/man/man8/systemd-networkd-wait-online@.service.8.gz",
            true,
        ),
        ("/usr/share/man/man8/systemd-network-generator.8.gz", true),
        ("/usr/share/man/man5/networkd.conf.5.gz", true),
        ("/usr/share/man/man5/networkd.conf.d.5.gz", true),
        ("/usr/share/man/man5/systemd.network.5.gz", true),
        ("/usr/share/man/man5/systemd.netdev.5.gz", true),
        ("/usr/share/man/man5/org.freedesktop.network1.5.gz", true),
        ("/usr/share/bash-completion/completions/networkctl", true),
        ("/usr/share/zsh/vendor-completions/_networkctl", true),
        ("/usr/lib/systemd/network/80-container-ve.link", false),
        ("/usr/lib/systemd/network/99-default.link", false),
        ("/usr/lib/systemd/network", false),
        ("/etc/systemd/network", false),
        ("/usr/lib/systemd/system/network-online.target", false),
        ("/usr/lib/systemd/system/network.target", false),
        ("/usr/lib/systemd/systemd-resolved", false),
        ("/usr/lib/systemd/systemd-udevd", false),
        ("/usr/lib/sysusers.d/systemd-network.conf", false),
        ("/usr/share/man/man5/systemd.link.5.gz", false),
        (
            "/usr/share/dbus-1/system.d/org.freedesktop.resolve1.conf",
            false,
        ),
    ];

    /// The paths of the other files in
    /// [`the_files_no_machine_runs_are_left_out_and_their_neighbours_kept`]:
    /// System V's, systemd-userdbd's part of sshd's configuration, the
    /// documentation's example scripts, the helpers, `pam_namespace`'s,
    /// man-db's cron jobs and reportbug's hooks; `true` where dpkg leaves the
    /// path out.
    const OTHER_PATHS: &[(&str, bool)] = &[
        // systemd's System V compatibility; its other generators kept.
        (
            "/usr/lib/systemd/system-generators/systemd-sysv-generator",
            true,
        ),
        ("/usr/lib/systemd/systemd-sysv-install", true),
        ("/usr/share/man/man8/systemd-sysv-generator.8.gz", true),
        (
            "/usr/lib/systemd/system-generators/systemd-getty-generator",
            false,
        ),
        // systemd's debug shell; the generator that would ask for it, which
        // the hardening masks, and its manual page kept. The gettys beside
        // it are left out with every text login (D-20261226-1715).
        ("/usr/lib/systemd/system/debug-shell.service", true),
        (
            "/usr/lib/systemd/system-generators/systemd-debug-generator",
            false,
        ),
        ("/usr/share/man/man8/systemd-debug-generator.8.gz", false),
        ("/usr/lib/systemd/system/getty@.service", true),
        ("/usr/lib/systemd/system/debug-shell.service.d", false),
        // systemd-userdbd's part of sshd's configuration, its link and
        // the line that lays the link again; its other tmpfiles and OpenSSH's
        // directory kept.
        ("/etc/ssh/sshd_config.d/20-systemd-userdb.conf", true),
        (
            "/usr/lib/systemd/sshd_config.d/20-systemd-userdb.conf",
            true,
        ),
        ("/usr/lib/tmpfiles.d/20-systemd-userdb.conf", true),
        ("/usr/lib/tmpfiles.d/systemd.conf", false),
        ("/etc/ssh/sshd_config.d", false),
        // The example scripts of the packages' documentation; the rest
        // of it kept, its other examples too.
        ("/usr/share/doc/nftables/examples/nat.nft", true),
        (
            "/usr/share/doc/nftables/examples/sysvinit/nftables.init",
            true,
        ),
        ("/usr/share/doc/ppp/examples/scripts/pon", true),
        ("/usr/share/doc/ppp/examples/userscripts-up", true),
        ("/usr/share/doc/passwd/examples/passwd.expire.cron", true),
        (
            "/usr/share/doc/util-linux/examples/getopt-example.bash",
            true,
        ),
        ("/usr/share/doc/adduser/examples/adduser.local", true),
        ("/usr/share/doc/wireguard-tools/examples/json/wg-json", true),
        (
            "/usr/share/doc/ca-certificates/examples/ca-certificates-local/debian/rules",
            true,
        ),
        (
            "/usr/share/doc/ca-certificates/examples/ca-certificates-local/debian/postrm",
            true,
        ),
        ("/usr/share/doc/mawk/examples/primes.awk", true),
        ("/usr/share/doc/smartmontools/examples/Example1", true),
        ("/usr/share/doc/socat/examples/daemon.sh", true),
        ("/usr/share/doc/nftables/examples", false),
        ("/usr/share/doc/nftables/examples/all-in-one.nft", false),
        ("/usr/share/doc/nftables/examples/sysvinit/README", false),
        ("/usr/share/doc/ppp/examples/peers-pppoe", false),
        ("/usr/share/doc/ppp/examples/scripts/pon.1", false),
        ("/usr/share/doc/chrony/examples/chrony.conf.example1", false),
        ("/usr/share/doc/smartmontools/examples/README", false),
        (
            "/usr/share/doc/wireguard-tools/examples/dns-hatchet/README",
            false,
        ),
        (
            "/usr/share/doc/ca-certificates/examples/ca-certificates-local/debian/control",
            false,
        ),
        (
            "/usr/share/doc/openssh-client/examples/ssh-session-cleanup.service",
            false,
        ),
        ("/usr/share/doc/adduser/examples/adduser.conf", false),
        ("/usr/share/doc/nftables", false),
        ("/usr/share/doc/nftables/copyright", false),
        ("/usr/share/doc/nftables/changelog.Debian.gz", false),
        ("/usr/share/doc/mysql-common/frozen-mode/README", false),
        ("/usr/share/man/man8/nft.8.gz", false),
        // The helpers no program of an image calls, and their kin kept.
        ("/usr/lib/openssh/ssh-session-cleanup", true),
        ("/usr/lib/ssl/misc", true),
        ("/usr/lib/ssl/misc/CA.pl", true),
        ("/usr/lib/ssl/misc/tsget", true),
        ("/usr/lib/ssl/misc/tsget.pl", true),
        ("/usr/share/man/man1/CA.pl.1ssl.gz", true),
        ("/usr/share/man/man1/tsget.1ssl.gz", true),
        ("/usr/share/libgcrypt20", true),
        ("/usr/share/libgcrypt20/clean-up-unmanaged-libraries", true),
        ("/usr/share/groff/1.23.0/font/devps/generate/afmname", true),
        ("/usr/lib/openssh/sftp-server", false),
        ("/usr/lib/ssl", false),
        // Debian's link to OpenSSL's configuration: atomos's, which the
        // openssl module writes (REQ-SEC-247).
        ("/usr/lib/ssl/openssl.cnf", true),
        ("/usr/lib/ssl/certs", false),
        ("/usr/bin/openssl", false),
        ("/usr/bin/c_rehash", false),
        ("/usr/share/man/man1/openssl.1ssl.gz", false),
        (
            "/usr/share/groff/1.23.0/font/devps/generate/Makefile",
            false,
        ),
        ("/usr/share/groff/1.23.0/tmac/an.tmac", false),
        ("/usr/share/mysql-common/configure-symlinks", false),
        // pam_namespace's script, helper and the helper's unit; the
        // module and its settings kept.
        ("/etc/security/namespace.init", true),
        ("/usr/sbin/pam_namespace_helper", true),
        ("/usr/lib/systemd/system/pam_namespace.service", true),
        ("/etc/security/namespace.conf", false),
        ("/etc/security/namespace.d", false),
        ("/usr/lib/x86_64-linux-gnu/security/pam_namespace.so", false),
        // man-db's cron jobs; apt's and dpkg's, which go with the
        // package tooling, and man-db itself kept.
        ("/etc/cron.daily/man-db", true),
        ("/etc/cron.weekly/man-db", true),
        ("/etc/cron.daily/apt-compat", false),
        ("/etc/cron.daily/dpkg", false),
        ("/usr/bin/man", false),
        // reportbug's hooks.
        ("/usr/share/bug", true),
        ("/usr/share/bug/libvdpau1", true),
        ("/usr/share/bug/network-manager", true),
        ("/usr/share/bug/tar/control", true),
        ("/usr/share/bugs", false),
        ("/usr/share", false),
    ];

    /// Verifies: REQ-IMAGE-346. Technique: partition. Oracle: specification.
    ///
    /// The files of packages that stay which no atomos machine runs, or
    /// whose work atomos does itself (the owner, D-20261226-1707), pattern
    /// by pattern: the paths trixie's packages ship inside each pattern are
    /// left out; what lies beside them in the same package or directory,
    /// and the directory above, is kept. The specification is the
    /// requirement read with dpkg(1)'s filters: the last that matches
    /// decides, by fnmatch(3) with no flags, whose `*` takes a `/` too.
    #[test]
    fn the_files_no_machine_runs_are_left_out_and_their_neighbours_kept() {
        for &(path, out) in NETWORK_PATHS.iter().chain(OTHER_PATHS) {
            assert_eq!(super::left_out(path), out, "{path}");
        }
    }

    /// Verifies: REQ-SEC-3. Technique: partition. Oracle: specification.
    #[test]
    fn a_set_id_program_without_a_caller_is_left_out_and_one_with_a_caller_is_kept() {
        // Every file the images' packages ship set-user-ID, set-group-ID or
        // with capabilities (dialogbriefs' inventory of 2026-12-23, trixie):
        // left out where nothing calls it, kept where something does -- and
        // laid without the bits by the build (decision 0325). Beside them,
        // what only shares a name.
        for (path, out) in [
            ("/usr/bin/su", true),
            ("/usr/share/man/man1/su.1.gz", true),
            ("/usr/share/man/de/man1/su.1.gz", true),
            ("/usr/share/bash-completion/completions/su", true),
            ("/etc/pam.d/su", true),
            ("/etc/pam.d/su-l", true),
            ("/etc/pam.d/passwd", true),
            ("/etc/pam.d/chfn", true),
            ("/etc/pam.d/chsh", true),
            ("/usr/bin/passwd", true),
            ("/usr/share/man/man1/passwd.1.gz", true),
            ("/usr/bin/chfn", true),
            ("/usr/bin/chsh", true),
            ("/usr/bin/gpasswd", true),
            ("/usr/bin/chage", true),
            ("/usr/bin/expiry", true),
            ("/usr/bin/newgrp", true),
            ("/usr/share/bash-completion/completions/newgrp", true),
            ("/usr/bin/sg", true),
            ("/usr/share/man/fr/man1/sg.1.gz", true),
            ("/usr/lib/openssh/ssh-keysign", true),
            ("/usr/share/man/man8/ssh-keysign.8.gz", true),
            ("/usr/lib/dbus-1.0/dbus-daemon-launch-helper", true),
            (
                "/usr/lib/x86_64-linux-gnu/gstreamer1.0/gstreamer-1.0/gst-ptp-helper",
                true,
            ),
            // Kept, each with a caller: pam_unix's helper, systemd's mounts,
            // the host key agent, NetworkManager's PPPoE.
            ("/usr/sbin/unix_chkpwd", false),
            ("/usr/bin/mount", false),
            ("/usr/bin/umount", false),
            ("/usr/bin/ssh-agent", false),
            ("/usr/sbin/pppd", false),
            ("/usr/sbin/runuser", false),
            ("/etc/pam.d/runuser", false),
            ("/etc/pam.d/runuser-l", false),
            ("/etc/pam.d/chpasswd", false),
            ("/etc/pam.d/login", false),
            // Another file of the same name.
            ("/usr/share/man/man5/passwd.5.gz", false),
            ("/usr/share/man/man1/passwd.1ssl.gz", false),
            ("/usr/bin/sum", false),
            ("/usr/bin/sgdisk", false),
            ("/etc/passwd", false),
        ] {
            assert_eq!(super::left_out(path), out, "{path}");
        }
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-IMAGE-346. Technique: property. Oracle: fnmatch(3)
        /// with no flags, whose `*` takes any run, `/` too.
        ///
        /// Whatever a package names inside a directory of files no machine
        /// runs is left out, at any depth and by any name; and whatever it
        /// names in a directory beside them is kept.
        #[test]
        fn any_name_inside_a_left_out_directory_is_left_out_and_beside_it_kept(
            name in "[A-Za-z0-9._+-]{1,12}(/[A-Za-z0-9._+-]{1,12}){0,3}",
        ) {
            for directory in [
                "/etc/init.d",
                "/etc/update-motd.d",
                "/etc/X11/Xsession.d",
                "/etc/X11/Xreset.d",
                "/etc/X11/xinit",
                "/etc/ppp/ip-up.d",
                "/etc/ppp/ipv6-down.d",
                "/etc/network/if-pre-up.d",
                "/etc/ifplugd",
                "/usr/lib/pm-utils",
                "/usr/share/doc/mawk/examples",
                "/usr/share/doc/socat/examples",
                "/usr/lib/ssl/misc",
                "/usr/share/libgcrypt20",
                "/usr/share/bug",
            ] {
                let path = format!("{directory}/{name}");
                proptest::prop_assert!(super::left_out(&path), "{} is unpacked", path);
            }
            for directory in [
                "/etc/X11/app-defaults",
                "/etc/X11/Xresources",
                "/etc/default",
                "/etc/ppp/peers",
                "/etc/systemd/network",
                "/etc/security/limits.d",
            ] {
                let path = format!("{directory}/{name}");
                proptest::prop_assert!(!super::left_out(&path), "{} is left out", path);
            }
        }
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "a test lays or puts back a tree as the package manager, the sandbox or the cache does, systemd's directories open to it (ci/owners.tsv)"
    )]
    fn the_units_shipped_are_those_written_since_the_mark_and_only_of_its_tree() {
        use atomos_modulekit::rootfs::Entry;

        let mut image = Rootfs::new();
        let laid = |image: &mut Rootfs, path: &str, entry: Entry| {
            image
                .undergo(&[], vec![(path.trim_start_matches('/').to_owned(), entry)])
                .expect("laid as a package lays it");
        };
        laid(
            &mut image,
            "/usr/lib/systemd/system/before.service",
            Entry::file("[Unit]\n", 0o644),
        );
        let before = image.mark();
        for path in [
            "/usr/lib/systemd/system/after.service",
            "/usr/lib/systemd/system/after.service.d/drop-in.conf",
            "/usr/lib/systemd/system-preset/50-x.preset",
        ] {
            laid(&mut image, path, Entry::file("x\n", 0o644));
        }
        // A script that enables a unit shipped before, and one that masks.
        for (link, target) in [
            (
                "/etc/systemd/system/multi-user.target.wants/before.service",
                "/usr/lib/systemd/system/before.service",
            ),
            ("/etc/systemd/system/masked.service", "/dev/null"),
        ] {
            laid(&mut image, link, Entry::symlink(target));
        }
        assert_eq!(
            super::shipped_since(
                &image,
                &super::changed_since(&image, before).expect("this tree's")
            ),
            ["after.service".to_owned(), "before.service".to_owned()].into()
        );
        let said = super::changed_since(&image, Rootfs::new().mark())
            .expect_err("another tree's")
            .to_string();
        assert!(
            said.contains("is not the one the units were looked at in"),
            "{said}"
        );
    }

    /// The paths the extractor laid, as the tree keys them.
    fn laid(paths: &[&str]) -> Vec<String> {
        paths.iter().map(|path| (*path).to_owned()).collect()
    }

    #[test]
    fn what_dpkg_s_filters_keep_out_is_taken_away_and_a_directory_only_once_empty() {
        let mut image = Rootfs::new();
        for path in [
            "/usr/share/lintian/overrides/coreutils",
            "/usr/share/omf/gedit/gedit-C.emf",
            "/usr/share/locale/de/LC_MESSAGES/coreutils.mo",
            "/usr/bin/ls",
            // base-files, essential and so laid by the extractor: its
            // message of the day's script, and the directory, left out
            // whole, which pam_motd asks for.
            "/etc/update-motd.d/10-uname",
        ] {
            image.write(path, b"x", 0o644).unwrap();
        }
        // Something no package laid, in a directory a package's filtered
        // file is in: that directory is not empty, and stays.
        image
            .write("/usr/share/omf/gedit/gedit.omf", b"x", 0o644)
            .unwrap();
        super::filtered(
            &mut image,
            &laid(&[
                "usr/share/lintian/overrides/coreutils",
                "usr/share/lintian/overrides",
                "usr/share/omf/gedit/gedit-C.emf",
                "usr/share/omf/gedit",
                "usr/share/locale/de/LC_MESSAGES/coreutils.mo",
                "usr/share/lintian/overrides/never",
                "usr/bin/ls",
                "etc/update-motd.d",
                "etc/update-motd.d/10-uname",
            ]),
        )
        .unwrap();
        for gone in [
            "/usr/share/lintian/overrides/coreutils",
            "/usr/share/omf/gedit/gedit-C.emf",
            "/etc/update-motd.d/10-uname",
            "/etc/update-motd.d",
        ] {
            assert!(!image.exists(gone), "{gone} is still there");
        }
        for kept in [
            "/usr/share/omf/gedit/gedit.omf",
            "/usr/share/locale/de/LC_MESSAGES/coreutils.mo",
            "/usr/bin/ls",
        ] {
            assert!(image.exists(kept), "{kept} was taken away");
        }
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "a test lays or puts back a tree as the package manager, the sandbox or the cache does, systemd's directories open to it (ci/owners.tsv)"
    )]
    fn a_path_that_cannot_be_taken_away_is_said_by_name() {
        use atomos_modulekit::rootfs::Entry;

        let mut image = Rootfs::new();
        image
            .write("/usr/share/lintian/overrides/sed", b"x", 0o644)
            .unwrap();
        // A file put where the directory is, under what is still there: a
        // tree whose path no longer leads where it was laid.
        image
            .restore(
                "/usr/share/lintian/overrides",
                Entry::file(b"y".to_vec(), 0o644),
            )
            .unwrap();
        let error =
            super::filtered(&mut image, &laid(&["usr/share/lintian/overrides/sed"])).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("taking /usr/share/lintian/overrides/sed away"),
            "{}",
            atomos_error::said(&error)
        );
    }

    #[test]
    fn what_no_package_s_list_names_after_dpkg_is_taken_away_and_the_rest_stays() {
        let mut image = Rootfs::new();
        for (path, contents) in [
            ("/var/lib/dpkg/info/base-files.list", "/etc\n/etc/issue\n"),
            ("/etc/issue", "Debian"),
            ("/etc/stray", "laid, installed by nothing"),
        ] {
            image.write(path, contents.as_bytes(), 0o644).unwrap();
        }
        // A directory named like a list is no list: it names nothing.
        image
            .write("/var/lib/dpkg/info/odd.list/inside", b"/etc/stray\n", 0o644)
            .unwrap();
        super::not_installed(&mut image, &laid(&["etc", "etc/issue", "etc/stray"])).unwrap();
        assert!(!image.exists("/etc/stray"));
        assert!(image.exists("/etc/issue"));
        // And a step that laid nothing takes nothing away.
        image.write("/etc/stray", b"x", 0o644).unwrap();
        super::not_installed(&mut image, &[]).unwrap();
        assert!(image.exists("/etc/stray"));
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "a test lays or puts back a tree as the package manager, the sandbox or the cache does, systemd's directories open to it (ci/owners.tsv)"
    )]
    fn a_unit_laid_for_dpkg_and_installed_by_no_package_goes_as_any_file_does() {
        use atomos_modulekit::rootfs::Entry;

        // Laid by the extractor in systemd's directories, which no module's
        // removal reaches: what no list names goes all the same, as the
        // package manager's work.
        let unit = "usr/lib/systemd/system/stray.service";
        let mut image = Rootfs::new();
        image
            .undergo(&[], vec![(unit.to_owned(), Entry::file("[Unit]\n", 0o644))])
            .expect("laid as a package lays it");
        super::not_installed(&mut image, &laid(&[unit])).expect("taken away");
        assert!(!image.exists(&format!("/{unit}")));
        assert!(image.exists("/usr/lib/systemd/system"));
    }

    #[test]
    fn a_log_file_no_package_ships_is_taken_out_and_the_rest_stays() {
        let mut image = Rootfs::new();
        for (path, contents) in [
            (
                "/var/lib/dpkg/info/nginx-common.list",
                "/var/log/nginx\n/var/log/nginx/shipped.log\n/usr/sbin/nginx\n",
            ),
            // What nginx-common's postinst touches, and base-files' script.
            ("/var/log/nginx/access.log", ""),
            ("/var/log/nginx/error.log", ""),
            ("/var/log/wtmp", ""),
            // A file a package ships, and the named exception.
            ("/var/log/nginx/shipped.log", "kept"),
            ("/var/log/wtmp.db", "kept"),
            // Not a list: its lines name nothing shipped.
            (
                "/var/lib/dpkg/info/nginx-common.md5sums",
                "/var/log/nginx/access.log\n",
            ),
        ] {
            image.write(path, contents.as_bytes(), 0o644).unwrap();
        }
        image.link("/var/log/dpkg.log", "/dev/null").unwrap();
        // A list that is a link is no list a package wrote: read as naming
        // nothing.
        image
            .link("/var/lib/dpkg/info/other.list", "nginx-common.list")
            .unwrap();

        super::logs_no_package_ships(&mut image).unwrap();

        for gone in [
            "/var/log/nginx/access.log",
            "/var/log/nginx/error.log",
            "/var/log/wtmp",
        ] {
            assert!(!image.exists(gone), "{gone} is still there");
        }
        for kept in [
            "/var/log/nginx",
            "/var/log/nginx/shipped.log",
            "/var/log/wtmp.db",
            "/var/log/dpkg.log",
        ] {
            assert!(image.exists(kept), "{kept} was taken out");
        }
    }

    #[test]
    fn a_package_is_named_as_debian_policy_names_one_and_never_empty() {
        for name in ["procps", "g++", "libc6", "chromium-l10n", "0ad"] {
            assert_eq!(super::Package::named(name).expect(name).as_str(), name);
        }
        for name in [
            "",
            "a",
            "Procps",
            "-x",
            "two words",
            "procps=2:4.0",
            "/usr/bin/top",
        ] {
            let refused = super::Package::named(name).expect_err(name).to_string();
            assert!(
                refused.starts_with(&format!(
                    "apt: installing {name:?}: not a Debian package name"
                )),
                "{refused}"
            );
        }
        // A package no image carries, refused with why, and so in every
        // request and every module's step.
        for (name, why) in super::REFUSED {
            let refused = super::Package::named(name).expect_err(name).to_string();
            assert_eq!(
                refused,
                format!("apt: installing {name:?}: no image carries it -- {why}")
            );
            assert!(super::Request::of(["vim", name]).is_err());
        }
        assert!(super::REFUSED.iter().any(|(name, _)| *name == "tpm2-tools"));
    }

    #[test]
    fn a_request_holds_what_it_was_asked_for_or_declared_and_refuses_a_name_that_is_none() {
        let request = super::Request::of(["vim", "tcpdump"]).expect("two names");
        let named: Vec<&str> = request
            .packages()
            .iter()
            .map(super::Package::as_str)
            .collect();
        assert_eq!(named, ["vim", "tcpdump"]);
        assert_eq!(
            super::Request::of(std::iter::empty::<&str>()).expect("nothing"),
            super::Request::default(),
            "none at all is a request for nothing"
        );
        assert!(super::Request::of(["vim", ""]).is_err(), "an empty name");
        // What a step declared is what its run asks for: none, where it
        // declared none -- never a package named "".
        let step =
            || atomos_modulekit::step::Step::new(super::ID, "a step", crate::limits::INSTALLS);
        assert_eq!(
            super::Request::declared(&super::installing(step(), ["vim", "tcpdump"]))
                .expect("two names declared"),
            request
        );
        assert_eq!(
            super::Request::declared(&step()).expect("nothing declared"),
            super::Request::default()
        );
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// A request is the names it was asked for, in their order, where
        /// each is a name as Debian policy writes one (5.6.1: the grammar
        /// the good ones are drawn from here); and is refused, naming the
        /// first that is not, where one is not -- the empty name, a single
        /// character, a capital, a leading sign, a version or a path.
        #[test]
        fn a_request_is_its_names_in_order_or_refused_at_the_first_that_is_none(
            names in proptest::collection::vec(
                proptest::prop_oneof![
                    "[a-z0-9][a-z0-9+.-]{1,8}".prop_map(|name| (name, true)),
                    proptest::prop_oneof![
                        proptest::strategy::Just(String::new()),
                        "[a-z0-9]",
                        "[A-Z][a-z0-9]{1,4}",
                        "[+.-][a-z0-9]{1,4}",
                        "[a-z]{1,4}[ =:/_][a-z0-9]{1,4}",
                    ]
                    .prop_map(|name| (name, false)),
                ],
                0..8,
            ),
        ) {
            let asked: Vec<&str> = names.iter().map(|(name, _)| name.as_str()).collect();
            let request = super::Request::of(&asked);
            match names.iter().find(|(_, good)| !good) {
                None => {
                    let request = request.expect("every name a policy name");
                    let named: Vec<&str> = request
                        .packages()
                        .iter()
                        .map(super::Package::as_str)
                        .collect();
                    proptest::prop_assert_eq!(named, asked);
                }
                Some((first, _)) => {
                    let refused = request.expect_err("a name that is none").to_string();
                    proptest::prop_assert!(
                        refused.starts_with(&format!(
                            "apt: installing {first:?}: not a Debian package name"
                        )),
                        "{}", refused
                    );
                }
            }
        }
    }
}
