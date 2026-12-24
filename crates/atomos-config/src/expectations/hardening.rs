// SPDX-License-Identifier: Apache-2.0

//! Kernel hardening, claimed rather than assumed.
//!
//! None of this is configurable — §12 says hardening is the default and not
//! switchable, so there is no field here to derive from. What there is, is a
//! set of promises the project makes about every image, and an unchecked
//! promise is a sentence in a document.
//!
//! One of them does depend on the configuration: **forwarding is on only when
//! this machine runs a network of its own.** A consumer-only machine that
//! forwards is a router nobody asked for, and the negative half of that claim
//! is the one that catches it.
//!
//! Two are not settings at all. **Nothing periodic tries to administer this
//! machine**: Debian's presets enable a daily `apt` upgrade and a daily backup
//! of the package database, and an image that updates by being replaced can do
//! neither — so they are off, and the machine is asked whether they are.
//!
//! And **no image carries private key material.**
//! It used to be asked only of an image with a generated key, which is the one
//! case somebody would have thought of — but a key in an image is the same
//! fault whoever put it there, and a machine that has to look for it is worth
//! more than a rule that says nobody should.

use std::fmt::Write as _;

use super::{
    AddedUnit, Breaker, Check, Expectation, Level, Origin, Section, Why, dropped_in, quoted,
    reassigned,
};
use crate::accounts::MACHINE_PIDS;
use crate::schema::Config;
use crate::schema::desktop::SCAND_UNIT;
use crate::schema::networks::Role;

/// Settings that hold on every image, whatever it is for.
///
/// `rp_filter` is off here: the firewall filters reverse paths, once, before
/// the connection tracker (`firewall:unspoofed/<network>` claims it).
const ALWAYS: &[(&str, &str, &str)] = &[
    ("syncookies", "net.ipv4.tcp_syncookies", "1"),
    ("rp_filter/all", "net.ipv4.conf.all.rp_filter", "0"),
    ("rp_filter/default", "net.ipv4.conf.default.rp_filter", "0"),
    ("arp_filter/all", "net.ipv4.conf.all.arp_filter", "1"),
    (
        "arp_filter/default",
        "net.ipv4.conf.default.arp_filter",
        "1",
    ),
    (
        "redirects/accept",
        "net.ipv4.conf.all.accept_redirects",
        "0",
    ),
    ("redirects/send", "net.ipv4.conf.all.send_redirects", "0"),
    ("source_route", "net.ipv4.conf.all.accept_source_route", "0"),
    ("martians", "net.ipv4.conf.all.log_martians", "1"),
    ("aslr", "kernel.randomize_va_space", "2"),
    ("kptr", "kernel.kptr_restrict", "2"),
    ("dmesg", "kernel.dmesg_restrict", "1"),
    // IPv6 is not partially supported. It is off, and "off" is checkable.
    ("ipv6/all", "net.ipv6.conf.all.disable_ipv6", "1"),
    ("ipv6/default", "net.ipv6.conf.default.disable_ipv6", "1"),
    // Cut to atomos (§12e, the hardening module's page).
    (
        "martians/default",
        "net.ipv4.conf.default.log_martians",
        "1",
    ),
    (
        "icmp/broadcasts",
        "net.ipv4.icmp_echo_ignore_broadcasts",
        "1",
    ),
    (
        "icmp/bogus",
        "net.ipv4.icmp_ignore_bogus_error_responses",
        "1",
    ),
    ("ptrace", "kernel.yama.ptrace_scope", "2"),
    ("core_dumps", "kernel.core_pattern", "|/bin/false"),
    ("core_dumps/setuid", "fs.suid_dumpable", "0"),
    ("ldisc_autoload", "dev.tty.ldisc_autoload", "0"),
    ("kexec", "kernel.kexec_load_disabled", "1"),
    ("panic/reboots", "kernel.panic", "10"),
    ("sysrq", "kernel.sysrq", "0"),
    ("bpf/unprivileged", "kernel.unprivileged_bpf_disabled", "1"),
    ("bpf/jit", "net.core.bpf_jit_harden", "2"),
    ("perf", "kernel.perf_event_paranoid", "3"),
    ("protected/fifos", "fs.protected_fifos", "2"),
    ("protected/regular", "fs.protected_regular", "2"),
    // Debian's or systemd's own values, said so that they are checked (the
    // Kernel Self-Protection Project's, measurement 0063).
    ("protected/symlinks", "fs.protected_symlinks", "1"),
    ("protected/hardlinks", "fs.protected_hardlinks", "1"),
    ("tiocsti", "dev.tty.legacy_tiocsti", "0"),
    ("userfaultfd", "vm.unprivileged_userfaultfd", "0"),
];

/// What the kernel's command line hardens, word by word: the three that
/// decide which modules load (§12) -- only a signed one, and of those none
/// the blocklist names -- of the rest the Kernel Self-Protection Project
/// recommends, what an atomos machine can afford (measurement 0063), and
/// systemd's own switch that binds `sshd` to no socket the `ssh` block did
/// not declare. One list: the delivery step writes it into every image, and
/// a claim asks the running kernel whether it took each word.
///
/// Five are Debian's defaults already, written out as the writable layer's
/// share is: a value somebody can read in the image they hold is worth more
/// than one they have to look up, and a Debian kernel whose default moved
/// does not move the image.
pub const KERNEL_COMMAND_LINE: &[&str] = &[
    // Only a signed module loads (§12, Q-064): the kernel's own policy for
    // it, and the one place it reports that back.
    "lockdown=integrity",
    "module.sig_enforce=1",
    // And of the signed ones, none the blocklist names: refused by the
    // kernel, by name, however it is asked to load one (Q-064; the
    // blocklist's page says how the kernel reads the word).
    super::blocklist::WORD,
    // Memory is wiped as it is handed out and as it is given back: what a
    // freed page held is not there for whoever is given it next. Debian
    // wipes it as it is handed out already.
    "init_on_alloc=1",
    "init_on_free=1",
    // Every kind of object in a cache of its own: an overflow in one cannot
    // reach another that only happened to be the same size.
    "slab_nomerge",
    // Free pages handed out in an order nobody can predict.
    "page_alloc.shuffle=1",
    // Debian's defaults that the kernel reports nowhere, so that no claim
    // asks: a system call's stack starts at an offset of its own each time,
    // and what is copied between a program and the kernel is checked against
    // the bounds of the object it is copied from or to.
    "randomize_kstack_offset=on",
    "hardened_usercopy=1",
    // No page of code at the same address in every process; Debian's default.
    "vsyscall=none",
    // What a device reads and writes goes through the IOMMU, and a mapping
    // taken back is gone at once rather than at the next batch. Intel's
    // integrated GPU is the exception: Debian's kernel gives it a one-to-one
    // domain, which `iommu.passthrough=0` does not reach; `intel_iommu=on`
    // would translate it, and is to be measured per hardware.
    "iommu.passthrough=0",
    "iommu.strict=1",
    // Nothing writes through `/proc/<pid>/mem` to what a process mapped
    // read-only -- a debugger's privilege, and a way past a process's own
    // protection of its code.
    "proc_mem.force_override=never",
    // A sample of allocations watched for a write past their end and a use
    // after they were freed, cheaply enough for a machine in use -- and
    // taken when the processor is awake anyway: the kernel's own timer for
    // it, every tenth of a second, woke an idle one ten times a second, the
    // most of anything on an idle router (the long run at ea0d39c0). Idle,
    // the kernel allocates little, and little goes unwatched.
    "kfence.sample_interval=100",
    "kfence.deferrable=1",
    // No 32-bit program runs, nor any 32-bit system call (Q-267): a second
    // way into the kernel nothing an atomos image ships uses.
    "ia32_emulation=0",
    // systemd's generator binds `sshd`, wherever it is installed, to sockets
    // of its own -- `AF_VSOCK` port 22 in a virtual machine and a local one
    // always: ways in by SSH the `ssh` block did not declare, past the
    // firewall's rules for `reachable_from`. Its official switch, on the
    // image's own line (decision 0102), turns them off; and in a virtual
    // machine without vsock the generator no longer fails at every boot.
    "systemd.ssh_auto=no",
];

/// A program of the 32-bit x86 kind as small as one is -- its header, one
/// segment, and `exit(0)` through `int 0x80` -- as `printf` writes it: what
/// the kernel refuses to start where `ia32_emulation=0` holds.
const A_32_BIT_PROGRAM: &str = "\\177\\105\\114\\106\\001\\001\\001\\000\\000\\000\\000\\000\\000\\000\\000\\000\
\\002\\000\\003\\000\\001\\000\\000\\000\\124\\200\\004\\010\\064\\000\\000\\000\\000\\000\\000\\000\
\\000\\000\\000\\000\\064\\000\\040\\000\\001\\000\\000\\000\\000\\000\\000\\000\\001\\000\\000\\000\
\\000\\000\\000\\000\\000\\200\\004\\010\\000\\200\\004\\010\\135\\000\\000\\000\\135\\000\\000\\000\
\\005\\000\\000\\000\\000\\020\\000\\000\\270\\001\\000\\000\\000\\061\\333\\315\\200";

/// The most `systemd-analyze security` may score the resolver at, in tenths:
/// what atomos's own unit of Unbound has to keep it under (Q-091). Debian's
/// unit, which atomos does not ship, scores 9.4, root with everything root
/// has; atomos's 1.7 -- its own account from its first instruction, binding
/// port 53 and nothing more (measured with systemd 257, 2026-12-23,
/// measurement 0225). 1.9 leaves the room a systemd update moving a weight
/// needs, and none for the same unit started as root (2.0) or granted what
/// becoming its own account took before (2.1).
pub const RESOLVER_EXPOSURE: u32 = 19;

/// Resolver's unit, atomos's own (`atomos_modules::unbound::unit`): the one
/// unit of Unbound's in an image (Q-091, the owner, 2026-12-23 07:20).
pub const RESOLVER_UNIT: &str = "/etc/systemd/system/unbound.service";

/// What of Unbound's package an image does not carry, as dpkg is told to
/// leave it out (`path-exclude`) where atomos runs Unbound under a unit of
/// its own: Debian's unit; the one other unit, which hands the resolver to a
/// `resolvconf` no machine has; the helper both ran as root around every
/// start -- to copy the root's keys into a file Unbound would track by RFC
/// 5011, register the resolver with `resolvconf` and set a chroot up, none of
/// which a machine wants (Q-151, Q-053); and the System V script, which ran
/// the same helper, with the ordering it gives `insserv`.
pub const RESOLVER_NOT_UNPACKED: [&str; 5] = [
    "/usr/lib/systemd/system/unbound.service",
    "/usr/lib/systemd/system/unbound-resolvconf.service",
    "/usr/libexec/unbound-helper",
    "/etc/init.d/unbound",
    "/etc/insserv.conf.d/unbound",
];

/// The ceiling for the DHCP server of a network, Kea, in tenths: Debian's
/// unit, which starts it as its own user and confines nothing else, scores
/// 9.1; atomos's unit of each network's Kea, under the baseline, 1.9 -- its
/// own user still, with port 67 and the raw socket a client without an
/// address is answered on (Q-091). 2.2 leaves the room a systemd update
/// moving a weight needs.
pub const DHCP_EXPOSURE: u32 = 22;

/// The service that tells the resolver the names of the leases, where a
/// network this machine serves has a pool: the name its unit is written
/// under, by the `kea` module.
pub const NAMING: &str = "atomos-lease-names";

/// The ceiling for `atomos-lease-names`, the service that tells the resolver
/// the names of the leases, in tenths: a unit of atomos's own, written
/// through the unit module and so under its baseline, as a user systemd makes
/// up for it on local sockets alone, in Kea's group and Unbound's, scoring
/// 1.0. 1.3 leaves the room a systemd update moving a weight needs, as the
/// other ceilings do.
pub const NAMING_EXPOSURE: u32 = 13;

/// The ceiling for the network backend, NetworkManager: Debian's unit scores
/// 7.8, the drop-in brings it to 3.1 (Q-091).
pub const BACKEND_EXPOSURE: u32 = 35;

/// The ceiling for the keyring, `atomos-keyring`, in tenths: a unit of
/// atomos's own, written confined from the start, scoring 0.9 -- root, as
/// NetworkManager's secret agent has to be, and on local sockets alone. 1.2
/// leaves the room a systemd update moving a weight needs, as the other
/// ceilings do.
pub const KEYRING_EXPOSURE: u32 = 12;

/// The ceiling for `atomos-dyndns`, in tenths: a unit of atomos's own,
/// written through the unit module and so under its baseline, scoring 1.7 --
/// a user systemd makes up for it, the internet, and netlink where it watches
/// the exposed network's interface; 1.6 without. 2.0 leaves the room a
/// systemd update moving a weight needs, as the other ceilings do.
pub const DYNDNS_EXPOSURE: u32 = 20;

/// The ceiling for `atomos-node-journal`, the shipper of the machine's
/// journal to the project's telemetry receiver (roadmap M7.5), in tenths: a
/// unit of atomos's own, written through the unit module and so under its
/// baseline, scoring 1.7 -- its own account, in the journal's group, the
/// internet, its state directory alone (systemd 257, `systemd-analyze
/// security --offline`, 2026-12-20, the journal in memory and on a pool
/// alike). 2.0 leaves the room a systemd update moving a weight needs, as
/// the other ceilings do.
pub const TELEMETRY_EXPOSURE: u32 = 20;

/// The ceiling for `atomos-k3s-authorities`, which lays the cluster's
/// authorities down for k3s on a member of a site's cluster (decision
/// 0148), in tenths: a oneshot of atomos's own, written through the unit
/// module and so under its baseline, scoring 1.1 -- root, as the
/// authorities are root's alone, with no network and no capability (the
/// effect's rehearsal on QEMU, systemd 257, 2026-12-24). 1.4 leaves the
/// room a systemd update moving a weight needs, as the other ceilings do.
pub const K3S_AUTHORITIES_EXPOSURE: u32 = 14;

/// The ceiling for `atomos-feeds`, the fetcher of the DNS threat feeds
/// (decision 0089), in tenths: a unit of atomos's own, written through the
/// unit module and so under its baseline, scoring 1.6 -- its own account,
/// the internet, its state directory alone. 1.9 leaves the room a systemd
/// update moving a weight needs, as the other ceilings do.
pub const THREATS_EXPOSURE: u32 = 19;

/// The ceiling for `atomos-feeds-load`, which has the resolver read a feed's
/// zone again, in tenths: a unit of atomos's own, written through the unit
/// module and so under its baseline, scoring 1.0 -- a user systemd makes up
/// for it, in Unbound's group, on local sockets alone. 1.3 leaves the room a
/// systemd update moving a weight needs, as the lease names' does from the
/// same score.
pub const THREATS_LOADER_EXPOSURE: u32 = 13;

/// The ceiling for `atomos-feeds-sets`, which fills the firewall's sets
/// from the lists kept and the image's floor and forgets the connections
/// they cover (decision 0092), in tenths: a unit of atomos's own, written
/// through the unit module and so under its baseline, scoring 1.7 -- an
/// account of its own, whose runtime directory outlasts a run, with netlink
/// alone in the machine's network namespace and the one capability that
/// changes the firewall and its connection tracker (systemd 257,
/// 2026-12-15). 2.0 leaves the room a systemd update moving a weight needs,
/// as the other ceilings do.
pub const THREATS_SETS_EXPOSURE: u32 = 20;

/// The ceiling for `atomos-ingress.service`, which loads the XDP program
/// and pins it (decision 0086), in tenths: a oneshot of atomos's own,
/// written through the unit module and so under its baseline, scoring 1.2
/// -- the account that owns the pins, `CAP_BPF` and `CAP_NET_ADMIN`, a
/// network namespace of its own, and the `bpf` call (systemd 257,
/// `systemd-analyze security --offline`, 2026-12-16). 1.5 leaves the room
/// a systemd update moving a weight needs, as the other ceilings do.
pub const INGRESS_EXPOSURE: u32 = 15;

/// The ceiling for `atomos-ingress@<network>.service`, which attaches the
/// program for a network: as the loader's, in the machine's network
/// namespace with no address family, scoring 1.6; 1.9 the ceiling.
pub const INGRESS_ATTACH_EXPOSURE: u32 = 19;

/// The ceiling for `atomos-ingress-clients.service`, which tells the
/// program the clients that hold a lease: a user of the moment with no
/// capability and no network, and the `bpf` call, scoring 1.0; 1.3 the
/// ceiling.
pub const INGRESS_CLIENTS_EXPOSURE: u32 = 13;

/// The ceiling for `atomos-reflect@mdns.service`, the reflector of
/// multicast DNS (roadmap M5.68), in tenths: a unit of atomos's own,
/// written through the unit module and so under its baseline, scoring 1.4
/// -- a user of the moment with no capability and no device, local sockets
/// and IPv4's alone in the machine's network namespace (systemd 257,
/// `systemd-analyze security --offline`, 2026-12-22). 1.7 leaves the room a
/// systemd update moving a weight needs, as the other ceilings do.
pub const REFLECT_MDNS_EXPOSURE: u32 = 17;

/// The ceiling for `atomos-reflect@ssdp.service`, the reflector of SSDP: the
/// same unit for another protocol, scoring 1.4 as well; 1.7 the ceiling.
pub const REFLECT_SSDP_EXPOSURE: u32 = 17;

/// The ceiling for the time service's steerer, `atomos-time-steer.service`
/// (decision 0207): `CAP_SYS_TIME` alone, no network, its socket and the
/// time service's file all it reaches, scoring 1.3 (`systemd-analyze
/// security --offline`, 2026-12-22); 1.6 leaves the room a systemd update
/// moving a weight needs, as the other ceilings do.
pub const TIME_STEERER_EXPOSURE: u32 = 16;

/// The ceiling for its synchronising process, `atomos-time.service`: an
/// account of its own with no capability at all, the internet its one
/// reach, scoring 1.7 -- 2.0 on a virtual machine, where it reads the
/// hypervisor's clock, a device (measured as the steerer); 2.3 the ceiling.
pub const TIME_SYNCHRONISER_EXPOSURE: u32 = 23;

/// The ceiling for its waiter, `atomos-time-wait.service`: what provides
/// `time-sync.target`, with no capability and no network, reading the
/// kernel's state of the clock alone, scoring 1.0 (measured as the
/// steerer); 1.3 the ceiling.
pub const TIME_WAITER_EXPOSURE: u32 = 13;

/// The ceiling for its server, `atomos-time-serve.service` (roadmap
/// M5.155): an account of its own with no capability at all and no network
/// of its own -- its sockets systemd's, handed to it -- scoring 0.7 on a
/// real machine and a virtual one alike (systemd 257, `systemd-analyze
/// security --offline`, 2026-12-22). 1.0 leaves the room a systemd update
/// moving a weight needs, as the other ceilings do.
pub const TIME_SERVER_EXPOSURE: u32 = 10;

/// The ceiling for the journal's retention, `atomos-time-retain-journal.service`
/// (decision 0295), on every machine: root, as journald's directories are
/// root's, with no capability and no network, those directories all it
/// writes, scoring 1.2 (systemd 257, `systemd-analyze security --offline`,
/// 2026-12-23); 1.5 leaves the room a systemd update moving a weight needs,
/// as the other ceilings do.
pub const TIME_RETENTION_EXPOSURE: u32 = 15;

/// The unit of the journal's retention (decision 0295).
fn retention_unit() -> String {
    format!("{}.service", crate::schema::journal::RETENTION)
}

/// The ceiling for the radio's supplicant, `wpa_supplicant`, in tenths: Debian's
/// unit scores 9.6, root with everything root has; the drop-in brings it to
/// 2.5 -- root still then, with the two network capabilities driving a radio
/// needs (measurement 0064) -- and it runs as a user of its own since
/// (decision 0243), which only lowers the score. 2.8 leaves the room a
/// systemd update moving a weight needs.
pub const SUPPLICANT_EXPOSURE: u32 = 28;

/// The unit of the grant of realtime scheduling (decision 0253), which the
/// desktop module lays on every machine with a desktop session.
pub const REALTIME_UNIT: &str = "atomos-realtime.service";

/// The ceiling for [`REALTIME_UNIT`], in tenths: a unit of atomos's own,
/// written through the unit module and so under its baseline, scoring 1.2
/// -- its own account with `CAP_SYS_NICE` alone, no network, local sockets
/// alone, and `RestrictRealtime=` and `ProtectProc=` lifted, as setting
/// another user's thread's policy needs (systemd 257,
/// `systemd-analyze security --offline`, 2026-12-23). 1.5 leaves the room
/// a systemd update moving a weight needs, as the other ceilings do.
pub const REALTIME_EXPOSURE: u32 = 15;

/// The unit that finds what a desktop machine draws with before each start
/// of its person's session (the coordinator's ruling of 2026-12-24), which
/// the desktop module lays wherever a desktop opens a session: ready once
/// it decided, it holds the render node it opened until the compositor has
/// the card, and exits.
pub const DRAWING_UNIT: &str = "atomos-drawing.service";

/// The ceiling for [`DRAWING_UNIT`], in tenths: a unit of atomos's own,
/// written through the unit module and so under its baseline, scoring 1.3
/// -- its own account in the render group, no capability, the first
/// GPU's render node its one device, netlink for udev's word that a card
/// came and a local socket to tell systemd it is ready its two kinds of
/// socket, and the host's network namespace, where udev says it (systemd
/// 257, `systemd-analyze security --offline`, 2026-12-24; 1.3 again with
/// the local socket, 2026-12-25). 1.6 leaves the room a systemd update
/// moving a weight needs, as the other ceilings do.
pub const DRAWING_EXPOSURE: u32 = 16;

/// The ceiling for Bluetooth's daemon, `bluetoothd`, in tenths: Debian's
/// unit scores 6.0 -- root, its capabilities bound to the two it keeps
/// here, every address family, device and system call open; the drop-in
/// brings it to 2.2 as root, with `CAP_NET_ADMIN` and
/// `CAP_NET_BIND_SERVICE`, local, Bluetooth and kernel-cipher sockets, and
/// `/dev/rfkill`, `/dev/uhid` and `/dev/uinput` (measurement 0161), and
/// its own user (roadmap M22.104) to 2.0. 2.5 leaves the room a systemd
/// update moving a weight needs.
pub const BLUETOOTH_EXPOSURE: u32 = 25;

/// The unit of a desktop's session manager (decision 0209), which the
/// desktop module lays for the person its session opens for, run as them in
/// their account's slice.
pub const SESSION_MANAGER_UNIT: &str = "atomos-session-manager.service";

/// The ceiling for [`SESSION_MANAGER_UNIT`], in tenths: a unit of atomos's
/// own, written through the unit module and so under its baseline, scoring
/// 0.8 -- the person's account, no capability, local sockets alone, nothing
/// of the baseline lifted (systemd 257, `systemd-analyze security
/// --offline`, 2026-12-24). 1.0 leaves the room a systemd update moving a
/// weight needs, as the other ceilings do.
pub const SESSION_MANAGER_EXPOSURE: u32 = 10;

/// The ceiling for the disks' watcher, `smartd`, in tenths: Debian's unit
/// scores 9.4, root with everything root has; the drop-in brings it to 2.2 --
/// root still, with the two capabilities asking a disk takes and the disks to
/// read (V5). 2.5 leaves the room a systemd update moving a weight needs.
pub const SMART_EXPOSURE: u32 = 25;

/// The ceiling for ZFS's event daemon, `zed`, in tenths (decision 0054):
/// OpenZFS's unit scores 9.4, root with everything root has; the drop-in
/// brings it to 2.0 -- root still, with what reading the pools' events
/// takes, `/dev/zfs` and the disks, and netlink, over which udev says that a
/// disk came or went. 2.5 leaves the room a systemd update moving a weight
/// needs.
pub const ZED_EXPOSURE: u32 = 25;

/// The ceiling for the units that size what the kernel holds for the
/// machine's memory at every start, `atomos-zfs-arc.service` and
/// `atomos-connection-table.service`, in tenths: units of atomos's own,
/// written through the unit module and so under its baseline -- root, for
/// files root owns (`Root::Sizing`), holding no capability, no address
/// family and no network, writing one or two named files alone -- scoring
/// 1.1 each (systemd 257, `systemd-analyze security --offline`,
/// 2026-12-23). 1.4 leaves the room a systemd update moving a weight needs,
/// as the other ceilings do.
pub const SIZING_EXPOSURE: u32 = 14;

/// The ceiling for the scan service, `atomos-scand` (decision 0224), in
/// tenths: a unit of atomos's own, written through the unit module and so
/// under its baseline, scoring 1.4 -- its own account, no capability and no
/// device, the local networks alone over IP and netlink, in the machine's
/// network namespace (systemd 257, `systemd-analyze security --offline`,
/// 2026-12-23). 1.7 leaves the room a systemd update moving a weight needs,
/// as the other ceilings do, within SC-18's 2.0.
pub const SCAN_EXPOSURE: u32 = 17;

// SC-18 holds the scan service at 2.0 at most: a ceiling above it would let
// a unit through that the requirement refuses.
const _: () = assert!(SCAN_EXPOSURE <= 20);

/// The name of the drop-in that confines a package's unit, beside the
/// unit, for a daemon of the machine's or a person's alike: after the unit
/// module's conditions (`10-atomos`), so that it is read last.
pub const HARDENING_DROP_IN: &str = "90-atomos-hardening.conf";

/// Where the image's own units of every person's service manager are, and
/// its drop-ins over a package's: under `/usr`, the image's own tree. What
/// an image ships is the vendor's; `/etc` is for what a machine says of
/// itself (decision 0219, amended 2026-12-22; decision 0239 point 5 for
/// the apps' units). A privileged caller's unit
/// is judged installed only from under `/usr` (decision 0219 point 3): a
/// unit of the person's own manager read from anywhere else -- the home,
/// the runtime directory, `/etc` -- is refused.
pub const PERSON_UNITS: &str = "/usr/lib/systemd/user";

/// The services that run as their packages ship them, each with why (Q-091).
///
/// Every other service running on a machine is confined: by the baseline, when
/// atomos wrote its unit, or by a drop-in laid over the package's. These are
/// the ones that are not, as `case` patterns, and the running machine is held
/// to the list -- a daemon a new package starts fails it until somebody
/// confines it or writes down here why not. A oneshot is not among them and
/// needs no entry: it has finished before anything could reach it.
pub const AS_SHIPPED: &[(&str, &str)] = &[
    (
        "ssh.service",
        "sshd starts every login session, and a session is a child of what confines it: a \
         drop-in on sshd would confine every shell a user logs in to. It starts as root to \
         become whoever logs in, and separates its own privileges per connection",
    ),
    (
        "getty@*.service",
        "a login on the console, reachable only from it, and like sshd the parent of every \
         session it starts",
    ),
    ("serial-getty@*.service", "the same, on a serial line"),
    (
        "dbus.service",
        "the bus every daemon talks over: reachable from no network, and what it lets through \
         is its policy, per name and per user",
    ),
    (
        "systemd-*.service",
        "systemd's own, confined by systemd as far as each can be: the journal, logind and the \
         services that set the hostname, the locale and the time ship sandboxed, and udev has \
         to reach every device it sets up",
    ),
    (
        "NetworkManager-dispatcher.service",
        "runs, as root, the scripts packages put in its directory, when NetworkManager asks \
         over the bus, which only root may address, and exits when idle: what each script \
         needs is its package's to say, and a confinement here would be a guess about all of \
         them",
    ),
    (
        "nm-priv-helper.service",
        "ships confined by NetworkManager: no network, and no capability but reading what \
         root reads",
    ),
    (
        "user@*.service",
        "the service manager logind starts beside every session that can hold the screen -- \
         the kiosk's: it runs as that account, with that account's rights, and nothing is \
         installed to run in it",
    ),
];

/// What the confinement of a packaged daemon was decided from -- under its
/// ceiling, or run as its package ships it ([`AS_SHIPPED`]): the module
/// page whose "Cut to atomos" section reads the package's sources
/// (CONTRIBUTING §12e), the day that research was last checked, and the day
/// it is due again, half a year on (§12e's recheck of 183 days). This
/// crate's tests hold each row to its page's own **Checked:** date, and fail
/// once the day due has passed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Researched {
    /// The unit, or a `case` pattern of units, as [`AS_SHIPPED`] names it.
    pub unit: &'static str,
    /// The module page that holds the research, from the repository's root.
    pub page: &'static str,
    /// The day its sources were last read, `YYYY-MM-DD`: the page's own.
    pub checked: &'static str,
    /// The day it is due again: `checked` and 183 days.
    pub until: &'static str,
}

/// The dated research of every packaged daemon atomos runs, one row each:
/// every [`AS_SHIPPED`] pattern, and every unit under a ceiling whose
/// program a package ships.
///
/// Verifies: STD-SEC-34 (a packaged daemon's row cites its dated research,
/// the recheck its last day), class P.
pub const RESEARCHED: &[Researched] = &[
    Researched {
        unit: "ssh.service",
        page: "docs/modules/ssh.md",
        checked: "2026-10-17",
        until: "2027-04-18",
    },
    Researched {
        unit: "getty@*.service",
        page: "docs/modules/hardening.md",
        checked: "2026-10-23",
        until: "2027-04-24",
    },
    Researched {
        unit: "serial-getty@*.service",
        page: "docs/modules/hardening.md",
        checked: "2026-10-23",
        until: "2027-04-24",
    },
    Researched {
        unit: "dbus.service",
        page: "docs/modules/hardening.md",
        checked: "2026-10-23",
        until: "2027-04-24",
    },
    Researched {
        unit: "systemd-*.service",
        page: "docs/modules/hardening.md",
        checked: "2026-10-23",
        until: "2027-04-24",
    },
    Researched {
        unit: "NetworkManager-dispatcher.service",
        page: "docs/modules/networkmanager.md",
        checked: "2026-10-17",
        until: "2027-04-18",
    },
    Researched {
        unit: "nm-priv-helper.service",
        page: "docs/modules/networkmanager.md",
        checked: "2026-10-17",
        until: "2027-04-18",
    },
    Researched {
        unit: "user@*.service",
        page: "docs/modules/kiosk.md",
        checked: "2026-10-17",
        until: "2027-04-18",
    },
    Researched {
        unit: "smartmontools.service",
        page: "docs/modules/health.md",
        checked: "2026-11-02",
        until: "2027-05-04",
    },
    Researched {
        unit: "NetworkManager.service",
        page: "docs/modules/networkmanager.md",
        checked: "2026-10-17",
        until: "2027-04-18",
    },
    Researched {
        unit: "wpa_supplicant.service",
        page: "docs/modules/drivers.md",
        checked: "2026-12-23",
        until: "2027-06-24",
    },
    Researched {
        unit: "unbound.service",
        page: "docs/modules/unbound.md",
        checked: "2026-12-14",
        until: "2027-06-15",
    },
    Researched {
        unit: "atomos-kea@*.service",
        page: "docs/modules/kea.md",
        checked: "2026-12-20",
        until: "2027-06-21",
    },
    Researched {
        unit: "zfs-zed.service",
        page: "docs/modules/storage.md",
        checked: "2026-12-12",
        until: "2027-06-13",
    },
];

/// The row of [`RESEARCHED`] that holds `unit`, the first whose pattern
/// matches it.
#[must_use]
pub fn researched(unit: &str) -> Option<&'static Researched> {
    RESEARCHED
        .iter()
        .find(|row| pattern_matches(row.unit, unit))
}

/// No snakeoil pair on the machine (the cryptography standard of
/// 2026-12-13): neither ssl-cert's key nor its certificate, nor a link that
/// names the certificate by its hash. The build takes out what ssl-cert's
/// script made in the sandbox, and nothing makes it again on the machine
/// (atomos-modules' catalogue of what a package makes for one machine):
/// nothing atomos configures reads it, and a self-signed RSA-2048
/// certificate is below the standard. Asked on every image, ssl-cert or not.
fn no_snakeoil() -> Expectation {
    Expectation {
        // A certificate where ssl-cert's would be, and taken away.
        breaker: Breaker::Commands {
            breaks: format!("touch {SNAKEOIL_CERTIFICATE}"),
            mends: format!("rm -f {SNAKEOIL_CERTIFICATE}"),
        },
        id: "hardening:no_snakeoil".to_owned(),
        level: Level::Two,
        origin: Origin::defaulted("hardening"),
        check: Check::CommandSucceeds {
            argv: vec![
                "sh".to_owned(),
                "-c".to_owned(),
                NO_SNAKEOIL.to_owned(),
                "sh".to_owned(),
                "/".to_owned(),
            ],
        },
    }
}

/// The two layers of a helper's confinement that only the kernel lays
/// (decision 0139), asked of the running kernel by a process as a helper is
/// one: of a user of its own that holds no capability, under
/// `no_new_privs`, in a transient unit of a name of its own for each run --
/// `atomos-testd confinement`. That
/// the kernel speaks Landlock ABI 6 or later, which a kernel built or
/// started without Landlock does not answer at all; and that such a
/// process installs a seccomp filter. Every image, desktop or not: the
/// kernel is the same, and per-app confinement (roadmap M22.3) stands on
/// the same two.
///
/// Neither can be taken from a running kernel -- Landlock is started with
/// it, seccomp built into it -- so the breaker takes the call from the
/// process the claim runs: a drop-in over the claim's units, by their
/// prefix, that answers it `EPERM`, as a kernel without the layer would leave a helper without it,
/// and taken away again.
fn helper_layers() -> Vec<Expectation> {
    [
        ("landlock", "landlock_create_ruleset"),
        ("seccomp", "seccomp"),
    ]
    .into_iter()
    .map(|(layer, call)| {
        // A unit of a name of its own for each run, the shell's process
        // ID after the layer's prefix, so that no run waits on the unit of
        // the one before; the breaker's drop-in is the prefix's, which
        // systemd lays over every unit whose name begins with it.
        let prefix = format!("atomos-confinement-{layer}-");
        Expectation {
            breaker: dropped_in(
                &format!("{prefix}.service"),
                Section::Service,
                &format!("SystemCallFilter=~{call}\nSystemCallErrorNumber=EPERM\n"),
            ),
            id: format!("hardening:confinement/{layer}"),
            level: Level::Three,
            origin: Origin::defaulted("hardening"),
            check: Check::CommandSucceeds {
                argv: vec![
                    "sh".to_owned(),
                    "-c".to_owned(),
                    format!(
                        "exec systemd-run --quiet --wait --pipe --collect \
                         --unit={prefix}$$.service --property=DynamicUser=yes \
                         {testd} confinement {layer}",
                        testd = super::reading::TESTD,
                    ),
                ],
            },
        }
    })
    .collect()
}

/// Where ssl-cert's snakeoil certificate would be, which the breaker of
/// [`no_snakeoil`] puts one at.
const SNAKEOIL_CERTIFICATE: &str = "/etc/ssl/certs/ssl-cert-snakeoil.pem";

/// What [`no_snakeoil`] runs, under the root its first argument names --
/// `/` on the machine, a tree of its own in a test: the key and the
/// certificate, each found whatever it is -- a file, a link, a dangling one
/// -- and every link beside the certificates to it, by its name or its
/// whole path. A search that fails fails the claim, saying so: what could
/// not be looked at was not seen to be absent. A machine without
/// `/etc/ssl/certs` at all has no link there to look for.
const NO_SNAKEOIL: &str = "ssl=\"${1%/}/etc/ssl\"; \
     for each in \"$ssl/private/ssl-cert-snakeoil.key\" \"$ssl/certs/ssl-cert-snakeoil.pem\"; do \
     if [ -e \"$each\" ] || [ -L \"$each\" ]; then \
     echo \"a snakeoil pair, which nothing makes: $each\"; exit 1; fi; done; \
     [ -e \"$ssl/certs\" ] || [ -L \"$ssl/certs\" ] || exit 0; \
     linked=$(find \"$ssl/certs/\" -maxdepth 1 \\( -lname ssl-cert-snakeoil.pem \
     -o -lname '*/ssl-cert-snakeoil.pem' \\)) || { echo \"$ssl/certs could not be searched\"; \
     exit 1; }; \
     [ -z \"$linked\" ] || { echo \"a snakeoil pair, which nothing makes: $linked\"; exit 1; }";

/// A unit that a standard of the image's hardening does not hold yet: debt
/// (decision 0279 §5, proposed; CONTRIBUTING §7's temporary exceptions'
/// form), named with what ends it. The running machine lets it through and
/// says so (`hardening:exposure/every_unit_held`,
/// `hardening:apparmor/every_process_profiled`); every field is held by
/// this crate's tests: the roadmap row exists and is not built,
/// and `until` is no more than 92 days ahead and has not passed, so that
/// the row cannot be forgotten -- once the day has passed, that test fails,
/// in every run of this crate's tests, until the unit is held or the owner
/// extends the day.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Debt {
    /// The unit, or a `case` pattern of units: `atomos-update-*.service`.
    pub unit: &'static str,
    /// Why the standard does not hold it yet.
    pub reason: &'static str,
    /// The decision, question or review finding that settles it.
    pub decision: &'static str,
    /// The roadmap row whose work ends the debt: `M4.9`.
    pub row: &'static str,
    /// Its last day, `YYYY-MM-DD`.
    pub until: &'static str,
}

/// The units held by no exposure ceiling yet, each a debt row ([`Debt`]).
///
/// What ends them all is one piece of work: the unit builder derives each
/// unit's ceiling from its typed grants and writes it into the unit
/// (`X-AtomosExposure=`; the architecture review's round 4, F-B4, briefed as
/// `unitexposure`), and `hardening:exposure/every_unit_held` reads it there. Until then a
/// ceiling is a constant of this file, and a unit without one is a row
/// here, never a silent pass.
pub const UNHELD: &[Debt] = &[
    Debt {
        unit: "atomos-pool-*.service",
        reason: "the storage module's units that make, import, reserve room on and open a pool: \
             root with the ZFS device, under the baseline, never measured",
        decision: UNMEASURED,
        row: "M4.116",
        until: "2027-01-15",
    },
    Debt {
        unit: "atomos-scrub-*.service",
        reason: "the storage module's monthly scrub of a pool: under the baseline, never measured",
        decision: UNMEASURED,
        row: "M4.116",
        until: "2027-01-15",
    },
    Debt {
        unit: "atomos-trim-*.service",
        reason: "the storage module's trim of a pool: under the baseline, never measured",
        decision: UNMEASURED,
        row: "M4.116",
        until: "2027-01-15",
    },
    Debt {
        unit: "atomos-device-errors-*.service",
        reason: "the storage module's watcher of a pool's device errors: under the baseline, never \
             measured",
        decision: UNMEASURED,
        row: "M4.116",
        until: "2027-01-15",
    },
    Debt {
        unit: "atomos-early-key.service",
        reason: "the storage module's unit that keeps a pool's early key sealed: root, under the \
             baseline, never measured",
        decision: UNMEASURED,
        row: "M4.116",
        until: "2027-01-15",
    },
    Debt {
        unit: "atomos-ssh-host-key-*.service",
        reason: "the ssh module's host key agent and the units that open, seal and lay out its key \
             (measured 0.8 for the agent by the review, never written)",
        decision: UNMEASURED,
        row: "M4.116",
        until: "2027-01-15",
    },
    Debt {
        unit: "atomos-backup-*.service",
        reason: "the backup module's endpoint, delegation and thinning units: under the baseline, \
             never measured",
        decision: UNMEASURED,
        row: "M4.116",
        until: "2027-03-22",
    },
    Debt {
        unit: "atomos-restore-*.service",
        reason: "the backup module's units that fetch a dataset back from its hub, check it and release \
             it: under the baseline, never measured",
        decision: UNMEASURED,
        row: "M4.116",
        until: "2027-03-22",
    },
    Debt {
        unit: "atomos-ingress-assessment.service",
        reason: "the ingress module's assessment of the XDP program (measured 1.4 by the review, \
             never written)",
        decision: UNMEASURED,
        row: "M4.116",
        until: "2027-03-22",
    },
    Debt {
        unit: "atomos-memory-errors.service",
        reason: "the health module's watcher of memory errors: under the baseline, never measured",
        decision: UNMEASURED,
        row: "M4.116",
        until: "2027-01-15",
    },
    Debt {
        unit: "atomos-sensors.service",
        reason: "the health module's reader of the sensors: under the baseline, never measured",
        decision: UNMEASURED,
        row: "M4.116",
        until: "2027-01-15",
    },
    Debt {
        unit: "atomos-ptp-kvm.service",
        reason: "the time module's hypervisor clock: under the baseline, never measured",
        decision: UNMEASURED,
        row: "M4.116",
        until: "2027-01-15",
    },
    Debt {
        unit: "atomos-desktop.service",
        reason: "the desktop module's session of a desktop: its person's session, under the \
             baseline, never measured",
        decision: UNMEASURED,
        row: "M4.116",
        until: "2027-03-22",
    },
    Debt {
        unit: "atomos-shell-*.service",
        reason: "the desktop module's parts of the shell, one unit each in a person's session \
             (D-20261222-2030): under the baseline, never measured",
        decision: UNMEASURED,
        row: "M4.116",
        until: "2027-03-22",
    },
    Debt {
        unit: "atomos-wake.service",
        reason: "the desktop module's alarm service, which holds CAP_WAKE_ALARM (measured 1.1 by \
             the review, never written)",
        decision: UNMEASURED,
        row: "M4.116",
        until: "2027-03-22",
    },
    Debt {
        unit: "atomos-kiosk.service",
        reason: "the kiosk module's session: under the baseline, never measured",
        decision: UNMEASURED,
        row: "M4.116",
        until: "2027-03-22",
    },
    Debt {
        unit: "atomos-kiosk-program.service",
        reason: "the kiosk module's program, started in the kiosk's session: under the baseline, never \
             measured",
        decision: UNMEASURED,
        row: "M4.116",
        until: "2027-03-22",
    },
    Debt {
        unit: "atomos-early-unlock.service",
        reason: "written by the engine as raw text, with a copy of the baseline of its own (the \
             review's F-B5), never measured",
        decision: UNMEASURED,
        row: "M4.116",
        until: "2027-01-15",
    },
    Debt {
        unit: "atomos-vault-*.service",
        reason: "the vault's units at boot that lay out its directory, mark it, open it with the TPM and \
             seal it again: root, under the baseline, never measured",
        decision: UNMEASURED,
        row: "M4.116",
        until: "2027-01-15",
    },
    Debt {
        unit: "atomos-ask-password-serial.service",
        reason: "the vault's passphrase asked on the serial console at boot: under the baseline, never \
             measured",
        decision: UNMEASURED,
        row: "M4.116",
        until: "2027-03-22",
    },
    Debt {
        unit: "atomos-consoles.service",
        reason: "the desktop module's consoles on the screen, as root, where emergency or rescue mode \
             starts or the desktop's session failed for good: under the baseline, never measured",
        decision: UNMEASURED,
        row: "M4.116",
        until: "2027-03-22",
    },
    Debt {
        unit: "atomos-update-*.service",
        reason: "the updater's units, written by the engine as raw text with a copy of the \
             baseline of their own (the review's F-B5; measured 0.8 for the receiver and 1.1 for a \
             writer), never written",
        decision: UNMEASURED,
        row: "M4.116",
        until: "2027-01-15",
    },
];

/// What settles every row of [`UNHELD`]: each ceiling derived by the unit
/// builder from the unit's own grants, never kept by hand.
const UNMEASURED: &str = "the architecture review's round 4, finding F-B4 (2026-12-22): each \
     unit's ceiling derived by the unit builder from its grants and written into the unit";

/// How a service unit's exposure is held on a machine
/// ([`holding`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnitHolding {
    /// Under a ceiling, in tenths, which its own claim holds it to
    /// (`hardening:confined/<unit>`, `services:confined/<name>`).
    Ceiling(u32),
    /// Run as its package ships it, for the reason [`AS_SHIPPED`] gives
    /// (Q-091).
    AsShipped(&'static str),
    /// Excepted from the baseline whole by a grant of CONTRIBUTING §15
    /// ([`Excepted`]).
    Excepted(Excepted),
    /// A debt row of [`UNHELD`].
    Unheld(&'static Debt),
    /// By nothing: the claim fails.
    Nothing,
}

/// A unit whose confinement a grant of CONTRIBUTING §15 lifts whole, so
/// that no exposure ceiling would hold anything of it: every directive
/// `systemd-analyze security` counts is one the grant lifts. One case for
/// each grant, and the unit it names its own -- never a row a table may
/// add -- held on the running machine to being the unit as atomos wrote
/// it (`hardening:exposure/every_unit_held`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Excepted {
    /// k3s's unit on a member of a site's cluster, the container host
    /// (CONTRIBUTING §15.17, granted by the owner under Q-550 on
    /// 2026-12-21; decision 0148): root on the network, its confinement
    /// the containers' own, each held to Kubernetes's restricted pod
    /// security standard. The `k3s` module writes it by the one case of
    /// the unit builder's that lifts the baseline whole
    /// (`Exception::ContainerHost`).
    ContainerHost,
}

impl Excepted {
    /// Every grant there is.
    pub const ALL: [Self; 1] = [Self::ContainerHost];

    /// The unit the grant names.
    #[must_use]
    pub const fn unit(self) -> &'static str {
        match self {
            Self::ContainerHost => crate::project::K3S_UNIT,
        }
    }

    /// The grant, as the claim names it.
    #[must_use]
    pub const fn grant(self) -> &'static str {
        match self {
            Self::ContainerHost => "CONTRIBUTING §15.17, Q-550",
        }
    }

    /// The grants a machine of `config` runs a unit under: the container
    /// host on a member of a site's cluster, none elsewhere.
    #[must_use]
    pub fn on(config: &Config) -> Vec<Self> {
        if config.cluster.is_some() {
            vec![Self::ContainerHost]
        } else {
            Vec::new()
        }
    }
}

/// Every unit a machine of `config` holds under an exposure ceiling, with
/// the ceiling, in tenths: the daemons atomos confines (the confined units) and
/// the services the configuration declares (`services:confined/<name>`).
#[must_use]
pub fn ceilings(config: &Config) -> Vec<(String, u32)> {
    let mut out = confined(config);
    out.extend(
        config
            .services
            .iter()
            .map(|service| (service.unit(), super::services::SERVICE_EXPOSURE)),
    );
    out
}

/// How `unit` is held on a machine of `config`: by its ceiling, by a
/// grant that lifts its baseline whole, as its package ships it, by a debt
/// row -- each in that order, as the running machine asks
/// (`hardening:exposure/every_unit_held`) -- or by nothing.
#[must_use]
pub fn holding(config: &Config, unit: &str) -> UnitHolding {
    if let Some((_, ceiling)) = ceilings(config).into_iter().find(|(held, _)| held == unit) {
        return UnitHolding::Ceiling(ceiling);
    }
    if let Some(case) = Excepted::on(config)
        .into_iter()
        .find(|case| case.unit() == unit)
    {
        return UnitHolding::Excepted(case);
    }
    if let Some((_, why)) = AS_SHIPPED
        .iter()
        .find(|(pattern, _)| pattern_matches(pattern, unit))
    {
        return UnitHolding::AsShipped(why);
    }
    UNHELD
        .iter()
        .find(|row| pattern_matches(row.unit, unit))
        .map_or(UnitHolding::Nothing, UnitHolding::Unheld)
}

/// Whether `unit` is matched by `pattern`, a `case` pattern whose one
/// special character is `*`, any run of characters -- the patterns of
/// [`AS_SHIPPED`] and [`UNHELD`], which the running machine reads as
/// `sh` does.
#[must_use]
pub fn pattern_matches(pattern: &str, unit: &str) -> bool {
    let mut pieces = pattern.split('*');
    let first = pieces.next().unwrap_or_default();
    let Some(mut rest) = unit.strip_prefix(first) else {
        return false;
    };
    let pieces: Vec<&str> = pieces.collect();
    let Some((last, middle)) = pieces.split_last() else {
        return rest.is_empty();
    };
    for piece in middle {
        match rest.find(piece) {
            Some(at) => rest = &rest[at + piece.len()..],
            None => return false,
        }
    }
    rest.len() >= last.len() && rest.ends_with(last)
}

/// Every service unit of the machine held under its exposure ceiling, run as
/// its package ships it for a reason written down, or a debt row: asked of
/// systemd on the running machine, and every unit that is none of them
/// named in the answer with its score, as every debt row's unit is.
///
/// Which units: every service `systemctl` lists as running -- a daemon,
/// whoever's unit it is -- and every unit atomos wrote, under
/// `/etc/systemd/system`, where nothing else may write, running or not: a
/// oneshot of atomos's runs under the same baseline. A template is asked by
/// its instances, which run. A oneshot of a package's that has ended is not
/// asked: it ran before anything could reach it, as Debian wrote it. Nor
/// is a unit of the test's own, which a test image adds in the test's slice
/// (`atomos_test_world::TEST_SLICE`) and a shipped image never carries: the
/// daemon that asks the claims and runs their breakers, as root, and the
/// access points it stands for. A unit a grant of CONTRIBUTING §15 lifts
/// the baseline of whole ([`Excepted`]) is not scored, which would measure
/// the grant: it is held to running from the file atomos wrote under
/// `/etc/systemd/system`, no link, with no drop-in beside it -- the unit the
/// grant was given for, and nothing laid over it.
///
/// What the score counts: `systemd-analyze security`'s exposure, from 0.0
/// to 10.0, the weighted sum of about eighty settings of the unit that
/// leave the process more than it needs -- its user, its capabilities,
/// its namespaces, the system calls, address families and devices it may
/// use, what of the file system it sees -- as systemd 257 weighs them. It
/// measures the confinement systemd lays around the process, not the
/// program: `sshd`'s own separation of privileges and an `AppArmor` profile
/// count for nothing in it. The score itself is held per unit, by the
/// unit's own claim against its ceiling; this claim holds that no unit is
/// left without one.
///
/// A machine whose units systemd cannot list, or cannot say the slice of,
/// fails it: what could not be asked was not seen to be held.
///
/// Verifies: STD-SEC-32, STD-SEC-34 (CONTRIBUTING §12b, §12e). Class P: every
/// unit of the machine, read from systemd, classified -- under a ceiling,
/// whose bound the unit's own claim holds, run as shipped for a reason, or
/// a debt row -- and none left over.
fn every_unit_held(config: &Config, out: &mut Vec<Expectation>) {
    let held = ceilings(config)
        .into_iter()
        .map(|(unit, _)| unit)
        .collect::<Vec<_>>()
        .join(" ");
    let shipped = AS_SHIPPED
        .iter()
        .map(|(pattern, _)| *pattern)
        .collect::<Vec<_>>()
        .join("|");
    // One arm for each debt row: no row, no arm, and a `case` of none.
    let debt = UNHELD.iter().fold(String::new(), |mut arms, row| {
        arms.push_str("\x20 ");
        arms.push_str(row.unit);
        arms.push_str(") debt=\"$debt $unit=$score\"; continue ;;\n");
        arms
    });
    let excepted = Excepted::on(config)
        .into_iter()
        .map(Excepted::unit)
        .collect::<Vec<_>>()
        .join(" ");
    let script = format!(
        "held=' {held} '\n\
         excepted=' {excepted} '\n\
         listed=$(systemctl list-units --type=service --state=running --no-legend --plain) \
         || exit 2\n\
         units=$( {{ printf '%s\\n' \"$listed\" | cut -d' ' -f1; for file in \"$0\"/*.service; do \
         [ -f \"$file\" ] && [ ! -L \"$file\" ] || continue; \
         case \"${{file##*/}}\" in *@.service) continue ;; esac; echo \"${{file##*/}}\"; \
         done; }} | sort -u)\n\
         asked=''\n\
         altered=''\n\
         for unit in $units; do\n\
         \x20 case \"$held\" in *\" $unit \"*) continue ;; esac\n\
         \x20 case \"$excepted\" in *\" $unit \"*)\n\
         \x20   fragment=$(systemctl show --property=FragmentPath --value \"$unit\") || exit 2\n\
         \x20   dropins=$(systemctl show --property=DropInPaths --value \"$unit\") || exit 2\n\
         \x20   [ \"$fragment\" = \"$0/$unit\" ] && [ ! -L \"$fragment\" ] && [ -z \"$dropins\" ] \
         || altered=\"$altered $unit(${{fragment:-no file}}${{dropins:+, drop-ins $dropins}})\"\n\
         \x20   continue ;;\n\
         \x20 esac\n\
         \x20 case \"$unit\" in {shipped}) continue ;; esac\n\
         \x20 slice=$(systemctl show --property=Slice --value \"$unit\") || exit 2\n\
         \x20 [ \"$slice\" = {test_slice} ] && continue\n\
         \x20 asked=\"$asked $unit\"\n\
         done\n\
         scores=''\n\
         [ -z \"$asked\" ] || scores=$(systemd-analyze security --no-pager $asked 2>&1 \
         | sed -n 's/.*Overall exposure level for \\(.*\\): \\([0-9][0-9.]*\\) .*/\\1=\\2/p')\n\
         unheld=''; debt=''\n\
         for unit in $asked; do\n\
         \x20 score=unscored\n\
         \x20 for pair in $scores; do\n\
         \x20   [ \"${{pair%=*}}\" = \"$unit\" ] && score=${{pair##*=}}\n\
         \x20 done\n\
         \x20 case \"$unit\" in\n\
         {debt}\
         \x20 esac\n\
         \x20 unheld=\"$unheld $unit=$score\"\n\
         done\n\
         test -z \"$unheld\" || echo \"held by no exposure ceiling and named nowhere:$unheld\"\n\
         test -z \"$altered\" || echo \"excepted from the baseline by a grant of CONTRIBUTING \
         §15, but not run from the file atomos wrote alone:$altered\"\n\
         test -z \"$debt\" || echo \"held by no ceiling yet, each a debt row of UNHELD:$debt\"\n\
         test -z \"$unheld\" && test -z \"$altered\"\n",
        test_slice = atomos_test_world::TEST_SLICE,
    );
    out.push(Expectation {
        // A daemon of nobody's: a transient unit, held by nothing.
        breaker: Breaker::Commands {
            breaks: "systemd-run --quiet --unit=atomos-broken sleep 600".to_owned(),
            mends: "systemctl stop atomos-broken.service".to_owned(),
        },
        id: "hardening:exposure/every_unit_held".to_owned(),
        level: Level::Three,
        origin: Origin::defaulted("hardening"),
        check: Check::CommandSucceeds {
            argv: vec![
                "sh".to_owned(),
                "-c".to_owned(),
                script,
                ATOMOS_UNITS.to_owned(),
            ],
        },
    });
}

/// Where atomos writes the units of its own, and nothing else may write:
/// the directory [`every_unit_held`] reads each unit of, as `$0`.
const ATOMOS_UNITS: &str = "/etc/systemd/system";

/// Why a unit of [`UNPROFILED`] runs without a profile, and what ends it.
const NO_PROFILE_YET: &str = "atomos generates no AppArmor profile yet, and Debian's profiles \
                              name programs an atomos server image does not run";

/// The roadmap row whose profiles end every row of [`UNPROFILED`].
const PROFILES_ROW: &str = "M4.9";

/// The decision that every service runs under a profile.
const PROFILES_DECIDED: &str = "the owner, 2026-12-06 (AppArmor on every image) and 2026-12-20 \
                                (classes S and T, Q-576 to Q-579)";

/// A debt row of [`UNPROFILED`]: `unit`, ended by roadmap M4.9's profiles.
const fn unprofiled(unit: &'static str) -> Debt {
    Debt {
        unit,
        reason: NO_PROFILE_YET,
        decision: PROFILES_DECIDED,
        row: PROFILES_ROW,
        until: "2027-03-22",
    }
}

/// The debt rows of `hardening:apparmor/every_process_profiled`, one for
/// each unit a server image runs whose processes `AppArmor` does not
/// confine yet: every unit seen running on the flagship (2026-12-22),
/// every daemon under a ceiling of any configuration, the units of
/// [`UNHELD`] but the desktop's and the kiosk's, systemd's that the
/// claims' own questions start over the bus, and systemd's password agents,
/// its `.path` units start wherever a passphrase is asked (the wall's and
/// the console's; the serial line's is [`UNHELD`]'s
/// `atomos-ask-password-serial.service`). A unit that is none of them fails
/// the claim, named; this crate's tests hold every unit [`holding`] knows to
/// a row here.
pub const UNPROFILED: &[Debt] = &[
    unprofiled("atomos-keyring.service"),
    unprofiled("atomos-feeds.service"),
    unprofiled("atomos-feeds-load.service"),
    unprofiled("atomos-feeds-sets.service"),
    unprofiled("atomos-ingress.service"),
    unprofiled("atomos-ingress@*.service"),
    unprofiled("atomos-ingress-clients.service"),
    unprofiled("atomos-dyndns.service"),
    unprofiled("atomos-node-journal.service"),
    unprofiled("atomos-lease-names.service"),
    unprofiled("atomos-kea@*.service"),
    unprofiled("atomos-reflect@*.service"),
    unprofiled("atomos-time.service"),
    unprofiled("atomos-time-steer.service"),
    unprofiled("atomos-time-wait.service"),
    unprofiled("atomos-time-retain-journal.service"),
    unprofiled(REALTIME_UNIT),
    unprofiled(SCAND_UNIT),
    unprofiled(DRAWING_UNIT),
    unprofiled(SESSION_MANAGER_UNIT),
    unprofiled("atomos-time-serve.service"),
    unprofiled(crate::project::K3S_UNIT),
    unprofiled(crate::project::AUTHORITIES_UNIT),
    unprofiled("smartmontools.service"),
    unprofiled("NetworkManager.service"),
    unprofiled("NetworkManager-dispatcher.service"),
    unprofiled("nm-priv-helper.service"),
    unprofiled("wpa_supplicant.service"),
    unprofiled("unbound.service"),
    unprofiled("zfs-zed.service"),
    unprofiled(crate::schema::storage::ARC_UNIT),
    unprofiled(crate::schema::firewall::TABLE_UNIT),
    unprofiled("ssh.service"),
    unprofiled("getty@*.service"),
    unprofiled("serial-getty@*.service"),
    unprofiled("dbus.service"),
    unprofiled("systemd-journald.service"),
    unprofiled("systemd-logind.service"),
    unprofiled("systemd-udevd.service"),
    unprofiled("systemd-hostnamed.service"),
    unprofiled("systemd-localed.service"),
    unprofiled("systemd-timedated.service"),
    unprofiled("systemd-ask-password-wall.service"),
    unprofiled("systemd-ask-password-console.service"),
    unprofiled("atomos-pool-*.service"),
    unprofiled("atomos-scrub-*.service"),
    unprofiled("atomos-trim-*.service"),
    unprofiled("atomos-device-errors-*.service"),
    unprofiled("atomos-early-key.service"),
    unprofiled("atomos-ssh-host-key-*.service"),
    unprofiled("atomos-backup-*.service"),
    unprofiled("atomos-restore-*.service"),
    unprofiled("atomos-ingress-assessment.service"),
    unprofiled("atomos-memory-errors.service"),
    unprofiled("atomos-sensors.service"),
    unprofiled("atomos-ptp-kvm.service"),
    unprofiled("atomos-early-unlock.service"),
    unprofiled("atomos-vault-*.service"),
    unprofiled("atomos-ask-password-serial.service"),
    unprofiled("atomos-update-*.service"),
];

/// The debt row of the configuration's own services, each by its name: the
/// profiles M4.9 generates are generated for them as for every unit.
pub const UNPROFILED_SERVICES: Debt = unprofiled("<name>.service");

/// Every unit whose processes run without a profile on a machine of
/// `config` as debt, as `case` patterns, each with its row: [`UNPROFILED`],
/// and each of the configuration's services.
#[must_use]
pub fn unprofiled_on(config: &Config) -> Vec<(String, &'static Debt)> {
    UNPROFILED
        .iter()
        .map(|row| (row.unit.to_owned(), row))
        .chain(
            config
                .services
                .iter()
                .map(|service| (service.unit(), &UNPROFILED_SERVICES)),
        )
        .collect()
}

/// That no process of a server image runs outside an enforcing `AppArmor`
/// profile -- but a unit's whose profile is debt ([`UNPROFILED`]): every
/// process of every running service, by its control group, its label as
/// the kernel reports it (`/proc/<pid>/attr/apparmor/current`), which ends
/// ` (enforce)` for a process an enforcing profile confines; a kernel
/// without `AppArmor` reports none, and its processes are as unconfined. A
/// process that ended while it was asked is not asked, nor a unit that
/// stopped; a running unit without a control group, a process whose
/// program cannot be read, and a machine whose units cannot be listed fail
/// it -- what could not be asked was not seen to be confined. Each process
/// let through is said, with its program; any other fails the claim, said
/// with its label. A unit of the test's own, in the test's slice, is passed
/// over, as [`every_unit_held`] passes it over. Services are asked, not a
/// login's session scope or PID 1's own: a person's processes are the
/// desktop's half. A desktop's or a kiosk's image is not asked: a kiosk
/// runs a person's session too -- a browser under a compositor -- and its
/// half, the trusted session services' profiles and the apps' backstop,
/// waits for the desktop's confinement question (open since 2026-12-20).
///
/// Verifies: STD-SEC-38 (the server half). Class P: what confines each
/// process, read from the kernel.
fn every_process_profiled(config: &Config) -> Expectation {
    // One arm for each debt row's unit.
    let debt = unprofiled_on(config)
        .into_iter()
        .fold(String::new(), |mut arms, (unit, _)| {
            arms.push_str("\x20   ");
            arms.push_str(&unit);
            arms.push_str(") debt=\"$debt $unit:$program\"; continue ;;\n");
            arms
        });
    let script = format!(
        "listed=$(systemctl list-units --type=service --state=running --no-legend --plain) \
         || exit 2\n\
         unprofiled=''; debt=''\n\
         for unit in $(printf '%s\\n' \"$listed\" | cut -d' ' -f1); do\n\
         \x20 group=$(systemctl show --property=ControlGroup --value \"$unit\")\n\
         \x20 case \"$group\" in */{test_slice}/*) continue ;; esac\n\
         \x20 if [ -z \"$group\" ] || [ ! -d \"$0$group\" ]; then\n\
         \x20   systemctl is-active --quiet \"$unit\" \
         && unprofiled=\"$unprofiled $unit(no control group)\"\n\
         \x20   continue\n\
         \x20 fi\n\
         \x20 for pid in $(find \"$0$group\" -name cgroup.procs -exec cat {{}} +); do\n\
         \x20   program=$(readlink /proc/$pid/exe 2>/dev/null) \
         || {{ [ -e /proc/$pid ] || continue; program='(unreadable)'; }}\n\
         \x20   label=$(cat /proc/$pid/attr/apparmor/current 2>/dev/null) \
         || label='no AppArmor label'\n\
         \x20   case \"$label\" in *' (enforce)') continue ;; esac\n\
         \x20   case \"$unit\" in\n\
         {debt}\
         \x20   esac\n\
         \x20   unprofiled=\"$unprofiled $unit:$program($label)\"\n\
         \x20 done\n\
         done\n\
         test -z \"$unprofiled\" || echo \"confined by no AppArmor profile and named \
         nowhere:$unprofiled\"\n\
         test -z \"$debt\" || echo \"confined by no AppArmor profile yet, each a debt row of \
         UNPROFILED ({row}):$debt\"\n\
         test -z \"$unprofiled\"\n",
        row = PROFILES_ROW,
        test_slice = atomos_test_world::TEST_SLICE,
    );
    Expectation {
        // A daemon of nobody's: a transient unit, which no profile confines
        // and nothing names.
        breaker: Breaker::Commands {
            breaks: "systemd-run --quiet --unit=atomos-broken-profile sleep 600".to_owned(),
            mends: "systemctl stop atomos-broken-profile.service".to_owned(),
        },
        id: "hardening:apparmor/every_process_profiled".to_owned(),
        level: Level::Three,
        origin: Origin::defaulted("hardening"),
        check: Check::CommandSucceeds {
            argv: vec![
                "sh".to_owned(),
                "-c".to_owned(),
                script,
                CONTROL_GROUPS.to_owned(),
            ],
        },
    }
}

/// Where the kernel's control groups are, which [`every_process_profiled`]
/// reads each unit's processes from, as `$0`.
const CONTROL_GROUPS: &str = "/sys/fs/cgroup";

/// That `AppArmor` refused nothing in this boot: no `apparmor="DENIED"` line
/// in the journal, kernel and audit messages alike, read whole by the test
/// daemon ([`super::reading`]). A refusal is a profile
/// that blocks what a program needs -- which the owner rules out, "no
/// over-blocking" -- or an attack it stopped, and either is something a
/// test must not pass over. Asked on every image, desktop or not: whatever
/// profile refused, the test that saw it fails.
///
/// Verifies: STD-SEC-38 (any denial in a VM test fails it). Class S: the
/// absence of a refusal is the property -- a machine whose profiles refuse
/// nothing it runs, which no positive reading of the profiles can show.
fn nothing_denied() -> Expectation {
    Expectation {
        breaker: Breaker::Unbreakable(
            Why::Said,
            "a refusal is said in this boot's journal, which keeps it until the machine starts \
             again",
        ),
        id: NOTHING_DENIED.to_owned(),
        level: Level::Three,
        origin: Origin::defaulted("hardening"),
        check: Check::CommandSucceeds {
            argv: vec![
                "sh".to_owned(),
                "-c".to_owned(),
                format!(
                    "journal=$({}) || {{ echo 'the journal could not be read'; exit 2; }}\n\
                     denied=$(printf '%s\\n' \"$journal\" | grep -F 'apparmor=\"DENIED\"')\n\
                     test -z \"$denied\" || {{ echo 'AppArmor refused, in this boot:'; \
                     printf '%s\\n' \"$denied\"; exit 1; }}\n",
                    super::reading::read("--boot --output=cat --no-pager")
                ),
            ],
        },
    }
}

/// The claim that `AppArmor` refused nothing in this boot, which a test
/// harness asks once more at the end of its run.
pub const NOTHING_DENIED: &str = "hardening:apparmor/nothing_denied";

/// The unit of root's a breaker adds for the machine that runs in the
/// machine's PID namespace, and takes away again: among the administrator's
/// units, which the claim asks of.
const SHARING: AddedUnit<'static> = AddedUnit::new("atomos-broken-pids.service");

/// Every service unit written for the machine that runs as root runs each
/// process the first of a PID namespace of its own (§12b), or says why it
/// needs the machine's -- asked of systemd on the running machine, every
/// one that does neither named.
fn root_in_its_own_pids(out: &mut Vec<Expectation>) {
    let script = format!(
        "shared=''\n\
         for file in /etc/systemd/system/*.service; do\n\
         \x20 [ -f \"$file\" ] && [ ! -L \"$file\" ] || continue\n\
         \x20 unit=${{file##*/}}\n\
         \x20 case \"$unit\" in *@.service) continue ;; esac\n\
         \x20 [ \"$(systemctl show -P DynamicUser \"$unit\")\" = yes ] && continue\n\
         \x20 case \"$(systemctl show -P User \"$unit\")\" in ''|root|0) ;; *) continue ;; esac\n\
         \x20 [ \"$(systemctl show -P PrivatePIDs \"$unit\")\" = yes ] && continue\n\
         \x20 grep -q '^{MACHINE_PIDS}=.' \"$file\" && continue\n\
         \x20 shared=\"$shared $unit\"\n\
         done\n\
         test -z \"$shared\" || {{ echo \"root in the machine's PID namespace:$shared\"; exit 1; }}\n"
    );
    out.push(Expectation {
        // A unit of root's that says nothing of PID namespaces.
        breaker: Breaker::Commands {
            breaks: format!(
                "{} && systemctl daemon-reload",
                SHARING.laid(&[(Section::Service, "Type=oneshot\nExecStart=/bin/true")])
            ),
            mends: format!("rm -f {} && systemctl daemon-reload", SHARING.file()),
        },
        id: "hardening:root_in_its_own_pids".to_owned(),
        level: Level::Three,
        origin: Origin::defaulted("hardening"),
        check: Check::CommandSucceeds {
            argv: vec!["sh".to_owned(), "-c".to_owned(), script],
        },
    });
}

/// Debian's daemons, run under the drop-in that confines them or a unit of
/// atomos's own in its place: systemd's own
/// measure of what each unit may do, held under its ceiling on the running
/// machine -- and running, which a measure of a unit nothing started would not
/// say (Q-091); or, for one its socket starts, its socket listening, which
/// starts it at the first connection.
fn confinement(config: &Config) -> Vec<Expectation> {
    confinement_of(confined(config))
}

/// What is claimed of each of `units`, a unit and its ceiling, as
/// [`confinement`] has it.
fn confinement_of(units: Vec<(String, u32)>) -> Vec<Expectation> {
    let mut out = Vec::new();
    for (unit, ceiling) in units {
        let unit = unit.as_str();
        out.push(Expectation {
            breaker: dropped_in(unit, Section::Service, UNCONFINED),
            id: format!("hardening:confined/{unit}"),
            level: Level::Three,
            origin: Origin::defaulted("hardening"),
            check: confined_under(unit, ceiling),
        });
        // smartd runs on real hardware alone, which its own claim knows, and
        // bluetoothd only once a controller has appeared, which a machine
        // without one never sees -- the acceptance test gives one a virtual
        // controller and asks it running there; a service that runs once
        // and ends is not running after, and what it did is its own claims'
        // (`dns:threats/`, `ingress:`); the grant of realtime scheduling is
        // started by the bus for its name's first call, whenever that comes,
        // and serves the calls its own tests make; the time service's
        // steerer starts once a boot, by its socket, which a stop would end
        // for the boot -- whether it runs is `time:steerer_alone`'s.
        if unit == super::health::UNIT
            || unit == BLUETOOTH
            || unit == REALTIME_UNIT
            || once(unit)
            || unit == crate::schema::time::STEERER_UNIT
        {
            continue;
        }
        if let Some(starting) = super::socket_started::started_by(unit) {
            out.extend(super::socket_started::listening(&starting));
            continue;
        }
        out.push(Expectation {
            breaker: if unit == KEYRING {
                Breaker::Unbreakable(
                    Why::StoodOn,
                    "the keyring holding the vault open: stopped to break the claim, it would \
                     want the vault's passphrase again to start, and nothing on the machine has \
                     it",
                )
            } else if unit == SUPPLICANT_UNIT {
                // Started by the bus whenever its name is called and gone:
                // NetworkManager asks for it again as soon as it finds it
                // gone -- a start that replaces a stop still under way
                // (`Job for wpa_supplicant.service canceled.`), or brings it
                // back while it is asked. Masked for the boot, the bus's
                // start is refused while it is broken; the mend unmasks and
                // starts it, and holds that no mask is left.
                let quoted = quoted(unit);
                Breaker::Commands {
                    breaks: format!("systemctl mask --runtime {quoted} && systemctl stop {quoted}"),
                    mends: format!(
                        "systemctl unmask --runtime {quoted} && systemctl start {quoted} && test \
                         ! -e /run/systemd/system/{unit}"
                    ),
                }
            } else {
                Breaker::Commands {
                    breaks: format!("systemctl stop {}", quoted(unit)),
                    mends: format!("systemctl start {}", quoted(unit)),
                }
            },
            id: format!("hardening:running/{unit}"),
            level: Level::Three,
            origin: Origin::defaulted("hardening"),
            check: running(unit),
        });
    }
    out
}

/// That the resolver, where one is served, runs under atomos's own unit and
/// no other: systemd reads it from [`RESOLVER_UNIT`], as the `unbound`
/// account, reloaded by `unbound-control` and with nothing run around its
/// start; and nothing of [`RESOLVER_NOT_UNPACKED`] is on the machine (Q-091,
/// measurement 0225). Asked of the running machine, as systemd reads the
/// unit -- so that a package's unit a filter missed, which atomos's own would
/// shadow and every other claim pass over, is found. Broken by a command
/// run before its start, laid over the unit by a drop-in.
///
/// Verifies: STD-SEC-32 (the resolver held by the one unit its ceiling is
/// measured on, `hardening:exposure/every_unit_held` holding the rest).
/// Class P: the unit systemd reads, its account, what runs around its start
/// and its reload, and each path of [`RESOLVER_NOT_UNPACKED`] absent.
fn resolver_s_own_unit(config: &Config) -> Option<Expectation> {
    let served = config
        .networks
        .iter()
        .any(|network| network.role.value == Role::Provider);
    if !served {
        return None;
    }
    let unit = RESOLVER_UNIT.rsplit('/').next().unwrap_or(RESOLVER_UNIT);
    let shown = |property: &str| format!("$(systemctl show -P {property} {unit})");
    let gone: Vec<String> = RESOLVER_NOT_UNPACKED
        .iter()
        .map(|path| format!("test ! -e {path}"))
        .collect();
    Some(Expectation {
        breaker: dropped_in(unit, Section::Service, "ExecStartPre=/usr/bin/true\n"),
        id: format!("hardening:own_unit/{unit}"),
        level: Level::Three,
        origin: Origin::defaulted("hardening"),
        check: Check::CommandSucceeds {
            argv: vec![
                "sh".to_owned(),
                "-c".to_owned(),
                format!(
                    "test \"{}\" = {RESOLVER_UNIT} && test \"{}\" = unbound && test -z \"{}{}\" && \
                     case \"{}\" in *'argv[]=/usr/sbin/unbound-control reload ;'*) ;; *) exit 1 ;; \
                     esac && {}",
                    shown("FragmentPath"),
                    shown("User"),
                    shown("ExecStartPre"),
                    shown("ExecStopPost"),
                    shown("ExecReload"),
                    gone.join(" && "),
                ),
            ],
        },
    })
}

/// That `unit` is held under `ceiling`.
fn confined_under(unit: &str, ceiling: u32) -> Check {
    Check::CommandSucceeds {
        argv: vec![
            "systemd-analyze".to_owned(),
            "security".to_owned(),
            format!("--threshold={ceiling}"),
            unit.to_owned(),
        ],
    }
}

/// That `unit` is running.
fn running(unit: &str) -> Check {
    Check::CommandOutputContains {
        argv: vec![
            "systemctl".to_owned(),
            "show".to_owned(),
            "--property=ActiveState".to_owned(),
            unit.to_owned(),
        ],
        needle: "ActiveState=active".to_owned(),
    }
}

/// The keyring's unit, which runs where there is a vault.
const KEYRING: &str = crate::schema::vault::KEYRING_UNIT;

/// Bluetooth's daemon's unit, which runs where a controller is.
const BLUETOOTH: &str = "bluetooth.service";

/// The radio's supplicant's unit, which runs where a radio is named, and
/// which the bus starts for its name ([`confinement`]).
const SUPPLICANT_UNIT: &str = "wpa_supplicant.service";

/// The units held under a ceiling that run once and end: the fetcher of the
/// threat feeds, started by its timer, and its loaders, the resolver's and
/// the firewall's, by the files the fetcher touches.
const ONCE: [&str; 4] = [
    "atomos-feeds.service",
    "atomos-feeds-load.service",
    "atomos-feeds-sets.service",
    DRAWING_UNIT,
];

/// Whether `unit` runs once and ends: one of [`ONCE`], or a unit of the
/// XDP ingress program's that loads or attaches it and is done (decision
/// 0086), which `ingress:privilege_unheld` holds to having no process left;
/// or the journal's retention, which its timer starts every hour; or the
/// unit that lays a cluster's authorities down before k3s starts, which
/// k3s is part of: stopped, it would stop k3s with it.
fn once(unit: &str) -> bool {
    ONCE.contains(&unit)
        || unit == crate::project::AUTHORITIES_UNIT
        || unit == retention_unit()
        || unit == atomos_ingress::program::UNIT
        || unit.starts_with("atomos-ingress@")
}

/// The time service's units on a machine of `config` and their ceilings
/// (decision 0207): its steerer and synchronising process, and the journal's
/// retention by the clock it set (decision 0295), everywhere; its wait where
/// anything can set the clock, no unit elsewhere; its server where the
/// machine serves time.
fn timekeeping(config: &Config) -> Vec<(String, u32)> {
    use crate::schema::time::{SERVER_UNIT, STEERER_UNIT, SYNCHRONISER_UNIT, WAITER_UNIT};
    let mut units = vec![
        (STEERER_UNIT.to_owned(), TIME_STEERER_EXPOSURE),
        (SYNCHRONISER_UNIT.to_owned(), TIME_SYNCHRONISER_EXPOSURE),
        (retention_unit(), TIME_RETENTION_EXPOSURE),
    ];
    if crate::schema::time::settable(config) {
        units.push((WAITER_UNIT.to_owned(), TIME_WAITER_EXPOSURE));
    }
    if crate::schema::time::serves(config) {
        units.push((SERVER_UNIT.to_owned(), TIME_SERVER_EXPOSURE));
    }
    units
}

/// The units of the XDP program and the ceiling each is held under, where
/// there is an interface to attach it to (decision 0086): the one that
/// loads it, each network's that attaches it, and the one that tells it
/// the clients that hold a lease, where DHCP is limited.
fn ingress(config: &Config) -> Vec<(String, u32)> {
    let attachments = crate::ingress::attachments(config);
    let mut units = Vec::new();
    if !attachments.is_empty() {
        units.push((atomos_ingress::program::UNIT.to_owned(), INGRESS_EXPOSURE));
        units.extend(attachments.iter().map(|attachment| {
            (
                atomos_ingress::program::instance(&attachment.interface),
                INGRESS_ATTACH_EXPOSURE,
            )
        }));
    }
    if attachments.iter().any(|attachment| {
        attachment
            .protections
            .contains(&atomos_ingress::xdp::Protection::Dhcp)
    }) {
        units.push((
            atomos_ingress::program::CLIENTS.to_owned(),
            INGRESS_CLIENTS_EXPOSURE,
        ));
    }
    units
}

/// The daemons of Debian's this image runs under a drop-in of atomos's, and
/// the ceiling each is held under (Q-091): the clock on every machine --
/// the time service's units ([`timekeeping`]) --, the network
/// backend where there are networks, the resolver where one is served.
fn confined(config: &Config) -> Vec<(String, u32)> {
    let mut daemons = timekeeping(config);
    daemons.push((super::health::UNIT.to_owned(), SMART_EXPOSURE));
    // The keyring runs where there is a vault, which it opens at boot.
    if config.vault.is_some() {
        daemons.push((KEYRING.to_owned(), KEYRING_EXPOSURE));
    }
    // And the fetcher of the threat feeds, where it fetches any; the
    // resolver's loader, where the resolver asks the internet (decision
    // 0089); and the firewall's, where its sets are filled (decision 0092).
    if let Some(fetched) = crate::threats::fetched(config) {
        daemons.push((ONCE[0].to_owned(), THREATS_EXPOSURE));
        if crate::threats::of(config).is_some() {
            daemons.push((ONCE[1].to_owned(), THREATS_LOADER_EXPOSURE));
        }
        if !fetched.blocked.is_empty() || !fetched.countries.is_empty() {
            daemons.push((ONCE[2].to_owned(), THREATS_SETS_EXPOSURE));
        }
    }
    daemons.extend(ingress(config));
    // And the reflector's two instances, where anything is reflected (roadmap M5.68).
    if !crate::reflection::pairs(config).is_empty() {
        daemons.push((
            crate::reflection::MDNS_UNIT.to_owned(),
            REFLECT_MDNS_EXPOSURE,
        ));
        daemons.push((
            crate::reflection::SSDP_UNIT.to_owned(),
            REFLECT_SSDP_EXPOSURE,
        ));
    }
    // And the program that keeps the domain, where one is kept.
    if config.keeps_its_domain() {
        daemons.push((crate::schema::dyndns::UNIT.to_owned(), DYNDNS_EXPOSURE));
    }
    // And the shipper of the journal, where it is shipped.
    if config.ships_its_journal() {
        daemons.push((
            crate::schema::telemetry::UNIT.to_owned(),
            TELEMETRY_EXPOSURE,
        ));
    }
    // And the grant of realtime scheduling and the session manager of the
    // person the session opens for, wherever a desktop opens a person's
    // session, as the desktop module lays them there.
    if config.desktop.is_some() {
        daemons.push((REALTIME_UNIT.to_owned(), REALTIME_EXPOSURE));
        daemons.push((DRAWING_UNIT.to_owned(), DRAWING_EXPOSURE));
        daemons.push((SESSION_MANAGER_UNIT.to_owned(), SESSION_MANAGER_EXPOSURE));
    }
    // And the unit that lays the cluster's authorities down, on a member
    // of a site's cluster; k3s's own is held by its grant ([`Excepted`]).
    if config.cluster.is_some() {
        daemons.push((
            crate::project::AUTHORITIES_UNIT.to_owned(),
            K3S_AUTHORITIES_EXPOSURE,
        ));
    }
    if !config.networks.is_empty() {
        daemons.push(("NetworkManager.service".to_owned(), BACKEND_EXPOSURE));
    }
    daemons.extend(radios(config));
    // The resolver, wherever the machine runs one: for the networks it
    // serves, or to ask what its `dns` block names (Q-053).
    if matches!(
        config.resolution(),
        crate::schema::dns::Resolution::Local(_)
    ) {
        daemons.push(("unbound.service".to_owned(), RESOLVER_EXPOSURE));
    }
    // And the DHCP server of each network it serves with a pool, one Kea
    // each (decision 0086).
    let pooled: Vec<&str> = config
        .networks
        .iter()
        .filter(|network| {
            network.role.value == crate::schema::networks::Role::Provider && network.dhcp.is_some()
        })
        .map(|network| network.name.value.as_str())
        .collect();
    for network in &pooled {
        daemons.push((super::kea_unit(network), DHCP_EXPOSURE));
    }
    if !pooled.is_empty() {
        daemons.push((format!("{NAMING}.service"), NAMING_EXPOSURE));
    }
    // And ZFS's event daemon, where there is a pool (decision 0054).
    if config.is_persistent() {
        daemons.push((crate::schema::storage::ZED.to_owned(), ZED_EXPOSURE));
    }
    daemons.extend(sizing(config));
    // And the scan service, where the machine runs it (decision 0224).
    daemons.extend(scan_service(crate::schema::desktop::scans(config)));
    daemons
}

/// The scan service's unit and its ceiling, where the machine `runs` it
/// ([`crate::schema::desktop::scans`]).
fn scan_service(runs: bool) -> Option<(String, u32)> {
    runs.then(|| (SCAND_UNIT.to_owned(), SCAN_EXPOSURE))
}

/// The daemons of the radios `config` declares, each with its ceiling: the
/// supplicant, which a Wi-Fi radio brings and Debian starts on every boot, a
/// WLAN to join or not, and Bluetooth's daemon, which starts when a
/// controller appears.
fn radios(config: &Config) -> Vec<(String, u32)> {
    use crate::schema::hardware::Hardware;

    let declared = |radio: Hardware| config.hardware.iter().any(|driver| driver.value == radio);
    let mut daemons = Vec::new();
    if declared(Hardware::Wifi) {
        daemons.push((SUPPLICANT_UNIT.to_owned(), SUPPLICANT_EXPOSURE));
    }
    if declared(Hardware::Bluetooth) {
        daemons.push((BLUETOOTH.to_owned(), BLUETOOTH_EXPOSURE));
    }
    daemons
}

/// The units that size what the kernel holds by the machine's memory at
/// every start, each with its ceiling: the ARC's most where there is a pool
/// (decision 0054), the connection table where the machine carries other
/// machines' connections (measurement 0097).
fn sizing(config: &Config) -> Vec<(String, u32)> {
    let mut units = Vec::new();
    if config.is_persistent() {
        units.push((crate::schema::storage::ARC_UNIT.to_owned(), SIZING_EXPOSURE));
    }
    if crate::filtering::connection_share(config).is_some() {
        units.push((
            crate::schema::firewall::TABLE_UNIT.to_owned(),
            SIZING_EXPOSURE,
        ));
    }
    units
}

/// The standing promises, plus the one that follows from the role.
pub(super) fn derive(config: &Config) -> Vec<Expectation> {
    let mut out: Vec<Expectation> = ALWAYS
        .iter()
        .map(|(facet, key, value)| Expectation {
            breaker: set(key, value),
            id: format!("hardening:{facet}"),
            level: Level::Three,
            origin: Origin::defaulted("hardening"),
            check: Check::CommandOutputContains {
                argv: sysctl(key),
                needle: (*value).to_owned(),
            },
        })
        .collect();

    // And on every interface, not only `all`: the kernel sends a redirect when
    // `all` or the interface says so, and the interfaces that exist at boot
    // were made before any setting was read. `lo` is always one of them.
    for direction in ["accept", "send", "secure"] {
        out.push(Expectation {
            // On one interface of them all: `lo`, which every machine has.
            breaker: set(&format!("net.ipv4.conf.lo.{direction}_redirects"), "0"),
            id: format!("hardening:redirects/{direction}/everywhere"),
            level: Level::Three,
            origin: Origin::defaulted("hardening"),
            check: Check::CommandOutputExcludes {
                argv: vec![
                    "sysctl".to_owned(),
                    "--all".to_owned(),
                    "--pattern".to_owned(),
                    format!("^net\\.ipv4\\.conf\\..*\\.{direction}_redirects$"),
                ],
                needle: "= 1".to_owned(),
            },
        });
    }

    // Not settings either: the periodic jobs a machine built rather than
    // administered cannot use. Asked of the machine, because a link removed
    // from a `.wants` directory is exactly what `systemctl is-enabled` reads
    // -- and gone with their packages, the package tooling, from an image
    // that carries none (Q-402), which systemd says as a unit not found.
    out.extend(
        [
            "apt-daily.timer",
            "apt-daily-upgrade.timer",
            "dpkg-db-backup.timer",
        ]
        .map(not_periodic),
    );

    // Not a setting: a promise. A private key in the image is the same key on
    // every machine built from one configuration, whether a module left it
    // there, a package shipped it as an example, or somebody copied it in with
    // `files`. The machine looks, which is the only way any of those is found
    // -- passing over what is no part of the image: a cluster member's k3s
    // data on its pool, where the cluster's authorities from the vault and
    // the keys k3s makes of them at its start are kept, root's alone
    // (decision 0148).
    out.push(Expectation {
        breaker: Breaker::OfItsKind,
        id: "hardening:no_private_keys".to_owned(),
        level: Level::Two,
        origin: Origin::defaulted("hardening"),
        check: Check::NoPrivateKeyMaterial {
            root: "/".to_owned(),
            own: config
                .cluster
                .as_ref()
                .map(|_| crate::project::CLUSTER_DATA.to_owned())
                .into_iter()
                .collect(),
        },
    });

    out.push(no_snakeoil());

    // The kernel's: which modules load, what its command line made of it,
    // and the layers a helper confines itself with.
    out.extend([modules(), command_line(), helper_layers()].concat());

    out.extend(confinement(config));
    out.extend(resolver_s_own_unit(config));
    every_unit_held(config, &mut out);
    out.push(nothing_denied());
    if config.desktop.is_none() && config.kiosk.is_none() {
        out.push(every_process_profiled(config));
    }
    root_in_its_own_pids(&mut out);

    forwarding(config, &mut out);
    kubelet(config, &mut out);

    out
}

/// That the periodic job `unit`, a timer of apt's or dpkg's, does not run
/// (Q-402): systemd knows no such unit, or it is disabled. Broken by the
/// timer enabled: the package's, or one put where there is none, and taken
/// away again.
fn not_periodic(unit: &str) -> Expectation {
    let named = quoted(unit);
    // Enabled from the administrator's directory, where `systemctl enable`
    // links what it enables from.
    let added = AddedUnit::new(unit);
    let timer = added.laid(&[
        (Section::Timer, "OnCalendar=daily"),
        (Section::Install, "WantedBy=timers.target"),
    ]);
    Expectation {
        breaker: Breaker::Commands {
            breaks: format!(
                "{{ test \"$(systemctl show -P LoadState {named})\" != not-found || \
                 {timer}; }} && systemctl daemon-reload && systemctl enable --quiet {named}"
            ),
            mends: format!(
                "systemctl disable --quiet {named} && rm -f {} && systemctl daemon-reload",
                added.file()
            ),
        },
        id: format!("hardening:not_periodic/{unit}"),
        level: Level::Three,
        origin: Origin::defaulted("hardening"),
        check: Check::CommandSucceeds {
            argv: vec![
                "sh".to_owned(),
                "-c".to_owned(),
                format!(
                    "test \"$(systemctl show -P LoadState {named})\" = not-found || test \
                     \"$(systemctl is-enabled {named})\" = disabled"
                ),
            ],
        },
    }
}

/// Where the running kernel says which modules it refuses by name: the
/// value of `module_blacklist=` it was booted with, root's alone to read.
const MODULE_BLACKLIST: &str = "/sys/module/kernel/parameters/module_blacklist";

/// Whether the machine forwards: the one setting the configuration decides,
/// and it decides it without a field -- a machine that runs a network of
/// its own is a router, and one that does not is not; a member of a
/// cluster forwards too, between its pods, their tunnel and the cluster's
/// network (decision 0148), said of its site's block.
fn forwarding(config: &Config, out: &mut Vec<Expectation>) {
    let router = config
        .networks
        .iter()
        .find(|n| n.role.value == Role::Provider);
    let forwards = config.forwards();
    out.push(Expectation {
        breaker: set("net.ipv4.ip_forward", if forwards { "1" } else { "0" }),
        id: "hardening:ip_forward".to_owned(),
        level: Level::Three,
        origin: match (&config.cluster, router) {
            (Some(cluster), None) => {
                Origin::in_the_project("sites.cluster", Some(cluster.entered.line))
            }
            _ => Origin::written(
                "networks.role",
                router.map(|network| network.role.defined.line()),
            ),
        },
        check: Check::CommandOutputContains {
            argv: sysctl("net.ipv4.ip_forward"),
            needle: if forwards { "1" } else { "0" }.to_owned(),
        },
    });
}

/// What the kubelet holds the kernel to, on a member of a cluster (decision
/// 0148): each setting a claim of its own.
fn kubelet(config: &Config, out: &mut Vec<Expectation>) {
    for (key, value) in config.cluster_sysctls() {
        out.push(Expectation {
            // A panic for a container out of memory, the one other value,
            // would stop the machine with the first that ran out while it
            // was broken.
            breaker: if *key == "vm.panic_on_oom" {
                Breaker::Unbreakable(
                    Why::StoodOn,
                    "its other values make the kernel panic where a container runs out of \
                     memory, which stops the machine and every service on it",
                )
            } else {
                set(key, value)
            },
            id: format!("hardening:{key}"),
            level: Level::Three,
            origin: Origin::in_the_project(
                "sites.cluster",
                config.cluster.as_ref().map(|cluster| cluster.entered.line),
            ),
            check: Check::CommandOutputContains {
                argv: sysctl(key),
                needle: (*value).to_owned(),
            },
        });
    }
}

/// The running kernel's module tree, as a shell names it.
const MODULE_TREE: &str = "/usr/lib/modules/$(uname -r)";

/// Whether every module of the running kernel's tree finds every module it
/// needs: the names `modinfo` reads from each one's `depends`, each a module
/// file of the tree or one `modules.builtin` lists, a `-` and a `_` one
/// character. What is missing is said.
const NEEDS_MET: &str = "cd /usr/lib/modules/$(uname -r) && \
    have=$({ find . -name '*.ko*' | sed 's,.*/,,; s/[.]ko.*//'; \
    sed 's,.*/,,; s/[.]ko$//' modules.builtin; } | tr - _ | sort -u) && \
    need=$(find . -name '*.ko*' -exec /usr/sbin/modinfo -F depends {} + \
    | tr , '\\n' | grep . | tr - _ | sort -u) && \
    missing=$(printf '%s\\n' \"$need\" | grep -vxF \"$have\") ; \
    [ -n \"$have\" ] && [ -z \"$missing\" ] || { echo \"needed and missing: $missing\"; exit 1; }";

/// Where a breaker blocks the one module that must stay loadable.
const SQUASHFS_BLOCKED: &str = "/etc/modprobe.d/zz-atomos-broken.conf";

/// Where a breaker blocks UDF again, for a moment.
const UDF_BLOCKED: &str = "/etc/modprobe.d/zz-atomos-broken-udf.conf";

/// Where udisks reads the mount options it is given beside its built-in
/// ones: the one file of its configuration level, read at every mount.
pub const UDISKS_MOUNT_OPTIONS: &str = "/etc/udisks2/mount_options.conf";

/// What udisks is given: UDF mounted read-only alone (Q-636).
///
/// udisks puts a filesystem's defaults before what a caller asks for and
/// lets the mount have only what the merged allow list holds, the
/// `[defaults]` group's merged into every filesystem's
/// (`calculate_mount_options_for_fs_type`): a UDF list without `rw` does
/// not keep `rw` from UDF while `[defaults]` has it. So `rw` leaves
/// `[defaults]`, comes back in the list of each filesystem a person writes
/// to (`UDISKS_WRITTEN`), and `ro` becomes UDF's default
/// (`UDISKS_PROTECTION`). A caller may name the type itself; where it is
/// not the signature udisks found, udisks reads the lists of
/// `signature:named`, so UDF's are laid under every signature a medium can
/// be found as ([`UDF_SIGNATURES`]).
///
/// Laid on every machine by the hardening module, as its kernel settings
/// are, whether or not udisks is there: a package that brings it later finds
/// its rule waiting. One text for the module that writes it and the claim
/// that holds the machine to it, its header in it.
#[must_use]
pub fn udisks_mount_options() -> String {
    let mut out = String::from(
        "\
# Written by atomos: §12 and Q-636: UDF is mounted read-only alone.
# Changes here are replaced on the next build; change the configuration instead.
# UDF is mounted read-only, and nothing else (Q-636). Its kernel driver is
# loaded for DVDs, Blu-ray discs and Windows' installation media; writing
# reaches code of it that reading never does.
#
# udisks merges the options [defaults] allows into every filesystem's, so
# rw leaves [defaults] and comes back below in the list of each filesystem
# a person writes to; UDF is read-only by default, and rw in no list it
# merges.
",
    );
    out.push_str(UDISKS_PROTECTION);
    out.push_str(
        "\n# The same where a caller names udf for a medium udisks found as another\n\
         # filesystem: udisks then reads the lists of found:udf.\n",
    );
    for signature in UDF_SIGNATURES {
        let _ = writeln!(out, "{signature}:udf_defaults={UDF_DEFAULTS}");
        let _ = writeln!(out, "{signature}:udf_allow={UDF_ALLOW}");
    }
    out.push_str(UDISKS_WRITTEN);
    out
}

/// Where udev reads atomos's rule for the graphics cards' primary nodes:
/// after systemd's `70-uaccess.rules`, which tags them for the person at
/// the seat, and before `73-seat-late.rules`, whose `uaccess` builtin
/// grants what the tag says (decision 0293, rule 1).
pub const GRAPHICS_DEVICE_RULES: &str = "/etc/udev/rules.d/72-atomos-graphics-device.rules";

/// atomos's rule for the graphics cards' primary nodes (decision 0293,
/// rule 1): no person is granted a card's primary node, `/dev/dri/card*`,
/// so that the one open of a card a person's program holds is the one
/// logind hands the session's compositor (`TakeDevice`), and taken back.
///
/// Debian's `70-uaccess.rules` tags every card for `uaccess`: the person
/// in front of the seat is given an ACL entry on the node, by udev's
/// builtin when the device comes and by logind whenever the seat's active
/// session changes -- both find the nodes by the tag as it is now, udev's
/// current tags, which `TAG-=` takes back. Whoever opens a
/// card while no session holds DRM's master becomes its master, and a
/// master is handed a handle to every framebuffer of the card
/// (`DRM_IOCTL_MODE_GETFB2`), every other session's picture among them
/// (compositortopology's security review, F2). The tag is taken back
/// here (`TAG-=`), between the rule that sets it and the builtin that
/// grants it. The GPUs' render nodes keep theirs: a render node draws and
/// sets no mode, and every app draws on one.
///
/// Laid on every machine by the hardening module: a person at a text
/// console is the seat's active session as much as one at a desktop.
#[must_use]
pub fn graphics_device_rules() -> String {
    String::from(
        "\
# Written by atomos: decision 0293, rule 1: no person is granted a graphics
# card's primary node; the session's compositor is handed it by logind.
# Changes here are replaced on the next build; change the configuration instead.
SUBSYSTEM==\"drm\", KERNEL==\"card[0-9]*\", TAG-=\"uaccess\"
",
    )
}

/// The lines that keep UDF read-only through udisks, one after the other
/// as they are laid and claimed: `[defaults]` allowing no `rw`, and UDF's
/// defaults ending in `ro`.
const UDISKS_PROTECTION: &str = "\
[defaults]
allow=exec,noexec,nodev,nosuid,atime,noatime,nodiratime,relatime,strictatime,lazytime,ro,sync,dirsync,noload,acl,nosymfollow
udf_defaults=uid=$UID,gid=$GID,iocharset=utf8,ro
";

/// UDF's defaults, udisks 2.10's with `ro` added.
const UDF_DEFAULTS: &str = "uid=$UID,gid=$GID,iocharset=utf8,ro";

/// What a caller may ask of UDF: udisks 2.10's list, which holds no `rw`.
const UDF_ALLOW: &str = "uid=$UID,gid=$GID,iocharset,utf8,umask,mode,dmode,unhide,undelete";

/// Every signature a medium udisks offers to mount can be found as: each
/// that libblkid (util-linux 2.41.5, Debian 13's) reports with the usage
/// `filesystem` but `udf` itself, in the lower case udisks looks it up in:
/// udisks 2.10.1's `calculate_fs_type` lowers the probed type
/// (`g_ascii_strdown`) before it names the lists `found:named`, so
/// libblkid's `VMFS` and `ReFS` are read as `vmfs` and `refs`.
pub const UDF_SIGNATURES: &[&str] = &[
    "apfs",
    "bcachefs",
    "befs",
    "bfs",
    "btrfs",
    "cramfs",
    "drbdproxy_datalog",
    "erofs",
    "exfat",
    "exfs",
    "ext2",
    "ext3",
    "ext4",
    "ext4dev",
    "f2fs",
    "gfs",
    "gfs2",
    "hfs",
    "hfsplus",
    "hpfs",
    "iso9660",
    "jfs",
    "minix",
    "mpool",
    "nilfs2",
    "nss",
    "ntfs",
    "ocfs",
    "ocfs2",
    "oracleasm",
    "refs",
    "reiser4",
    "reiserfs",
    "romfs",
    "squashfs",
    "squashfs3",
    "sysv",
    "ubifs",
    "ufs",
    "vfat",
    "vmfs",
    "vxfs",
    "xenix",
    "xfs",
    "zfs_member",
    "zonefs",
];

/// The filesystems a person writes to: udisks 2.10's lists
/// (`data/builtin_mount_options.conf`), each with `rw` added, as each
/// replaces udisks's own.
const UDISKS_WRITTEN: &str = "
# Read and written, as udisks mounts them by default.
vfat_allow=uid=$UID,gid=$GID,flush,utf8,shortname,umask,dmask,fmask,codepage,iocharset,usefree,showexec,rw
exfat_allow=uid=$UID,gid=$GID,dmask,errors,fmask,iocharset,namecase,umask,rw
ntfs:ntfs_allow=uid=$UID,gid=$GID,umask,dmask,fmask,locale,norecover,ignore_case,windows_names,compression,nocompression,big_writes,rw
ntfs:ntfs3_allow=uid=$UID,gid=$GID,umask,dmask,fmask,iocharset,discard,nodiscard,sparse,nosparse,hidden,nohidden,sys_immutable,nosys_immutable,showmeta,noshowmeta,prealloc,noprealloc,hide_dot_files,nohide_dot_files,windows_names,nocase,case,rw
btrfs_allow=compress,compress-force,datacow,nodatacow,datasum,nodatasum,autodefrag,noautodefrag,degraded,device,discard,nodiscard,subvol,subvolid,space_cache,rw
f2fs_allow=discard,nodiscard,compress_algorithm,compress_log_size,compress_extension,alloc_mode,rw
xfs_allow=discard,nodiscard,inode32,largeio,wsync,rw
reiserfs_allow=hashed_relocation,no_unhashed_relocation,noborder,notail,rw
ext2_allow=errors=remount-ro,rw
ext3_allow=errors=remount-ro,rw
ext4_allow=errors=remount-ro,rw
";

/// The drop-in that takes a confined daemon's confinement away, for a moment
/// (Q-230): everything the baseline and Debian's own unit set, set back to
/// systemd's defaults, in its `[Service]` section.
pub(super) const UNCONFINED: &str = "ProtectSystem=no\nProtectHome=no\nPrivateDevices=no\n\
    PrivateTmp=no\nPrivateUsers=no\nNoNewPrivileges=no\nCapabilityBoundingSet=~\n\
    SystemCallFilter=\nRestrictAddressFamilies=\nRestrictNamespaces=no\n\
    ProtectKernelTunables=no\nProtectKernelModules=no\nProtectKernelLogs=no\n\
    ProtectControlGroups=no\nProtectClock=no\nProtectHostname=no\nLockPersonality=no\n\
    MemoryDenyWriteExecute=no\nRestrictRealtime=no\nRestrictSUIDSGID=no\nIPAddressDeny=\n";

/// The kernel settings that latch: set as they are, they cannot be cleared
/// again but by a reboot.
const LATCHES: &[&str] = &[
    "kernel.kexec_load_disabled",
    "kernel.unprivileged_bpf_disabled",
];

/// A breaker for a kernel setting held at `value`: another value, and back
/// (Q-230) -- or none for a setting that latches.
fn set(key: &str, value: &str) -> Breaker {
    if LATCHES.contains(&key) {
        return Breaker::Unbreakable(
            Why::OneWay,
            "a latch the kernel keeps once set: cleared to break the claim, it would not set \
             again without a reboot",
        );
    }
    reassigned(key, value)
}

fn sysctl(key: &str) -> Vec<String> {
    vec!["sysctl".to_owned(), "-n".to_owned(), key.to_owned()]
}

/// Which kernel modules may load, asked of the kernel.
///
/// Module loading is open, deliberately (§12, Q-064), and what replaces the
/// lock is what the running kernel can be asked about: it refuses anything
/// unsigned, and of what is signed, every module the blocklist names -- the
/// whole list, as the kernel took it from its command line.
///
/// And the one that must stay loadable, because the owner said so and because
/// the image is one: `squashfs`.
///
/// Verifies: STD-SEC-37 (`lockdown=integrity` and `module.sig_enforce=1` read
/// back from the running kernel), class P.
fn modules() -> Vec<Expectation> {
    let mut out = vec![
        Expectation {
            breaker: Breaker::Unbreakable(
                Why::OneWay,
                "the kernel enforces signatures from the boot on, and nothing turns that off \
                 while it runs",
            ),
            id: "hardening:modules/signed_only".to_owned(),
            level: Level::Two,
            origin: Origin::defaulted("hardening"),
            check: Check::FileContains {
                path: "/sys/module/module/parameters/sig_enforce".to_owned(),
                needle: "Y".to_owned(),
            },
        },
        Expectation {
            breaker: Breaker::Unbreakable(
                Why::OneWay,
                "lockdown only rises: raised to break the claim, it could not be lowered again \
                 without a reboot",
            ),
            id: "hardening:modules/lockdown".to_owned(),
            level: Level::Two,
            origin: Origin::defaulted("hardening"),
            check: Check::FileContains {
                path: "/sys/kernel/security/lockdown".to_owned(),
                // The kernel lists every mode and brackets the active one.
                needle: "[integrity]".to_owned(),
            },
        },
    ];

    // Every module the blocklist names, refused by the kernel by its name
    // (the blocklist's page): what the kernel says it was booted with, the
    // whole list, which `load_module()` compares every name with.
    out.push(Expectation {
        breaker: Breaker::Unbreakable(
            Why::SetAtStart,
            "a word of the kernel's command line, read once as it boots into a parameter \
             nobody may write: only another boot changes it, which the testkit's guest boots \
             without the word to show",
        ),
        id: "hardening:modules/blocked".to_owned(),
        level: Level::Two,
        origin: Origin::defaulted("hardening"),
        check: reports(MODULE_BLACKLIST, super::blocklist::LISTED),
    });

    // The kernel's own list leaves squashfs out (the claim above holds the
    // list whole); this one asks that no modprobe configuration a package
    // brings refuses it either. Not `modprobe --dry-run`: for a module
    // already loaded it prints nothing at all, and the root filesystem is a
    // squashfs, so it always is. What modprobe is configured to do is asked
    // instead, which a loaded module does not hide.
    out.push(Expectation {
        breaker: Breaker::Commands {
            breaks: format!("echo 'blacklist squashfs' > {SQUASHFS_BLOCKED}"),
            mends: format!("rm {SQUASHFS_BLOCKED}"),
        },
        id: "hardening:blocked/not_squashfs".to_owned(),
        level: Level::Two,
        origin: Origin::defaulted("hardening"),
        check: Check::CommandSucceeds {
            argv: vec![
                "sh".to_owned(),
                "-c".to_owned(),
                "configured=$(/usr/sbin/modprobe --showconfig) && ! printf '%s\\n' \"$configured\" \
                 | grep -qE '^(install|blacklist) squashfs( |$)'"
                    .to_owned(),
            ],
        },
    });
    out.extend(module_tree());
    out.extend(filesystems());
    out.push(graphics_device());
    out
}

/// The graphics cards' primary nodes granted to no person (decision 0293,
/// rule 1): udev's rule laid as it is written, the claim the machine is
/// held to; that a person's process is then refused the card is the
/// desktop machine's QEMU test's to show, where a person is in front.
fn graphics_device() -> Expectation {
    Expectation {
        breaker: Breaker::OfItsKind,
        id: "hardening:graphics_device/cards_for_no_person".to_owned(),
        level: Level::Two,
        origin: Origin::defaulted("hardening"),
        check: Check::FileEquals {
            path: GRAPHICS_DEVICE_RULES.to_owned(),
            content: graphics_device_rules().trim().to_owned(),
        },
    }
}

/// UDF, which no machine blocks, mounted read-only alone (Q-636): by the
/// kernel, which refuses a read-only medium read and written, and by
/// udisks, which a person mounts through and which is told so.
fn filesystems() -> Vec<Expectation> {
    vec![
        Expectation {
            // UDF refused for a moment, and the driver the claim's own mount
            // loaded taken out: by a `blacklist` line of the breaker's own,
            // since the kernel's list is read only as it boots. The mount
            // asks the kernel for `fs-udf`, an alias, which kmod resolves to
            // no module while the line stands -- no program runs for it.
            breaker: Breaker::Commands {
                breaks: format!(
                    "printf 'blacklist udf\\n' > {UDF_BLOCKED} && \
                     {{ /usr/sbin/rmmod udf 2>/dev/null || true; }}"
                ),
                mends: format!("rm {UDF_BLOCKED}"),
            },
            id: "hardening:filesystems/udf_read_only".to_owned(),
            level: Level::Three,
            origin: Origin::defaulted("hardening"),
            check: Check::UdfMountedReadOnly {
                directory: "/run".to_owned(),
            },
        },
        Expectation {
            breaker: Breaker::OfItsKind,
            id: "hardening:filesystems/udisks_udf_read_only".to_owned(),
            level: Level::Two,
            origin: Origin::defaulted("hardening"),
            check: Check::FileEquals {
                path: UDISKS_MOUNT_OPTIONS.to_owned(),
                content: udisks_mount_options().trim().to_owned(),
            },
        },
    ]
}

/// What the running kernel's module tree holds, asked of the machine: no
/// blocked module, and every need of every module that stayed met.
fn module_tree() -> Vec<Expectation> {
    let mut out = Vec::new();
    // And not shipped at all (the owner, 2026-12-20): one module per
    // category, absent from the running kernel's tree and unknown to
    // `modprobe` read with no configuration -- "not found", never
    // "refused". Not `--ignore-install` beside the configuration: kmod
    // takes a name an `install` line names for a module that exists, says
    // nothing and succeeds, which a stage-3 boot showed. Each name is spelt
    // as Debian's file is (`firewire-core.ko.xz`), since `find` compares
    // the letters; the build's own proof takes either spelling.
    for (category, module) in [
        ("protocols", "dccp"),
        ("firewire", "firewire-core"),
        ("filesystems", "hfsplus"),
        ("test_drivers", "vivid"),
    ] {
        out.push(Expectation {
            // A file of its name put into the tree, and taken away again.
            breaker: Breaker::Commands {
                breaks: format!("touch {MODULE_TREE}/kernel/{module}.ko"),
                mends: format!("rm {MODULE_TREE}/kernel/{module}.ko"),
            },
            id: format!("hardening:not_shipped/{category}"),
            level: Level::Two,
            origin: Origin::defaulted("hardening"),
            check: Check::CommandSucceeds {
                argv: vec![
                    "sh".to_owned(),
                    "-c".to_owned(),
                    format!(
                        "! find {MODULE_TREE} -name '{module}.ko*' | grep -q . && \
                         /usr/sbin/modprobe --config=/dev/null --show-depends {module} 2>&1 \
                         | grep -q 'not found'"
                    ),
                ],
            },
        });
    }

    // And what stayed lost nothing: every module the tree holds finds every
    // module it names in its `.modinfo` as one it needs, in the tree or
    // built into the kernel -- what the build proved of the image, asked of
    // the machine.
    out.push(Expectation {
        // A module two others need, moved aside, and back.
        breaker: Breaker::Commands {
            breaks: format!(
                "mv {MODULE_TREE}/kernel/net/llc/llc.ko.xz /run/atomos-broken-llc.ko.xz"
            ),
            mends: format!(
                "mv /run/atomos-broken-llc.ko.xz {MODULE_TREE}/kernel/net/llc/llc.ko.xz"
            ),
        },
        id: "hardening:modules/needs_met".to_owned(),
        level: Level::Two,
        origin: Origin::defaulted("hardening"),
        check: Check::CommandSucceeds {
            argv: vec!["sh".to_owned(), "-c".to_owned(), NEEDS_MET.to_owned()],
        },
    });

    out
}

/// Whether the running kernel took each word of [`KERNEL_COMMAND_LINE`]
/// beyond the two [`modules`] asks: asked of what it reports, what it said as
/// it booted or what it does -- never of `/proc/cmdline` alone, which holds a
/// word the kernel did not understand as faithfully as one it did. And, of
/// `/proc/cmdline`, that each word is the last of its name there
/// ([`LAST_ON_THE_LINE`], decision 0102).
fn command_line() -> Vec<Expectation> {
    let said = |start: &str, needle: &str| Check::CommandOutputContains {
        argv: vec![
            "journalctl".to_owned(),
            "--dmesg".to_owned(),
            "--boot".to_owned(),
            "--output=cat".to_owned(),
            format!("--grep=^{start}"),
        ],
        needle: needle.to_owned(),
    };
    let mut out = vec![
        kernel_claim(
            "init_on_alloc",
            Level::Two,
            said("mem auto-init: ", "heap alloc:on"),
        ),
        kernel_claim(
            "init_on_free",
            Level::Two,
            said("mem auto-init: ", "heap free:on"),
        ),
        // A cache merged into another is a link in the slab directory to the
        // one it was merged into: 124 of them on Debian's kernel as it boots.
        kernel_claim(
            "slab_nomerge",
            Level::Three,
            Check::CommandOutputExcludes {
                argv: vec![
                    "find".to_owned(),
                    "/sys/kernel/slab".to_owned(),
                    "-maxdepth".to_owned(),
                    "1".to_owned(),
                    "-type".to_owned(),
                    "l".to_owned(),
                ],
                needle: "/sys/kernel/slab/".to_owned(),
            },
        ),
        kernel_claim(
            "page_alloc_shuffle",
            Level::Two,
            reports("/sys/module/page_alloc/parameters/shuffle", "Y"),
        ),
        kernel_claim(
            "vsyscall",
            Level::Three,
            Check::CommandOutputExcludes {
                argv: vec!["cat".to_owned(), "/proc/self/maps".to_owned()],
                needle: "[vsyscall]".to_owned(),
            },
        ),
        kernel_claim(
            "iommu_translated",
            Level::Two,
            said("iommu: Default domain type: ", "Translated"),
        ),
        kernel_claim(
            "iommu_strict",
            Level::Two,
            said("iommu: DMA domain TLB invalidation policy: ", "strict mode"),
        ),
        // `dd` writes one byte through its shell's memory file into the first
        // page the shell mapped read-only -- its program's header -- which
        // only a forced write reaches. The kernel refuses it as an I/O error;
        // Debian's own kernel lets it through.
        kernel_claim(
            "proc_mem",
            Level::Three,
            Check::CommandOutputContains {
                argv: vec![
                    "sh".to_owned(),
                    "-c".to_owned(),
                    "line=$(grep -m1 ' r--p ' /proc/$$/maps) && printf '\\0' | LC_ALL=C dd \
                     of=/proc/$$/mem bs=1 seek=$((0x${line%%-*})) conv=notrunc status=none 2>&1"
                        .to_owned(),
                ],
                needle: "Input/output error".to_owned(),
            },
        ),
    ];
    out.push(ia32());
    out.push(ssh_generator());
    out.push(the_line_as_a_whole());
    out.extend(kfence());
    out
}

/// The claim `hardening:kernel/<facet>` that the running kernel took a word
/// of its command line, asked by `check` at `level`: unbreakable, as only
/// another boot changes what it read as it booted.
fn kernel_claim(facet: &str, level: Level, check: Check) -> Expectation {
    Expectation {
        breaker: Breaker::Unbreakable(
            Why::SetAtStart,
            "a word of the kernel's command line, read once as it boots: only another boot \
             changes it",
        ),
        id: format!("hardening:kernel/{facet}"),
        level,
        origin: Origin::defaulted("hardening"),
        check,
    }
}

/// That the file `path` the kernel reports holds `content`.
fn reports(path: &str, content: &str) -> Check {
    Check::FileEquals {
        path: path.to_owned(),
        content: content.to_owned(),
    }
}

/// KFENCE's two words: its sample taken while the processor is awake
/// anyway, which only another boot changes; and its interval, the one word
/// a running machine can change -- sampling stopped, and started again.
fn kfence() -> [Expectation; 2] {
    let interval = "/sys/module/kfence/parameters/sample_interval";
    [
        kernel_claim(
            "kfence_deferrable",
            Level::Two,
            reports("/sys/module/kfence/parameters/deferrable", "Y"),
        ),
        Expectation {
            breaker: Breaker::Commands {
                breaks: format!("echo 0 > {interval}"),
                mends: format!("echo {KFENCE_INTERVAL} > {interval}"),
            },
            ..kernel_claim("kfence", Level::Two, reports(interval, KFENCE_INTERVAL))
        },
    ]
}

/// That systemd's generator bound `sshd` to none of its own sockets
/// (`systemd.ssh_auto=no`): systemd knows neither of the two it makes.
fn ssh_generator() -> Expectation {
    kernel_claim(
        "ssh_generator",
        Level::Two,
        Check::CommandOutputExcludes {
            argv: [
                "systemctl",
                "list-units",
                "--all",
                "--plain",
                "--no-legend",
                "sshd-vsock.socket",
                "sshd-unix-local.socket",
            ]
            .map(str::to_owned)
            .to_vec(),
            needle: "sshd-".to_owned(),
        },
    )
}

/// That each word of [`KERNEL_COMMAND_LINE`] is the last of its name on
/// `/proc/cmdline` ([`LAST_ON_THE_LINE`], decision 0102).
///
/// Verifies: STD-SEC-37, class P. That the running line is the image's own,
/// whole, is `atomos-init`'s to hold, which stops a boot whose line departs
/// from the copy the signed UKI carries (decision 0102), and the QEMU tests'
/// of `atomos-testkit` that boot a UKI under Secure Boot and read the line
/// back.
fn the_line_as_a_whole() -> Expectation {
    Expectation {
        breaker: Breaker::Unbreakable(
            Why::SetAtStart,
            "a word of the kernel's command line, read once as it boots: only another boot \
             changes it",
        ),
        id: "hardening:kernel/command_line".to_owned(),
        level: Level::Two,
        origin: Origin::defaulted("hardening"),
        check: Check::CommandSucceeds {
            argv: ["sh", "-c", LAST_ON_THE_LINE, "/proc/cmdline"]
                .into_iter()
                .chain(KERNEL_COMMAND_LINE.iter().copied())
                .map(str::to_owned)
                .collect(),
        },
    }
}

/// That the kernel runs no 32-bit program (`ia32_emulation=0`, Q-267): one,
/// written to a filesystem of the claim's own -- every one the machine has
/// to write to is `noexec` -- and started by bash, which says the kernel's
/// refusal as it is rather than run the file as a script, in a language
/// every machine reads the same.
fn ia32() -> Expectation {
    Expectation {
        breaker: Breaker::Unbreakable(
            Why::SetAtStart,
            "a word of the kernel's command line, read once as it boots: only another boot \
             changes it",
        ),
        id: "hardening:kernel/ia32".to_owned(),
        level: Level::Three,
        origin: Origin::defaulted("hardening"),
        check: Check::CommandOutputContains {
            argv: [
                "env",
                "LC_ALL=C",
                "unshare",
                "--mount",
                "bash",
                "-c",
                "exec 2>&1; mount -t tmpfs -o size=1m,mode=0700 atomos-ia32 /mnt || exit; \
                 printf \"$0\" > /mnt/i386 && chmod 700 /mnt/i386 && /mnt/i386; echo \"exit $?\"",
                A_32_BIT_PROGRAM,
            ]
            .map(str::to_owned)
            .to_vec(),
            needle: "Exec format error".to_owned(),
        },
    }
}

/// Whether each word of the image's hardening, every argument after the
/// file `$0` holding a kernel's command line, is the last of its name on that
/// line (decision 0102): the words the kernel was given, as the later of two
/// values is the one it keeps -- where the claims above ask what the kernel
/// made of each word, this asks that nothing after it took it back, and holds
/// the two words no running kernel reports. Quotes are taken off as the
/// kernel takes them off, and a name is read as the kernel reads it, `-` and
/// `_` the same (`parameqn`, `kernel/params.c`): `init-on-free=0` takes
/// `init_on_free=1` back. A parameter whose quoted value holds a word of the
/// image's fails the claim, which is the safe side of a reading by words.
/// Each word that is not the last of its name is said, with what is.
const LAST_ON_THE_LINE: &str = "set -f; [ -r \"$0\" ] || exit 2; \
     line=$(tr -d '\"' < \"$0\" | tr -s ' \\t\\n' '\\n\\n\\n' \
     | sed 'h;s/=.*//;y/-/_/;G;s/\\n[^=]*//') || exit 2; failed=0; \
     for want in \"$@\"; do name=$(printf %s \"${want%%=*}\" | tr - _); \
     value=${want#\"${want%%=*}\"}; got=; \
     for word in $line; do case $word in \"$name\"|\"$name\"=*) got=$word;; esac; done; \
     [ \"$got\" = \"$name$value\" ] || { echo \"$name: ${got:-not on the line}, where the image \
     says $want\"; failed=1; }; done; exit $failed";

/// How often KFENCE samples an allocation, in milliseconds: the word of
/// [`KERNEL_COMMAND_LINE`] a breaker sets back.
const KFENCE_INTERVAL: &str = "100";

/// The §12 baseline as systemd reads it for every service unit: the values
/// `systemctl show` reports, one property a line. `SystemCallFilter` is not
/// among them, because systemd prints the whole set it expands to, and that
/// set changes with systemd rather than with anything this project decides.
/// Held to the unit module's own list by that module's tests.
pub const BASELINE_AS_SYSTEMD_SHOWS: &[(&str, &str)] = &[
    ("NoNewPrivileges", "yes"),
    ("ProtectSystem", "strict"),
    ("ProtectHome", "yes"),
    ("PrivateTmpEx", "disconnected"),
    ("TemporaryFileSystem", "/dev/shm:mode=1777"),
    ("ProtectProc", "invisible"),
    ("ProcSubset", "pid"),
    ("ProtectKernelTunables", "yes"),
    ("ProtectKernelModules", "yes"),
    ("ProtectKernelLogs", "yes"),
    ("ProtectControlGroups", "yes"),
    ("ProtectClock", "yes"),
    ("ProtectHostname", "yes"),
    ("RestrictSUIDSGID", "yes"),
    ("RemoveIPC", "yes"),
    ("RestrictRealtime", "yes"),
    ("RestrictNamespaces", "yes"),
    ("LockPersonality", "yes"),
    ("SystemCallArchitectures", "native"),
    ("MemoryDenyWriteExecute", "yes"),
    ("UMask", "0077"),
    ("DevicePolicy", "closed"),
];

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{
        A_32_BIT_PROGRAM, Breaker, Check, SCAN_EXPOSURE, UNHELD, confinement_of, pattern_matches,
        scan_service,
    };

    /// The day `date`, `YYYY-MM-DD`, counted from 1970-01-01 (the proleptic
    /// Gregorian calendar, as `date` counts it); none for what is no date.
    fn day(date: &str) -> Option<i64> {
        let mut parts = date.splitn(3, '-');
        let (year, month, day): (i64, i64, i64) = (
            parts.next()?.parse().ok()?,
            parts.next()?.parse().ok()?,
            parts.next()?.parse().ok()?,
        );
        if date.len() != 10 || !(1..=12).contains(&month) || !(1..=31).contains(&day) {
            return None;
        }
        // Howard Hinnant's days_from_civil.
        let year = if month <= 2 { year - 1 } else { year };
        let era = year.div_euclid(400);
        let of_era = year - era * 400;
        let of_year = (153 * (month + if month > 2 { -3 } else { 9 }) + 2) / 5 + day - 1;
        let of_era_days = of_era * 365 + of_era / 4 - of_era / 100 + of_year;
        Some(era * 146_097 + of_era_days - 719_468)
    }

    #[test]
    fn a_day_is_counted_as_the_calendar_counts_it() {
        // Boundaries: the epoch, a leap day, the turn of a year.
        assert_eq!(day("1970-01-01"), Some(0));
        assert_eq!(day("2000-03-01"), Some(11_017));
        assert_eq!(day("2024-02-29"), Some(19_782));
        assert_eq!(day("2026-12-31").map(|last| last + 1), day("2027-01-01"));
        assert_eq!(day("2026-13-01"), None);
        assert_eq!(day("2026-1-1"), None);
        assert_eq!(day("soon"), None);
    }

    /// Verifies: REQ-SEC-1 (decision 0279 §5, proposed; CONTRIBUTING §7's
    /// temporary exceptions). A debt row says why, what settles it, the row whose
    /// work ends it, and its last day -- no more than 92 days ahead, and
    /// not passed. Oracle: the roadmap itself, and the calendar.
    #[test]
    fn every_debt_row_is_whole_ends_within_92_days_and_names_a_row_not_built() {
        let today = i64::try_from(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("after 1970")
                .as_secs()
                / 86_400,
        )
        .expect("a day in range");
        let roadmap = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../docs/planning/roadmap.md"
        ))
        .expect("the roadmap is read");
        for row in UNHELD
            .iter()
            .chain(super::UNPROFILED)
            .chain([&super::UNPROFILED_SERVICES])
        {
            assert!(row.unit.ends_with(".service"), "{row:?}");
            for said in [row.reason, row.decision] {
                assert!(said.split(' ').count() > 3, "{row:?}");
            }
            let until = day(row.until).unwrap_or_else(|| panic!("no day: {row:?}"));
            assert!(
                until >= today,
                "{}: its last day {} has passed; give it its ceiling, or the owner \
                 a new day",
                row.unit,
                row.until
            );
            assert!(until <= today + 92, "{}: more than 92 days ahead", row.unit);
            let line = roadmap
                .lines()
                .find(|line| line.starts_with(&format!("| {} |", row.row)))
                .unwrap_or_else(|| panic!("{}: no roadmap row {}", row.unit, row.row));
            let columns: Vec<&str> = line.split('|').map(str::trim).collect();
            let built: u32 = columns
                .get(columns.len().saturating_sub(3))
                .and_then(|built| built.parse().ok())
                .unwrap_or_else(|| panic!("{}: row {} says no share built", row.unit, row.row));
            assert!(
                built < 90,
                "{}: row {} is built ({built} %), and the debt row still stands",
                row.unit,
                row.row
            );
        }
    }

    /// Verifies: STD-SEC-34. Requirement: every packaged daemon's row cites
    /// its research by the page's own **Checked:** date, and is due again half
    /// a year on, a day that has not passed. Technique: every row. Oracle: the
    /// module pages themselves (CONTRIBUTING §12e) and the calendar.
    #[test]
    fn every_packaged_row_cites_its_research_and_is_due_half_a_year_on() {
        let today = i64::try_from(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("after 1970")
                .as_secs()
                / 86_400,
        )
        .expect("a day in range");
        for (pattern, _) in super::AS_SHIPPED {
            assert!(
                super::RESEARCHED.iter().any(|row| row.unit == *pattern),
                "{pattern} runs as shipped and cites no research"
            );
        }
        for row in super::RESEARCHED {
            // The module pages' directory named, so a change to one tests this
            // (ci/affected.py, roadmap M0.27).
            let name = row
                .page
                .strip_prefix("docs/modules/")
                .unwrap_or_else(|| panic!("{}: {} is no module page", row.unit, row.page));
            let page = std::fs::read_to_string(format!(
                "{}/../../docs/modules/{name}",
                env!("CARGO_MANIFEST_DIR")
            ))
            .unwrap_or_else(|why| panic!("{}: {}: {why}", row.unit, row.page));
            let section: String = page
                .lines()
                .skip_while(|line| *line != "## Cut to atomos")
                .skip(1)
                .take_while(|line| !line.starts_with("## "))
                .collect::<Vec<_>>()
                .join("\n");
            let said = section
                .match_indices("**Checked:** ")
                .filter_map(|(at, marker)| section.get(at + marker.len()..at + marker.len() + 10))
                .last();
            assert_eq!(said, Some(row.checked), "{}: {}", row.unit, row.page);
            let checked = day(row.checked).unwrap_or_else(|| panic!("no day: {row:?}"));
            assert_eq!(day(row.until), Some(checked + 183), "{row:?}");
            assert!(
                checked + 183 >= today,
                "{}: its research of {} is due again since {}: read {}'s sources again",
                row.unit,
                row.checked,
                row.until,
                row.page
            );
        }
    }

    /// Verifies: STD-SEC-77 (the confinement half, roadmap M4.9). Requirement:
    /// every unit that runs unconfined is one debt of the same reason, ended
    /// by the same row on the same day -- no row of its own extended alone.
    /// Technique: every row. Oracle: the roadmap's row M4.9, which builds the
    /// profiles.
    #[test]
    fn every_unprofiled_unit_is_ended_by_the_profiles_of_one_row_on_one_day() {
        let roadmap = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../docs/planning/roadmap.md"
        ))
        .expect("the roadmap is read");
        let row = roadmap
            .lines()
            .find(|line| line.starts_with(&format!("| {} |", super::PROFILES_ROW)))
            .expect("the profiles' row");
        assert!(row.contains("AppArmor"), "{row}");
        for debt in super::UNPROFILED
            .iter()
            .chain([&super::UNPROFILED_SERVICES])
        {
            assert_eq!(*debt, super::unprofiled(debt.unit));
        }
    }

    /// Verifies: REQ-SEC-2: the claims' patterns read as `sh` reads them. Technique:
    /// partition of the patterns -- none, one and two `*`, matched and
    /// not at each piece. Oracle: POSIX's pattern matching notation.
    #[test]
    fn a_pattern_matches_a_unit_by_each_of_its_pieces_in_order() {
        for (pattern, unit, expected) in [
            ("dbus.service", "dbus.service", true),
            ("dbus.service", "dbus.services", false),
            ("ssh.service", "lighttpd.service", false),
            ("getty@*.service", "getty@tty1.service", true),
            ("getty@*.service", "getty@.socket", false),
            (
                "atomos-*-*.service",
                "atomos-pool-create-data.service",
                true,
            ),
            ("atomos-*-*.service", "atomos-sensors.service", false),
            ("a*b*c", "abc", true),
            ("a*b*c", "ac", false),
            ("a*a", "a", false),
        ] {
            assert_eq!(
                pattern_matches(pattern, unit),
                expected,
                "{pattern} against {unit}"
            );
        }
    }

    proptest! {
        // Each case starts `sh`, the oracle: sixty-four cover the patterns'
        // shapes as the tier's count would, at a fraction of its processes.
        #![proptest_config(atomos_testkit::properties::with_cases(64))]

        /// Verifies: REQ-SEC-2: the claims' patterns read as the running machine reads
        /// them. Technique: a property over generated patterns and names;
        /// oracle: `sh`'s own `case`, which the machine's script uses.
        #[test]
        fn a_pattern_matches_a_unit_as_sh_s_case_does(
            pattern in "[ab@*]{0,6}",
            unit in "[ab@]{0,6}",
        ) {
            let by_sh = atomos_testkit::run::command("sh")
                .args(["-c", "case \"$1\" in $2) exit 0 ;; esac; exit 1", "sh", &unit, &pattern])
                .status()
                .expect("sh runs")
                .success();
            prop_assert_eq!(pattern_matches(&pattern, &unit), by_sh, "{} against {}", pattern, unit);
        }
    }

    #[test]
    fn the_32_bit_program_is_an_i386_executable_that_only_exits() {
        // As `printf` reads the octal escapes.
        let mut bytes = Vec::new();
        let mut rest = A_32_BIT_PROGRAM;
        while let Some(escaped) = rest.strip_prefix('\\') {
            let (digits, after) = escaped.split_at(3);
            bytes.push(u8::from_str_radix(digits, 8).expect("an octal byte"));
            rest = after;
        }
        assert!(rest.is_empty(), "{rest}");
        assert_eq!(bytes.len(), 93);
        assert_eq!(&bytes[..4], b"\x7fELF");
        // 32-bit, little-endian, an executable for the i386.
        assert_eq!((bytes[4], bytes[5], bytes[16], bytes[18]), (1, 1, 2, 3));
        // mov eax, 1; xor ebx, ebx; int 0x80: exit(0).
        assert_eq!(&bytes[84..], &[0xb8, 1, 0, 0, 0, 0x31, 0xdb, 0xcd, 0x80]);
    }

    /// Requirement: where the machine runs it, the scan service is measured
    /// under its ceiling, within SC-18's 2.0, and -- started by its socket,
    /// never at boot -- claimed by its socket listening at its path as a
    /// stream, never by running; where it does not, nothing of it is
    /// claimed (decision 0224, roadmap M22.96). Technique: equivalence
    /// partitioning, a machine that runs it and one that does not; the two
    /// properties of its socket, each its own claim. Oracle:
    /// systemd-analyze(1)'s `security --threshold=` in tenths, and the
    /// `Listen=` and `ActiveState=` systemd shows of a socket unit (systemd
    /// 257: `<path> (Stream)`, and `active` while it listens or the unit it
    /// started runs).
    #[test]
    fn the_scan_service_is_measured_and_its_socket_claimed_listening_where_it_runs() {
        assert_eq!(scan_service(false), None);
        let claims = confinement_of(scan_service(true).into_iter().collect());
        let claim = |id: &str| {
            claims
                .iter()
                .find(|claim| claim.id == id)
                .unwrap_or_else(|| panic!("{id} claimed"))
        };
        assert_eq!(
            claim("hardening:confined/atomos-scand.service").check,
            Check::CommandSucceeds {
                argv: [
                    "systemd-analyze",
                    "security",
                    &format!("--threshold={SCAN_EXPOSURE}"),
                    "atomos-scand.service",
                ]
                .map(str::to_owned)
                .to_vec()
            }
        );
        assert!(
            !claims
                .iter()
                .any(|claim| claim.id == "hardening:running/atomos-scand.service"),
            "started by its socket, and not at boot"
        );
        let listening = claim("hardening:listening/atomos-scand.socket");
        assert_eq!(
            listening.check,
            Check::CommandOutputContains {
                argv: [
                    "systemctl",
                    "show",
                    "--property=ActiveState",
                    "atomos-scand.socket"
                ]
                .map(str::to_owned)
                .to_vec(),
                needle: "ActiveState=active".to_owned(),
            }
        );
        assert_eq!(
            listening.breaker,
            Breaker::Commands {
                breaks: "systemctl stop 'atomos-scand.socket'".to_owned(),
                mends: "systemctl start 'atomos-scand.socket'".to_owned(),
            }
        );
        let at = claim("hardening:listening_at/atomos-scand.socket");
        assert_eq!(
            at.check,
            Check::CommandOutputContains {
                argv: [
                    "systemctl",
                    "show",
                    "--property=Listen",
                    "atomos-scand.socket"
                ]
                .map(str::to_owned)
                .to_vec(),
                needle: "Listen=/run/atomos-scand/de.ts13.atomos.Scanner (Stream)".to_owned(),
            }
        );
        let Breaker::Commands { breaks, mends } = &at.breaker else {
            panic!("{:?}", at.breaker);
        };
        assert!(
            breaks.contains(
                "[Socket]\nListenStream=\nListenStream=/run/atomos-scand/de.ts13.atomos.Scanner.elsewhere\n"
            ) && breaks.ends_with("systemctl daemon-reload"),
            "{breaks}"
        );
        assert!(mends.ends_with("systemctl daemon-reload"), "{mends}");
        // Neither claim of the socket is a shell's.
        for claim in [listening, at] {
            assert!(
                matches!(&claim.check, Check::CommandOutputContains { argv, .. } if argv[0] == "systemctl"),
                "{}",
                claim.id
            );
        }
    }
}
