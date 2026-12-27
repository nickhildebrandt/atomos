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

mod apparmor;
mod command_line;
mod helpers;
mod media;

use atomos_ingress_definition::attachment::Protection;
use atomos_ingress_definition::units;

use super::{
    AddedUnit, Breaker, Check, Expectation, Level, Origin, Section, Why, dropped_in,
    kernel_setting, quoted,
};
use crate::accounts::MACHINE_PIDS;
use crate::printing::PRINTD_UNIT;
use crate::schema::Config;
use crate::schema::desktop::SCAND_UNIT;
use crate::schema::networks::Role;
use apparmor::{every_process_profiled, nothing_denied};
use command_line::command_line;
use helpers::{confined_helpers, helper_layers};

pub use apparmor::{NOTHING_DENIED, UNPROFILED, UNPROFILED_SERVICES, unprofiled_on};
pub use media::{
    GRAPHICS_DEVICE_RULES, POLKIT_PACKAGE, UDF_SIGNATURES, UDISKS_BESIDE_POLKIT,
    UDISKS_MOUNT_OPTIONS, UDISKS_PACKAGE, graphics_device_rules, udisks_declared,
    udisks_mount_options,
};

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
    // A crash handed to systemd's own handler, which keeps no copy of its
    // memory (`hardening:core_dumps/kept`); and no crash of a program that
    // changed its user handed to anything.
    ("core_dumps", "kernel.core_pattern", CRASH_HANDLER),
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

/// Where the kernel hands a program that crashed: to `systemd-coredump`, as
/// its package's `50-coredump.conf` says (systemd 257) -- the process, its
/// user and group, the signal, the time, its limit for a core, the host's
/// name, whether it may be dumped and its descriptor (`core(5)`). A pipe,
/// never a file: what a crash leaves is what systemd's handler keeps, and
/// the hardening module tells it to keep no copy of the memory
/// ([`CORE_DUMP_SETTINGS_CONTENTS`]). What the handler's entry in the
/// journal carries beside its line is not yet proven (roadmap: crashsecrets).
pub const CRASH_HANDLER: &str = "|/usr/lib/systemd/systemd-coredump %P %u %g %s %t %c %h %d %F";

/// Where the hardening module tells `systemd-coredump` what to keep of a
/// crash.
pub const CORE_DUMP_SETTINGS: &str = "/etc/systemd/coredump.conf.d/atomos.conf";

/// The configuration `systemd-coredump` reads, as it is named under `/etc`,
/// `/run`, `/usr/local/lib` and `/usr/lib`, with its drop-ins
/// (`coredump.conf(5)`), and its one section.
pub const CORE_DUMP_CONFIGURATION: (&str, &str) = ("systemd/coredump.conf", "Coredump");

/// What the hardening module tells `systemd-coredump`, each with the facet
/// it is claimed as: no copy of a crash's memory kept anywhere (`kept`),
/// and none read either (`read`). Each a line of
/// [`CORE_DUMP_SETTINGS_CONTENTS`].
pub const CORE_DUMP_KEPT: [(&str, &str, &str); 2] =
    [("kept", "Storage", "none"), ("read", "ProcessSizeMax", "0")];

/// What it tells it: no copy of the crash's memory kept anywhere
/// (`Storage=none`) and none read either (`ProcessSizeMax=0`): the crash is
/// then said in the journal, by the program, its user and its signal, as
/// `coredump.conf(5)` says. Which other fields that entry carries -- the
/// handler gathers the process's metadata -- is not yet proven
/// (crashsecrets).
pub const CORE_DUMP_SETTINGS_CONTENTS: &str = "[Coredump]\n\
     # No copy of a crash's memory: not on a disk, not in the journal.\n\
     Storage=none\n\
     # Nor read: what is left is the line in the journal that says it crashed.\n\
     ProcessSizeMax=0\n";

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
];

/// The kernel's word that holds every new USB device without a
/// configuration, and every controller's interfaces, until the admission
/// service decides (decision 0310): what `atomos-hotplug`'s unit is started
/// on (`ConditionKernelCommandLine=`), and what PID 1 holds the controllers
/// by while it looks for the system.
pub const USB_HOLDING: &str = "usbcore.authorized_default=0";

/// The switch of decision 0310 (the owner, 2026-12-23, item 8): the words of
/// [`USB_HOLDING`] every image's command line carries. None, until the test
/// laptop proves the admission service and the known devices, the question
/// after unlocking, the lock before sleep and Q-651 are there (the
/// decision's "The switch"); then [`USB_HOLDING`], and once every image
/// holds, this constant goes and the word joins [`KERNEL_COMMAND_LINE`]. A
/// test's image takes the word by its fitting alone.
pub const USB_HOLDING_SHIPPED: &[&str] = &[];

/// The words no image's own command line may carry yet: [`USB_HOLDING`],
/// while the admission service hears presence as root with the system bus
/// in reach -- a full administrator (decision 0310, "The unit") -- until a
/// process that is not root relays presence to it (roadmap M4.176; the
/// coordinator's ruling of 2026-12-24 10:05). The image build refuses a
/// line that holds one; a test's fitting adds the word after it.
pub const USB_HOLDING_UNRELAYED: &[&str] = &[USB_HOLDING];

/// The USB admission service's unit, without `.service` (decision 0310,
/// "The unit"): written on every image, started where the kernel holds new
/// USB devices.
pub const ADMISSION_UNIT: &str = "atomos-hotplug";

/// The unit that opens every gate where the admission service could not
/// run, without `.service`.
pub const OPENING_UNIT: &str = "atomos-hotplug-open";

/// The ceiling for [`ADMISSION_UNIT`], in tenths: a unit of atomos's own,
/// under the unit module's baseline, scoring 1.2 -- root with no
/// capability, netlink and local sockets in a network namespace of its own
/// (`PrivateNetwork=yes`), `/sys/devices` writable, and
/// `ProtectKernelModules=` left out for the module tables it reads (systemd
/// 257.13, `systemd-analyze security --offline=true` over the unit the
/// build writes, 2026-12-24, admissionport's review). 1.5 leaves the
/// room a systemd update moving a weight needs, as the other ceilings do,
/// and none for the unit in the machine's own network namespace.
pub const ADMISSION_EXPOSURE: u32 = 15;

/// The ceiling for [`OPENING_UNIT`], in tenths: the same case with no
/// socket at all and `ProtectKernelModules=yes`, scoring 0.9 (measured as
/// [`ADMISSION_EXPOSURE`] was); 1.2 the ceiling.
pub const OPENING_EXPOSURE: u32 = 12;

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

/// The ceiling for `atomos-node-metrics`, the shipper of the machine's
/// metrics (roadmap M7.2), in tenths: a unit of atomos's own, written
/// through the unit module and so under its baseline -- the journal
/// shipper's account, the internet, its state directory, and the
/// providers' sockets in `/run/systemd/report` -- scoring 1.6 (systemd
/// 257, `systemd-analyze security --offline`, 2026-12-23), held where the
/// journal shipper is, whose confinement it shares but for the journal's
/// group: 2.0 leaves the room a systemd update moving a weight needs.
pub const TELEMETRY_METRICS_EXPOSURE: u32 = 20;

/// The ceiling for each provider of metrics' service, an instance a
/// connection to its socket (roadmap M7.2), in tenths: a unit of atomos's
/// own, written through the unit module and so under its baseline -- its
/// declared account, no network, no address family, of `/run` what it reads
/// alone -- scoring 1.1 for the brake's, which runs as root (systemd 257,
/// `systemd-analyze security --offline`, 2026-12-23, the instance
/// `atomos-brake-metrics@0.service`; the sets', as the feeds' account, 0.8).
/// 1.5 leaves the room a systemd update
/// moving a weight needs, as the other ceilings do.
pub const TELEMETRY_PROVIDER_EXPOSURE: u32 = 15;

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

/// The ceiling for `atomos-ingress-cards@<network>.service`, which waits
/// for the cards of the bond a network is on before its unit attaches the
/// program (REQ-FIREWALL-214): the account that owns the pins with no
/// capability, in the machine's network namespace with netlink alone,
/// scoring 1.2 (systemd 257, `systemd-analyze security --offline`,
/// 2026-12-25); 1.5 the ceiling.
pub const INGRESS_CARDS_EXPOSURE: u32 = 15;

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
/// steerer); 1.3 the ceiling. And for the waiter that reaches
/// `atomos-time-synchronised.target`, `atomos-time-synchronised.service`,
/// whose account and walls are the same (decision 0207, amended
/// 2026-12-26), held to the same by the time module's oracle.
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

/// The power service's unit (decision 0202), which the desktop module lays
/// wherever the Desktop root takes a program that needs it -- the Settings,
/// the settings daemon -- and which starts at boot.
pub const POWER_UNIT: &str = "atomos-power.service";

/// The ceiling for [`POWER_UNIT`], in tenths: a unit of atomos's own,
/// written through the unit module and so under its baseline, scoring
/// 1.0 -- root without a capability in a PID namespace of its own, no
/// device, local sockets and netlink alone, of `/sys` the processors' knobs
/// and the platform profile writable (systemd 257,
/// `systemd-analyze security --offline`, 2026-12-24, atomos-build13). 1.3
/// leaves the room a systemd update moving a weight needs, as the other
/// ceilings do.
pub const POWER_EXPOSURE: u32 = 13;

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

/// The ceiling for the units that give the kernel at every start a parameter
/// only the running machine knows, `atomos-zfs-arc.service`,
/// `atomos-zfs-hostid.service` and `atomos-connection-table.service`, in
/// tenths: units of atomos's own, written through the unit module and so
/// under its baseline -- root, for files root owns
/// (`Root::KernelParameters`), holding no capability, no address family and
/// no network, writing one or two named files alone -- scoring 1.1 each
/// (systemd 257, `systemd-analyze security --offline`, 2026-12-23; the host
/// ID's unit 2026-12-25). 1.4 leaves the room a systemd update moving a
/// weight needs, as the other ceilings do.
pub const KERNEL_PARAMETERS_EXPOSURE: u32 = 14;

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

/// The ceiling for the print service, `atomos-printd` (decision 0249), in
/// tenths: a unit of atomos's own, written through the unit module and so
/// under its baseline, as the scan service's is -- its own account, no
/// capability and no device, the local networks alone over IP, in the
/// machine's network namespace -- scoring 1.4 (systemd 257,
/// `systemd-analyze security --offline`, 2026-12-24). The same room above
/// it as the other ceilings leave a systemd update moving a weight.
pub const PRINT_EXPOSURE: u32 = 17;

/// The name of the drop-in that confines a package's unit, beside the
/// unit, for a daemon of the machine's or a person's alike: after the unit
/// module's conditions (`10-atomos`), so that it is read last.
pub const HARDENING_DROP_IN: &str = "90-atomos-hardening.conf";

/// The version of Debian's `systemd` and `udev` the lists of decision 0337
/// were read at, as the program behaviour catalogue
/// (`data/program-behaviour.tab`) names it: [`MASKED_GENERATORS`],
/// [`MASKED_UNITS`], [`CREDENTIAL_IMPORTS`] and [`VARLINK_FOR_ROOT`], and the
/// blocklist's iSCSI category. Each claim asks a name, so a unit that comes
/// with a newer systemd and imports credentials, or a mitigation a fixed
/// systemd no longer needs, holds as green as ever; a test holds the
/// catalogue's `systemd` and `udev` to this version instead, and fails at the
/// first that is another, naming the lists to read again.
pub const SYSTEMD_READ_AT: &str = "257.13-1~deb13u1";

/// Where systemd looks for a generator of the machine's own
/// (`systemd.generator(7)`), before its own under
/// `/usr/lib/systemd/system-generators`: a generator of atomos's is linked
/// here, and one of systemd's no machine runs is masked here by a link to
/// `/dev/null`, as `systemd.generator(7)` says a generator is disabled.
pub const GENERATORS: &str = "/etc/systemd/system-generators";

/// systemd's generators no atomos machine runs, each with why: masked on
/// every image ([`GENERATORS`]), the images the tests boot among them.
///
/// `systemd-ssh-generator` binds `sshd` -- wherever a configuration's `ssh`
/// block, or a package, installed it -- to sockets of its own: `AF_VSOCK`
/// port 22 in a virtual machine, `/run/ssh-unix-local/socket` always, and
/// whatever `systemd.ssh_listen=` or the `ssh.listen` credential names. Each
/// is a way in by SSH that the `ssh` block did not declare, past the
/// firewall's rules for `reachable_from`; and in a virtual machine without
/// vsock it fails at every boot (`Failed to query local AF_VSOCK CID`). atomos
/// uses none of them: SSH is the `ssh` block's, on the networks it names.
///
/// `systemd-debug-generator` and `systemd-fstab-generator` read what the
/// machine is handed from outside its image: the credentials systemd 257
/// imports from the firmware's SMBIOS table (type 11) and QEMU's firmware
/// configuration device -- set by a hypervisor, or written into a physical
/// machine's firmware -- and the kernel's command line, which `atomos-init`
/// holds to the image's own (decision 0102). The first writes any unit,
/// and any drop-in over one, that a `systemd.extra-unit.*` or
/// `systemd.unit-dropin.*` credential carries, and masks and starts units by
/// `systemd.mask=`, `systemd.wants=` and `systemd.debug_shell`; the second
/// mounts whatever the `fstab.extra` credential names, wherever it says, on
/// machines that have no `/etc/fstab` of their own (master prompt D-30).
/// Either is a unit of the credential's run as root at the next boot of a
/// signed image whose sealed secrets open (decision 0337).
pub const MASKED_GENERATORS: &[(&str, &str)] = &[
    (
        "systemd-ssh-generator",
        "binds sshd to vsock and local sockets the ssh block does not declare; atomos has the \
         ssh block's sshd instead, on the networks it names",
    ),
    (
        "systemd-debug-generator",
        "writes the units and drop-ins the systemd.extra-unit.* and systemd.unit-dropin.* \
         credentials carry, which the firmware or a hypervisor hands the machine; atomos has the \
         image's own units instead",
    ),
    (
        "systemd-fstab-generator",
        "mounts what the fstab.extra credential names, where no image has an /etc/fstab; \
         atomos has the image's mount units instead",
    ),
];

/// systemd's units no atomos machine starts, each with why: masked on every
/// image, as `systemctl mask` masks one.
///
/// `debug-shell.service` is a root shell on `tty9` without a password. A
/// storage device udev reads can ask for it in systemd before 261: the
/// words a SCSI disk gives of itself reach `SYSTEMD_WANTS` unchecked
/// (GHSA-m8q3-73v4-wvg7, decision 0337). With the debug generator masked
/// nothing of atomos's asks for it either. dpkg leaves the unit's file out
/// (`atomos_modules::apt`), and the mask stays as a second wall: a mask
/// holds without the file, and `systemctl unmask` breaks it all the same.
pub const MASKED_UNITS: &[(&str, &str)] = &[(
    "debug-shell.service",
    "a root shell on tty9 without a password, which a crafted storage device could start \
     through udev before systemd 261",
)];

/// A unit of systemd's that imports credentials the machine was handed at
/// boot -- with what one would take -- and imports none on an atomos
/// machine: a drop-in of the image's, [`CREDENTIALS_DROP_IN`], resets its
/// `ImportCredential=`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CredentialImport {
    /// The unit, as systemd 257's units name it: `getty@.service`.
    pub unit: &'static str,
    /// The unit the running machine is asked about: the unit itself, or for
    /// a template one instance of it, which systemd loads to answer.
    pub asked: &'static str,
    /// What a credential it imported would take of the machine.
    pub takes: &'static str,
}

/// Every unit of Debian's `systemd` and `udev` packages of 257.13 that
/// imports a credential by itself (`ImportCredential=` in its units, read at
/// v257.13), each closed on every image -- but networkd's and its
/// generator's, which would take `network.*`, and which dpkg leaves out of
/// every image with networkd itself (`atomos_modules::apt`; the owner,
/// D-20261226-1707) -- a unit of another package that
/// does, `systemd-resolved`'s, `systemd-homed`'s or a unit
/// `systemd-cryptsetup-generator` writes, is a row here before an image
/// carries it: atomos hands its programs what they need by `LoadCredential=` from
/// its own files and the vault, and takes one credential from outside the
/// image, `atomos.vault`, for the keyring alone (decision 0031). Read
/// again at every systemd version the image takes ([`SYSTEMD_READ_AT`],
/// decision 0337).
pub const CREDENTIAL_IMPORTS: &[CredentialImport] = &[
    CredentialImport {
        unit: "getty@.service",
        asked: "getty@tty1.service",
        takes: "agetty.autologin and login.noauth: a root shell at the console, unasked",
    },
    CredentialImport {
        unit: "serial-getty@.service",
        asked: "serial-getty@ttyS0.service",
        takes: "agetty.autologin and login.noauth: a root shell on the serial line, unasked",
    },
    CredentialImport {
        unit: "console-getty.service",
        asked: "console-getty.service",
        takes: "agetty.autologin and login.noauth: a root shell on the console, unasked",
    },
    CredentialImport {
        unit: "container-getty@.service",
        asked: "container-getty@0.service",
        takes: "agetty.autologin and login.noauth: a root shell on a pseudo-terminal, unasked",
    },
    CredentialImport {
        unit: "systemd-tmpfiles-setup.service",
        asked: "systemd-tmpfiles-setup.service",
        takes: "tmpfiles.extra: any file written as root; ssh.authorized_keys.root: root's key",
    },
    CredentialImport {
        unit: "systemd-tmpfiles-setup-dev-early.service",
        asked: "systemd-tmpfiles-setup-dev-early.service",
        takes: "tmpfiles.extra: any file written as root, before the machine's own",
    },
    CredentialImport {
        unit: "systemd-tmpfiles-setup-dev.service",
        asked: "systemd-tmpfiles-setup-dev.service",
        takes: "tmpfiles.extra: any file written as root",
    },
    CredentialImport {
        unit: "systemd-tmpfiles-clean.service",
        asked: "systemd-tmpfiles-clean.service",
        takes: "tmpfiles.extra: any file removed as root",
    },
    CredentialImport {
        unit: "systemd-sysusers.service",
        asked: "systemd-sysusers.service",
        takes: "sysusers.extra and passwd.*: accounts, and root's password",
    },
    CredentialImport {
        unit: "systemd-firstboot.service",
        asked: "systemd-firstboot.service",
        takes: "passwd.* and firstboot.*: root's password and shell, the locale",
    },
    CredentialImport {
        unit: "systemd-sysctl.service",
        asked: "systemd-sysctl.service",
        takes: "sysctl.extra: every kernel setting, the hardening's and kernel.modprobe among them",
    },
    CredentialImport {
        unit: "systemd-udev-load-credentials.service",
        asked: "systemd-udev-load-credentials.service",
        takes: "udev.rules.*: rules whose RUN runs a program as root",
    },
    CredentialImport {
        unit: "systemd-journald.service",
        asked: "systemd-journald.service",
        takes: "journal.forward_to_socket: the journal sent to a socket of the credential's",
    },
];

/// The units of systemd 257.13 that would import credentials by
/// themselves and that no image carries, each with what it would take:
/// dpkg leaves them out with the rest of networkd (`atomos_modules::apt`;
/// the owner, D-20261226-1707), so a credential handed to the machine finds
/// neither to take it. That absence is the security property, claimed on
/// the running machine (decision 0337, its note of 2026-12-26).
pub const CREDENTIAL_IMPORTS_NOT_SHIPPED: &[AbsentImporter] = &[
    AbsentImporter {
        unit: "systemd-network-generator.service",
        takes: "network.*: networkd's links, devices and networks, beside the image's own",
    },
    AbsentImporter {
        unit: "systemd-networkd.service",
        takes: "network.wireguard.*: the private key of a WireGuard device of networkd's",
    },
];

/// A unit of systemd's that would import credentials the machine was
/// handed at boot -- with what one would take -- and that no image
/// carries: claimed absent on the running machine, not closed
/// ([`CREDENTIAL_IMPORTS_NOT_SHIPPED`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AbsentImporter {
    /// The unit, as systemd 257's units name it: `systemd-networkd.service`.
    pub unit: &'static str,
    /// What a credential it imported would take of the machine.
    pub takes: &'static str,
}

/// The drop-in, without `.conf`, that resets a [`CredentialImport`]'s
/// `ImportCredential=`: read after the unit's file, and before any drop-in
/// of the hardening's.
pub const CREDENTIALS_DROP_IN: &str = "15-atomos-credentials";

/// A Varlink socket of systemd's that every account may open and that
/// root's alone opens on an atomos machine, until systemd 261: its
/// JSON parser, sd-json, takes a message of any size and depth, and a 16
/// MiB message costs the service 640 MiB (GHSA-5rm9-cc37-35gq, whose own
/// workaround this is; decision 0337).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VarlinkSocket {
    /// The socket unit, as systemd's package names it.
    pub unit: &'static str,
    /// Where it listens.
    pub path: &'static str,
    /// Who loses what: nobody on an atomos machine, said for each.
    pub given_up: &'static str,
}

/// The Varlink sockets of systemd 257's, as Debian's package enables them,
/// that only root opens: mode `0600` by a drop-in of the image's,
/// [`VARLINK_DROP_IN`]. The rest of the advisory stays open until the image
/// takes systemd 261 or later: PID 1's own `io.systemd.ManagedOOM` and
/// `userdb/io.systemd.DynamicUser`, the second of which every account's name
/// lookups ask.
pub const VARLINK_FOR_ROOT: &[VarlinkSocket] = &[
    VarlinkSocket {
        unit: "systemd-creds.socket",
        path: "/run/systemd/io.systemd.Credentials",
        given_up: "an account's own encryption with systemd-creds, which nothing of atomos's uses",
    },
    VarlinkSocket {
        unit: "systemd-hostnamed.socket",
        path: "/run/systemd/io.systemd.Hostname",
        given_up: "the host name over Varlink; hostnamectl and the desktop ask over D-Bus",
    },
];

/// The drop-in, without `.conf`, that makes a [`VarlinkSocket`] root's.
pub const VARLINK_DROP_IN: &str = "15-atomos-varlink";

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
/// crate's tests hold each row to its page's own **Checked:** date -- or,
/// for a unit read on a day of its own, its **Checked for `<unit>`:** line
/// there -- and fail once the day due has passed.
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
        unit: "systemd-coredump@*.service",
        page: "docs/modules/hardening.md",
        checked: "2026-12-25",
        until: "2027-06-26",
    },
    Researched {
        unit: "systemd-*.service",
        page: "docs/modules/hardening.md",
        checked: "2026-10-23",
        until: "2027-04-24",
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

/// What the machine takes from outside its image, asked of the running
/// machine (decision 0337): each of [`MASKED_GENERATORS`] masked, each of
/// [`MASKED_UNITS`] masked as systemd loads it, each of
/// [`CREDENTIAL_IMPORTS`] importing nothing as systemd loads it, each of
/// [`CREDENTIAL_IMPORTS_NOT_SHIPPED`] unknown to systemd, and each of
/// [`VARLINK_FOR_ROOT`] root's alone. That a credential handed to the machine
/// changes nothing is the QEMU acceptance's, which hands the machine one of
/// each.
fn from_outside() -> Vec<Expectation> {
    // What the ssh generator's mask is for, asked of its effect: whatever
    // the machine is handed -- an `ssh.listen` credential, a
    // `systemd.ssh_listen=` word -- no socket of `sshd`'s exists but the
    // `ssh` block's, which is no socket unit of the generator's names.
    let effect = Expectation {
        breaker: Breaker::Unbreakable(
            Why::Elsewhere,
            "no socket of sshd's but the ssh block's is shown able to fail by the QEMU \
             acceptance, which starts the machine handed an ssh.listen credential",
        ),
        id: "hardening:ssh_declared_only".to_owned(),
        level: Level::Two,
        origin: Origin::defaulted("hardening"),
        check: Check::CommandOutputExcludes {
            argv: [
                "systemctl",
                "list-units",
                "--all",
                "--plain",
                "--no-legend",
                "--type=socket",
            ]
            .map(str::to_owned)
            .to_vec(),
            needle: "sshd-".to_owned(),
        },
    };
    let generators = MASKED_GENERATORS.iter().map(|(generator, _)| Expectation {
        breaker: Breaker::OfItsKind,
        id: format!("hardening:generator_masked/{generator}"),
        level: Level::Two,
        origin: Origin::defaulted("hardening"),
        check: Check::SymlinkTargetEndsWith {
            path: format!("{GENERATORS}/{generator}"),
            suffix: "/dev/null".to_owned(),
        },
    });
    let units = MASKED_UNITS.iter().map(|(unit, _)| {
        let named = quoted(unit);
        Expectation {
            // Unmasked, as `systemctl unmask` takes the image's link away,
            // and masked again.
            breaker: Breaker::Commands {
                breaks: format!("systemctl unmask --quiet {named}"),
                mends: format!("systemctl mask --quiet {named}"),
            },
            id: format!("hardening:unit_masked/{unit}"),
            level: Level::Two,
            origin: Origin::defaulted("hardening"),
            check: Check::CommandOutputContains {
                argv: ["systemctl", "show", "--property=LoadState", unit]
                    .map(str::to_owned)
                    .to_vec(),
                needle: "LoadState=masked".to_owned(),
            },
        }
    });
    let imports = CREDENTIAL_IMPORTS.iter().map(|import| Expectation {
        // One glob imported again, by a drop-in read after the image's.
        breaker: dropped_in(
            import.asked,
            Section::Service,
            "ImportCredential=atomos.broken.*",
        ),
        id: format!("hardening:credentials_refused/{}", import.unit),
        level: Level::Two,
        origin: Origin::defaulted("hardening"),
        // systemctl says a property it is asked for by name even where it is
        // empty, and of a unit it has no file of too: `ImportCredential=` on
        // a line of its own is "none", every glob, renamed or not, would
        // follow the `=`; and `LoadState=loaded` after it is a unit there,
        // where a name mistyped or gone from its package is `not-found`.
        // systemd 257 says the two in this order, whatever order they are
        // asked in -- the service's properties before the unit's -- and
        // [`SYSTEMD_READ_AT`] is the version that is so.
        check: Check::CommandOutputContains {
            argv: [
                "systemctl",
                "show",
                "--property=ImportCredential",
                "--property=LoadState",
                "--",
                import.asked,
            ]
            .map(str::to_owned)
            .to_vec(),
            needle: "ImportCredential=\nLoadState=loaded\n".to_owned(),
        },
    });
    let sockets = VARLINK_FOR_ROOT.iter().map(|socket| Expectation {
        breaker: Breaker::OfItsKind,
        id: format!("hardening:varlink_for_root/{}", socket.unit),
        level: Level::Two,
        origin: Origin::defaulted("hardening"),
        check: Check::FileMode {
            path: socket.path.to_owned(),
            bits: 0o600,
        },
    });
    generators
        .chain(std::iter::once(effect))
        .chain(units)
        .chain(imports)
        .chain(importers_absent())
        .chain(sockets)
        .collect()
}

/// Each of [`CREDENTIAL_IMPORTS_NOT_SHIPPED`] unknown to systemd on the
/// running machine: no file of it anywhere systemd reads units.
///
/// Verifies: REQ-SEC-243. Class S: the absence is the property -- a
/// credential handed to the machine finds no unit to import it, which no
/// reading of the units the image carries can show, since the unit is not
/// among them.
fn importers_absent() -> impl Iterator<Item = Expectation> {
    CREDENTIAL_IMPORTS_NOT_SHIPPED
        .iter()
        .map(|&AbsentImporter { unit, .. }| {
            // A unit of its name that imports what it would, added where systemd
            // reads units before the image's places, and taken away again.
            let added = AddedUnit::new(unit);
            Expectation {
                breaker: Breaker::Commands {
                    breaks: format!(
                        "{} && systemctl daemon-reload",
                        added.laid(&[(Section::Service, "ImportCredential=network.*")])
                    ),
                    mends: format!("rm {} && systemctl daemon-reload", added.file()),
                },
                id: format!("hardening:importer_not_shipped/{unit}"),
                level: Level::Two,
                origin: Origin::defaulted("hardening"),
                // `LoadState=not-found` is what `show` says of a unit no file of
                // which is anywhere systemd reads units.
                check: Check::CommandOutputContains {
                    argv: ["systemctl", "show", "--property=LoadState", unit]
                        .map(str::to_owned)
                        .to_vec(),
                    needle: "LoadState=not-found".to_owned(),
                },
            }
        })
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
        unit: "atomos-*-console.service",
        reason: "the holder of a compositor's session's console, a desktop's or a kiosk's \
             (decision 0293, rule 2): root with no capability and no socket, under the baseline; \
             measured 1.1 offline by the block consolekept, never written",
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

<<<<<<< 0f483eae02
||||||| 9cf6fc58702b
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
    unprofiled("atomos-node-metrics.service"),
    unprofiled("atomos-brake-metrics@*.service"),
    unprofiled("atomos-feeds-metrics@*.service"),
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

=======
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
    unprofiled("atomos-node-metrics.service"),
    unprofiled("atomos-brake-metrics@*.service"),
    unprofiled("atomos-feeds-metrics@*.service"),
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
    unprofiled(POWER_UNIT),
    unprofiled("atomos-time-serve.service"),
    unprofiled(crate::project::K3S_UNIT),
    unprofiled(crate::project::AUTHORITIES_UNIT),
    unprofiled("smartmontools.service"),
    unprofiled("NetworkManager.service"),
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

>>>>>>> caa90019f4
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
        // for the boot -- whether it runs is `time:steerer_alone`'s; the USB
        // admission service runs only where the kernel holds new devices,
        // which no shipped image's does yet (decision 0310, item 8), and its
        // opening only once the service failed for good.
        if unit == super::health::UNIT
            || unit == BLUETOOTH
            || unit == REALTIME_UNIT
            || once(unit)
            || unit == crate::schema::time::STEERER_UNIT
            || unit.strip_suffix(".service") == Some(ADMISSION_UNIT)
            || unit.strip_suffix(".service") == Some(OPENING_UNIT)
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
            } else if unit == crate::schema::time::SYNCHRONISER_UNIT {
                // Its socket starts it again at the next question: stopped
                // with its socket, as whatever stops it for good stops both
                // (`SYNCHRONISER_SOCKET`), and started with it.
                let (socket, unit) = (
                    quoted(crate::schema::time::SYNCHRONISER_SOCKET),
                    quoted(unit),
                );
                Breaker::Commands {
                    breaks: format!("systemctl stop {socket} {unit}"),
                    mends: format!("systemctl start {socket} {unit}"),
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
/// the firewall's, by the files the fetcher touches; and the waiter that
/// reaches the target of the clock synchronised, ended once the clock is
/// (decision 0207).
const ONCE: [&str; 5] = [
    "atomos-feeds.service",
    "atomos-feeds-load.service",
    "atomos-feeds-sets.service",
    DRAWING_UNIT,
    crate::schema::time::SYNCHRONISED_WAITER_UNIT,
];

/// Whether `unit` runs once and ends: one of [`ONCE`], or a unit of the
/// XDP ingress program's that loads or attaches it and is done (decision
/// 0086), which `ingress:privilege_unheld` holds to having no process left,
/// or that waits for a network's bond's cards before it is attached and is
/// done as well (REQ-FIREWALL-214); or the journal's retention, which its
/// timer starts every hour; or the unit that lays a cluster's authorities
/// down before k3s starts, which k3s is part of: stopped, it would stop k3s
/// with it.
fn once(unit: &str) -> bool {
    ONCE.contains(&unit)
        || unit == crate::project::AUTHORITIES_UNIT
        || unit == retention_unit()
        || unit == units::UNIT
        || unit.starts_with("atomos-ingress@")
        || unit.starts_with("atomos-ingress-cards@")
}

/// The time service's units on a machine of `config` and their ceilings
/// (decision 0207): its steerer and synchronising process, the journal's
/// retention by the clock it set (decision 0295), and the waiter that
/// reaches the target of the clock synchronised, everywhere; its wait where
/// anything can set the clock, no unit elsewhere; its server where the
/// machine serves time.
fn timekeeping(config: &Config) -> Vec<(String, u32)> {
    use crate::schema::time::{
        SERVER_UNIT, STEERER_UNIT, SYNCHRONISED_WAITER_UNIT, SYNCHRONISER_UNIT, WAITER_UNIT,
    };
    let mut units = vec![
        (STEERER_UNIT.to_owned(), TIME_STEERER_EXPOSURE),
        (SYNCHRONISER_UNIT.to_owned(), TIME_SYNCHRONISER_EXPOSURE),
        (retention_unit(), TIME_RETENTION_EXPOSURE),
        (SYNCHRONISED_WAITER_UNIT.to_owned(), TIME_WAITER_EXPOSURE),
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
/// the clients that hold a lease, where DHCP is limited; and each
/// network's wait for its bond's cards, where the machine's binding gives
/// it one.
fn ingress(config: &Config) -> Vec<(String, u32)> {
    let attachments = crate::ingress::attachments(config);
    let mut held = Vec::new();
    if !attachments.is_empty() {
        held.push((units::UNIT.to_owned(), INGRESS_EXPOSURE));
        held.extend(attachments.iter().map(|attachment| {
            (
                units::instance(&attachment.interface),
                INGRESS_ATTACH_EXPOSURE,
            )
        }));
        held.extend(
            attachments
                .iter()
                .filter(|attachment| !attachment.sockets.is_empty())
                .map(|attachment| (units::cards(&attachment.interface), INGRESS_CARDS_EXPOSURE)),
        );
    }
    if attachments
        .iter()
        .any(|attachment| attachment.protections.contains(&Protection::Dhcp))
    {
        held.push((units::CLIENTS.to_owned(), INGRESS_CLIENTS_EXPOSURE));
    }
    held
}

/// The USB admission service and its opening, held under their ceilings
/// on every image (decision 0310).
fn admission() -> [(String, u32); 2] {
    [
        (format!("{ADMISSION_UNIT}.service"), ADMISSION_EXPOSURE),
        (format!("{OPENING_UNIT}.service"), OPENING_EXPOSURE),
    ]
}

/// The units of atomos-node a machine runs (roadmap M7.5, M7.55): the
/// journal's shipper where the journal is shipped, and beside it the unit
/// that sends the security events where the project names a security
/// receiver -- the same program, under the same hardening.
fn shippers(config: &Config) -> Vec<&'static str> {
    let mut out = Vec::new();
    if config.ships_its_journal() {
        out.push(crate::schema::telemetry::UNIT);
        if config
            .telemetry
            .as_ref()
            .is_some_and(|telemetry| telemetry.value.security.is_some())
        {
            out.push(crate::schema::telemetry::SECURITY_UNIT);
        }
    }
    out
}

/// The daemons of Debian's this image runs under a drop-in of atomos's, and
/// the ceiling each is held under (Q-091): the clock on every machine --
/// the time service's units ([`timekeeping`]) --, the disks' health and the
/// USB admission service with its opening ([`admission`]), the network
/// backend where there are networks, the resolver where one is served.
fn confined(config: &Config) -> Vec<(String, u32)> {
    let mut daemons = timekeeping(config);
    daemons.push((super::health::UNIT.to_owned(), SMART_EXPOSURE));
    daemons.extend(admission());
    // The keyring runs where there is a vault, which it opens at boot.
    if config.vault.is_some() {
        daemons.push((KEYRING.to_owned(), KEYRING_EXPOSURE));
    }
    // And the fetcher of the threat feeds, where it fetches any; the
    // resolver's loader, where the resolver asks the internet (decision
    // 0089); and the firewall's, where its sets are filled (decision 0092).
    if crate::threats::fetched(config).is_some() {
        daemons.push((ONCE[0].to_owned(), THREATS_EXPOSURE));
        if crate::threats::of(config).is_some() {
            daemons.push((ONCE[1].to_owned(), THREATS_LOADER_EXPOSURE));
        }
    }
    if crate::threats::fills_sets(config) {
        daemons.push((ONCE[2].to_owned(), THREATS_SETS_EXPOSURE));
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
    daemons.extend(shipping(config));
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
    // And the power service, wherever the Desktop root takes a program
    // that needs it, as the desktop module lays it there.
    if config.desktop.is_some() && atomos_programs::desktop().contains(&&atomos_programs::POWER) {
        daemons.push((POWER_UNIT.to_owned(), POWER_EXPOSURE));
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
    daemons.extend(kernel_parameters(config));
    // And the scan service, where the machine runs it (decision 0224).
    daemons.extend(scan_service(crate::schema::desktop::scans(config)));
    // And the print service, where the machine runs it (decision 0249).
    daemons.extend(print_service(crate::printing::prints(config).is_some()));
    daemons
}

/// The scan service's unit and its ceiling, where the machine `runs` it
/// ([`crate::schema::desktop::scans`]).
fn scan_service(runs: bool) -> Option<(String, u32)> {
    runs.then(|| (SCAND_UNIT.to_owned(), SCAN_EXPOSURE))
}

/// The print service's unit and its ceiling, where the machine `runs` it
/// ([`crate::printing::prints`]).
fn print_service(runs: bool) -> Option<(String, u32)> {
    runs.then(|| (PRINTD_UNIT.to_owned(), PRINT_EXPOSURE))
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

/// The shipper of the journal, where it is shipped, of the security events
/// ([`shippers`]), and of the metrics of atomos's own programs, where one
/// reports them, each with its ceiling.
fn shipping(config: &Config) -> Vec<(String, u32)> {
    let mut daemons: Vec<(String, u32)> = shippers(config)
        .into_iter()
        .map(|unit| (unit.to_owned(), TELEMETRY_EXPOSURE))
        .collect();
    if config.ships_its_journal() && !crate::schema::telemetry::providers(config).is_empty() {
        daemons.push((
            crate::schema::telemetry::METRICS_UNIT.to_owned(),
            TELEMETRY_METRICS_EXPOSURE,
        ));
    }
    daemons
}

/// The units that give the kernel at every start a parameter only the
/// running machine knows, each with its ceiling: the ARC's most and the host
/// ID where there is a pool (decision 0054), the connection table where the
/// machine carries other machines' connections (measurement 0097).
fn kernel_parameters(config: &Config) -> Vec<(String, u32)> {
    let mut units = Vec::new();
    if config.is_persistent() {
        for unit in [
            crate::schema::storage::ARC_UNIT,
            crate::schema::storage::HOSTID_UNIT,
        ] {
            units.push((unit.to_owned(), KERNEL_PARAMETERS_EXPOSURE));
        }
    }
    if crate::filtering::connection_share(config).is_some() {
        units.push((
            crate::schema::firewall::TABLE_UNIT.to_owned(),
            KERNEL_PARAMETERS_EXPOSURE,
        ));
    }
    units
}

/// The standing promises, plus the one that follows from the role.
pub(super) fn derive(config: &Config) -> Vec<Expectation> {
    let mut out: Vec<Expectation> = ALWAYS
        .iter()
        .map(|(facet, key, value)| Expectation {
            breaker: set(key),
            id: format!("hardening:{facet}"),
            level: Level::Three,
            origin: Origin::defaulted("hardening"),
            check: kernel_setting(key, value),
        })
        .collect();

    // And on every interface, not only `all`: the kernel sends a redirect when
    // `all` or the interface says so, and the interfaces that exist at boot
    // were made before any setting was read. `lo` is always one of them, so
    // the name matches a setting on every machine; broken as its kind is, on
    // the last interface it matches.
    for direction in ["accept", "send", "secure"] {
        out.push(Expectation {
            breaker: Breaker::OfItsKind,
            id: format!("hardening:redirects/{direction}/everywhere"),
            level: Level::Three,
            origin: Origin::defaulted("hardening"),
            check: kernel_setting(&format!("net.ipv4.conf.*.{direction}_redirects"), "0"),
        });
    }

    out.extend(crash_records());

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

    // What the machine takes from outside its image, and the advisories of
    // systemd 257's mitigated until 261 (decision 0337).
    out.extend(from_outside());

    // The kernel's: which modules load, what its command line made of it,
    // and the layers a helper confines itself with -- under a unit's walls
    // that let it, as well.
    out.extend(
        [
            modules(),
            command_line(),
            helper_layers(),
            confined_helpers(),
        ]
        .concat(),
    );

    out.extend(udisks_udf_read_only(config));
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
        breaker: Breaker::OfItsKind,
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
        check: kernel_setting("net.ipv4.ip_forward", if forwards { "1" } else { "0" }),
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
                set(key)
            },
            id: format!("hardening:{key}"),
            level: Level::Three,
            origin: Origin::in_the_project(
                "sites.cluster",
                config.cluster.as_ref().map(|cluster| cluster.entered.line),
            ),
            check: kernel_setting(key, value),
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

/// The breaker of a kernel setting's claim: its kind's, another value and
/// back (Q-230) -- or none for a setting that latches.
fn set(key: &str) -> Breaker {
    if LATCHES.contains(&key) {
        return Breaker::Unbreakable(
            Why::OneWay,
            "a latch the kernel keeps once set: cleared to break the claim, it would not set \
            again without a reboot",
        );
    }
    Breaker::OfItsKind
}

/// That `systemd-coredump` keeps no copy of a crash's memory: what it reads of its configuration and its drop-ins says
/// `Storage=none` and `ProcessSizeMax=0` last, as the test daemon reads
/// them in systemd's order. Each broken as its kind is: a drop-in read after
/// the hardening module's that says another value, taken away again.
fn crash_records() -> Vec<Expectation> {
    let (file, section) = CORE_DUMP_CONFIGURATION;
    CORE_DUMP_KEPT
        .iter()
        .map(|(facet, key, value)| Expectation {
            breaker: Breaker::OfItsKind,
            id: format!("hardening:core_dumps/{facet}"),
            level: Level::Two,
            origin: Origin::defaulted("hardening"),
            check: Check::SystemdSetting {
                file: file.to_owned(),
                section: section.to_owned(),
                key: (*key).to_owned(),
                value: (*value).to_owned(),
            },
        })
        .collect()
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
    out.push(udf_read_only());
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
/// kernel, which refuses a read-only medium read and written. udisks, where
/// a machine has it, is told so too ([`udisks_udf_read_only`]).
fn udf_read_only() -> Expectation {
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
    }
}

/// udisks told to mount UDF read-only alone, where the configuration
/// installs it ([`udisks_declared`]): the whole file, so that a line allowing `rw`
/// again anywhere in it fails the claim.
fn udisks_udf_read_only(config: &Config) -> Option<Expectation> {
    udisks_declared(config).map(|package| Expectation {
        breaker: Breaker::OfItsKind,
        id: "hardening:filesystems/udisks_udf_read_only".to_owned(),
        level: Level::Two,
        origin: Origin::declared("packages", package.defined.line()),
        check: Check::FileEquals {
            path: UDISKS_MOUNT_OPTIONS.to_owned(),
            content: udisks_mount_options().trim().to_owned(),
        },
    })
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
        ("iscsi", "iscsi_tcp"),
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

/// That the file `path` the kernel reports holds `content`.
fn reports(path: &str, content: &str) -> Check {
    Check::FileEquals {
        path: path.to_owned(),
        content: content.to_owned(),
    }
}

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
mod tests;
