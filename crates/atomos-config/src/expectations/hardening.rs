// SPDX-License-Identifier: Apache-2.0

//! Kernel hardening, claimed rather than assumed.
//!
//! None of this is configurable — §12 says hardening is the default and not
//! switchable, so there is no field here to derive from. What there is, is a
//! set of promises the project makes about every image, and an unchecked
//! promise is a sentence in a document.
//!
//! Two of them depend on what the configuration contains. **Forwarding is on
//! only when this machine runs a network of its own**: a consumer-only machine
//! that forwards is a router nobody asked for, and the negative half of that
//! claim is the one that catches it. And **Yama's ptrace scope is 1 where a
//! desktop session is configured, 2 everywhere else** ([`PtraceScope`],
//! Q-577): the person's debugger traces what it starts, and nothing else
//! anything.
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
    Breaker, Check, Expectation, Level, Origin, Section, Why, dropped_in, quoted, reassigned,
    unit_written,
};
use crate::accounts::MACHINE_PIDS;
use crate::schema::Config;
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

/// Yama's ptrace scope, the one kernel setting of the hardening the image's
/// contents decide (Q-577): who may trace a process, and with it read its
/// memory through `/proc/<pid>/mem` (the kernel's
/// `Documentation/admin-guide/LSM/Yama.rst`).
pub const PTRACE_SCOPE: &str = "kernel.yama.ptrace_scope";

/// The ptrace scope an image runs with: a function of what it contains,
/// decided here alone -- the hardening module writes it and the claim holds
/// the machine to it.
///
/// Scope 2 refuses `PTRACE_TRACEME` too, so that under it `gdb ./prog`,
/// `strace` and `rr` fail even on what they start themselves; where a person
/// runs programs of their own from a terminal of a desktop session, that
/// contradicts the terminal's rule (Q-575: programs started from a terminal
/// may do everything the person may). Scope 1 keeps what a debugger needs --
/// a process traces what it started -- and refuses a stranger: no program of
/// the person's session attaches to one it did not start, and every secret
/// holder of the session is undumpable besides (Q-577). Everywhere else
/// nothing of a person's traces anything, and scope 2 stays.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PtraceScope {
    /// Scope 1: a process traces its own descendants alone, or one that
    /// named it its tracer (`PR_SET_PTRACER`).
    Descendants,
    /// Scope 2: only a process with `CAP_SYS_PTRACE` traces another.
    Administrators,
}

impl PtraceScope {
    /// The scope of the image `config` describes: [`Self::Descendants`]
    /// where it configures a desktop session, [`Self::Administrators`]
    /// everywhere else -- a kiosk's one page included, which has no
    /// terminal.
    #[must_use]
    pub const fn of(config: &Config) -> Self {
        if config.desktop.is_some() {
            Self::Descendants
        } else {
            Self::Administrators
        }
    }

    /// The word of the kernel's command line that goes with it: who may
    /// write through `/proc/<pid>/mem` to what a process mapped read-only
    /// -- a debugger's privilege, and a way past a process's protection of
    /// its own code. Under scope 2, nobody: nothing of a person's debugs
    /// there. Under scope 1, the process's own tracer alone: a debugger
    /// writes its breakpoints into the code of the program it traces --
    /// GDB through that file, and with `never` it inserts none, said as
    /// `Cannot insert breakpoint` (the workflow suite, M4.79) -- and no
    /// process that is not tracing it writes there, as under `never`.
    #[must_use]
    pub const fn forced_writes(self) -> &'static str {
        match self {
            Self::Descendants => "proc_mem.force_override=ptrace",
            Self::Administrators => "proc_mem.force_override=never",
        }
    }

    /// The value `sysctl` reads and writes for it.
    #[must_use]
    pub const fn value(self) -> &'static str {
        match self {
            Self::Descendants => "1",
            Self::Administrators => "2",
        }
    }

    /// The scope `value` stands for, as [`Self::value`] writes it: none for
    /// a value atomos never sets -- 0, which lets any process of an account
    /// trace any other of it, or 3, which no reboot undoes.
    #[must_use]
    pub fn of_value(value: &str) -> Option<Self> {
        [Self::Descendants, Self::Administrators]
            .into_iter()
            .find(|scope| scope.value() == value)
    }
}

/// The claim of the ptrace scope, held to what [`PtraceScope::of`] decides,
/// and broken by another value (Q-230). Where a desktop session decides it,
/// the claim names the desktop block's line; elsewhere it is the default.
fn ptrace(config: &Config) -> Expectation {
    let value = PtraceScope::of(config).value();
    Expectation {
        breaker: set(PTRACE_SCOPE, value),
        id: "hardening:ptrace".to_owned(),
        level: Level::Three,
        origin: of_the_scope(config),
        check: Check::CommandOutputContains {
            argv: sysctl(PTRACE_SCOPE),
            needle: value.to_owned(),
        },
    }
}

/// Where what the ptrace scope decides comes from: the `desktop` block that
/// asked for scope 1, or the default nobody wrote.
fn of_the_scope(config: &Config) -> Origin {
    config.desktop.as_ref().map_or_else(
        || Origin::defaulted("hardening"),
        |desktop| Origin::placed("desktop", desktop),
    )
}

/// That nobody but a process's own tracer forces a write through its
/// memory file, `/proc/<pid>/mem`, into what it mapped read-only -- the
/// word of `proc_mem.force_override` the scope decides
/// ([`PtraceScope::forced_writes`], measurement 0063's amendment of
/// 2026-12-24), placed where the scope was decided.
///
/// `dd` writes one byte through its shell's memory file into the first page
/// the shell mapped read-only -- its program's header -- which only a forced
/// write reaches. The kernel refuses it as an I/O error under both words, as
/// `dd` does not trace its shell; Debian's own kernel lets it through. What
/// only `ptrace` allows, a tracer's write, needs a tracer, which an image
/// does not carry: the workflow suite's debugger proves it (M4.79), and the
/// claim of the line as a whole ([`the_line_as_a_whole`]) asks that the
/// scope's own word is the one the kernel was given.
fn proc_mem(config: &Config) -> Expectation {
    Expectation {
        origin: of_the_scope(config),
        ..kernel_claim(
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
        )
    }
}

/// What the kernel's command line hardens on every image, word by word: the
/// two that decide which modules load (§12), and of the rest the Kernel
/// Self-Protection Project recommends, what an atomos machine can afford
/// (measurement 0063). Read only through [`kernel_command_line`], which adds
/// the one word the image's ptrace scope decides: the delivery step writes
/// that into the image, and a claim asks the running kernel whether it took
/// each word -- so that no caller holds a line without that word.
///
/// Five are Debian's defaults already, written out as the writable layer's
/// share is: a value somebody can read in the image they hold is worth more
/// than one they have to look up, and a Debian kernel whose default moved
/// does not move the image.
const KERNEL_COMMAND_LINE: &[&str] = &[
    // Only a signed module loads (§12, Q-064): the kernel's own policy for
    // it, and the one place it reports that back.
    "lockdown=integrity",
    "module.sig_enforce=1",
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

/// The words of the kernel's command line that harden the image `config`
/// describes: the words every image's line carries, and the one its ptrace
/// scope decides ([`PtraceScope::forced_writes`]). What the delivery step
/// writes into its UKI, and what the claims ask the running kernel about.
#[must_use]
pub fn kernel_command_line(config: &Config) -> Vec<&'static str> {
    let mut words = KERNEL_COMMAND_LINE.to_vec();
    words.push(PtraceScope::of(config).forced_writes());
    words
}

/// A program of the 32-bit x86 kind as small as one is -- its header, one
/// segment, and `exit(0)` through `int 0x80` -- as `printf` writes it: what
/// the kernel refuses to start where `ia32_emulation=0` holds.
const A_32_BIT_PROGRAM: &str = "\\177\\105\\114\\106\\001\\001\\001\\000\\000\\000\\000\\000\\000\\000\\000\\000\
\\002\\000\\003\\000\\001\\000\\000\\000\\124\\200\\004\\010\\064\\000\\000\\000\\000\\000\\000\\000\
\\000\\000\\000\\000\\064\\000\\040\\000\\001\\000\\000\\000\\000\\000\\000\\000\\001\\000\\000\\000\
\\000\\000\\000\\000\\000\\200\\004\\010\\000\\200\\004\\010\\135\\000\\000\\000\\135\\000\\000\\000\
\\005\\000\\000\\000\\000\\020\\000\\000\\270\\001\\000\\000\\000\\061\\333\\315\\200";

/// The most `systemd-analyze security` may score the resolver at, in tenths:
/// what the drop-in this project lays over Debian's Unbound unit has to keep
/// it under (Q-091). Debian's unit alone scores 9.4, root with everything
/// root has; the drop-in brings it to 2.4 -- root until it has bound its
/// ports and given its control socket to its group, then its own user. 2.7
/// leaves the room a systemd update moving a weight needs without letting a
/// lost directive through.
pub const RESOLVER_EXPOSURE: u32 = 27;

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

/// The ceiling for the clock, chrony: Debian's unit scores 3.5 already, and the
/// drop-in brings it to 2.9 -- what is left is setting the clock and answering
/// for it (Q-091). 3.2 leaves the room a systemd update needs and is still
/// under Debian's own score, so a drop-in that did not apply fails.
pub const CLOCK_EXPOSURE: u32 = 32;

/// The ceiling for the radio's supplicant, `wpa_supplicant`, in tenths: Debian's
/// unit scores 9.6, root with everything root has; the drop-in brings it to
/// 2.5 -- root still then, with the two network capabilities driving a radio
/// needs (measurement 0064) -- and it runs as a user of its own since
/// (decision 0243), which only lowers the score. 2.8 leaves the room a
/// systemd update moving a weight needs.
pub const SUPPLICANT_EXPOSURE: u32 = 28;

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

/// Every running service confined, or named in [`AS_SHIPPED`]: asked of
/// systemd on the running machine, and every one that is neither is named in
/// the answer.
fn every_daemon(out: &mut Vec<Expectation>) {
    let named = AS_SHIPPED
        .iter()
        .map(|(pattern, _)| *pattern)
        .collect::<Vec<_>>()
        .join("|");
    // A unit under /etc/systemd/system is one atomos wrote -- nothing else may
    // write there -- and carries the baseline; a package's is under /usr.
    let script = format!(
        "unnamed=''\n\
         for unit in $(systemctl list-units --type=service --state=running --no-legend --plain \
         | cut -d' ' -f1); do\n\
         \x20 case \"$unit\" in {named}) continue ;; esac\n\
         \x20 case \"$(systemctl show --property=FragmentPath --value \"$unit\")\" in \
         /etc/systemd/system/*) continue ;; esac\n\
         \x20 case \"$(systemctl show --property=DropInPaths --value \"$unit\")\" in \
         *90-atomos-hardening.conf*) continue ;; esac\n\
         \x20 unnamed=\"$unnamed $unit\"\n\
         done\n\
         test -z \"$unnamed\" || {{ echo \"neither confined nor named:$unnamed\"; exit 1; }}\n"
    );
    out.push(Expectation {
        // A daemon of nobody's: a transient unit, neither confined nor named.
        breaker: Breaker::Commands {
            breaks: "systemd-run --quiet --unit=atomos-broken sleep 600".to_owned(),
            mends: "systemctl stop atomos-broken.service".to_owned(),
        },
        id: "hardening:every_daemon_confined_or_named".to_owned(),
        level: Level::Three,
        origin: Origin::defaulted("hardening"),
        check: Check::CommandSucceeds {
            argv: vec!["sh".to_owned(), "-c".to_owned(), script],
        },
    });
}

/// Where a breaker writes a unit of root's for the machine that runs in the
/// machine's PID namespace, and takes it away again.
const SHARING: &str = "/etc/systemd/system/atomos-broken-pids.service";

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
                "printf '[Service]\\nType=oneshot\\nExecStart=/bin/true\\n' > {SHARING} && \
                 systemctl daemon-reload"
            ),
            mends: format!("rm -f {SHARING} && systemctl daemon-reload"),
        },
        id: "hardening:root_in_its_own_pids".to_owned(),
        level: Level::Three,
        origin: Origin::defaulted("hardening"),
        check: Check::CommandSucceeds {
            argv: vec!["sh".to_owned(), "-c".to_owned(), script],
        },
    });
}

/// Debian's daemons, run under the drop-in that confines them: systemd's own
/// measure of what each unit may do, held under its ceiling on the running
/// machine -- and running, which a measure of a unit nothing started would not
/// say (Q-091).
fn confinement(config: &Config) -> Vec<Expectation> {
    let mut out = Vec::new();
    for (unit, ceiling) in confined(config) {
        let unit = unit.as_str();
        out.push(Expectation {
            breaker: dropped_in(unit, Section::Service, UNCONFINED),
            id: format!("hardening:confined/{unit}"),
            level: Level::Three,
            origin: Origin::defaulted("hardening"),
            check: confined_under(unit, ceiling),
        });
        // smartd runs on real hardware alone, which its own claim knows; a
        // service that runs once and ends is not running after, and what it
        // did is its own claims' (`dns:threats/`, `ingress:`).
        if unit == super::health::UNIT || once(unit) {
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
const KEYRING: &str = "atomos-keyring.service";

/// The units held under a ceiling that run once and end: the fetcher of the
/// threat feeds, started by its timer, and its loaders, the resolver's and
/// the firewall's, by the files the fetcher touches.
const ONCE: [&str; 3] = [
    "atomos-feeds.service",
    "atomos-feeds-load.service",
    "atomos-feeds-sets.service",
];

/// Whether `unit` runs once and ends: one of [`ONCE`], or a unit of the
/// XDP ingress program's that loads or attaches it and is done (decision
/// 0086), which `ingress:privilege_unheld` holds to having no process left.
fn once(unit: &str) -> bool {
    ONCE.contains(&unit)
        || unit == atomos_ingress::program::UNIT
        || unit.starts_with("atomos-ingress@")
}

/// The daemons of Debian's this image runs under a drop-in of atomos's, and
/// the ceiling each is held under (Q-091): the clock on every machine, the
/// network backend where there are networks, the resolver where one is served.
fn confined(config: &Config) -> Vec<(String, u32)> {
    let mut daemons = vec![
        ("chrony.service".to_owned(), CLOCK_EXPOSURE),
        (super::health::UNIT.to_owned(), SMART_EXPOSURE),
    ];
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
    // And the units of the XDP program, where there is an interface to
    // attach it to (decision 0086): the one that loads it, each network's
    // that attaches it, and the one that tells it the clients that hold a
    // lease, where DHCP is limited.
    let attachments = crate::ingress::attachments(config);
    if !attachments.is_empty() {
        daemons.push((atomos_ingress::program::UNIT.to_owned(), INGRESS_EXPOSURE));
        daemons.extend(attachments.iter().map(|attachment| {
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
        daemons.push((
            atomos_ingress::program::CLIENTS.to_owned(),
            INGRESS_CLIENTS_EXPOSURE,
        ));
    }
    // And the program that keeps the domain, where one is kept.
    if config.dyndns.is_some() {
        daemons.push((crate::schema::dyndns::UNIT.to_owned(), DYNDNS_EXPOSURE));
    }
    // And the shipper of the journal, where it is shipped.
    if config.ships_its_journal() {
        daemons.push((
            crate::schema::telemetry::UNIT.to_owned(),
            TELEMETRY_EXPOSURE,
        ));
    }
    if !config.networks.is_empty() {
        daemons.push(("NetworkManager.service".to_owned(), BACKEND_EXPOSURE));
    }
    // And the radio's supplicant, which a radio brings and Debian starts on
    // every boot, a WLAN to join or not.
    if config
        .hardware
        .iter()
        .any(|driver| driver.value == crate::schema::hardware::Hardware::Wifi)
    {
        daemons.push(("wpa_supplicant.service".to_owned(), SUPPLICANT_EXPOSURE));
    }
    if config
        .networks
        .iter()
        .any(|network| network.role.value == crate::schema::networks::Role::Provider)
    {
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
    daemons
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
    out.push(ptrace(config));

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

    // Forwarding is decided without a field, as the ptrace scope is: a
    // machine that runs a network of its own is a router, and one that does
    // not is not.
    let router = config
        .networks
        .iter()
        .find(|n| n.role.value == Role::Provider);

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
    // `files`. The machine looks, which is the only way any of those is found.
    out.push(Expectation {
        breaker: Breaker::OfItsKind,
        id: "hardening:no_private_keys".to_owned(),
        level: Level::Two,
        origin: Origin::defaulted("hardening"),
        check: Check::NoPrivateKeyMaterial {
            root: "/".to_owned(),
        },
    });

    out.push(no_snakeoil());

    // The kernel's: which modules load, what its command line made of it,
    // and the layers a helper confines itself with.
    out.extend([modules(), command_line(config), helper_layers()].concat());

    out.extend(confinement(config));
    every_daemon(&mut out);
    root_in_its_own_pids(&mut out);

    out.push(Expectation {
        breaker: set(
            "net.ipv4.ip_forward",
            if router.is_some() { "1" } else { "0" },
        ),
        id: "hardening:ip_forward".to_owned(),
        level: Level::Three,
        origin: Origin::written(
            "networks.role",
            router.map(|network| network.role.defined.line()),
        ),
        check: Check::CommandOutputContains {
            argv: sysctl("net.ipv4.ip_forward"),
            needle: if router.is_some() { "1" } else { "0" }.to_owned(),
        },
    });

    out
}

/// That the periodic job `unit`, a timer of apt's or dpkg's, does not run
/// (Q-402): systemd knows no such unit, or it is disabled. Broken by the
/// timer enabled: the package's, or one put where there is none, and taken
/// away again.
fn not_periodic(unit: &str) -> Expectation {
    let named = quoted(unit);
    let timer = unit_written(
        &format!("/etc/systemd/system/{named}"),
        &[
            (Section::Timer, "OnCalendar=daily"),
            (Section::Install, "WantedBy=timers.target"),
        ],
    );
    Expectation {
        breaker: Breaker::Commands {
            breaks: format!(
                "{{ test \"$(systemctl show -P LoadState {named})\" != not-found || \
                 {timer}; }} && systemctl daemon-reload && systemctl enable --quiet {named}"
            ),
            mends: format!(
                "systemctl disable --quiet {named} && rm -f /etc/systemd/system/{named} && \
                 systemctl daemon-reload"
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

/// Where the hardening module writes the blocklist (`atomos-modules`), which
/// a breaker moves aside.
const BLOCKLIST: &str = "/etc/modprobe.d/90-atomos-blocklist.conf";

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
/// Laid on every machine by the hardening module, as the blocklist is,
/// whether or not udisks is there: a package that brings it later finds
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

/// Which kernel modules may load, asked of the kernel and of `modprobe`.
///
/// Module loading is open, deliberately (§12, Q-064), and what replaces the
/// lock is two things the running machine can be asked about: the kernel
/// refuses anything unsigned, and `modprobe` refuses what the blocklist names.
/// One module per category of the blocklist, because the claim is that the
/// category is closed; the oracle over the file checks every name in it.
///
/// And the one that must stay loadable, because the owner said so and because
/// the image is one: `squashfs`.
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

    for (category, module) in [
        ("protocols", "dccp"),
        ("firewire", "firewire-core"),
        ("filesystems", "hfsplus"),
        ("test_drivers", "vivid"),
    ] {
        out.push(Expectation {
            // The blocklist moved aside, and back.
            breaker: Breaker::Commands {
                breaks: format!("mv {BLOCKLIST} /run/atomos-broken-blocklist.conf"),
                mends: format!("mv /run/atomos-broken-blocklist.conf {BLOCKLIST}"),
            },
            id: format!("hardening:blocked/{category}"),
            level: Level::Two,
            origin: Origin::defaulted("hardening"),
            check: Check::CommandOutputContains {
                argv: modprobe(module),
                needle: "install /bin/false".to_owned(),
            },
        });
    }

    // Not `modprobe --dry-run`: for a module already loaded it prints nothing
    // at all, and the root filesystem is a squashfs, so it always is -- an
    // `install squashfs /bin/false` line would have passed. What modprobe is
    // configured to do is asked instead, which a loaded module does not hide.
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
    out
}

/// UDF, which no machine blocks, mounted read-only alone (Q-636): by the
/// kernel, which refuses a read-only medium read and written, and by
/// udisks, which a person mounts through and which is told so.
fn filesystems() -> Vec<Expectation> {
    vec![
        Expectation {
            // UDF blocked again, as it was: refused by name, and the driver
            // the claim's own mount loaded taken out.
            breaker: Breaker::Commands {
                breaks: format!(
                    "printf 'install udf /bin/false\\n' > {UDF_BLOCKED} && \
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

/// Whether the running kernel took each word of [`kernel_command_line`]
/// beyond the two [`modules`] asks: asked of what it reports, what it said as
/// it booted or what it does -- never of `/proc/cmdline` alone, which holds a
/// word the kernel did not understand as faithfully as one it did. And, of
/// `/proc/cmdline`, that each word is the last of its name there
/// ([`LAST_ON_THE_LINE`], decision 0102).
fn command_line(config: &Config) -> Vec<Expectation> {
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
        proc_mem(config),
    ];
    out.push(ia32());
    out.push(the_line_as_a_whole(config));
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

/// That each word of [`kernel_command_line`] is the last of its name on
/// `/proc/cmdline` ([`LAST_ON_THE_LINE`], decision 0102).
fn the_line_as_a_whole(config: &Config) -> Expectation {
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
                .chain(kernel_command_line(config))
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

/// What `modprobe` would do for a module, without doing it.
fn modprobe(module: &str) -> Vec<String> {
    vec![
        "/usr/sbin/modprobe".to_owned(),
        "--dry-run".to_owned(),
        "--verbose".to_owned(),
        module.to_owned(),
    ]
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
mod tests {
    use super::A_32_BIT_PROGRAM;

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
}
