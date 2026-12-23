// SPDX-License-Identifier: Apache-2.0

//! `hardening` — the promises every image keeps, whether or not anybody asked.
//!
//! There is no block in the configuration for this and there will not be one:
//! [§12] says hardening is the default and not switchable, so what this module
//! does is decided here and the configuration decides exactly one thing about
//! it — whether the machine forwards packets, which follows from whether it
//! runs a network of its own rather than from a field.
//!
//! Every setting here is already claimed by the derived expectations, which is
//! the order this project works in: the claim exists, and this is what makes
//! it true. A promise nothing produces is a sentence in a document.
//!
//! ## Module loading stays open, and only what is signed and wanted loads
//!
//! Images used to lock module loading once the machine was up. That guarantee
//! was **given up deliberately** ([§12], Q-064): a locked kernel is a kernel in
//! which a USB network adapter, a sound card or a dock plugged in after boot
//! does nothing at all, with nothing in the journal saying a policy is why.
//!
//! Two things replace it, and neither is a service of ours:
//!
//! - **Only signed modules load.** The kernel command line carries
//!   `lockdown=integrity` and `module.sig_enforce=1` (the delivery step writes
//!   it from `atomos_config::expectations::KERNEL_COMMAND_LINE`, because the
//!   command line is part of the UKI). Debian signs every module it builds, so
//!   its own kernel loads everything it ships and nothing else.
//! - **A blocklist of what no atomos machine needs**, written here: signed is
//!   not the same as wanted.
//!
//! ## How the blocklist is written, and why every dependent is named
//!
//! `install <module> /bin/false` rather than `blacklist <module>`: a
//! `blacklist` line only stops a module being loaded *by its alias* — udev
//! seeing a device — and anybody or anything that asks for it by name still
//! gets it. `install … /bin/false` replaces loading it with a program that
//! fails. Both lines are written, so the alias path never even tries.
//!
//! `modprobe` does run an `install` command for a dependency, so blocking
//! `firewire-core` would already stop `firewire-ohci` from loading — but by
//! failing halfway through. Every module that needs a blocked one is named in
//! its own right, so each one is refused cleanly and a person reading the file
//! sees everything it stops. The names are the Debian kernel's own, and the
//! oracle that asks `modprobe` checks them against a real one. The list is
//! [`crate::blocklist`]'s, which the image's module tree is cut by as well:
//! what is blocked is not shipped either (the owner, 2026-12-20), and this
//! file stays as defence in depth -- a module a later package brings, or one
//! put there by hand, is refused all the same.
//!
//! ## No person holds a graphics card
//!
//! A graphics card's primary node, `/dev/dri/card*`, is granted to nobody
//! but its owner and group (decision 0293, rule 1): Debian tags it for the
//! person in front of the seat, and whoever opens a card while no session
//! holds DRM's master becomes its master, which is handed every
//! framebuffer of the card -- every other session's picture among them. A
//! udev rule takes the tag back ([`graphics_device_rules`]); a session's
//! compositor is handed its card by logind, which opens it as root, and
//! the render nodes, on which every app draws, keep the person's grant.
//!
//! ## UDF, loaded and mounted read-only
//!
//! UDF is not blocked (Q-636): DVDs, Blu-ray discs and Windows' installation
//! media are UDF, and the kernel loads its driver only when somebody mounts
//! such a medium. A person mounts one through udisks, and udisks mounts UDF
//! read-only and refuses a caller that asks for `rw`, whatever type the
//! caller names ([`udisks_mount_options`]; decision 0203, measurement 0153), which
//! removes UDF's write path from what a crafted medium reaches. What reading
//! it parses stays reachable when the person opens the medium, never by an
//! automount -- the caveat given to the owner with the decision.
//!
//! [§12]: ../../../CONTRIBUTING.md

use std::fmt::Write as _;

use atomos_config::expectations::{
    GRAPHICS_DEVICE_RULES, UDISKS_MOUNT_OPTIONS, graphics_device_rules, udisks_mount_options,
};
use atomos_config::schema::Config;
use atomos_modulekit::build::Build;
use atomos_modulekit::effects::Place;
use atomos_modulekit::material::Generated;
use atomos_modulekit::module::{Error, Module};
use atomos_modulekit::step::Step;

use crate::blocklist::BLOCKED;
use crate::systemfile::{self, SystemFile};

/// The name the configuration and the build log use.
pub const ID: &str = "hardening";

/// Where the settings go. The number puts them after a distribution's own,
/// which is where a system's own answer belongs.
const SYSCTL: &str = "/etc/sysctl.d/90-atomos.conf";

/// Where the blocklist goes. The number puts it after a distribution's own
/// files, so a later one cannot quietly undo it.
const BLOCKLIST: &str = "/etc/modprobe.d/90-atomos-blocklist.conf";

/// Where systemd looks for a generator of the administrator's, before its
/// own under `/usr/lib/systemd/system-generators`: a link here to
/// `/dev/null` by a generator's name keeps that one from running, as
/// `systemd.generator(7)` says a generator is disabled.
const GENERATORS: &str = "/etc/systemd/system-generators";

/// What a masked generator's link points at.
const MASKED: &str = "/dev/null";

/// systemd's generators no atomos machine runs, each with why.
///
/// `systemd-ssh-generator` binds `sshd` -- wherever a configuration's `ssh`
/// block, or a package, installed it -- to sockets of its own: `AF_VSOCK`
/// port 22 in a virtual machine, `/run/ssh-unix-local/socket` always, and
/// whatever `systemd.ssh_listen=` or the `ssh.listen` credential names. Each
/// is a way in by SSH that the `ssh` block did not declare, past the
/// firewall's rules for `reachable_from`; and in a virtual machine without
/// vsock it fails at every boot (`Failed to query local AF_VSOCK CID`). atomos
/// uses none of them: SSH is the `ssh` block's, on the networks it names.
pub const MASKED_GENERATORS: &[(&str, &str)] = &[(
    "systemd-ssh-generator",
    "binds sshd to vsock and local sockets the ssh block does not declare",
)];

/// What every image gets, whatever it is for.
///
/// Each line is a promise the derived expectations already make, so the two
/// are two halves of one statement: change one and the `mechanism` stage finds
/// the other.
///
/// `rp_filter` is off: the firewall filters reverse paths before the
/// connection tracker, strictly on every interface and loosely on a
/// `WireGuard` tunnel, by the same route lookup -- the kernel's filter would
/// look every forwarded packet's route up a second time.
const ALWAYS: &[(&str, &str)] = &[
    // Somebody flooding half-open connections does not get to fill the table.
    ("net.ipv4.tcp_syncookies", "1"),
    // A packet claiming to come from a direction it could not have come from
    // is dropped by the firewall's early chain, once (`fib saddr . iif`): the
    // kernel's own filter is off, on every interface made later too.
    ("net.ipv4.conf.all.rp_filter", "0"),
    ("net.ipv4.conf.default.rp_filter", "0"),
    ("net.ipv4.conf.all.arp_filter", "1"),
    ("net.ipv4.conf.default.arp_filter", "1"),
    // Redirects are a way to be told where to send traffic by somebody who
    // does not get to decide that. On every interface, by name or not: the
    // kernel sends one when `all` *or* the interface says so, and takes one
    // the same way on a machine that does not forward -- and an interface that
    // exists when this file is read was made with the kernel's own 1, which
    // `default` does not reach. `*` is every one systemd-sysctl finds, `all`
    // and `default` among them, so those made later start at 0 too.
    ("net.ipv4.conf.*.accept_redirects", "0"),
    ("net.ipv4.conf.*.send_redirects", "0"),
    // Source routing lets the sender pick the path, which is a way around
    // every rule that depends on where a packet arrived.
    ("net.ipv4.conf.all.accept_source_route", "0"),
    ("net.ipv4.conf.default.accept_source_route", "0"),
    // Impossible addresses are logged rather than ignored: they are the first
    // sign of something misconfigured or somebody probing.
    ("net.ipv4.conf.all.log_martians", "1"),
    // The three that cost nothing at all.
    ("kernel.randomize_va_space", "2"),
    ("kernel.kptr_restrict", "2"),
    ("kernel.dmesg_restrict", "1"),
    // IPv6 is not partially supported. It is off, and "off" is checkable.
    ("net.ipv6.conf.all.disable_ipv6", "1"),
    ("net.ipv6.conf.default.disable_ipv6", "1"),
    // Cut to atomos (§12e, the module's page), against CIS Debian 13 1.5 and
    // 3.3 and the Kernel Self-Protection Project.
    //
    // A redirect from a gateway the machine already uses is still somebody
    // else deciding where traffic goes (CIS 3.3.x); and an impossible address
    // is logged on an interface made later, too.
    ("net.ipv4.conf.*.secure_redirects", "0"),
    ("net.ipv4.conf.default.log_martians", "1"),
    // The kernel's own defaults, said so that they are checked: no answer to
    // a ping sent to a broadcast address, nothing logged for a malformed
    // ICMP error.
    ("net.ipv4.icmp_echo_ignore_broadcasts", "1"),
    ("net.ipv4.icmp_ignore_bogus_error_responses", "1"),
    // Only a process with the right to may trace another (Yama's mode 2): a
    // service that is taken over cannot read the memory of the next one.
    ("kernel.yama.ptrace_scope", "2"),
    // A program that crashes leaves no copy of its memory behind: not a core
    // file beside it -- a file of its own (§12d), with whatever secret it
    // held -- and not one of a program that changed its user. The kernel says
    // that it crashed, in the journal.
    ("kernel.core_pattern", "|/bin/false"),
    ("fs.suid_dumpable", "0"),
    // What the Kernel Self-Protection Project recommends and nothing here
    // uses: no line discipline loaded for an account that asks, no other
    // kernel started with kexec, no magic SysRq keys -- the rescue shell is
    // how a stuck machine is reached -- and BPF for root alone, hardened.
    ("dev.tty.ldisc_autoload", "0"),
    ("kernel.kexec_load_disabled", "1"),
    // A kernel that panics reboots ten seconds after, its message on the
    // console, rather than staying where it stopped: Debian's stays, and a
    // machine nobody sits at without a watchdog would stay with it (Q-296).
    ("kernel.panic", "10"),
    ("kernel.sysrq", "0"),
    ("kernel.unprivileged_bpf_disabled", "1"),
    ("net.core.bpf_jit_harden", "2"),
    ("kernel.perf_event_paranoid", "3"),
    // A FIFO or a file in a directory everybody may write to, sticky, that
    // somebody else made is not opened for writing by its name.
    ("fs.protected_fifos", "2"),
    ("fs.protected_regular", "2"),
    // Values the machine has already -- systemd's for the links, the Debian
    // kernel's for the rest -- said so that they are checked: no link
    // followed and no hard link made to a file somebody else owns, in a
    // directory everybody may write to; no character pushed into another's
    // terminal; and no page fault a user's program handles for the kernel,
    // which is how a race in the kernel is held open long enough to win.
    ("fs.protected_symlinks", "1"),
    ("fs.protected_hardlinks", "1"),
    ("dev.tty.legacy_tiocsti", "0"),
    ("vm.unprivileged_userfaultfd", "0"),
];

/// The module.
#[derive(Debug)]
pub struct Hardening;

impl Module for Hardening {
    fn id(&self) -> &'static str {
        ID
    }

    fn cache_epoch(&self) -> u64 {
        crate::epochs::of(ID)
    }

    fn installs_packages(&self) -> bool {
        crate::epochs::installs(ID)
    }

    fn after(&self) -> &'static [&'static str] {
        &[systemfile::ID]
    }

    fn steps(&self, config: &Config, _generated: &Generated) -> Result<Vec<Step>, Error> {
        // The one thing the configuration decides, and it decides it without a
        // field: a machine that runs a network of its own is a router, and one
        // that only joins other people's networks is not. A consumer-only
        // machine that forwards is a router nobody asked for.
        let routes = config.provides_a_network();

        let step = Step::new(
            ID,
            if routes {
                "Harden kernel settings, and enable IP forwarding"
            } else {
                "Harden kernel settings"
            },
            crate::limits::WRITES,
        )
        .reads_nothing()
        .writes(Place::path(SYSCTL))
        .writes(Place::path(BLOCKLIST))
        .writes(Place::path(UDISKS_MOUNT_OPTIONS))
        .writes(Place::path(GRAPHICS_DEVICE_RULES));
        Ok(vec![
            masked()
                .fold(step, |step, (link, _)| step.writes(Place::path(link)))
                .with("forwards", routes.to_string()),
        ])
    }

    fn run(&self, step: &Step, build: &mut Build<'_>) -> Result<(), Error> {
        let image = &mut *build.image;

        let Some(forwards) = step.inputs.get("forwards") else {
            return Err(Error::Unsupported {
                module: ID,
                problem: "a step with no forwarding answer in it, which the planner does not \
                          produce"
                    .to_owned(),
            });
        };

        let mut contents = String::with_capacity(ALWAYS.len() * 48);
        for (key, value) in ALWAYS {
            let _ = writeln!(contents, "{key} = {value}");
        }
        // Written either way, and never left out: "forwarding is off" is a
        // setting somebody can read, and an absent line is a default somebody
        // has to look up.
        let _ = writeln!(
            contents,
            "net.ipv4.ip_forward = {}",
            if forwards == "true" { "1" } else { "0" }
        );

        systemfile::install(
            image,
            &SystemFile {
                path: SYSCTL.to_owned(),
                contents,
                because: "§12, which is not a block in the configuration".to_owned(),
            },
        )?;

        systemfile::install(
            image,
            &SystemFile {
                path: BLOCKLIST.to_owned(),
                contents: blocklist(),
                because: "§12: only signed modules load, and of those only the ones a machine \
                          can have a use for"
                    .to_owned(),
            },
        )?;

        // The text the claim holds the machine to, its header in it.
        systemfile::install_value(
            image,
            &SystemFile {
                path: UDISKS_MOUNT_OPTIONS.to_owned(),
                contents: udisks_mount_options(),
                because: "§12 and Q-636: UDF is mounted read-only alone".to_owned(),
            },
        )?;

        // The text the claim holds the machine to, its header in it.
        systemfile::install_value(
            image,
            &SystemFile {
                path: GRAPHICS_DEVICE_RULES.to_owned(),
                contents: graphics_device_rules(),
                because: "decision 0293: no person is granted a graphics card's primary node"
                    .to_owned(),
            },
        )?;

        for (link, why) in masked() {
            image.link(&link, MASKED).map_err(|source| {
                Error::tree(ID, format!("masking {link}, which {why}"), source)
            })?;
        }
        Ok(())
    }
}

/// Each masked generator's link, with why it is masked.
fn masked() -> impl Iterator<Item = (String, &'static str)> {
    MASKED_GENERATORS
        .iter()
        .map(|(generator, why)| (format!("{GENERATORS}/{generator}"), *why))
}

/// The blocklist, as `modprobe` reads it.
fn blocklist() -> String {
    let mut out = String::new();
    for (why, modules) in BLOCKED {
        let _ = writeln!(out, "\n# {why}");
        for module in *modules {
            let _ = writeln!(out, "install {module} /bin/false");
            let _ = writeln!(out, "blacklist {module}");
        }
    }
    out
}
