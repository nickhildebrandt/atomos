// SPDX-License-Identifier: Apache-2.0

//! `hardening` — the promises every image keeps, whether or not anybody asked.
//!
//! There is no block in the configuration for this and there will not be one:
//! [§12] says hardening is the default and not switchable, so what this module
//! does is decided here and the configuration decides three things about it,
//! none by a field of its own: whether the machine forwards packets, which
//! follows from whether it runs a network of its own or is a member of a
//! cluster ([`Config::forwards`]); what the kubelet holds the kernel to
//! ([`Config::cluster_sysctls`], decision 0148); and whether udisks's mount
//! options are laid, which follows from whether it installs udisks.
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
//! Two things replace it, neither a service of ours nor a file of this
//! module's, both words of the kernel's command line (the delivery step
//! writes it from `atomos_config::expectations::KERNEL_COMMAND_LINE`, because
//! the command line is part of the signed UKI):
//!
//! - **Only signed modules load**: `lockdown=integrity` and
//!   `module.sig_enforce=1`. Debian signs every module it builds, so its own
//!   kernel loads everything it ships and nothing else.
//! - **Of those, none the blocklist names**: `module_blacklist=`, from
//!   `atomos_config::expectations::blocklist`, which the image's module tree
//!   is cut by as well -- what is blocked is not shipped either (the owner,
//!   2026-12-20) -- and which the kernel holds as defence in depth: a module a
//!   later package brings, or one put there by hand, is refused by its name
//!   however it is loaded, `insmod` from any path among them. Every module
//!   that needs a blocked one is named in its own right, so each one is
//!   refused by its own name; the names are the Debian kernel's own, and an
//!   oracle holds them to a real one's `modules.dep`.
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
//! such a medium. Where a person mounts one through udisks, udisks mounts UDF
//! read-only and refuses a caller that asks for `rw`, whatever type the
//! caller names ([`udisks_mount_options`]; decision 0203, measurement 0153), which
//! removes UDF's write path from what a crafted medium reaches. What reading
//! it parses stays reachable when the person opens the medium, never by an
//! automount -- the caveat given to the owner with the decision.
//!
//! The file goes with its one reader: it is laid where the configuration
//! installs udisks ([`atomos_config::expectations::udisks_declared`]), the one way
//! udisks enters an image, and nowhere else -- a machine without udisks
//! carries no file only udisks reads.
//!
//! ## New hardware at a locked machine gets no driver
//!
//! Every image carries the USB admission service, `atomos-hotplug`, and the
//! unit that opens every gate where it cannot run (decision 0310,
//! [`admission`], [`opening`]); each starts only where the kernel's line
//! holds new USB devices ([`USB_HOLDING`]), which no shipped image's does
//! until the test laptop proves it
//! ([`atomos_config::expectations::USB_HOLDING_SHIPPED`]). Both run as
//! root with no capability and no device ([`Root::Peripherals`],
//! [`Root::PeripheralsOpening`]): the kernel's switches are files of
//! root's. Neither reaches the system bus: where a person sits at the
//! machine, the relay ([`relay`]) hears logind there as an account of its
//! own with no capability, and tells the service on a socket the service
//! judges by its peer's credentials (roadmap M4.176).
//!
//! [§12]: ../../../CONTRIBUTING.md

use std::fmt::Write as _;

use atomos_config::expectations::{
    ADMISSION_UNIT, CORE_DUMP_SETTINGS, CORE_DUMP_SETTINGS_CONTENTS, CREDENTIAL_IMPORTS,
    GENERATORS, GRAPHICS_DEVICE_RULES, HARDENING_DROP_IN, MASKED_GENERATORS, MASKED_UNITS,
    OPENING_UNIT, RELAY_UNIT, SLEEP_UNIT, UDISKS_MOUNT_OPTIONS, USB_HOLDING, VARLINK_FOR_ROOT,
    graphics_device_rules, udisks_declared, udisks_mount_options,
};
use atomos_config::layers::Layer;
use atomos_config::schema::Config;
use atomos_modulekit::build::Build;
use atomos_modulekit::effects::Place;
use atomos_modulekit::material::Generated;
use atomos_modulekit::module::{Error, Legacy, Module, ModuleId, Runs};
use atomos_modulekit::step::Step;
use atomos_program_manifest::{
    AddressFamily, Capability, Kind, Network, Output, Pids, ProgramManifest, Recovery, Restart,
    Root, Shown, Stopped, User,
};

use crate::account::{self, Account};
use crate::apt::{self, Request};
use crate::systemd::{self, Service};
use crate::systemfile::{self, SystemFile};

/// The name the configuration and the build log use.
pub const ID: ModuleId = ModuleId::new("hardening");

/// Where the settings go. The number puts them after a distribution's own,
/// which is where a system's own answer belongs.
const SYSCTL: &str = "/etc/sysctl.d/90-atomos.conf";

/// systemd's own handler of a program that crashes, `systemd-coredump`: the
/// kernel hands it every crash
/// ([`CRASH_HANDLER`](atomos_config::expectations::CRASH_HANDLER), its package's
/// `50-coredump.conf`), and it says each in the journal -- the program, its
/// user, its signal -- and keeps no copy of its memory, as
/// [`CORE_DUMP_SETTINGS`] tells it. Which other fields its journal entry
/// carries is not yet proven (crashsecrets).
const CRASH_HANDLER_PACKAGE: &str = "systemd-coredump";

/// The service the kernel's helper hands each crash to, over its socket:
/// a package's, run as root for the seconds a crash takes, laid under the
/// baseline here as every packaged daemon is (Q-091).
const CRASH_HANDLER_SERVICE: systemd::Daemon<'static> = systemd::Daemon {
    unit: "systemd-coredump@.service",
    // What looks after the machine: a crash of any service, the base's
    // among them, said in the journal (decision 0152).
    layer: Layer::Agent,
    // One process a crash, done in the seconds the crash takes: no bound of
    // its own, systemd's default.
    tasks: None,
    because: &[
        "systemd-coredump takes a crash from the kernel's helper over its socket, says it in",
        "the journal and keeps no core (Storage=none, ProcessSizeMax=0). It speaks only over",
        "local sockets, opens no device, and keeps of root's power what dropping to the",
        "crashed program's user takes, as it does before it says the crash: its user and",
        "group, and its own bounding set emptied (measured by a crash in QEMU, 2026-12-25).",
    ],
    families: &[AddressFamily::Unix],
    capabilities: &[Capability::SwitchUser, Capability::DropCapabilities],
    writes: &[],
    runtime: None,
    state: None,
    configuration_mode: None,
    devices: &[],
    system_calls: &[],
    lifted: &[],
};

/// What a masked generator's link points at, in [`GENERATORS`]: a link there
/// to `/dev/null` by a generator's name keeps that one from running, as
/// `systemd.generator(7)` says a generator is disabled.
const MASKED: &str = "/dev/null";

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
    // held -- and not one of a program that changed its user. The kernel
    // hands every crash to systemd's handler, as its package says
    // (`50-coredump.conf`), which says it in the journal and keeps no copy
    // of its memory ([`CORE_DUMP_SETTINGS`]); and of a program that changed its user it
    // hands nothing at all -- read after that file, which says `2`.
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
    fn id(&self) -> ModuleId {
        ID
    }

    fn after(&self) -> &'static [ModuleId] {
        // The units of the USB admission service are written by the unit
        // module's code, which is registered before this one; the relay's
        // account by the account module's.
        &[systemfile::ID, apt::ID, systemd::ID, account::ID]
    }

    /// `atomos-hotplug`, which the relay's account runs as well as root.
    fn programs(&self) -> &'static [Runs] {
        &[Runs {
            program: &atomos_programs::HOTPLUG,
            mode: 0o755,
        }]
    }

    /// Every image: its units start where the kernel holds new USB devices.
    fn runs(&self, _config: &Config, _: &atomos_programs::Program) -> bool {
        true
    }

    fn legacy(&self) -> Option<&dyn Legacy> {
        Some(self)
    }
}

impl Legacy for Hardening {
    fn steps(&self, config: &Config, _generated: &Generated) -> Result<Vec<Step>, Error> {
        // The one thing the configuration decides, and it decides it without a
        // field: a machine that runs a network of its own is a router, and one
        // that only joins other people's networks is not. A consumer-only
        // machine that forwards is a router nobody asked for.
        // A member of a cluster forwards too, between its pods, their
        // tunnel and the cluster's network (decision 0148).
        let routes = config.forwards();
        let cluster: Vec<String> = config
            .cluster_sysctls()
            .iter()
            .map(|(key, value)| format!("{key} = {value}"))
            .collect();
        // And whether udisks is there, which its package's declaration says:
        // its mount options go with it.
        let mounts = udisks_declared(config).is_some();
        // Whether a person sits at it, whose presence logind says: a machine
        // with a desktop session (decision 0310: every other is locked).
        let seated = config.desktop.is_some();

        let step = apt::installing(
            Step::new(
                ID,
                if routes {
                    "Harden kernel settings, and enable IP forwarding"
                } else {
                    "Harden kernel settings"
                },
                crate::limits::INSTALLS,
            ),
            [CRASH_HANDLER_PACKAGE],
        )
        .writes(Place::path(SYSCTL))
        .writes(Place::path(CORE_DUMP_SETTINGS))
        .writes(Place::path(format!(
            "{}/{}.d/{HARDENING_DROP_IN}",
            systemd::DIRECTORY,
            CRASH_HANDLER_SERVICE.unit
        )))
        .writes(Place::path(GRAPHICS_DEVICE_RULES));
        let step = if mounts {
            step.writes(Place::path(UDISKS_MOUNT_OPTIONS))
        } else {
            step
        };
        let step = systemd::written_by(&admission(seated))
            .into_iter()
            .chain(systemd::written_by(&opening()))
            .chain(seated.then(relay).iter().flat_map(systemd::written_by))
            .fold(step, Step::writes);
        let step = masked()
            .fold(step, |step, (link, _)| step.writes(Place::path(link)))
            .with("forwards", routes.to_string())
            .with("cluster", cluster.join("\n"))
            .with("udisks", mounts.to_string())
            .with("seated", seated.to_string());
        let step = MASKED_UNITS
            .iter()
            .fold(step, |step, (unit, _)| step.writes(systemd::masking(unit)));
        let step = CREDENTIAL_IMPORTS.iter().fold(step, |step, import| {
            step.writes(systemd::importing_none(import.unit))
        });
        // Where a person sits at it, the account databases the relay's
        // account is chosen from and written into.
        let step = if seated {
            account::DATABASES.iter().fold(step, |step, file| {
                step.reads(Place::path(file)).writes(Place::path(file))
            })
        } else {
            step
        };
        Ok(vec![VARLINK_FOR_ROOT.iter().fold(step, |step, socket| {
            step.writes(systemd::for_root_at(socket.unit))
        })])
    }

    fn run(&self, step: &Step, build: &mut Build<'_>) -> Result<(), Error> {
        let image = &mut *build.image;

        let (Some(forwards), Some(mounts)) =
            (step.inputs.get("forwards"), step.inputs.get("udisks"))
        else {
            return Err(Error::Unsupported {
                module: ID,
                problem: "a step with no forwarding or udisks answer in it, which the planner \
                          does not produce"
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
        // A member of a cluster's: what the kubelet holds the kernel to.
        if let Some(cluster) = step.inputs.get("cluster").filter(|lines| !lines.is_empty()) {
            let _ = writeln!(
                contents,
                "# A member of a cluster: what the kubelet holds the kernel to (decision 0148)."
            );
            let _ = writeln!(contents, "{cluster}");
        }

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
                path: CORE_DUMP_SETTINGS.to_owned(),
                contents: CORE_DUMP_SETTINGS_CONTENTS.to_owned(),
                because: "§12: a crash leaves no copy of its memory, and is said in the journal"
                    .to_owned(),
            },
        )?;

        // The text the claim holds the machine to, its header in it -- where
        // udisks is, which reads it.
        if mounts == "true" {
            systemfile::install_value(
                image,
                &SystemFile {
                    path: UDISKS_MOUNT_OPTIONS.to_owned(),
                    contents: udisks_mount_options(),
                    because: "§12 and Q-636: UDF is mounted read-only alone".to_owned(),
                },
            )?;
        }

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
        // What the machine takes from outside its image (decision 0337).
        for (unit, _) in MASKED_UNITS {
            systemd::mask(image, unit)?;
        }
        for import in CREDENTIAL_IMPORTS {
            systemd::import_none(
                image,
                import.unit,
                &[
                    "Imports no credential the machine was handed at boot (decision 0337):",
                    import.takes,
                ],
            )?;
        }
        for socket in VARLINK_FOR_ROOT {
            systemd::for_root(
                image,
                socket.unit,
                &[
                    "Root's alone until systemd 261 (GHSA-5rm9-cc37-35gq, decision 0337);",
                    socket.given_up,
                ],
            )?;
        }
        let seated = step
            .inputs
            .get("seated")
            .is_some_and(|seated| seated == "true");
        admitting(image, seated)?;
        apt::install(build, &Request::of([CRASH_HANDLER_PACKAGE])?)?;
        systemd::harden(build.image, &CRASH_HANDLER_SERVICE)
    }
}

/// The USB admission service and the unit that opens it, and -- where a
/// person sits at the machine (`seated`) -- the relay of logind's word,
/// its account, and the sleep's wait for the service (decision 0310).
fn admitting(image: &mut atomos_modulekit::rootfs::Rootfs, seated: bool) -> Result<(), Error> {
    systemd::install(image, ID, &admission(seated))?;
    systemd::install(image, ID, &opening())?;
    if seated {
        account::install(
            image,
            &Account::service(&atomos_config::accounts::HOTPLUG_RELAY),
        )?;
        systemd::install(image, ID, &relay())?;
        systemd::install(image, ID, &sleep())?;
    }
    Ok(())
}

/// Each masked generator's link, with why it is masked.
fn masked() -> impl Iterator<Item = (String, &'static str)> {
    MASKED_GENERATORS
        .iter()
        .map(|(generator, why)| (format!("{GENERATORS}/{generator}"), *why))
}

/// The admission service's runtime directory, under `/run`: the marks of
/// the devices that ended it, what came while the machine was locked, what
/// was there at the lock and the latch, kept until the machine stops.
pub const ADMISSION_RUNTIME: &str = "atomos-hotplug";

/// The system bus's socket, which the relay alone of the admission
/// service's units sees: logind says there whether a person is present.
pub const SYSTEM_BUS_SOCKET: &str = "/run/dbus/system_bus_socket";

/// logind's sessions' directory, which it writes a session's state into
/// and the relay watches: a session's `State` changes with no signal
/// (systemd 257.13 and 263, `session_save`).
pub const SESSIONS: &str = "/run/systemd/sessions";

/// systemd's socket a service tells it is ready on (`NOTIFY_SOCKET`).
pub const NOTIFY_SOCKET: &str = "/run/systemd/notify";

/// Of `/sys`, what the kernel's switches of the USB bus are below: every
/// device's and controller's place, which the unit cannot name more
/// narrowly before the machine's controllers are known, and the bus's
/// `drivers_probe`. The program narrows the first to the controllers it
/// finds (`atomos_hotplug::confinement`).
pub const SWITCHES: &[&str] = &["/sys/devices", "/sys/bus/usb/drivers_probe"];

/// `usbcore`'s default for devices to come, which only the unit that opens
/// the gates writes.
pub const USBCORE_DEFAULT: &str = "/sys/module/usbcore/parameters/authorized_default";

/// The USB admission service (decision 0310): `atomos-hotplug serve`, for
/// the seat `seat0` where a person sits at the machine (`seated`), as root
/// with no capability and no device ([`Root::Peripherals`]). In a network
/// namespace of its own, which the kernel's announcements reach (the
/// coordinator, 2026-12-24 10:05), with netlink for them and local sockets
/// for systemd's readiness and the relay's socket, which it binds in its
/// runtime directory; of the machine's `/run` it sees systemd's socket for
/// its readiness alone -- neither the system bus's nor the manager's
/// private socket (roadmap M4.176) -- and, seated, systemd's user
/// database's, which names the relay's account (decision 0317). Started
/// again at once whatever ended it, and on its failure for good the unit
/// that opens every gate is started ([`opening`]); its runtime directory
/// outlasts each run until the machine stops, and the out-of-memory killer
/// passes it over. It starts only where the kernel holds new USB devices
/// ([`USB_HOLDING`]), and before anybody logs in.
#[must_use]
pub fn admission(seated: bool) -> Service {
    let arguments: &[&str] = if seated {
        &["serve", "--seat", "seat0"]
    } else {
        &["serve"]
    };
    let mut program = ProgramManifest::new(
        ADMISSION_UNIT,
        "Decide which USB device and interface gets a driver, and when",
    )
    .program(&atomos_programs::HOTPLUG, arguments)
    .reaching(Network::KernelAndUnix);
    program.kind = Kind::Notify;
    program.user = User::Root(Root::Peripherals);
    program.restart = Restart::Always;
    program.stopped = Stopped::WithinSeconds;
    program.private_devices = true;
    program.directories.runtime = vec![ADMISSION_RUNTIME.to_owned()];
    program.directories.runtime_preserved = true;
    program.directories.private_runtime = true;
    program.writable = SWITCHES.iter().map(|path| (*path).to_owned()).collect();
    let mut shown = vec![Shown {
        path: NOTIFY_SOCKET.to_owned(),
        needed: false,
    }];
    if seated {
        // The relay's account, asked of systemd's user database once at
        // the start (decision 0317), whose socket every image carries.
        shown.push(Shown {
            path: atomos_hotplug::program::USER_DATABASE.to_owned(),
            needed: true,
        });
    }
    program.own_run = Some(shown);
    // Passed over by the out-of-memory killer: its end would open every
    // gate (decision 0310), and no person's process may end it by filling
    // the memory. Its own memory stays bounded by its ceiling.
    program.oom_score_adjust = Some(SPARED);
    program.limits.memory = Some(ADMISSION_MEMORY.to_owned());
    program.limits.tasks = Some(ADMISSION_TASKS);
    let mut service = Service::declared(program).wanted_by("multi-user.target");
    if seated {
        service.after = vec!["systemd-userdbd.socket".to_owned()];
    }
    service.on_failure = vec![format!("{OPENING_UNIT}.service")];
    service.conditions = vec![(
        "ConditionKernelCommandLine".to_owned(),
        USB_HOLDING.to_owned(),
    )];
    service.before = vec!["systemd-user-sessions.service".to_owned()];
    service
}

/// What the out-of-memory killer weighs the admission service by: never
/// (`OOMScoreAdjust=-1000`, `oom_score_adj` of proc(5)).
const SPARED: i16 = -1000;

/// The admission service's memory: a round over the whole bus, the kernel's
/// module tables and the relay's connection, with room to spare.
const ADMISSION_MEMORY: &str = "64M";

/// The admission service's tasks: one process of one thread, and one spare.
const ADMISSION_TASKS: u32 = 2;

/// The relay of logind's word to the USB admission service (roadmap
/// M4.176): `atomos-hotplug relay` for the seat `seat0`, as an account of
/// its own with no capability, the first of a PID namespace of its own --
/// it handles `SIGTERM` itself, read from a signalfd -- reaching local
/// sockets alone. Of the machine's `/run` it sees, read-only, the system
/// bus's socket, which it is a client on, logind's sessions' directory,
/// which it watches, and the directory of the admission service's socket,
/// which it watches and connects to; nothing else. A fixed account rather
/// than a user of the moment: the service asks systemd's user database for
/// the relay's uid once at its start and refuses every other peer, so
/// the uid must be the same before and after either restarts. After the
/// admission service, which makes the socket's directory, logind and the
/// bus, and before anybody logs in; started again whatever ended it, after
/// a wait that grows and with no start limit (`RELAY_RECOVERY`), and only
/// where the kernel holds new USB devices.
#[must_use]
pub fn relay() -> Service {
    let mut program = ProgramManifest::new(
        RELAY_UNIT,
        "Tell the USB admission service what logind says of the person at the seat",
    )
    .program(&atomos_programs::HOTPLUG, &["relay", "--seat", "seat0"])
    .reaching(Network::Unix);
    program.user = User::Fixed(atomos_hotplug::relay::ACCOUNT.to_owned());
    program.pids = Pids::Own;
    program.restart = Restart::Persisting(RELAY_RECOVERY);
    program.stopped = Stopped::WithinSeconds;
    program.own_run = Some(
        [
            SYSTEM_BUS_SOCKET.to_owned(),
            SESSIONS.to_owned(),
            format!("/run/{}", atomos_hotplug::presence::interface::DIRECTORY),
        ]
        .into_iter()
        .map(|path| Shown { path, needed: true })
        .collect(),
    );
    program.limits.memory = Some(RELAY_MEMORY.to_owned());
    program.limits.tasks = Some(RELAY_TASKS);
    let mut service = Service::declared(program).wanted_by("multi-user.target");
    service.conditions = vec![(
        "ConditionKernelCommandLine".to_owned(),
        USB_HOLDING.to_owned(),
    )];
    service.after = vec![
        format!("{ADMISSION_UNIT}.service"),
        "systemd-logind.service".to_owned(),
        "dbus.service".to_owned(),
    ];
    service.before = vec!["systemd-user-sessions.service".to_owned()];
    service
}

/// The unit that asks the admission service for the round of the sleep
/// (roadmap M4.176; the coordinator's ruling of 2026-12-26 on the review's
/// finding 1): `atomos-hotplug sleep`, run to its end before `sleep.target`
/// in the relay's account, confined as the relay is but for the system bus
/// and logind's sessions, which it does not reach -- of the machine's `/run`
/// it sees the directory of the admission service's socket alone,
/// read-only. The sleep waits for it as for logind's `delay` inhibitor,
/// which logind grants a process that is not root through polkit alone; it
/// ends within its own bound however the service answers, and systemd's
/// bound on its run (`SLEEP_TIME`) is the last word. Only where the kernel
/// holds new USB devices.
#[must_use]
pub fn sleep() -> Service {
    let mut program = ProgramManifest::new(
        SLEEP_UNIT,
        "Ask the USB admission service to decide every device before the machine sleeps",
    )
    .program(&atomos_programs::HOTPLUG, &["sleep"])
    .reaching(Network::Unix);
    program.kind = Kind::Oneshot;
    program.user = User::Fixed(atomos_hotplug::relay::ACCOUNT.to_owned());
    program.pids = Pids::Own;
    program.restart = Restart::Never;
    program.stopped = Stopped::WithinSeconds;
    program.own_run = Some(vec![Shown {
        path: format!("/run/{}", atomos_hotplug::presence::interface::DIRECTORY),
        needed: true,
    }]);
    program.limits.memory = Some(RELAY_MEMORY.to_owned());
    program.limits.tasks = Some(RELAY_TASKS);
    program.limits.time = Some(SLEEP_TIME.to_owned());
    let mut service = Service::declared(program).wanted_by("sleep.target");
    service.conditions = vec![(
        "ConditionKernelCommandLine".to_owned(),
        USB_HOLDING.to_owned(),
    )];
    service.after = vec![format!("{ADMISSION_UNIT}.service")];
    service.before = vec!["sleep.target".to_owned()];
    service
}

/// systemd's bound on the sleep's unit: twice the program's own
/// (`atomos_hotplug::sleep::BOUND`), for a program that does not end.
const SLEEP_TIME: &str = "10s";

/// The waits before the relay is started again, however it ended: from a
/// tenth of a second to five, and never given up -- nobody counts as
/// present while it is not there.
const RELAY_RECOVERY: Recovery = Recovery {
    first: "100ms",
    steps: 4,
    last: "5s",
};

/// The relay's memory: logind's connection and the service's, each
/// bounded, with room to spare.
const RELAY_MEMORY: &str = "32M";

/// The relay's tasks: one process of one thread, and one spare.
const RELAY_TASKS: u32 = 2;

/// The unit that opens every gate where the admission service could not
/// run (decision 0310, "What opens the gates"): `atomos-hotplug open`, run
/// to its end as root with no capability, no socket and no device
/// ([`Root::Peripherals`]'s sibling, [`Root::PeripheralsOpening`]),
/// started by systemd once the service failed for good. It writes the
/// switches the service writes and `usbcore`'s default, says on the
/// console too what it did, and starts only where the kernel holds new USB
/// devices.
#[must_use]
pub fn opening() -> Service {
    let mut program = ProgramManifest::new(
        OPENING_UNIT,
        "Open every USB gate where the admission service could not run",
    )
    .program(&atomos_programs::HOTPLUG, &["open"]);
    program.kind = Kind::Oneshot;
    program.user = User::Root(Root::PeripheralsOpening);
    program.restart = Restart::Never;
    program.private_devices = true;
    program.writable = SWITCHES
        .iter()
        .chain([&USBCORE_DEFAULT])
        .map(|path| (*path).to_owned())
        .collect();
    program.own_run = Some(vec![Shown {
        path: format!("/run/{ADMISSION_RUNTIME}"),
        needed: false,
    }]);
    program.standard_error = Output::JournalAndConsole;
    let mut service = Service::declared(program);
    service.conditions = vec![(
        "ConditionKernelCommandLine".to_owned(),
        USB_HOLDING.to_owned(),
    )];
    service
}
