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
//! ## An NVIDIA card sleeps
//!
//! atomos 1.0 drives no NVIDIA card (decision 0407): the blocklist refuses
//! nouveau and nova, so a card of NVIDIA's -- on a hybrid laptop, beside
//! the Intel or AMD graphics the session draws on -- stays without a
//! driver. A udev rule lets the kernel's runtime power management take its
//! graphics function as it is added ([`undriven_graphics_rules`], which
//! says what the kernel then does), so that its slot is powered off where
//! the firmware allows it.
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
//! until the test laptop proves it and presence comes from a process that
//! is not root ([`atomos_config::expectations::USB_HOLDING_SHIPPED`],
//! [`atomos_config::expectations::USB_HOLDING_UNRELAYED`]). Both run as
//! root with no capability and no device ([`Root::Peripherals`],
//! [`Root::PeripheralsOpening`]): the kernel's switches are files of
//! root's.
//!
//! And every image carries atomos's own crash handler,
//! `atomos-crash-handler`, which the kernel pipes each crash to by
//! `kernel.core_pattern` ([`CRASH_HANDLER`]), at most
//! [`CORE_PIPE_LIMIT`] at once, and the account it gives root up for,
//! `atomos-crash` ([`atomos_config::accounts::CRASH_HANDLER`]), made by this
//! module's part of its own: a crash is said once, in the form measurement
//! 0410 gives, with nothing the crashed process held -- no environment,
//! argument, open file or folder (D-20261225-0413, roadmap M4.208) -- and
//! no copy of its memory is kept. Debian's `systemd-coredump` is in no
//! image.
//!
//! [§12]: ../../../CONTRIBUTING.md

use std::fmt::Write as _;

use atomos_config::expectations::{
    ADMISSION_UNIT, CONSOLES_LOGIND, CONSOLES_LOGIND_SAYS, CORE_PIPE_LIMIT, CRASH_HANDLER,
    CREDENTIAL_IMPORTS, GENERATORS, GRAPHICS_DEVICE_RULES, MASKED_GENERATORS, MASKED_UNITS,
    OPENING_UNIT, UDISKS_MOUNT_OPTIONS, UNDRIVEN_GRAPHICS_RULES, USB_HOLDING, VARLINK_FOR_ROOT,
    graphics_device_rules, udisks_declared, udisks_mount_options, undriven_graphics_rules,
};
use atomos_config::schema::Config;
use atomos_modulekit::build::Build;
use atomos_modulekit::effects::Place;
use atomos_modulekit::material::Generated;
use atomos_modulekit::module::{Error, Legacy, Module, ModuleId, Runs};
use atomos_modulekit::step::Step;
use atomos_program_manifest::{
    Kind, Network, Output, Preserved, ProgramManifest, Restart, Root, Shown, Stopped, User,
};

use crate::apt;
use crate::systemd::{self, Service, Stage};
use crate::systemfile::{self, SystemFile};

/// The input that tells the module's steps apart, and the account step's
/// value of it.
const PART: &str = "part";
const ACCOUNT_PART: &str = "account";

/// The name the configuration and the build log use.
pub const ID: ModuleId = ModuleId::new("hardening");

/// Where the settings go. The number puts them after a distribution's own,
/// which is where a system's own answer belongs.
const SYSCTL: &str = "/etc/sysctl.d/90-atomos.conf";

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
    // A program that crashes leaves no copy of its memory behind -- not a
    // core file beside it, a file of its own (§12d) with whatever secret it
    // held -- and its crash is said without its secrets: the kernel hands
    // every crash through a pipe to atomos's own handler, which reads none
    // of the process's memory, environment, arguments or files
    // ([`CRASH_HANDLER`]); holds each crashed process until the handler has
    // read it, sixteen at once ([`CORE_PIPE_LIMIT`]); hands it nothing of a
    // program that changed its user; and says nothing of a crash in its own
    // line, which would show bytes of the memory beside the instruction and
    // the thread's name the program chose.
    ("kernel.core_pattern", CRASH_HANDLER),
    ("kernel.core_pipe_limit", CORE_PIPE_LIMIT),
    ("fs.suid_dumpable", "0"),
    ("debug.exception-trace", "0"),
    // What the Kernel Self-Protection Project recommends and nothing here
    // uses: no line discipline loaded for an account that asks, no other
    // kernel started with kexec, no magic SysRq keys -- a stuck machine is
    // started again, and gives way to the version before by the boot count
    // (decision 0067) -- and BPF for root alone, hardened.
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
        // module's code, which is registered before this one.
        &[systemfile::ID, systemd::ID]
    }

    /// `atomos-hotplug`, root's alone to run: its units are root's; and
    /// `atomos-crash-handler`, which the kernel starts as root and which
    /// starts itself again as its reading helper once it is its own
    /// account's (`atomos-crash`), so that account must run it too: any
    /// user may, and it can reach nothing it is not handed -- started by
    /// anybody but the kernel it reads words that are no crash and ends,
    /// and as the reading helper it confines itself before it reads a
    /// byte (coretech-r35).
    fn programs(&self) -> &'static [Runs] {
        &[
            Runs {
                program: &atomos_programs::HOTPLUG,
                mode: 0o700,
            },
            Runs {
                program: &atomos_programs::CRASH_HANDLER,
                mode: 0o755,
            },
        ]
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

        // Files and links alone: no package -- a setting is read back by the
        // test daemon itself, and a crash goes to atomos's own handler.
        let step = Step::new(
            ID,
            if routes {
                "Harden kernel settings, and enable IP forwarding"
            } else {
                "Harden kernel settings"
            },
            crate::limits::WRITES,
        )
        .writes(Place::path(SYSCTL))
        .writes(Place::path(GRAPHICS_DEVICE_RULES))
        .writes(Place::path(CONSOLES_LOGIND))
        .writes(Place::path(UNDRIVEN_GRAPHICS_RULES));
        let step = if mounts {
            step.writes(Place::path(UDISKS_MOUNT_OPTIONS))
        } else {
            step
        };
        let step = systemd::written_by(&admission(seated))
            .into_iter()
            .chain(systemd::written_by(&opening()))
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
        let step = VARLINK_FOR_ROOT.iter().fold(step, |step, socket| {
            step.writes(systemd::for_root_at(socket.unit))
        });
        // The crash handler's own account, which it becomes before it
        // parses anything a crashed process's user wrote: a step of its
        // own, the four account files read to choose its ids and written
        // with its lines.
        let account = crate::account::DATABASES.iter().fold(
            Step::new(
                ID,
                "Make the crash handler's own account",
                crate::limits::WRITES,
            ),
            |step, file| step.reads(Place::path(file)).writes(Place::path(file)),
        );
        Ok(vec![account.with(PART, ACCOUNT_PART), step])
    }

    fn run(&self, step: &Step, build: &mut Build<'_>) -> Result<(), Error> {
        let image = &mut *build.image;
        if step.inputs.get(PART).map(String::as_str) == Some(ACCOUNT_PART) {
            let made = crate::account::install(
                image,
                &crate::account::Account::service(&atomos_config::accounts::CRASH_HANDLER),
            )?;
            return named_by_the_pattern(made);
        }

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

        let contents = sysctl(step, forwards);

        systemfile::install(
            image,
            &SystemFile {
                path: SYSCTL.to_owned(),
                contents,
                because: "§12, which is not a block in the configuration".to_owned(),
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
        systemfile::install_value(
            image,
            &SystemFile {
                path: UNDRIVEN_GRAPHICS_RULES.to_owned(),
                contents: undriven_graphics_rules(),
                because: "decision 0407: no driver takes an NVIDIA card, which sleeps".to_owned(),
            },
        )?;

        // No text login on any console (D-20261226-1715): logind starts
        // none on a virtual terminal a person switches to, and reserves
        // none for one.
        systemfile::install(
            image,
            &SystemFile {
                path: CONSOLES_LOGIND.to_owned(),
                contents: CONSOLES_LOGIND_SAYS.to_owned(),
                because: "D-20261226-1715: no text login on any console".to_owned(),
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
        systemd::install(image, ID, &admission(seated))?;
        systemd::install(image, ID, &opening())
    }
}

/// The kernel settings the step writes: every one held always, forwarding
/// as the step was answered, and a cluster member's.
fn sysctl(step: &Step, forwards: &str) -> String {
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
    // A member of a cluster's: what the kubelet holds the kernel to, and
    // no huge page.
    if let Some(cluster) = step.inputs.get("cluster").filter(|lines| !lines.is_empty()) {
        let _ = writeln!(
            contents,
            "# A member of a cluster: what the kubelet holds the kernel to (decision 0148),\n\
             # and no huge page, which no control group could bound there (M5.180)."
        );
        let _ = writeln!(contents, "{cluster}");
    }
    contents
}

/// Each masked generator's link, with why it is masked.
/// The crash handler's own account as the build `made` it, held to the user
/// and group the kernel's pattern names it by
/// ([`atomos_config::expectations::CRASH_HANDLER_ACCOUNT`]), which the
/// handler gives root up for without asking any service (decision 0317 as
/// amended 2026-12-27). Its user is the number its name leads to, which the
/// account module gives it or refuses the build (decision 0295's way); its
/// own group is that number too where no group of the image's holds it,
/// and where one does the build is refused here: the handler would become
/// a group that is not the account's.
fn named_by_the_pattern(made: crate::account::Ids) -> Result<(), Error> {
    let [user, group] = atomos_config::expectations::CRASH_HANDLER_ACCOUNT;
    if made
        == (crate::account::Ids {
            uid: user,
            gid: group,
        })
    {
        return Ok(());
    }
    Err(Error::Unsupported {
        module: ID,
        problem: format!(
            "the crash handler's own account, {}, was made with user {} and group {}, and the \
             kernel's pattern names user {user} and group {group}: a group of the image's \
             holds the number its name leads to",
            atomos_config::accounts::CRASH_HANDLER.name,
            made.uid,
            made.gid
        ),
    })
}

fn masked() -> impl Iterator<Item = (String, &'static str)> {
    MASKED_GENERATORS
        .iter()
        .map(|(generator, why)| (format!("{GENERATORS}/{generator}"), *why))
}

/// The admission service's runtime directory, under `/run`: the marks of
/// the devices that ended it, what came while the machine was locked, what
/// was there at the lock and the latch, kept until the machine stops.
pub const ADMISSION_RUNTIME: &str = "atomos-hotplug";

/// Of `/sys`, what the kernel's switches of the USB bus are below: every
/// device's and controller's place, which the unit cannot name more
/// narrowly before the machine's controllers are known, and the bus's
/// `drivers_probe`. The program narrows the first to the controllers it
/// finds (`atomos_hardware_admission_interface::confinement`).
pub const SWITCHES: &[&str] = &["/sys/devices", "/sys/bus/usb/drivers_probe"];

/// `usbcore`'s default for devices to come, which only the unit that opens
/// the gates writes.
pub const USBCORE_DEFAULT: &str = "/sys/module/usbcore/parameters/authorized_default";

/// The USB admission service (decision 0310): `atomos-hotplug serve`, for
/// the seat `seat0` where a person sits at the machine (`seated`), as root
/// with no capability and no device ([`Root::Peripherals`]). In a network
/// namespace of its own, which the kernel's announcements reach (the
/// coordinator, 2026-12-24 10:05), with netlink for them and local sockets
/// for logind's; of the
/// machine's `/run` it sees the system bus's socket and systemd's
/// for its readiness alone -- not the manager's private socket. Started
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
    program.directories.runtime_preserved = Preserved::Yes;
    program.directories.alone.runtime = true;
    program.writable = SWITCHES.iter().map(|path| (*path).to_owned()).collect();
    // Of the machine's `/run`, the notify socket by its kind and the system
    // bus by its case (`Root::acts_on_the_manager`): logind says there
    // whether a person is present, the screen locked and the machine about
    // to sleep (decision 0310).
    // Passed over by the out-of-memory killer: its end would open every
    // gate (decision 0310), and no person's process may end it by filling
    // the memory. Its own memory stays bounded by its ceiling.
    program.oom_score_adjust = Some(SPARED);
    program.limits.memory = Some(ADMISSION_MEMORY.to_owned());
    program.limits.tasks = Some(ADMISSION_TASKS);
    let mut service = Service::declared(program).at_boot(
        Stage::MultiUser,
        "a USB device is held from the machine until admitted, from before anyone logs in",
    );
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
/// module tables and logind's connection, with room to spare.
const ADMISSION_MEMORY: &str = "64M";

/// The admission service's tasks: one process of one thread, and one spare.
const ADMISSION_TASKS: u32 = 2;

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
    program.own_run = Some(vec![Shown::read(&format!("/run/{ADMISSION_RUNTIME}"))]);
    program.standard_error = Output::JournalAndConsole;
    let mut service = Service::declared(program);
    service.conditions = vec![(
        "ConditionKernelCommandLine".to_owned(),
        USB_HOLDING.to_owned(),
    )];
    service
}

#[cfg(test)]
mod tests {
    use crate::account::Ids;

    /// Requirement (crashsecrets2, review finding 1): the account the build
    /// made is the one the kernel's pattern names, or the image is refused.
    /// Technique: partitions, the pattern's ids, another group, another
    /// user. Oracle: the refusal and its words.
    #[test]
    fn the_crash_handler_s_account_is_the_pattern_s_or_the_build_is_refused() {
        let [user, group] = atomos_config::expectations::CRASH_HANDLER_ACCOUNT;
        assert!(
            super::named_by_the_pattern(Ids {
                uid: user,
                gid: group
            })
            .is_ok()
        );
        for made in [
            Ids {
                uid: user,
                gid: group + 1,
            },
            Ids {
                uid: user + 1,
                gid: group,
            },
        ] {
            let refusal = super::named_by_the_pattern(made)
                .err()
                .unwrap_or_else(|| panic!("{made:?} was taken"))
                .to_string();
            assert!(
                refusal.contains(&format!(
                    "was made with user {} and group {}, and the kernel's pattern names user \
                     {user} and group {group}",
                    made.uid, made.gid
                )),
                "{refusal}"
            );
        }
    }
}
