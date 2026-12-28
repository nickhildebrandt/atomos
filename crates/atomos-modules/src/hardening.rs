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
//! it true. A promise nothing produces is a sentence in a document. The
//! kernel's settings are one table, `atomos_config::expectations`'s
//! [`kernel_settings`], which this module writes and the claims read: a
//! setting is never written that nothing claims, nor claimed that nothing
//! writes.
//!
//! [`kernel_settings`]: atomos_config::expectations::kernel_settings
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
//! [§12]: ../../../CONTRIBUTING.md

use std::fmt::Write as _;
use std::time::Duration;

use atomos_config::expectations::{
    ADMISSION_UNIT, CONSOLES_LOGIND, CONSOLES_LOGIND_SAYS, CREDENTIAL_IMPORTS, GENERATORS,
    GRAPHICS_DEVICE_RULES, KERNEL_SETTINGS_FILE, MASKED_GENERATORS, MASKED_UNITS, OPENING_UNIT,
    UDISKS_MOUNT_OPTIONS, UNDRIVEN_GRAPHICS_RULES, USB_HOLDING, VARLINK_FOR_ROOT,
    graphics_device_rules, kernel_settings_file, udisks_declared, udisks_mount_options,
    undriven_graphics_rules,
};
use atomos_config::layers::Layer;
use atomos_config::schema::Config;
use atomos_modulekit::build::Build;
use atomos_modulekit::effects::Place;
use atomos_modulekit::material::Generated;
use atomos_modulekit::module::{Error, Legacy, Module, ModuleId, Runs};
use atomos_modulekit::rootfs::Rootfs;
use atomos_modulekit::step::Step;
use atomos_program_manifest::{
    Kind, Network, Output, Patience, Preserved, ProgramManifest, Restart, Root, Shown, Stopped,
    User,
};

use crate::apt;
use crate::systemd::{self, Service, Stage};
use crate::systemfile::{self, SystemFile};
use crate::tries::TRIED;

/// The name the configuration and the build log use.
pub const ID: ModuleId = ModuleId::new("hardening");

/// The input of the step that says whether the machine forwards:
/// `true` or `false`, what
/// [`atomos_config::expectations::forwarding`] is told.
const FORWARDS: &str = "forwards";

/// The input of the step that holds a member of a cluster's settings, a
/// `key = value` line each ([`Config::cluster_sysctls`]); empty on any other
/// machine.
const CLUSTER: &str = "cluster";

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
        &[systemfile::ID, apt::ID, systemd::ID]
    }

    /// `atomos-hotplug`, root's alone to run: its units are root's.
    fn programs(&self) -> &'static [Runs] {
        &[Runs {
            program: &atomos_programs::HOTPLUG,
            mode: 0o700,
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

/// The rule that lets an NVIDIA card no driver takes sleep (decision
/// 0407), installed in `image`.
fn undriven_graphics_sleeps(image: &mut Rootfs) -> Result<(), Error> {
    systemfile::install_value(
        image,
        &SystemFile {
            path: UNDRIVEN_GRAPHICS_RULES.to_owned(),
            contents: undriven_graphics_rules(),
            because: "decision 0407: no driver takes an NVIDIA card, which sleeps".to_owned(),
        },
    )
}

impl Legacy for Hardening {
    fn steps(&self, config: &Config, _generated: &Generated) -> Result<Vec<Step>, Error> {
        // The one thing the configuration decides, and it decides it without a
        // field ([`forwarding`]): a machine that runs a network of its own is
        // a router, and a member of a cluster forwards too, between its pods,
        // their tunnel and the cluster's network (decision 0148).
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
        // test daemon itself, and a crash goes to `/bin/false`.
        let step = Step::new(
            ID,
            if routes {
                "Harden kernel settings, and enable IP forwarding"
            } else {
                "Harden kernel settings"
            },
            crate::limits::WRITES,
        )
        .writes(Place::path(KERNEL_SETTINGS_FILE))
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
            .with(FORWARDS, routes.to_string())
            .with(CLUSTER, cluster.join("\n"))
            .with("udisks", mounts.to_string())
            .with("seated", seated.to_string());
        let step = MASKED_UNITS
            .iter()
            .fold(step, |step, (unit, _)| step.writes(systemd::masking(unit)));
        let step = CREDENTIAL_IMPORTS.iter().fold(step, |step, import| {
            step.writes(systemd::importing_none(import.unit))
        });
        Ok(vec![VARLINK_FOR_ROOT.iter().fold(step, |step, socket| {
            step.writes(systemd::for_root_at(socket.unit))
        })])
    }

    fn run(&self, step: &Step, build: &mut Build<'_>) -> Result<(), Error> {
        let image = &mut *build.image;

        let forwards = match step.inputs.get(FORWARDS).map(String::as_str) {
            Some("true") => true,
            Some("false") => false,
            said => {
                return Err(Error::Unsupported {
                    module: ID,
                    problem: format!(
                        "a step whose forwarding answer is {}, neither true nor false, which the \
                         planner does not produce",
                        said.map_or_else(|| "not there".to_owned(), |said| format!("{said:?}"))
                    ),
                });
            }
        };
        let Some(mounts) = step.inputs.get("udisks") else {
            return Err(Error::Unsupported {
                module: ID,
                problem: "a step with no udisks answer in it, which the planner does not produce"
                    .to_owned(),
            });
        };

        // The settings the claims hold the machine to, from the one table
        // both read; and a member of a cluster's, what the kubelet holds the
        // kernel to, and no huge page, which its claims read from the same
        // configuration.
        let mut contents = kernel_settings_file(forwards);
        if let Some(cluster) = step.inputs.get(CLUSTER).filter(|lines| !lines.is_empty()) {
            let _ = writeln!(
                contents,
                "# A member of a cluster: what the kubelet holds the kernel to (decision 0148),\n\
                 # and no huge page, which no control group could bound there (M5.180)."
            );
            let _ = writeln!(contents, "{cluster}");
        }
        systemfile::install(
            image,
            &SystemFile {
                path: KERNEL_SETTINGS_FILE.to_owned(),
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
        undriven_graphics_sleeps(image)?;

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

        for masked in MASKED_GENERATORS {
            systemd::mask_generator(image, ID, *masked)?;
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
    // A start that hangs is ended at each try's timeout and given up after
    // its tries, and its failure opens the gates (`OnFailure=` below).
    program.start_patience = Some(Patience::Tried(TRIED));
    program.stopped = Stopped::Within(Duration::from_secs(5));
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
    // In the trust layer, never the workload's: once it failed for good its
    // opening admits every device, so nothing a person's process presses on
    // the layer above may end it (decision 0310; decision 0152's table,
    // 2026-12-28).
    let mut service = Service::declared(program).in_layer(Layer::Trust).at_boot(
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
    let mut service = Service::declared(program).in_layer(Layer::Trust);
    service.conditions = vec![(
        "ConditionKernelCommandLine".to_owned(),
        USB_HOLDING.to_owned(),
    )];
    service
}
