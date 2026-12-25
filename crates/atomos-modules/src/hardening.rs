// SPDX-License-Identifier: Apache-2.0

//! `hardening` — the promises every image keeps, whether or not anybody asked.
//!
//! There is no block in the configuration for this and there will not be one:
//! [§12] says hardening is the default and not switchable, so what this module
//! does is decided here and the configuration decides four things about it,
//! none by a field of its own: whether the machine forwards packets, which
//! follows from whether it runs a network of its own or is a member of a
//! cluster ([`Config::forwards`]); Yama's ptrace scope, 1 where a desktop
//! session is configured and 2 everywhere else ([`PtraceScope::of`],
//! Q-577); what the kubelet holds the kernel to ([`Config::cluster_sysctls`],
//! decision 0148); and whether udisks's mount options are laid, which
//! follows from whether it installs udisks.
//!
//! ## Who may trace a process
//!
//! Scope 2, on every image without a desktop session: only a process with
//! `CAP_SYS_PTRACE` traces another, so that a service that is taken over
//! cannot read the memory of the next one. It refuses `PTRACE_TRACEME` as
//! well, so that `gdb ./prog`, `strace` and `rr` fail even on what they
//! start; where a person runs programs from a terminal of a desktop session
//! (Q-575), scope 1 lets a process trace what it started and nothing else,
//! a program the person started in another terminal included, and every
//! secret holder of the session is undumpable besides. Both hold of what
//! runs in the machine's user namespace, or in one root owns: in one she
//! made, a person holds `CAP_SYS_PTRACE` (`docs/modules/hardening.md`).
//! The kernel's command line goes with it: under scope 1 a process's own
//! tracer may write its breakpoints through `/proc/<pid>/mem`
//! (`proc_mem.force_override=ptrace`), under scope 2 nobody (`never`)
//! ([`PtraceScope::forced_writes`]).
//!
//! Every setting here is already claimed by the derived expectations, which is
//! the order this project works in: the claim exists, and this is what makes
//! it true. A promise nothing produces is a sentence in a document. The
//! kernel's settings are one table, `atomos_config::expectations`'s
//! [`kernel_settings`], which this module writes and the claims read: a
//! setting is never written that nothing claims, nor claimed that nothing
//! writes.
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
//! writes it from `atomos_config::expectations::kernel_command_line`, because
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
//! ## One loader for every enforced profile
//!
//! Where a system service's `AppArmor` profile is enforced
//! ([`atomos_config::expectations::enforced_on`]), one unit loads every such
//! profile of the machine before any of them starts, in one run of the
//! parser (`systemd::profiles_loader`; roadmap M4.9, the coordinator's
//! ruling of 2026-12-30 on simpler-r31 E2): one parser's start and one unit
//! at each start, whatever their number, where a loader for each profile
//! cost a parser's start and a unit's set-up apiece (measurements 0543 and
//! 0558). Laid by its own step, beside the parser this module installs,
//! and on no other machine.
//!
//! ## New hardware at a locked machine gets no driver
//!
//! Every image carries the USB admission service, `atomos-hotplug`, and the
//! unit that opens every gate where it cannot run (decision 0310,
//! [`admission`], [`opening`]); each starts only where the kernel's line
//! holds new USB devices ([`USB_HOLDING`]), which no shipped image's does
//! until the test laptop proves it and presence comes from a process that
//! is not root ([`atomos_config::expectations::usb_admission::USB_HOLDING_SHIPPED`],
//! [`atomos_config::expectations::usb_admission::USB_HOLDING_UNRELAYED`]). Both run as
//! root with no capability and no device ([`Root::Peripherals`],
//! [`Root::PeripheralsOpening`]): the kernel's switches are files of
//! root's. Each runs under its own `AppArmor` profile, enforced
//! (D-20261230-0038-3): the one its manifest compiles to, loaded by the one
//! loader with every enforced profile at the machine's start, the opening's
//! among them, so that the unit that stands in for a failed service finds
//! its profile there.
//!
//! [§12]: ../../../CONTRIBUTING.md

use atomos_composition::ResourceKind;
use atomos_config::expectations::usb_admission::{ADMISSION_UNIT, OPENING_UNIT, USB_HOLDING};
use atomos_config::expectations::{
    CONSOLES_LOGIND, CONSOLES_LOGIND_SAYS, CREDENTIAL_IMPORTS, EMERGENCY_RUNS, GENERATORS,
    GRAPHICS_DEVICE_RULES, KERNEL_SETTINGS_FILE, MASKED_GENERATORS, MASKED_UNITS, MESSAGE_DROP_IN,
    PtraceScope, RESCUE_RUNS, STOPPED_WITH_THE_MACHINE, UDISKS_MOUNT_OPTIONS,
    UNDRIVEN_GRAPHICS_RULES, VARLINK_FOR_ROOT, enforced_on, graphics_device_rules, kernel_settings,
    parser_on, udisks_declared, udisks_mount_options, undriven_graphics_rules,
};
use atomos_config::layers::Layer;
use atomos_config::schema::Config;
use atomos_config::schema::desktop::RESCUE_UNITS;
use atomos_modulekit::build::Build;
use atomos_modulekit::effects::Place;
use atomos_modulekit::material::Generated;
use atomos_modulekit::module::{Error, Legacy, Module, ModuleId, Runs};
use atomos_modulekit::rootfs::Rootfs;
use atomos_modulekit::step::Step;
use atomos_program_manifest::{
    Alone, Directories, Enforcement, Kind, Limits, Network, Output, Preserved, ProgramManifest,
    Restart, Root, Shown, User,
};

use crate::apt::{self, Request};
use crate::systemd::{self, Service, Stage};
use crate::systemfile::{self, SystemFile};

/// The name the configuration and the build log use.
pub const ID: ModuleId = ModuleId::new("hardening");

/// The input of the step that lays the profiles' loader: the enforced
/// system services, each by its profile's name, a space between two.
const ENFORCED_PROFILES: &str = "enforced";

/// The profiles a machine of `config` enforces ([`enforced_on`]), each
/// named as its unit is without `.service`: what its one loader loads.
fn profiles_loaded(config: &Config) -> Vec<String> {
    enforced_on(config)
        .iter()
        .map(|unit| unit.strip_suffix(".service").unwrap_or(unit).to_owned())
        .collect()
}

/// The step that lays the one loader of the enforced `profiles`, if any is
/// ([`systemd::profiles_loader`]): it writes the loader's unit alone, and
/// says the profiles as its input.
fn loading_step(profiles: &[String]) -> Option<Step> {
    let loader = systemd::profiles_loader(profiles)?;
    Some(
        systemd::written_by(&loader)
            .into_iter()
            .fold(
                Step::new(
                    ID,
                    "Load the enforced AppArmor profiles at each start",
                    crate::limits::WRITES,
                ),
                Step::writes,
            )
            .with(ENFORCED_PROFILES, profiles.join(" ")),
    )
}

/// `step`'s answer `input`, `true` or `false` as the planner writes it;
/// `what` names it where it is neither.
fn answered(step: &Step, input: &str, what: &str) -> Result<bool, Error> {
    match step.inputs.get(input).map(String::as_str) {
        Some("true") => Ok(true),
        Some("false") => Ok(false),
        said => Err(Error::Unsupported {
            module: ID,
            problem: format!(
                "a step whose {what} is {}, neither true nor false, which the planner does not \
                 produce",
                said.map_or_else(|| "not there".to_owned(), |said| format!("{said:?}"))
            ),
        }),
    }
}

/// The profiles' loader `step` lays, where it is [`loading_step`]'s: the
/// one loader of the profiles its input names; none for the module's other
/// step.
///
/// # Errors
///
/// [`Error::Unsupported`] for a step that names no profile, which the
/// planner does not produce.
fn laid_loader(step: &Step) -> Result<Option<systemd::Service>, Error> {
    let Some(profiles) = step.inputs.get(ENFORCED_PROFILES) else {
        return Ok(None);
    };
    let profiles: Vec<String> = profiles.split_whitespace().map(str::to_owned).collect();
    systemd::profiles_loader(&profiles)
        .map(Some)
        .ok_or_else(|| Error::Unsupported {
            module: ID,
            problem: "a step that lays the profiles' loader for no profile, which the planner \
                      does not produce"
                .to_owned(),
        })
}

/// The input of the step that says whether the machine forwards:
/// `true` or `false`, what
/// [`atomos_config::expectations::forwarding`] is told.
const FORWARDS: &str = "forwards";

/// The input of the step that says the image's ptrace scope: its value, as
/// [`PtraceScope::value`] writes it and [`PtraceScope::of_value`] reads it.
const PTRACE: &str = "ptrace_scope";

/// The instance the settings are declared in: the name of the file the
/// claims read them back from ([`KERNEL_SETTINGS_FILE`], in `sysctl.d`)
/// without its directory and `.conf`, which the realiser puts back, so that
/// the file is spelt once. Spelt otherwise, it is a name the vocabulary
/// refuses, said when the settings are written.
fn kernel_settings_instance() -> &'static str {
    KERNEL_SETTINGS_FILE
        .rsplit_once('/')
        .and_then(|(_, file)| file.strip_suffix(".conf"))
        .unwrap_or(KERNEL_SETTINGS_FILE)
}

/// What the inputs of the step name a member of a cluster's kernel
/// parameters by, before each one's key ([`Config::cluster_sysctls`]): what
/// the kubelet holds the kernel to (decision 0148).
const CLUSTER: &str = "cluster:";

/// Why the image's kernel parameters are what they are, said in their
/// file's header.
const HARDENED: &str = "§12, which is not a block in the configuration";

/// And why a member of a cluster's are more, said beside it: the kubelet's
/// keys are no hardening, and their file says so (decision 0148, M5.180).
const MEMBER: &str = "and, a member of a cluster, what the kubelet holds the kernel to and no \
                      huge page, which no control group could bound there (decision 0148, \
                      M5.180)";

/// Write the kernel's settings `step` holds: those the claims hold the
/// machine to, from the one table both read, forwarding as `forwards` says
/// and the ptrace scope `ptrace`; and a member of a cluster's, what the
/// kubelet holds the kernel to, and no huge page, which no control group
/// could bound there (decision 0148, M5.180), which its claims read from
/// the same configuration.
fn install_kernel_settings(
    image: &mut Rootfs,
    step: &Step,
    (forwards, ptrace): (bool, PtraceScope),
) -> Result<(), Error> {
    let cluster: Vec<(&str, &str)> = step
        .inputs
        .iter()
        .filter_map(|(key, value)| Some((key.strip_prefix(CLUSTER)?, value.as_str())))
        .collect();
    let because = if cluster.is_empty() {
        HARDENED.to_owned()
    } else {
        format!("{HARDENED}; {MEMBER}")
    };
    let mut settings = kernel_settings(forwards, ptrace)
        .map(|setting| {
            let (key, value) = setting.parameter();
            systemfile::parameter(ID, &key, value)
        })
        .collect::<Result<Vec<_>, _>>()?;
    for (key, value) in cluster {
        settings.push(systemfile::parameter(ID, key, value)?);
    }
    systemfile::install_kernel(
        image,
        ID,
        (ResourceKind::Sysctl, kernel_settings_instance()),
        &because,
        &settings,
    )
}

/// What systemd's emergency and rescue mode run on every image, over each
/// mode's unit ([`RESCUE_UNITS`]) in place of `systemd-sulogin-shell`:
/// `atomos-init`, saying what failed, the version and the step a person
/// can take, with no login and no shell (D-20261226-1715).
pub const MESSAGES: [(&str, &[&str]); 2] = [
    (RESCUE_UNITS[0], EMERGENCY_RUNS),
    (RESCUE_UNITS[1], RESCUE_RUNS),
];

/// Where the drop-in over `unit` that runs its message is.
#[must_use]
pub fn message_drop_in(unit: &str) -> String {
    format!("{}/{unit}.d/{MESSAGE_DROP_IN}.conf", systemd::DIRECTORY)
}

/// `AppArmor`'s package, whose parser loads the enforced profiles into the
/// kernel at every start (roadmap M4.9) and, on a cluster's member, the
/// profile k3s's containerd gives its containers (measurement 0400):
/// installed where [`atomos_config::expectations::parser_on`] says, and on
/// no other machine -- the coordinator's rulings of 2026-12-29, which take
/// Debian's package as every package of an image comes until the recipe
/// builds it (M24.29), and of 2026-12-30, every member of a cluster alike.
pub const APPARMOR: &str = "apparmor";

/// What of [`APPARMOR`] an image keeps, each named: the parser, which the
/// profiles' loader and k3s's containerd alone run; the ABI every profile
/// of atomos's is written against;
/// and the library of functions its maintainer script reads as it
/// configures the package, which nothing on a machine runs. Its
/// documentation, manual pages and translations stay too, as every
/// package's (the owner, 2026-12-20); everything else of it dpkg leaves out
/// ([`APPARMOR_NOT_UNPACKED`]), and a test of real dpkg holds the package
/// to these files.
pub const APPARMOR_KEPT: [&str; 3] = [
    atomos_program_manifest::facts::PARSER,
    "/etc/apparmor.d/abi/4.0",
    "/usr/lib/apparmor/rc.apparmor.functions",
];

/// What of [`APPARMOR`] dpkg leaves out, each by its name beside
/// `/etc/apparmor.d`'s, which every package's profiles are left out by
/// (but the ABI of [`APPARMOR_KEPT`]): its own unit and the script it runs,
/// which load every profile of the directory and which atomos's loader of
/// the enforced profiles replaces; its tools, of which no machine runs any;
/// the parser's settings, whose defaults the loader takes; the
/// features it would compile for without a kernel, where every profile is
/// compiled for the running kernel's own; and its hook of Ubuntu's crash
/// reporter.
pub const APPARMOR_NOT_UNPACKED: [&str; 15] = [
    "/etc/apparmor/parser.conf",
    "/usr/bin/aa-enabled",
    "/usr/bin/aa-exec",
    "/usr/bin/aa-features-abi",
    "/usr/lib/apparmor/apparmor.systemd",
    "/usr/lib/apparmor/profile-load",
    "/usr/lib/systemd/system/apparmor.service",
    "/usr/sbin/aa-load",
    "/usr/sbin/aa-remove-unknown",
    "/usr/sbin/aa-status",
    "/usr/sbin/aa-teardown",
    "/usr/sbin/apparmor_status",
    "/usr/share/apparmor-features/features",
    "/usr/share/apport/package-hooks/source_apparmor.py",
    "/var/cache/apparmor",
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

impl Legacy for Hardening {
    fn steps(&self, config: &Config, _generated: &Generated) -> Result<Vec<Step>, Error> {
        // The one thing the configuration decides, and it decides it without a
        // field ([`forwarding`]): a machine that runs a network of its own is
        // a router, and a member of a cluster forwards too, between its pods,
        // their tunnel and the cluster's network (decision 0148).
        let routes = config.forwards();
        // And the ptrace scope, which follows from whether a desktop
        // session is configured (Q-577).
        let ptrace = PtraceScope::of(config);
        let cluster = config.cluster_sysctls();
        // And whether udisks is there, which its package's declaration says:
        // its mount options go with it.
        let mounts = udisks_declared(config).is_some();
        let step = Step::new(
            ID,
            if routes {
                "Harden kernel settings, and enable IP forwarding"
            } else {
                "Harden kernel settings"
            },
            crate::limits::INSTALLS,
        );
        // And whether AppArmor's parser is there: for the enforced profiles'
        // loader (roadmap M4.9), and for k3s's containerd (measurement 0400).
        // The one package the module installs, and the one program its step
        // runs: a machine without it runs none, and says what it writes.
        let step = if parser_on(config) {
            apt::installing(step, [APPARMOR])
        } else {
            step
        };
        // Whether a person sits at it, whose presence logind says: a machine
        // with a desktop session (decision 0310: every other is locked).
        let seated = config.desktop.is_some();
        let step = step
            .writes(Place::path(KERNEL_SETTINGS_FILE))
            .writes(Place::path(GRAPHICS_DEVICE_RULES))
            .writes(Place::path(CONSOLES_LOGIND))
            .writes(Place::path(UNDRIVEN_GRAPHICS_RULES));
        let step = if mounts {
            step.writes(Place::path(UDISKS_MOUNT_OPTIONS))
        } else {
            step
        };
        let step = masked()
            .fold(step, |step, (link, _)| step.writes(Place::path(link)))
            .with(FORWARDS, routes.to_string())
            .with(PTRACE, ptrace.value())
            .with("udisks", mounts.to_string())
            .with(SEATED, seated.to_string());
        let step = systemd::written_by(&admission(seated))
            .into_iter()
            .chain(systemd::written_by(&opening()))
            .fold(step, Step::writes);
        let step = cluster.iter().fold(step, |step, (key, value)| {
            step.with(format!("{CLUSTER}{key}"), value.to_string())
        });
        let step = MASKED_UNITS
            .iter()
            .fold(step, |step, (unit, _)| step.writes(systemd::masking(unit)));
        let step = CREDENTIAL_IMPORTS.iter().fold(step, |step, import| {
            step.writes(systemd::importing_none(import.unit))
        });
        let step = MESSAGES.iter().fold(step, |step, (unit, _)| {
            step.writes(Place::path(message_drop_in(unit)))
        });
        let step = STOPPED_WITH_THE_MACHINE
            .iter()
            .fold(step, |step, (unit, _)| {
                step.writes(systemd::stopping_with_the_machine(unit))
            });
        let hardened = VARLINK_FOR_ROOT.iter().fold(step, |step, socket| {
            step.writes(systemd::for_root_at(socket.unit))
        });
        Ok(std::iter::once(hardened)
            .chain(loading_step(&profiles_loaded(config)))
            .collect())
    }

    fn run(&self, step: &Step, build: &mut Build<'_>) -> Result<(), Error> {
        if let Some(loader) = laid_loader(step)? {
            return systemd::install(build.image, ID, &loader);
        }
        let image = &mut *build.image;

        let forwards = answered(step, FORWARDS, "forwarding answer")?;
        let said = step.inputs.get(PTRACE);
        let Some(ptrace) = said.and_then(|value| PtraceScope::of_value(value)) else {
            return Err(Error::Unsupported {
                module: ID,
                problem: format!(
                    "a step whose ptrace scope is {}, no scope atomos sets, which the planner \
                     does not produce",
                    said.map_or_else(|| "not there".to_owned(), |said| format!("{said:?}"))
                ),
            });
        };
        let Some(mounts) = step.inputs.get("udisks") else {
            return Err(Error::Unsupported {
                module: ID,
                problem: "a step with no udisks answer in it, which the planner does not produce"
                    .to_owned(),
            });
        };

        let seated = answered(step, SEATED, "answer of a seat")?;

        install_kernel_settings(image, step, (forwards, ptrace))?;
        systemd::install(image, ID, &admission(seated))?;
        systemd::install(image, ID, &opening())?;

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

        for masked in MASKED_GENERATORS {
            systemd::mask_generator(image, ID, *masked)?;
        }
        of_systemd_s_package(image)?;
        messages_laid(image)?;
        apt::install(build, &Request::declared(step)?)
    }
}

/// The input that says whether a person sits at the machine, whose presence
/// the USB admission service asks logind ([`admission`]).
const SEATED: &str = "seated";

/// The admission service's runtime directory, under `/run`: the marks of
/// the devices that ended it, what came while the machine was locked, what
/// was there at the lock and the latch, kept until the machine stops.
pub const ADMISSION_RUNTIME: &str = "atomos-hotplug";

/// Of `/sys`, what the kernel's switches of the USB bus are below: every
/// device's and controller's place, which the unit cannot name more
/// narrowly before the machine's controllers are known, and the bus's
/// `drivers_probe`. The program narrows the first to the controllers it
/// finds (`atomos_usb_admission::confinement`). The probe is `usbcore`'s,
/// there only once the module is loaded -- with the machine's first USB
/// controller, never on a machine without one -- so the unit names it with
/// systemd's `-`, as a path that may not be there yet: named bare, a
/// machine without a USB controller fails the unit as it is set up
/// (`226/NAMESPACE`), at every start. A controller that comes later comes
/// with the probe, and ends the service so that its unit starts it again
/// around both (decision 0310, "a controller that comes later").
pub const SWITCHES: &[&str] = &["/sys/devices", "-/sys/bus/usb/drivers_probe"];

/// `usbcore`'s default for devices to come, which only the unit that opens
/// the gates writes: `usbcore`'s too, so named with `-` as the probe is.
pub const USBCORE_DEFAULT: &str = "-/sys/module/usbcore/parameters/authorized_default";

/// What the admission service reads beyond the places it writes, which its
/// `AppArmor` profile allows it: the bus's list of devices, `usbcore`'s and
/// so named with `-` (each entry a link into `/sys/devices`, which it
/// writes), and the kernel's module tables, which say a driver's family.
const ADMISSION_READS: &[&str] = &["-/sys/bus/usb/devices", "/usr/lib/modules"];

/// What the opening reads beyond the places it writes: the bus's list of
/// devices alone; it reads no table.
const OPENING_READS: &[&str] = &["-/sys/bus/usb/devices"];

/// The admission service's memory: a round over the whole bus, the kernel's
/// module tables and logind's connection, with room to spare.
const ADMISSION_MEMORY: &str = "64M";

/// The admission service's tasks: one process of one thread, and room for
/// what systemd's executor holds in the unit's group as it sets the unit
/// up -- beyond the executor and one helper at a time
/// (`atomos_config::layers::HELPED_START`), the first process of its PID
/// namespace's fork (`PrivatePIDs=`), which hands over to its child and
/// counts until PID 1 reaps it. At two, a start's set-up was refused its
/// next fork (attack-r27's run 4: "fork rejected by pids controller", then
/// `status=217/USER` before the program ran), a start lost toward the
/// failure for good that opens every gate.
const ADMISSION_TASKS: u32 = 4;

/// Out of the out-of-memory killer's reach (`OOMScoreAdjust=-1000`): the
/// admission service's end would open what it guards -- its failure for
/// good opens every gate (decision 0310) -- so no person's process may end
/// it by filling the memory. Its own memory stays bounded by its ceiling.
const SPARED: i16 = -1000;

/// The USB admission service (decision 0310): `atomos-hotplug serve`, for
/// the seat `seat0` where a person sits at the machine (`seated`), as root
/// with no capability and no device ([`Root::Peripherals`]). In a network
/// namespace of its own, which the kernel's announcements reach (the
/// coordinator, 2026-12-24 10:05), with netlink for them and local sockets
/// for logind's; of the machine's `/run` it sees the system bus's directory
/// and systemd's socket for its readiness alone -- not the manager's
/// private socket. Started again at once whatever ended it, and on its
/// failure for good the unit that opens every gate is started
/// ([`opening`]); its runtime directory outlasts each run until the
/// machine stops, and the out-of-memory killer passes it over. It starts
/// only where the kernel holds new USB devices ([`USB_HOLDING`]), and
/// before anybody logs in. It stands in the agent layer, what looks after
/// the machine, so that a workload that exhausts its own slice does not
/// reach the gate. It runs under its own `AppArmor` profile, enforced
/// (D-20261230-0038-3): what its manifest says -- its switches written, the
/// bus's devices and the kernel's module tables read, netlink and local
/// sockets -- is all it does.
#[must_use]
pub fn admission(seated: bool) -> Service {
    let arguments: &[&str] = if seated {
        &["serve", "--seat", "seat0"]
    } else {
        &["serve"]
    };
    let mut service = Service::declared(ProgramManifest {
        kind: Kind::Notify,
        user: User::Root(Root::Peripherals),
        restart: Restart::Always,
        netlink: true,
        private_devices: true,
        directories: Directories {
            runtime: vec![ADMISSION_RUNTIME.to_owned()],
            runtime_preserved: Preserved::Yes,
            alone: Alone {
                runtime: true,
                state: false,
            },
            ..Directories::default()
        },
        writable: SWITCHES.iter().map(|path| (*path).to_owned()).collect(),
        readable: ADMISSION_READS
            .iter()
            .map(|path| (*path).to_owned())
            .collect(),
        own_run: Some(Vec::new()),
        oom_score_adjust: Some(SPARED),
        apparmor: Enforcement::Enforced,
        limits: Limits {
            memory: Some(ADMISSION_MEMORY.to_owned()),
            tasks: Some(ADMISSION_TASKS),
            ..Limits::default()
        },
        ..ProgramManifest::new(
            ADMISSION_UNIT,
            "Decide which USB device and interface gets a driver, and when",
        )
        .program(&atomos_programs::HOTPLUG, arguments)
        .reaching(Network::Unix)
    })
    .in_layer(Layer::Agent)
    .at_boot(
        Stage::MultiUser,
        "every new USB device waits for its decision, whether or not a person asks anything",
    );
    service.on_failure = vec![format!("{OPENING_UNIT}.service")];
    service.conditions = vec![(
        "ConditionKernelCommandLine".to_owned(),
        USB_HOLDING.to_owned(),
    )];
    service.before = vec!["systemd-user-sessions.service".to_owned()];
    service
}

/// The unit that opens every gate where the admission service could not
/// run (decision 0310, "What opens the gates"): `atomos-hotplug open`, run
/// to its end as root with no capability, no socket and no device
/// ([`Root::Peripherals`]'s sibling, [`Root::PeripheralsOpening`]),
/// started by systemd once the service failed for good. It writes the
/// switches the service writes and `usbcore`'s default, says on the
/// console too what it did, and starts only where the kernel holds new USB
/// devices. Under its own `AppArmor` profile, enforced, which the one loader
/// of the enforced profiles loads at the machine's start, before the
/// service's ([`admission`]) and whether or not the opening ever runs.
#[must_use]
pub fn opening() -> Service {
    let mut service = Service::declared(ProgramManifest {
        kind: Kind::Oneshot,
        user: User::Root(Root::PeripheralsOpening),
        restart: Restart::Never,
        private_devices: true,
        writable: SWITCHES
            .iter()
            .chain([&USBCORE_DEFAULT])
            .map(|path| (*path).to_owned())
            .collect(),
        readable: OPENING_READS
            .iter()
            .map(|path| (*path).to_owned())
            .collect(),
        own_run: Some(vec![Shown::read(&format!("/run/{ADMISSION_RUNTIME}"))]),
        standard_error: Output::JournalAndConsole,
        apparmor: Enforcement::Enforced,
        ..ProgramManifest::new(
            OPENING_UNIT,
            "Open every USB gate where the admission service could not run",
        )
        .program(&atomos_programs::HOTPLUG, &["open"])
    })
    .in_layer(Layer::Agent);
    service.conditions = vec![(
        "ConditionKernelCommandLine".to_owned(),
        USB_HOLDING.to_owned(),
    )];
    service
}

/// Over each mode's unit, the drop-in that runs its message ([`MESSAGES`]):
/// emergency and rescue mode say what failed and the step a person can
/// take, and invite no login (D-20261226-1715).
fn messages_laid(image: &mut atomos_modulekit::rootfs::Rootfs) -> Result<(), Error> {
    for (unit, runs) in MESSAGES {
        systemd::change(
            image,
            &systemd::Changed {
                unit,
                slice: None,
                name: MESSAGE_DROP_IN,
                because: &[
                    "No login on any console (D-20261226-1715): atomos-init says what",
                    "failed, the version and the step a person can take, and Enter tries",
                    "the start again, in place of systemd-sulogin-shell and its sulogin.",
                ],
                description: None,
                requires: &[],
                after: &[],
                bound_to: &[],
                wants: &[],
                part_of: &[],
                start_before: &[],
                start: runs,
                then: &[],
                credentials: &[],
                environment: &[],
                groups: &[],
                stop: &[],
                reloaded: &[],
                reload_cleared: false,
                logs: None,
            },
        )?;
    }
    Ok(())
}

/// What the hardening lays over systemd's own package, as Debian ships it:
/// what the machine takes from outside its image closed (decision 0337) --
/// its units masked, its credentials imported by none, two Varlink sockets
/// root's alone -- and its early sockets stopped with the machine (roadmap
/// M0.605).
fn of_systemd_s_package(image: &mut Rootfs) -> Result<(), Error> {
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
    for (unit, why) in STOPPED_WITH_THE_MACHINE {
        systemd::stopped_with_the_machine(
            image,
            unit,
            &[
                "Stopped by the machine's stop, its start cancelled where it is still to come",
                "(docs/boot/testd.md, \"Its stops\"):",
                why,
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
    Ok(())
}

/// Each masked generator's link, with why it is masked.
fn masked() -> impl Iterator<Item = (String, &'static str)> {
    MASKED_GENERATORS
        .iter()
        .map(|(generator, why)| (format!("{GENERATORS}/{generator}"), *why))
}

#[cfg(test)]
mod tests {
    use atomos_modulekit::module::Error;
    use atomos_modulekit::step::Step;

    use super::{ENFORCED_PROFILES, ID, laid_loader, loading_step};

    /// Verifies: STD-SEC-77, M4.9 (the coordinator's ruling of 2026-12-30
    /// on simpler-r31 E2). Technique: partition over the step's input.
    /// Oracle: specification.
    ///
    /// The step that lays the profiles' loader names the enforced profiles
    /// and writes the loader's unit alone; run, it lays the one loader of
    /// exactly those; the module's other step lays none; and a step that
    /// names no profile, which the planner does not make, is refused,
    /// naming why.
    #[test]
    fn the_loading_step_lays_the_one_loader_of_the_profiles_it_names() {
        let profiles = [
            "atomos-zfs-arc".to_owned(),
            "atomos-device-vault-kept".to_owned(),
        ];
        let step = loading_step(&profiles).expect("a step for two profiles");
        assert_eq!(
            step.inputs.get(ENFORCED_PROFILES).map(String::as_str),
            Some("atomos-zfs-arc atomos-device-vault-kept")
        );
        let loader = laid_loader(&step)
            .expect("a loader")
            .expect("the step's loader");
        assert_eq!(
            loader.program.argv(),
            [
                "/usr/sbin/apparmor_parser",
                "--replace",
                "--skip-cache",
                "--",
                "/etc/apparmor.d/atomos-device-vault-kept",
                "/etc/apparmor.d/atomos-zfs-arc",
            ]
        );
        assert!(loading_step(&[]).is_none());
        let other = Step::new(ID, "Harden kernel settings", crate::limits::INSTALLS);
        assert!(laid_loader(&other).expect("no loader").is_none());
        let empty = other.with(ENFORCED_PROFILES, "");
        let refused = laid_loader(&empty).err();
        assert!(
            matches!(
                refused,
                Some(Error::Unsupported { ref problem, .. }) if problem.contains("for no profile")
            ),
            "{refused:?}"
        );
    }
}
