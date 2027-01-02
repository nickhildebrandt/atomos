// SPDX-License-Identifier: Apache-2.0

//! `atomos doctor`: this computer held to what it needs as a build host,
//! as the computer `atomos test` runs on and as a target (Q-318, M3.21, M8.12, M15.54, decision
//! 0099), each a role `--for` names alone.
//!
//! **As a build host and as the computer tests run on** it judges every row of the
//! one requirements table ([`atomos_engine::host`]) the build's start and
//! `atomos test` judge too, by the same functions -- the build sandbox
//! proven by setting it up once ([`atomos_engine::sandbox::Sandbox::probe`])
//! -- so it cannot say yes where they say no. A row that refuses and is
//! short exits [`SHORT`]; one that warns is said, and changes nothing.
//!
//! **As a target**, the comparison is the one the installer makes before it writes and a
//! machine's updater before it writes a version
//! ([`atomos_hardware::judged`]): what one of them refuses, the doctor says
//! is missing. Below the minimum it exits with [`SHORT`], the code roadmap
//! M3.42 gives a subject that is wrong; below the recommended level alone
//! each shortfall is a held finding of the catalogue's
//! `below-recommended-*`, said with the configuration's reason where it
//! acknowledged it, as the build's record carries those
//! ([`atomos_config::requirements::Acknowledged`]) -- said as the installer
//! says them. Secure Boot the firmware has and does not enforce is an
//! error of its own, whatever the image: a machine whose firmware starts
//! anything it is given is not the one atomos runs on. Without an image it
//! says what the machine has and nothing else it is held to.
//!
//! With an image, the hardware's rules judge the machine too
//! ([`atomos_hardware::fitness::RULES`]), by what the record says of the
//! configuration: each finding is held as a shortfall of the recommended
//! level is, and what a level or a rule needed and could not judge -- not
//! reported, unread, a virtual machine's host's -- is said once, neutrally,
//! and carried in `--json` as `not_judged`. What the running system's
//! drivers make of the machine's devices ([`atomos_hardware::devices`]) is
//! said beside what it has, and carried in `--json` as `devices`.

use std::path::Path;
use std::process::ExitCode;

use anyhow::{Context as _, Error};
use atomos_config::requirements::Acknowledged;
use atomos_config::warnings::Said;
use atomos_engine::host::{Failing, Outcome, Requirement, Role};
use atomos_hardware::capability::Capability;
use atomos_hardware::cpuid::Processor;
use atomos_hardware::devices::Devices;
use atomos_hardware::fact::Reading;
use atomos_hardware::fitness::{self, Configuration, Image, NotJudged, Running};
use atomos_hardware::inventory::Inventory;
use atomos_hardware::judged::{self, Judgement, Shortfall, not_judged};
use atomos_hardware::requirements::{Bound, Requirements};
use atomos_hardware::sysfs::SecureBoot;
use atomos_output::envelope::{self, Finding};
use atomos_output::{Output, Summary};

use crate::command_line::arguments::{DoctorArguments, DoctorRole};

/// What `atomos doctor` exits with when the machine falls short of the
/// image's minimum, or its firmware does not enforce Secure Boot: what is
/// wrong with the subject, as roadmap M3.42 gives every command, distinct
/// from hardware that could not be read (1).
pub(crate) const SHORT: u8 = 4;

/// `atomos doctor`, with what it is told: what it exits with.
///
/// # Errors
///
/// An image whose record says nothing of its requirements, or hardware that
/// does not read.
pub(crate) fn command(arguments: &DoctorArguments, output: &Output) -> Result<ExitCode, Error> {
    let processor = Processor::detected();
    // The image's record first: one that does not read ends the command
    // before anything of the machine is asked.
    let target = asked(arguments, DoctorRole::Target)
        .then(|| found(arguments, (Path::new("/"), processor.clone())))
        .transpose()?;
    let host = gathered(arguments, &processor)?;
    examined(arguments, target.as_ref(), &host, output)
}

/// Whether `arguments` ask the machine to be held to `role`: the one
/// named; where none is, every role -- or the target alone where an image
/// is named, which is a target's.
fn asked(arguments: &DoctorArguments, role: DoctorRole) -> bool {
    match arguments.role {
        Some(named) => named == role,
        None if arguments.image.is_some() => role == DoctorRole::Target,
        None => true,
    }
}

/// What `build.trust-store` found, as the machine's store of roots
/// `answered` a client made from it: the roots, or why there are none.
fn roots<T, E: std::error::Error>(answered: Result<T, E>) -> Result<String, String> {
    answered
        .map(|_| "the machine's store of roots yields roots".to_owned())
        .map_err(|error| atomos_error::said(&error))
}

/// What this machine is, as the build and test roles `arguments` ask judge
/// it: gathered as the build's start and `atomos test` gather it, the
/// sandbox set up once in the cache's directory, with what the doctor alone
/// asks -- the trust store, the archive, the processor -- besides.
///
/// # Errors
///
/// A cache that cannot be found or made, or a proxy variable that names no
/// proxy.
fn gathered(
    arguments: &DoctorArguments,
    processor: &Processor,
) -> Result<atomos_engine::host::Found, Error> {
    let mut found = atomos_engine::host::Found::default();
    if asked(arguments, DoctorRole::Build) {
        let root = crate::program::cache_root(arguments.cache.as_ref())?;
        std::fs::create_dir_all(&root).with_context(|| format!("making {}", root.display()))?;
        found = atomos_engine::host::at_the_build_start(&root);
        found.probed = Some(crate::build::sandbox_for(&root)?.probe());
        found.trust_store = Some(roots(atomos_cryptography::tls::Client::machine(
            crate::revocation::checked()?,
        )));
        found.network = Some(crate::fetching::archive_reached()?);
        found.processor = Some(
            processor
                .capabilities
                .contains(&Capability::MicroarchitectureLevel),
        );
    }
    if asked(arguments, DoctorRole::Test) {
        let (kvm, firmware) = crate::testing::host();
        found.kvm = Some(kvm);
        found.firmware = Some(firmware);
    }
    Ok(found)
}

/// What the doctor finds of a machine: what it has, what the running
/// system's drivers make of its devices, what the image needs where one is
/// named, with what its record acknowledges of the hardware and says of its
/// configuration and whether it runs, how the machine is judged against
/// it, and each held finding as it is said.
#[derive(Debug)]
struct Found {
    inventory: Inventory,
    devices: Reading<Devices>,
    image: Option<(Requirements, Acknowledged, Configuration, Running)>,
    judgement: Judgement,
    said: Vec<Said>,
}

/// What the doctor finds, as `arguments` ask, of the machine whose root is
/// `root` and whose processor answers as `processor`.
///
/// # Errors
///
/// As [`command`].
fn found(
    arguments: &DoctorArguments,
    (root, processor): (&Path, Processor),
) -> Result<Found, Error> {
    let image = arguments
        .image
        .as_deref()
        .map(|built| {
            let requirements = required(built)?;
            let (acknowledged, configuration) = acknowledged(built)?;
            Ok::<_, anyhow::Error>((
                requirements,
                acknowledged,
                configuration,
                running(root, built),
            ))
        })
        .transpose()?;
    let command_line = atomos_hardware::vulnerability::command_line_under(root);
    let inventory = Inventory::of(root, Some(&command_line), &processor)
        .context("reading this machine's hardware")?;
    let devices = atomos_hardware::devices::read(root);
    let (judgement, said) = image.as_ref().map_or_else(
        Default::default,
        |(requirements, acknowledged, configuration, running)| {
            let image = Image {
                configuration,
                running: *running,
                drivers: &devices,
            };
            // The sockets the build recorded, held to the drivers where the
            // image runs, as the installer holds the settings' (M8.46).
            let judgement = judged::judged(requirements, Some(&image), &inventory)
                .with_named_sockets(&configuration.sockets, &image);
            let said = atomos_config::requirements::said(acknowledged, &judgement);
            (judgement, said)
        },
    );
    Ok(Found {
        inventory,
        devices,
        image,
        judgement,
        said,
    })
}

/// The rows of each role `arguments` ask of the one requirements table,
/// judged by what the machine was found to be, `host`: the build's, then
/// the test's.
fn judged_roles(
    arguments: &DoctorArguments,
    host: &atomos_engine::host::Found,
) -> Vec<(Role, Vec<(&'static Requirement, Outcome)>)> {
    [
        (DoctorRole::Build, Role::Build),
        (DoctorRole::Test, Role::Test),
    ]
    .into_iter()
    .filter(|(asked_for, _)| asked(arguments, *asked_for))
    .map(|(_, role)| (role, atomos_engine::host::role(role, host)))
    .collect()
}

/// The title of a role's table.
const fn titled(role: Role) -> &'static str {
    match role {
        Role::Build => "As a build host",
        Role::Test => "As a test machine",
    }
}

/// A row's state, as the table says it.
fn state(outcome: &Outcome) -> String {
    match outcome {
        Outcome::Held { found } => format!("held: {found}"),
        Outcome::Tight { found } => format!("tight: {found}"),
        Outcome::Short { found } => format!("short: {found}"),
        Outcome::NotAsked => "not asked".to_owned(),
        Outcome::Unreached { step } => format!("not reached: the probe stopped at `{step}`"),
        Outcome::Reserved { row } => format!("not yet judged: roadmap {row}"),
    }
}

/// The rows judged short among `roles` whose failing refuses: what makes
/// the doctor exit [`SHORT`].
fn refusing<'a>(
    roles: &'a [(Role, Vec<(&'static Requirement, Outcome)>)],
) -> impl Iterator<Item = (&'static Requirement, &'a str)> {
    roles.iter().flat_map(|(_, rows)| {
        rows.iter()
            .filter_map(|(requirement, outcome)| match outcome {
                Outcome::Short { found } if requirement.failing == Failing::Refuses => {
                    Some((*requirement, found.as_str()))
                }
                _ => None,
            })
    })
}

/// The rows among `roles` short or tight that refuse nothing, each as the
/// catalogue's `build-host-short` says it: a warning, which leaves the
/// exit code as it is.
fn warned(roles: &[(Role, Vec<(&'static Requirement, Outcome)>)]) -> Vec<String> {
    roles
        .iter()
        .flat_map(|(_, rows)| rows)
        .filter_map(|(requirement, outcome)| match outcome {
            Outcome::Short { .. } if requirement.failing == Failing::Refuses => None,
            Outcome::Short { found } | Outcome::Tight { found } => {
                Some(atomos_engine::host::said(requirement, found))
            }
            _ => None,
        })
        .collect()
}

/// What the doctor `found` said, as `arguments` ask -- the target where it
/// was asked, and the build and test roles' rows judged by `host` -- and
/// what it exits with.
fn examined(
    arguments: &DoctorArguments,
    target: Option<&Found>,
    host: &atomos_engine::host::Found,
    output: &Output,
) -> Result<ExitCode, Error> {
    let roles = judged_roles(arguments, host);
    if arguments.json {
        atomos_output::answer(&answered(&roles, host, target)?);
    } else {
        for (role, rows) in &roles {
            let rows: Vec<[String; 2]> = rows
                .iter()
                .map(|(requirement, outcome)| [requirement.id.to_owned(), state(outcome)])
                .collect();
            output.summary(&table(titled(*role), &rows));
        }
    }
    let mut short = false;
    for (requirement, found) in refusing(&roles) {
        output.error(&atomos_engine::host::said(requirement, found));
    }
    for said in warned(&roles) {
        output.finding(&atomos_config::warnings::BUILD_HOST_SHORT, &said);
    }
    if refusing(&roles).next().is_some() {
        short = true;
        output.note(&format!(
            "the machine falls short of a requirement the build or the test refuses without: it \
             exits with {SHORT}"
        ));
    }
    if let Some(found) = target {
        short |= held_as_a_target(arguments, found, output);
    }
    Ok(if short {
        ExitCode::from(SHORT)
    } else {
        ExitCode::SUCCESS
    })
}

/// The machine as a target, `found`, said as `arguments` ask: whether it
/// falls short.
fn held_as_a_target(arguments: &DoctorArguments, found: &Found, output: &Output) -> bool {
    let requirements = found
        .image
        .as_ref()
        .map(|(requirements, _, _, _)| requirements);
    if !arguments.json {
        let mut rows = found.inventory.rows();
        rows.push(driverless(&found.devices));
        output.summary(&table("As a target", &rows));
        match requirements {
            Some(requirements) => {
                output.summary(&table(crate::build::NEEDS, &requirements.rows()));
            }
            None => output.note(
                "no image is named, so the machine is held to nothing but Secure Boot: `--image` \
                 names the build whose record says what it needs",
            ),
        }
    }
    if let Some(said) = not_judged(&found.judgement.not_judged) {
        output.note(&said);
    }
    crate::reading::warned(output, &found.said);
    let unenforced = unenforced(found.inventory.secure_boot);
    if let Some(why) = &unenforced {
        output.finding(&atomos_config::warnings::SECURE_BOOT_NOT_ENFORCED, why);
    }
    let refuses = found.judgement.refuses();
    if refuses {
        for shortfall in found.judgement.below(Bound::Minimum) {
            output.finding(
                &atomos_config::warnings::BELOW_IMAGE_MINIMUM,
                &shortfall.to_string(),
            );
        }
        output.note(&format!(
            "the machine falls short of the image's minimum, which the installer and every \
             update refuse: it exits with {SHORT}"
        ));
    }
    refuses || unenforced.is_some()
}

/// The row of the devices the running system has no driver for: each as a
/// person finds it, `none` where every device of a function a
/// configuration may use has one, and why not where it is not known.
fn driverless(devices: &Reading<Devices>) -> [String; 2] {
    let said = match (devices.known(), devices.why_not()) {
        (Some(devices), _) if devices.driverless.is_empty() => "none".to_owned(),
        (Some(devices), _) => devices
            .driverless
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", "),
        (None, why) => why.unwrap_or_default(),
    };
    ["Without a driver".to_owned(), said]
}

/// What is wrong with Secure Boot in the state `state`: nothing where the
/// firmware enforces it, or has none -- which the image's minimum, where
/// one is named, says is short.
fn unenforced(state: SecureBoot) -> Option<String> {
    let settings = atomos_terms::FIRMWARE_SETTINGS;
    match state {
        SecureBoot::On | SecureBoot::Absent => None,
        SecureBoot::Off => Some(format!(
            "Secure Boot is off: the firmware starts whatever it is given, with whatever command \
             line a boot entry hands it, and nothing holds the machine to atomos's signed images \
             -- turn it on in the {settings}"
        )),
        SecureBoot::SetupMode => Some(format!(
            "Secure Boot is in setup mode: the firmware holds no platform key, starts whatever it \
             is given, and lets anybody enrol their own keys -- enrol the project's (`atomos \
             install` says how), or leave setup mode in the {settings}"
        )),
    }
}

/// Whether the build at `built` is the system that runs on the machine
/// whose root is `root`: only where the running system's identity -- the
/// `IMAGE_ID` and `IMAGE_VERSION` of its own `/usr/lib/os-release`, which
/// the build wrote and dm-verity verifies -- is the configuration and
/// the version the build's record names. Anything else is another system,
/// an identity that is not known among it: never guessed from what the
/// image takes ([`Running`]).
pub(crate) fn running(root: &Path, built: &Path) -> Running {
    let machine = atomos_update::machine::Machine::under(root);
    let runs = machine.named().ok().zip(machine.version().ok());
    let was_built = record(built).ok().and_then(|(_, record)| {
        atomos_engine::manifest::named(&record).zip(atomos_engine::manifest::version(&record))
    });
    match (runs, was_built) {
        (Some((name, version)), Some((built_name, built_version)))
            if name == built_name && version == built_version =>
        {
            Running::TheImage
        }
        _ => Running::Another,
    }
}

/// The record the build at `built` -- its UKI, as `atomos install --image`
/// and `atomos publish` take it -- wrote beside it.
fn record(built: &Path) -> Result<(std::path::PathBuf, String), Error> {
    let at = built.with_extension("manifest.json");
    let record =
        std::fs::read_to_string(&at).with_context(|| format!("reading {}", at.display()))?;
    Ok((at, record))
}

/// What the build at `built` needs of a machine, as the record beside it
/// says: the one reading of it the installer, the publication and the
/// doctor share.
///
/// # Errors
///
/// A record that does not read, or one that says nothing of what the image
/// needs: a build of another atomos.
pub(crate) fn required(built: &Path) -> Result<Requirements, Error> {
    let (at, record) = record(built)?;
    atomos_engine::manifest::requirements(&record).with_context(|| {
        format!(
            "{} says nothing of what the image needs of a machine's hardware: build the \
             machine again with this atomos",
            at.display()
        )
    })
}

/// How the build at `built` says a held finding of the hardware's is told
/// so, and what its configuration says the hardware's rules apply by, as
/// the record beside it carries them.
///
/// # Errors
///
/// A record that does not read, or one that does not say both.
pub(crate) fn acknowledged(built: &Path) -> Result<(Acknowledged, Configuration), Error> {
    let (at, record) = record(built)?;
    let acknowledged = atomos_engine::manifest::acknowledged(&record);
    acknowledged
        .zip(atomos_engine::manifest::configuration(&record))
        .with_context(|| {
            format!(
                "{} says nothing of what the configuration acknowledges of the hardware, or of \
                 what the hardware's rules apply by: build the machine again with this atomos",
                at.display()
            )
        })
}

/// What the build at `built` needs of a machine, as the record beside it
/// says it ([`required`], [`acknowledged`]): what an installation holds a
/// machine to (decision 0099), the image's own word rather than the
/// configuration's as it is now -- the hardware's rules judging by what its
/// configuration says, and by whether it is what runs on this machine
/// ([`running`]).
///
/// # Errors
///
/// A record that does not read, or one that says neither.
pub(crate) fn needs(built: &Path) -> Result<atomos_installer::installation::Needs, Error> {
    let (acknowledged, configuration) = acknowledged(built)?;
    Ok(atomos_installer::installation::Needs {
        requirements: required(built)?,
        acknowledged: judged::Acknowledged::of(acknowledged.reasons.keys()),
        configuration,
        running: running(Path::new("/"), built),
    })
}

/// A summary of `rows`, a dimension a row, under `title`.
fn table(title: &str, rows: &[[String; 2]]) -> Summary {
    let mut summary = Summary::new(title);
    for row in rows {
        summary.row(row.clone());
    }
    summary
}

/// What the doctor found of a target: what the machine has, what the
/// running system's drivers make of its devices, what the image needs where
/// one is named (`null` where none is), every shortfall, every finding of
/// the hardware's rules, and what could not be judged.
#[derive(serde::Serialize)]
struct Examined<'a> {
    machine: &'a Inventory,
    devices: &'a Reading<Devices>,
    requirements: Option<&'a Requirements>,
    shortfalls: &'a [Shortfall],
    raised: &'a [fitness::Finding],
    not_judged: &'a [NotJudged],
}

/// A row of the requirements table, as `--json` says it: its id, when it
/// runs, what failing it does, and its state with what was found.
#[derive(serde::Serialize)]
struct Row<'a> {
    id: &'static str,
    runs: atomos_engine::host::Runs,
    failing: Failing,
    #[serde(flatten)]
    outcome: &'a Outcome,
    /// Where the probe failed, beside the sandbox's rows its step is short
    /// of.
    #[serde(skip_serializing_if = "Option::is_none")]
    refused: Option<atomos_engine::host::Refused>,
}

/// What the doctor found, role by role: each role asked a member, the
/// others absent.
#[derive(serde::Serialize)]
struct Answered<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    build: Option<Vec<Row<'a>>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    test: Option<Vec<Row<'a>>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    target: Option<Examined<'a>>,
}

/// The answer `--json` writes of what the doctor found, in the one
/// envelope of every answer (roadmap M3.19): each role's rows by their ids,
/// and the target as it found it, as its result; what it said of the
/// target beside it as its findings, each with the configuration's reason
/// where it acknowledged it.
///
/// # Errors
///
/// Where the answer does not serialise: said, never an empty answer.
fn answered(
    roles: &[(Role, Vec<(&'static Requirement, Outcome)>)],
    host: &atomos_engine::host::Found,
    target: Option<&Found>,
) -> Result<String, Error> {
    let warned = warned(roles);
    let findings: Vec<Finding<'_>> = warned
        .iter()
        .map(|said| Finding {
            entry: &atomos_config::warnings::BUILD_HOST_SHORT,
            subject: None,
            severity: None,
            text: said,
            because: None,
        })
        .chain(
            target
                .map_or(&[][..], |found| found.said.as_slice())
                .iter()
                .map(|said| Finding {
                    entry: said.warning.entry,
                    subject: said.warning.subject.as_deref(),
                    severity: said.warning.severity,
                    text: &said.warning.text,
                    because: said.because.as_deref(),
                }),
        )
        .collect();
    let rows = |wanted: Role| {
        roles
            .iter()
            .find(|(role, _)| *role == wanted)
            .map(|(_, rows)| {
                rows.iter()
                    .map(|(requirement, outcome)| Row {
                        id: requirement.id,
                        runs: requirement.runs,
                        failing: requirement.failing,
                        outcome,
                        refused: atomos_engine::host::refused(requirement, host),
                    })
                    .collect()
            })
    };
    let result = Answered {
        build: rows(Role::Build),
        test: rows(Role::Test),
        target: target.map(|found| Examined {
            machine: &found.inventory,
            devices: &found.devices,
            requirements: found
                .image
                .as_ref()
                .map(|(requirements, _, _, _)| requirements),
            shortfalls: &found.judgement.shortfalls,
            raised: &found.judgement.findings,
            not_judged: &found.judgement.not_judged,
        }),
    };
    envelope::written(&result, &findings).context("writing the answer as JSON")
}

/// A machine's hardware held until the configuration acknowledges what it
/// raises, as a diagnostic: what the refusal says, and the block that
/// acknowledges every finding it holds the machine by, to copy into the
/// machine's file -- the one block a held finding's refusal writes
/// ([`atomos_config::warnings::Stopped::block`]), laid out as it is written,
/// never wrapped into the sentence (CONTRIBUTING.md section 6b, "A message
/// keeps its shape"). None for a refusal no acknowledgement answers, which is
/// said whole.
pub(crate) fn unacknowledged(
    held: &atomos_hardware::judged::Unmet,
) -> Option<atomos_output::Diagnostic> {
    let atomos_hardware::judged::Unmet::Unacknowledged {
        shortfalls,
        findings,
    } = held
    else {
        return None;
    };
    let stopped = atomos_config::warnings::Stopped {
        path: String::new(),
        in_the_project: false,
        stops: shortfalls
            .iter()
            .map(atomos_config::requirements::below_recommended)
            .chain(
                findings
                    .iter()
                    .filter_map(atomos_config::requirements::of_finding),
            )
            .map(|warning| atomos_config::warnings::Stop {
                warning,
                in_the_project: false,
                lapsed: None,
            })
            .collect(),
        listed: None,
    };
    let mut diagnostic = atomos_output::Diagnostic::new(held.to_string());
    for told in stopped.told() {
        diagnostic.said(told);
    }
    diagnostic.block(atomos_output::Verbatim::new(&stopped.block()));
    Some(diagnostic)
}

#[cfg(test)]
pub(crate) mod tests {
    use std::path::{Path, PathBuf};
    use std::process::ExitCode;

    use atomos_config::requirements::Acknowledged;
    use atomos_hardware::capability::Capability;
    use atomos_hardware::cpuid::Processor;
    use atomos_hardware::fitness::{Image, Running};
    use atomos_hardware::inventory::Inventory;
    use atomos_hardware::requirements::{Level, Requirements};
    use atomos_hardware::sysfs::SecureBoot;
    use atomos_uefi_identifiers::Variable;
    use atomos_uefi_variables::{Attributes, Value, Variables};

    use super::{
        SHORT, answered, driverless, examined, found, judged_roles, required, running, unenforced,
    };
    use crate::command_line::arguments::{DoctorArguments, DoctorRole};

    const GIB: u64 = 1 << 30;

    /// A machine's kernel as it says the machine's hardware, under `root`:
    /// `blocks` of memory of 128 MiB, one processor, UEFI enforcing Secure
    /// Boot, a TPM 2.0 and a disk of 64 GiB.
    pub(crate) fn a_machine(root: &Path, blocks: u32) {
        let put = |path: &str, contents: &[u8]| {
            let at = root.join(path);
            std::fs::create_dir_all(at.parent().expect("a parent")).expect("made");
            std::fs::write(at, contents).expect("written");
        };
        put("sys/devices/system/cpu/online", b"0\n");
        put("sys/devices/system/memory/block_size_bytes", b"8000000\n");
        for block in 0..blocks {
            put(
                &format!("sys/devices/system/memory/memory{block}/online"),
                b"1\n",
            );
        }
        put("sys/class/tpm/tpm0/tpm_version_major", b"2\n");
        secure_boot(root, SecureBoot::On);
        put("sys/block/vda/device/vendor", b"0x1af4\n");
        put("sys/block/vda/size", b"134217728\n");
        put("sys/block/vda/removable", b"0\n");
        atomos_testkit::disks::plain_queue(root, "sys/block/vda");
        // The command line its kernel was started with, which a flaw the
        // kernel says unmitigated is read beside.
        put("proc/cmdline", b"BOOT_IMAGE=/vmlinuz quiet\n");
    }

    /// The firmware under `root` with Secure Boot in `state`, as its two
    /// variables say it: four bytes of attributes and one of data each.
    pub(crate) fn secure_boot(root: &Path, state: SecureBoot) {
        let (enforced, setup) = match state {
            SecureBoot::Absent => (None, None),
            SecureBoot::SetupMode => (Some(0), Some(1)),
            SecureBoot::Off => (Some(0), Some(0)),
            SecureBoot::On => (Some(1), Some(0)),
        };
        let variables = Variables::under(root);
        std::fs::create_dir_all(variables.place()).expect("made");
        for (variable, data) in [Variable::SECURE_BOOT, Variable::SETUP_MODE]
            .iter()
            .zip([enforced, setup])
        {
            let at = variables.file(variable);
            match data {
                Some(data) => {
                    let value = Value::new(
                        Attributes::BOOTSERVICE_ACCESS | Attributes::RUNTIME_ACCESS,
                        vec![data],
                    );
                    std::fs::write(at, value.bytes()).expect("written");
                }
                None => {
                    let _ = std::fs::remove_file(at);
                }
            }
        }
    }

    /// What a processor of x86-64-v3 with AES-NI answers, a machine of its
    /// own's.
    pub(crate) fn processor() -> Processor {
        Processor {
            capabilities: [Capability::MicroarchitectureLevel, Capability::Aes].into(),
            ..Processor::default()
        }
    }

    /// A build at `uki` whose record says `requirements`, and the reasons
    /// its configuration acknowledged the hardware's findings with,
    /// `acknowledged`: as a build writes it
    /// ([`crate::slot::tests::a_record`]), and where either is none, that
    /// part taken out of it.
    fn a_build(
        uki: &Path,
        requirements: Option<&Requirements>,
        acknowledged: Option<&Acknowledged>,
    ) {
        let begun = crate::slot::tests::a_record_of("machine");
        let record = atomos_engine::manifest::Manifest {
            requirements: requirements.cloned().unwrap_or_default(),
            hardware_warnings: acknowledged
                .cloned()
                .unwrap_or(begun.hardware_warnings.clone()),
            ..begun
        };
        let mut record: atomos_json::Value = atomos_json::from_str(&record.json()).expect("JSON");
        for (field, said) in [
            ("requirements", requirements.is_some()),
            ("hardware_warnings", acknowledged.is_some()),
            ("hardware_configuration", acknowledged.is_some()),
        ] {
            if !said && let Some(fields) = record.as_object_mut() {
                fields.remove(field);
            }
        }
        std::fs::write(uki.with_extension("manifest.json"), record.to_string()).expect("record");
    }

    fn needing(memory: u64, recommended_cores: u32) -> Requirements {
        Requirements::new(
            &Level {
                boot: GIB / 4,
                memory,
                cores: 1,
                capabilities: [Capability::MicroarchitectureLevel].into(),
                ..Level::default()
            },
            &Level {
                cores: recommended_cores,
                ..Level::default()
            },
        )
    }

    /// The configuration's acknowledgements of the hardware's findings: the
    /// processors' one, or none.
    fn acknowledging(acknowledged: bool) -> Acknowledged {
        Acknowledged {
            reasons: if acknowledged {
                [(
                    "below-recommended-processors".to_owned(),
                    "a gateway of a household".to_owned(),
                )]
                .into()
            } else {
                std::collections::BTreeMap::new()
            },
        }
    }

    fn told(image: Option<PathBuf>, json: bool) -> DoctorArguments {
        DoctorArguments {
            image,
            json,
            role: Some(DoctorRole::Target),
            cache: None,
        }
    }

    /// The doctor as a target alone, on `machine`: what it exits with.
    fn as_a_target(
        arguments: &DoctorArguments,
        machine: (&Path, Processor),
        output: &atomos_output::Output,
    ) -> Result<ExitCode, anyhow::Error> {
        let target = found(arguments, machine)?;
        examined(
            arguments,
            Some(&target),
            &atomos_engine::host::Found::default(),
            output,
        )
    }

    #[test]
    fn a_machine_that_carries_the_image_passes_and_one_below_it_exits_short() {
        let directory = tempfile::tempdir().expect("directory");
        let root = directory.path().join("root");
        a_machine(&root, 16);
        let machine = || (root.as_path(), processor());
        let uki = directory.path().join("machine.efi");
        let output = atomos_output::Output::new(false);
        a_build(&uki, Some(&needing(GIB, 1)), Some(&acknowledging(false)));
        let code =
            as_a_target(&told(Some(uki.clone()), false), machine(), &output).expect("examined");
        assert_eq!(code, ExitCode::SUCCESS);
        // Twice the memory it has: short of the minimum.
        a_build(
            &uki,
            Some(&needing(4 * GIB, 8)),
            Some(&acknowledging(false)),
        );
        let code =
            as_a_target(&told(Some(uki.clone()), true), machine(), &output).expect("examined");
        assert_eq!(code, ExitCode::from(SHORT));
        // No image: what it has, held to nothing but Secure Boot.
        let code = as_a_target(&told(None, false), machine(), &output).expect("examined");
        assert_eq!(code, ExitCode::SUCCESS);
        // Below the recommended level alone: held, said, and it passes --
        // the installer is the one that refuses to write it.
        a_build(&uki, Some(&needing(GIB, 8)), Some(&acknowledging(false)));
        let code = as_a_target(&told(Some(uki), false), machine(), &output).expect("examined");
        assert_eq!(code, ExitCode::SUCCESS);
        // Secure Boot the firmware has and does not enforce: short, whatever
        // the image; and one without it, judged by the image alone.
        for (state, code) in [
            (SecureBoot::Off, ExitCode::from(SHORT)),
            (SecureBoot::SetupMode, ExitCode::from(SHORT)),
            (SecureBoot::Absent, ExitCode::SUCCESS),
        ] {
            secure_boot(&root, state);
            let examined = as_a_target(&told(None, false), machine(), &output).expect("examined");
            assert_eq!(examined, code, "{state}");
        }
    }

    #[test]
    fn secure_boot_not_enforced_is_said_with_what_to_do() {
        assert_eq!(unenforced(SecureBoot::On), None);
        assert_eq!(unenforced(SecureBoot::Absent), None);
        let off = unenforced(SecureBoot::Off).expect("off");
        assert!(
            off.starts_with("Secure Boot is off")
                && off.ends_with("turn it on in the firmware settings"),
            "{off}"
        );
        let setup = unenforced(SecureBoot::SetupMode).expect("setup mode");
        assert!(
            setup.contains("enrol the project's")
                && setup.ends_with("leave setup mode in the firmware settings"),
            "{setup}"
        );
    }

    #[test]
    fn a_record_without_requirements_or_acknowledgements_and_hardware_that_does_not_read_are_errors()
     {
        let directory = tempfile::tempdir().expect("directory");
        let uki = directory.path().join("machine.efi");
        let why = atomos_error::said(required(&uki).expect_err("no record").as_ref());
        assert!(why.starts_with("reading "), "{why}");
        a_build(&uki, None, None);
        let why = atomos_error::said(required(&uki).expect_err("no requirements").as_ref());
        assert!(
            why.ends_with("build the machine again with this atomos"),
            "{why}"
        );
        let root = directory.path().join("root");
        a_machine(&root, 16);
        a_build(&uki, Some(&needing(GIB, 1)), None);
        let why =
            found(&told(Some(uki), false), (&root, processor())).expect_err("no acknowledgements");
        assert!(
            atomos_error::said(why.as_ref())
                .contains("says nothing of what the configuration acknowledges of the hardware"),
            "{why}"
        );
        let output = atomos_output::Output::new(false);
        let error = as_a_target(
            &told(None, false),
            (&directory.path().join("nothing"), processor()),
            &output,
        )
        .expect_err("no hardware");
        assert_eq!(error.to_string(), "reading this machine's hardware");
    }

    #[test]
    fn the_answer_carries_the_machine_the_requirements_every_shortfall_and_each_reason() {
        // Requirement: doctor's `--json` answer is the one envelope, its
        // warnings findings in the catalogue's one shape (roadmap M3.19,
        // decision 0154). Technique: partition -- acknowledged, not, and
        // no image named. Oracle: the envelope's specification.
        let directory = tempfile::tempdir().expect("directory");
        let root = directory.path().join("root");
        a_machine(&root, 8);
        let uki = directory.path().join("machine.efi");
        // A gibibyte against two at the minimum; one processor against four
        // recommended, which the configuration acknowledges.
        a_build(&uki, Some(&needing(2 * GIB, 4)), Some(&acknowledging(true)));
        let examined = found(&told(Some(uki.clone()), true), (&root, processor())).expect("found");
        assert_eq!(examined.said.len(), 1);
        assert_eq!(
            examined.said[0].because.as_deref(),
            Some("a gateway of a household")
        );
        assert_eq!(
            examined.said[0].warning.entry.kind,
            atomos_catalogue::Kind::Held
        );
        let text = answered(&[], &atomos_engine::host::Found::default(), Some(&examined))
            .expect("written");
        let answer: atomos_json::Value = atomos_json::from_str(&text).expect("json");
        assert!(answer.get("version").is_none(), "no version before 1.0");
        assert_eq!(answer["result"]["target"]["machine"]["cores"], 1);
        assert_eq!(answer["result"]["target"]["machine"]["secure_boot"], "on");
        assert_eq!(
            answer["result"]["target"]["requirements"]["minimum"]["memory"],
            2 * GIB
        );
        let shortfalls = answer["result"]["target"]["shortfalls"]
            .as_array()
            .expect("shortfalls");
        assert_eq!(shortfalls.len(), 2, "{text}");
        assert_eq!(shortfalls[0]["dimension"], "memory");
        assert_eq!(shortfalls[0]["bound"], "minimum");
        let finding = &answer["findings"][0];
        assert_eq!(finding["id"], "below-recommended-processors");
        assert_eq!(finding["kind"], "held until acknowledged");
        assert_eq!(finding["text"], examined.said[0].warning.text);
        assert_eq!(finding["because"], "a gateway of a household");
        // Its severity as the risk analysis weighed it, absent where it did
        // not: a missing member reads as null.
        assert_eq!(
            finding["severity"],
            examined.said[0]
                .warning
                .severity
                .map_or(atomos_json::Value::Null, |severity| severity.word().into())
        );
        assert!(text.ends_with("}\n"));
        // Unacknowledged: no reason carried.
        a_build(
            &uki,
            Some(&needing(2 * GIB, 4)),
            Some(&acknowledging(false)),
        );
        let examined = found(&told(Some(uki), true), (&root, processor())).expect("found");
        let text = answered(&[], &atomos_engine::host::Found::default(), Some(&examined))
            .expect("written");
        let answer: atomos_json::Value = atomos_json::from_str(&text).expect("json");
        assert_eq!(
            answer["findings"][0]["id"], "below-recommended-processors",
            "{text}"
        );
        assert!(answer["findings"][0].get("because").is_none(), "{text}");
        // No image: nothing needed, nothing short.
        let none = answered(
            &[],
            &atomos_engine::host::Found::default(),
            Some(&found(&told(None, true), (&root, processor())).expect("found")),
        )
        .expect("written");
        assert!(none.contains("\"requirements\": null"), "{none}");
        assert!(none.contains("\"shortfalls\": []"), "{none}");
    }

    /// A machine found as a build and a test machine, each row in a state
    /// of its own: the sandbox held, the ids held, the room tight, memory
    /// short (a warning), the clock held, the trust store held, the archive
    /// unanswered (a warning), the processor held; KVM short (a refusal),
    /// the firmware held.
    fn a_host() -> atomos_engine::host::Found {
        atomos_engine::host::Found {
            probed: Some(atomos_engine::sandbox::Probed {
                failed: None,
                granularity: Some(std::time::Duration::from_nanos(1)),
            }),
            space: Some(("/cache".to_owned(), 5_000_000_000)),
            memory: Some(1_000_000_000),
            clock: Some(true),
            trust_store: Some(Ok("the machine's store of roots yields roots".to_owned())),
            network: Some(vec![atomos_engine::host::Reached {
                address: "http://deb.debian.org/debian/dists/trixie/InRelease".to_owned(),
                through: Some("http://proxy.example:3128".to_owned()),
                refused: Some("no answer".to_owned()),
            }]),
            processor: Some(true),
            kvm: Some(atomos_engine::host::Kvm {
                refused: Some("Permission denied (os error 13)".to_owned()),
                virtual_machine: true,
                in_the_group: false,
            }),
            firmware: Some(Vec::new()),
        }
    }

    /// Requirement: `build.trust-store` says the store yields roots, or
    /// why it does not, whole (M15.54 B3, §5d rule 39). Technique: the
    /// client's answer injected, both ways. Oracle: the row's text, and
    /// the cause under the error said with it.
    #[test]
    fn the_trust_store_is_said_as_its_client_answered() {
        assert_eq!(
            super::roots(Ok::<(), std::io::Error>(())),
            Ok("the machine's store of roots yields roots".to_owned())
        );
        let none = std::io::Error::other("no certificate in /etc/ssl/certs");
        assert_eq!(
            super::roots(Err::<(), _>(none)),
            Err("no certificate in /etc/ssl/certs".to_owned())
        );
    }

    fn as_role(role: Option<DoctorRole>, json: bool) -> DoctorArguments {
        DoctorArguments {
            image: None,
            json,
            role,
            cache: None,
        }
    }

    /// Requirement: `--json` answers each role asked with its rows by
    /// their ids and states, when each runs and what failing it does, the
    /// rows short that do not refuse said as the catalogue's operational
    /// `build-host-short`, and leaves the other roles out (M15.54 B3;
    /// build-host §5: the matrix asserts on ids, never on text; decision
    /// 0154: what one operation met is operational). Technique: the
    /// doctor's own judging of a machine found in every state a row has --
    /// a real run's answers are held in `tests/says.rs`. Oracle: the
    /// envelope (M3.19), the requirements table's ids and each row's state
    /// as [`a_host`] makes it.
    #[test]
    fn each_role_asked_is_answered_with_its_rows_by_their_ids() {
        let host = a_host();
        for (role, wanted, states) in [
            (
                DoctorRole::Build,
                "build",
                &[
                    ("build.not-root", "reserved"),
                    ("build.sandbox", "held"),
                    ("build.subordinate-ids", "held"),
                    ("build.space", "tight"),
                    ("build.memory", "short"),
                    ("build.clock", "held"),
                    ("build.trust-store", "held"),
                    ("build.network", "short"),
                    ("build.threads", "reserved"),
                    ("host.cpu", "held"),
                ][..],
            ),
            (
                DoctorRole::Test,
                "test",
                &[("test.kvm", "short"), ("test.firmware", "held")][..],
            ),
        ] {
            let text = answered(
                &judged_roles(&as_role(Some(role), true), &host),
                &host,
                None,
            )
            .expect("written");
            let answer: atomos_json::Value = atomos_json::from_str(&text).expect("json");
            let rows: Vec<(&str, &str)> = answer["result"][wanted]
                .as_array()
                .expect("the role's rows")
                .iter()
                .map(|row| {
                    (
                        row["id"].as_str().expect("an id"),
                        row["state"].as_str().expect("a state"),
                    )
                })
                .collect();
            assert_eq!(rows, states, "{text}");
            assert_eq!(
                answer["result"].as_object().map(atomos_json::Map::len),
                Some(1),
                "{text}"
            );
            let findings = answer["findings"].as_array().expect("findings");
            let short = states
                .iter()
                .filter(|(id, state)| {
                    let refuses = atomos_engine::host::requirement(id)
                        .is_some_and(|row| row.failing == atomos_engine::host::Failing::Refuses);
                    *state == "tight" || (*state == "short" && !refuses)
                })
                .count();
            assert_eq!(findings.len(), short, "{text}");
            for finding in findings {
                assert_eq!(finding["id"], "build-host-short", "{text}");
                assert_eq!(finding["kind"], "operational", "{text}");
            }
        }
        // Every role: the build's and the test's rows, in the table's order.
        let every = judged_roles(&as_role(None, true), &host);
        let answer: atomos_json::Value =
            atomos_json::from_str(&answered(&every, &host, None).expect("written")).expect("json");
        let ids: Vec<&str> = answer["result"]["build"]
            .as_array()
            .expect("build")
            .iter()
            .chain(answer["result"]["test"].as_array().expect("test"))
            .map(|row| row["id"].as_str().expect("an id"))
            .collect();
        let table: Vec<&str> = atomos_engine::host::REQUIREMENTS
            .iter()
            .map(|row| row.id)
            .collect();
        assert_eq!(ids, table);
        assert!(answer["result"].get("target").is_none());
    }

    /// Requirement: a short row that refuses exits 4, one that warns does
    /// not change the exit code (M3.42, build-host §5). Technique: state
    /// transition -- KVM short, then held. Oracle: M3.42's codes.
    #[test]
    fn a_requirement_that_refuses_exits_short_and_one_that_warns_does_not() {
        let output = atomos_output::Output::new(false);
        let mut host = a_host();
        let code = examined(&as_role(None, false), None, &host, &output).expect("examined");
        assert_eq!(code, ExitCode::from(SHORT));
        // The build's rows alone: the room tight, the memory and the
        // archive short, each a warning.
        let code = examined(
            &as_role(Some(DoctorRole::Build), false),
            None,
            &host,
            &output,
        )
        .expect("examined");
        assert_eq!(code, ExitCode::SUCCESS);
        host.kvm = Some(atomos_engine::host::Kvm {
            refused: None,
            virtual_machine: false,
            in_the_group: true,
        });
        let code = examined(&as_role(Some(DoctorRole::Test), true), None, &host, &output)
            .expect("examined");
        assert_eq!(code, ExitCode::SUCCESS);
        // The sandbox refused: short.
        host.probed = Some(atomos_engine::sandbox::Probed {
            failed: Some(atomos_engine::sandbox::Failed {
                step: atomos_engine::sandbox::Step::Overlay,
                errno: Some(22),
                said: "the overlay was refused".to_owned(),
                causes: Vec::new(),
            }),
            granularity: None,
        });
        let code = examined(
            &as_role(Some(DoctorRole::Build), false),
            None,
            &host,
            &output,
        )
        .expect("examined");
        assert_eq!(code, ExitCode::from(SHORT));
        // ... and `--json` says where, beside the row it is short of alone.
        let roles = judged_roles(&as_role(Some(DoctorRole::Build), true), &host);
        let answer: atomos_json::Value =
            atomos_json::from_str(&answered(&roles, &host, None).expect("written")).expect("json");
        let rows = answer["result"]["build"].as_array().expect("build");
        let sandbox = rows
            .iter()
            .find(|row| row["id"] == "build.sandbox")
            .expect("the row");
        assert_eq!(sandbox["state"], "short");
        assert_eq!(sandbox["refused"]["step"], "overlay");
        assert_eq!(sandbox["refused"]["errno"], "EINVAL");
        assert_eq!(sandbox["refused"]["causes"], atomos_json::json!([]));
        let ids = rows
            .iter()
            .find(|row| row["id"] == "build.subordinate-ids")
            .expect("the row");
        assert!(ids.get("refused").is_none(), "{ids}");
    }

    /// Requirement: `--for` names one role alone; none names every role,
    /// and `--image`, a target's image, the target alone (M15.54 B3).
    /// Technique: decision table over role and image. Oracle: the
    /// argument's documentation.
    #[test]
    fn a_role_named_is_asked_alone_and_an_image_asks_the_target() {
        let telling = |role, image: Option<&str>| DoctorArguments {
            image: image.map(PathBuf::from),
            ..as_role(role, false)
        };
        let asked_of = |arguments: &DoctorArguments| {
            [DoctorRole::Build, DoctorRole::Test, DoctorRole::Target]
                .into_iter()
                .filter(|role| super::asked(arguments, *role))
                .collect::<Vec<_>>()
        };
        assert_eq!(
            asked_of(&telling(None, None)),
            [DoctorRole::Build, DoctorRole::Test, DoctorRole::Target]
        );
        assert_eq!(
            asked_of(&telling(None, Some("gw.efi"))),
            [DoctorRole::Target]
        );
        for role in [DoctorRole::Build, DoctorRole::Test, DoctorRole::Target] {
            assert_eq!(asked_of(&telling(Some(role), None)), [role]);
        }
        // `--image` names the target: no other role goes with it.
        let refused = crate::command_line::command()
            .try_get_matches_from(["atomos", "doctor", "--image", "gw.efi", "--for", "build"])
            .expect_err("refused");
        assert_eq!(refused.kind(), clap::error::ErrorKind::ArgumentConflict);
    }

    /// Requirement: each state of a row is said in the table (B3).
    /// Technique: partition over the states. Oracle: the table's words.
    #[test]
    fn every_state_of_a_row_is_said() {
        use atomos_engine::host::Outcome;
        let found = || "found".to_owned();
        assert_eq!(
            super::state(&Outcome::Held { found: found() }),
            "held: found"
        );
        assert_eq!(
            super::state(&Outcome::Tight { found: found() }),
            "tight: found"
        );
        assert_eq!(
            super::state(&Outcome::Short { found: found() }),
            "short: found"
        );
        assert_eq!(super::state(&Outcome::NotAsked), "not asked");
        assert_eq!(
            super::state(&Outcome::Unreached { step: "namespaces" }),
            "not reached: the probe stopped at `namespaces`"
        );
        assert_eq!(
            super::state(&Outcome::Reserved { row: "M15.55" }),
            "not yet judged: roadmap M15.55"
        );
    }

    #[test]
    fn the_answer_carries_what_the_rules_raised_and_what_they_did_not_judge() {
        // Requirement: D-20261224-0220 -- `--json` carries the rules'
        // findings as `raised` and what they could not judge as
        // `not_judged`; a fact that could not be read is warned of
        // (`hardware-unread`), never a neutral line. Technique: partition
        // over the flaws not listed, listed, and unreadable. Oracle: the
        // envelope's specification and decision 0308.
        let directory = tempfile::tempdir().expect("directory");
        let root = directory.path().join("root");
        a_machine(&root, 8);
        let uki = directory.path().join("machine.efi");
        a_build(&uki, Some(&needing(2 * GIB, 4)), Some(&acknowledging(true)));
        let examined = found(&told(Some(uki.clone()), true), (&root, processor())).expect("found");
        let text = answered(&[], &atomos_engine::host::Found::default(), Some(&examined))
            .expect("written");
        let answer: atomos_json::Value = atomos_json::from_str(&text).expect("json");
        // The hardware's rules (D-20261224-0220): the root lists no flaws,
        // so nothing is raised, and the flaws are carried as not judged.
        assert_eq!(
            answer["result"]["target"]["raised"],
            atomos_json::json!([]),
            "{text}"
        );
        let unknown = &answer["result"]["target"]["not_judged"][0];
        assert_eq!(unknown["subject"], "the processor's flaws", "{text}");
        assert_eq!(unknown["needed_by"], "processor-vulnerable");
        assert_eq!(unknown["state"], "not-reported");
        assert_eq!(
            super::not_judged(&examined.judgement.not_judged).as_deref(),
            Some(
                "not judged, neither met nor short: the processor's flaws, for \
                 processor-vulnerable: not reported: the kernel lists no flaws of the processor \
                 (it lists them on x86 since 4.15)"
            )
        );
        // A flaw the kernel lists unmitigated: raised, with its evidence.
        let flaws = root.join("sys/devices/system/cpu/vulnerabilities");
        std::fs::create_dir_all(&flaws).expect("made");
        std::fs::write(flaws.join("spec_store_bypass"), "Vulnerable\n").expect("written");
        let vulnerable =
            found(&told(Some(uki.clone()), true), (&root, processor())).expect("found");
        let answer: atomos_json::Value = atomos_json::from_str(
            &answered(
                &[],
                &atomos_engine::host::Found::default(),
                Some(&vulnerable),
            )
            .expect("written"),
        )
        .expect("json");
        assert_eq!(
            answer["result"]["target"]["raised"][0]["rule"],
            "processor-vulnerable"
        );
        assert_eq!(
            answer["result"]["target"]["raised"][0]["evidence"]["facts"][0]["name"],
            "spec_store_bypass"
        );
        assert_eq!(
            answer["result"]["target"]["not_judged"],
            atomos_json::json!([])
        );
        // One that cannot be read: warned of, and no neutral line.
        std::fs::create_dir(flaws.join("mds")).expect("made");
        let unread = found(&told(Some(uki), true), (&root, processor())).expect("found");
        assert_eq!(super::not_judged(&unread.judgement.not_judged), None);
        assert!(
            unread
                .said
                .iter()
                .any(|said| said.warning.id() == "hardware-unread"),
            "{:?}",
            unread.said
        );
    }

    /// Requirement: decision 0099 as amended 2026-12-24 and the
    /// coordinator's ruling of 2026-12-27 -- `atomos install` holds a
    /// machine by what the build recorded: what its configuration
    /// acknowledges of the hardware, a dimension and a rule alike, and what
    /// the hardware's rules judge by, with whether the image runs where it
    /// is installed -- so that it refuses an acknowledgement this machine is
    /// known not to raise, by the one hold atomos Setup holds by too.
    /// Technique: example of a record acknowledging a dimension and a rule.
    /// Oracle: the record's `hardware_warnings` and
    /// `hardware_configuration`, and the hold's sentence.
    #[test]
    fn an_installation_is_held_by_what_the_record_acknowledges_and_its_rules_judge_by() {
        use atomos_hardware::judged::{Dimension, Unmet, held, judged};

        let directory = tempfile::tempdir().expect("directory");
        let root = directory.path().join("root");
        a_machine(&root, 8);
        let uki = directory.path().join("machine.efi");
        let mut acknowledged = acknowledging(true);
        acknowledged.reasons.insert(
            "processor-vulnerable".to_owned(),
            "the maker's newest firmware brings no fix".to_owned(),
        );
        a_build(&uki, Some(&needing(GIB, 1)), Some(&acknowledged));
        let at = uki.with_extension("manifest.json");
        let mut record: atomos_json::Value =
            atomos_json::from_str(&std::fs::read_to_string(&at).expect("read")).expect("JSON");
        record["hardware_configuration"]["microcode"] = atomos_json::json!(true);
        record["hardware_configuration"]["desktop"] = atomos_json::json!(false);
        std::fs::write(&at, record.to_string()).expect("written");
        let needs = super::needs(&uki).expect("read");
        assert_eq!(
            needs.acknowledged.dimensions,
            [Dimension::Processors].into()
        );
        assert_eq!(needs.acknowledged.rules, ["processor-vulnerable"].into());
        assert!(needs.configuration.microcode);
        assert!(!needs.configuration.desktop);
        // The machine the tests run on runs no build of this record.
        assert_eq!(needs.running, Running::Another);
        // One processor, of the one recommended: the acknowledgement of a
        // machine below it answers nothing, and the hold refuses it.
        let command_line = atomos_hardware::vulnerability::command_line_under(&root);
        let inventory = Inventory::of(&root, Some(&command_line), &processor()).expect("read");
        let drivers = atomos_hardware::devices::read(&root);
        let image = Image {
            configuration: &needs.configuration,
            running: needs.running,
            drivers: &drivers,
        };
        let judgement = judged(&needs.requirements, Some(&image), &inventory);
        assert_eq!(
            held(&judgement, &inventory, &needs.acknowledged),
            Err(Unmet::Stale(vec![
                "below-recommended-processors".to_owned()
            ]))
        );
    }

    #[test]
    fn a_flaw_that_lacks_microcode_is_judged_only_where_the_image_runs() {
        // Requirement: the review of 2026-12-25 (decision 0099 as amended
        // 2026-12-24) -- where the image takes microcode, a flaw the kernel
        // says lacks it is judged like any other where the image runs, and
        // said as not judged, naming the command that judges it, where
        // another system runs; whether it runs is the running system's
        // identity against the build's record, and an identity not known is
        // another's. Technique: equivalence partitioning over the identity:
        // the same image, another version, another image, none said.
        // Oracle: the record's configuration and version, and os-release(5)'s
        // `IMAGE_ID` and `IMAGE_VERSION` in the image's own
        // `/usr/lib/os-release`, which the build stamps.
        let directory = tempfile::tempdir().expect("directory");
        let root = directory.path().join("root");
        a_machine(&root, 8);
        let flaws = root.join("sys/devices/system/cpu/vulnerabilities");
        std::fs::create_dir_all(&flaws).expect("made");
        std::fs::write(
            flaws.join("tsa"),
            "Vulnerable: Clear CPU buffers attempted, no microcode\n",
        )
        .expect("written");
        let uki = directory.path().join("machine.efi");
        a_build(&uki, Some(&needing(GIB, 1)), Some(&acknowledging(false)));
        let at = uki.with_extension("manifest.json");
        let mut record: atomos_json::Value =
            atomos_json::from_str(&std::fs::read_to_string(&at).expect("read")).expect("JSON");
        record["hardware_configuration"]["microcode"] = atomos_json::json!(true);
        record["hardware_configuration"]["desktop"] = atomos_json::json!(false);
        std::fs::write(&at, record.to_string()).expect("written");
        let name = record["configuration"].as_str().expect("named").to_owned();
        let version = record["version"].as_str().expect("versioned").to_owned();
        let judged = || {
            let found = found(&told(Some(uki.clone()), true), (&root, processor())).expect("found");
            (
                found
                    .judgement
                    .findings
                    .iter()
                    .map(atomos_hardware::fitness::Finding::said)
                    .collect::<Vec<_>>(),
                super::not_judged(&found.judgement.not_judged),
            )
        };
        // No identity said: another system.
        assert_eq!(running(&root, &uki), Running::Another);
        let (raised, unknown) = judged();
        assert_eq!(raised, Vec::<String>::new());
        assert!(
            unknown
                .as_deref()
                .is_some_and(|unknown| unknown.contains("`atomos doctor --image` on the machine")),
            "{unknown:?}"
        );
        let release = root.join(atomos_update::release::FILE);
        std::fs::create_dir_all(release.parent().expect("a parent")).expect("made");
        for (named, versioned, runs) in [
            (name.as_str(), version.clone(), Running::TheImage),
            (name.as_str(), "20261210t0000z".to_owned(), Running::Another),
            ("another", version.clone(), Running::Another),
        ] {
            std::fs::write(
                &release,
                format!("NAME=atomos\nIMAGE_ID={named}\nIMAGE_VERSION=\"{versioned}\"\n"),
            )
            .expect("written");
            assert_eq!(running(&root, &uki), runs, "{named} {versioned}");
            let (raised, unknown) = judged();
            match runs {
                Running::TheImage => {
                    assert_eq!(unknown, None);
                    assert_eq!(raised.len(), 1);
                    assert!(
                        raised[0].contains(
                            "tsa (Vulnerable: Clear CPU buffers attempted, no microcode) -- the \
                             image's microcode is loaded and lacks the fix: update the machine's \
                             firmware"
                        ),
                        "{raised:?}"
                    );
                }
                Running::Another => {
                    assert_eq!(raised, Vec::<String>::new());
                    assert!(
                        unknown.is_some_and(|unknown| unknown.contains("atomos doctor --image"))
                    );
                }
            }
        }
        // A build whose record does not read is not the one that runs.
        std::fs::write(&at, "not JSON").expect("written");
        assert_eq!(running(&root, &uki), Running::Another);
    }

    /// Verifies: the review of outputforms, finding 1 (CONTRIBUTING.md
    /// section 6b, "A message keeps its shape"). Technique: boundary -- a
    /// terminal of forty, eighty and a hundred and twenty columns -- and
    /// partition: a hold an acknowledgement answers, a refusal none does.
    /// Oracle: the acknowledgement as a machine's file writes it, its lines
    /// whole in a block of their own, and the refusal's text without them.
    #[test]
    fn a_hardware_hold_says_its_acknowledgement_as_a_block_never_inside_its_text() {
        use atomos_hardware::judged::{Dimension, Shortfall, Unmet};
        use atomos_hardware::requirements::Bound;

        let held = Unmet::Unacknowledged {
            shortfalls: vec![Shortfall {
                dimension: Dimension::Capabilities,
                bound: Bound::Recommended,
                needed: "AES instructions".to_owned(),
                found: "none".to_owned(),
                told: None,
            }],
            findings: Vec::new(),
        };
        let block = [
            "acknowledge:",
            "  - warning: below-recommended-capabilities",
            "    because: <why it is right anyway>",
        ];
        let diagnostic = super::unacknowledged(&held).expect("a hold to acknowledge");
        assert!(!diagnostic.header().contains("warning:"), "{diagnostic:?}");
        for width in [40, 80, 120] {
            let lines = diagnostic.laid_out(Some(width));
            let at = lines
                .iter()
                .position(|line| line.trim() == "acknowledge:")
                .expect("the block");
            let indent = lines[at].len() - block[0].len();
            assert_eq!(
                lines[at..]
                    .iter()
                    .map(|line| line.get(indent..).unwrap_or_default())
                    .collect::<Vec<_>>(),
                block,
                "{width} columns: {lines:#?}"
            );
            assert!(
                lines[..at].iter().all(|line| line.len() <= width),
                "{width} columns: {lines:#?}"
            );
        }
        // A refusal no acknowledgement answers is said whole.
        assert_eq!(
            super::unacknowledged(&Unmet::Minimum("memory".to_owned())),
            None
        );
        // Through the command's last word: the hold, a context above it,
        // and an error with neither.
        let output = atomos_output::Output::new(false);
        crate::reading::failed(
            &output,
            &anyhow::Error::new(held).context("this machine does not carry the image"),
        );
        crate::reading::failed(&output, &anyhow::anyhow!("nothing held"));
    }

    /// Requirement: M8.46 (brief item 2; the study hardwarefitness §4.2,
    /// the Ethernet row) -- the sockets the build's record carries are held
    /// to the drivers where the image runs, as the installer holds the
    /// settings': a recorded socket whose Ethernet controller no module
    /// matches is short of the minimum's ports; where another system runs,
    /// not judged; a record naming no socket, nothing. Technique: decision
    /// table over the recorded sockets and where the image runs. Oracle:
    /// the record's `hardware_configuration.sockets`, os-release(5)'s
    /// `IMAGE_ID` and `IMAGE_VERSION` in the image's own
    /// `/usr/lib/os-release`, and the sysfs-bus-pci ABI's files.
    #[test]
    fn a_recorded_socket_without_a_driver_is_short_where_the_image_runs() {
        let directory = tempfile::tempdir().expect("directory");
        let root = directory.path().join("root");
        a_machine(&root, 8);
        let put = |path: &str, contents: &str| {
            let at = root.join(path);
            std::fs::create_dir_all(at.parent().expect("a parent")).expect("directories");
            std::fs::write(at, contents).expect("written");
        };
        put("proc/sys/kernel/osrelease", "6.12.63+deb13-amd64\n");
        put("usr/lib/modules/6.12.63+deb13-amd64/modules.alias", "");
        let card = "sys/bus/pci/devices/0000:04:00.0";
        put(&format!("{card}/class"), "0x020000\n");
        put(&format!("{card}/vendor"), "0x8086\n");
        put(&format!("{card}/device"), "0x15f3\n");
        put(
            &format!("{card}/modalias"),
            "pci:v00008086d000015F3sv00008086sd00000000bc02sc00i00\n",
        );
        let uki = directory.path().join("machine.efi");
        a_build(&uki, Some(&needing(GIB, 1)), Some(&acknowledging(false)));
        let at = uki.with_extension("manifest.json");
        let mut record: atomos_json::Value =
            atomos_json::from_str(&std::fs::read_to_string(&at).expect("read")).expect("JSON");
        let name = record["configuration"].as_str().expect("named").to_owned();
        let version = record["version"].as_str().expect("versioned").to_owned();
        let mut ports = |sockets: atomos_json::Value, image_id: &str| {
            record["hardware_configuration"]["sockets"] = sockets;
            std::fs::write(&at, record.to_string()).expect("written");
            put(
                atomos_update::release::FILE,
                &format!("NAME=atomos\nIMAGE_ID={image_id}\nIMAGE_VERSION=\"{version}\"\n"),
            );
            let found = found(&told(Some(uki.clone()), true), (&root, processor())).expect("found");
            (
                found
                    .judgement
                    .shortfalls
                    .iter()
                    .map(ToString::to_string)
                    .filter(|said| said.starts_with("network ports"))
                    .collect::<Vec<_>>(),
                found
                    .judgement
                    .not_judged
                    .iter()
                    .map(|unknown| unknown.subject.clone())
                    .filter(|subject| subject.contains("sockets"))
                    .collect::<Vec<_>>(),
            )
        };
        let (short, unknown) = ports(atomos_json::json!(["pci-0000:04:00.0"]), &name);
        assert_eq!(
            short,
            [
                "network ports: the socket pci-0000:04:00.0 a network is bound to at the minimum, and \
              the machine has the Ethernet controller 8086:15f3 at PCI 0000:04:00.0 there, which \
              the running system has no driver for, so its network sockets do not come up"
            ]
        );
        assert!(unknown.is_empty(), "{unknown:?}");
        let (short, unknown) = ports(atomos_json::json!(["pci-0000:04:00.0"]), "another");
        assert!(short.is_empty(), "{short:?}");
        assert_eq!(
            unknown,
            ["the drivers of the sockets the networks are bound to"]
        );
        let (short, unknown) = ports(atomos_json::json!([]), &name);
        assert!(
            short.is_empty() && unknown.is_empty(),
            "{short:?} {unknown:?}"
        );
    }

    /// Requirement: M8.46 -- `atomos doctor` says the devices the running
    /// system has no driver for, none where every device has one, and why
    /// where they are not known. Technique: partition by the reading's
    /// state. Oracle: the sysfs-bus-pci ABI's files of a Wi-Fi card no
    /// module matches, laid out as the kernel lays them.
    #[test]
    fn the_devices_without_a_driver_are_said_or_why_they_are_not_known() {
        let root = tempfile::tempdir().expect("a directory");
        let put = |path: &str, contents: &str| {
            let at = root.path().join(path);
            std::fs::create_dir_all(at.parent().expect("a parent")).expect("directories");
            std::fs::write(at, contents).expect("written");
        };
        let [title, said] = driverless(&atomos_hardware::devices::read(root.path()));
        assert_eq!(title, "Without a driver");
        assert!(said.contains("says no release"), "{said}");
        put("proc/sys/kernel/osrelease", "6.12.63+deb13-amd64\n");
        put("usr/lib/modules/6.12.63+deb13-amd64/modules.alias", "");
        assert_eq!(
            driverless(&atomos_hardware::devices::read(root.path()))[1],
            "none"
        );
        let card = "sys/bus/pci/devices/0000:03:00.0";
        put(&format!("{card}/class"), "0x028000\n");
        put(&format!("{card}/vendor"), "0x14c3\n");
        put(&format!("{card}/device"), "0x0616\n");
        put(
            &format!("{card}/modalias"),
            "pci:v000014C3d00000616sv000014C3sd00000616bc02sc80i00\n",
        );
        assert_eq!(
            driverless(&atomos_hardware::devices::read(root.path()))[1],
            "the Wi-Fi controller 14c3:0616 at PCI 0000:03:00.0"
        );
    }

    /// The block `diagnostic` says to copy, its lines as written.
    fn copied(diagnostic: &atomos_output::Diagnostic) -> String {
        let lines = diagnostic.laid_out(Some(80));
        let at = lines
            .iter()
            .position(|line| line.trim() == "acknowledge:")
            .expect("the block");
        let indent = lines[at].len() - "acknowledge:".len();
        lines[at..]
            .iter()
            .flat_map(|line| [line.get(indent..).unwrap_or_default(), "\n"])
            .collect()
    }

    /// Verifies: the one form of an acknowledgement (decision 0154 as
    /// amended 2027-01-01): the items a hardware hold proposes and the item
    /// the refusal of a held finding of a configuration proposes are one
    /// writer's, byte for byte -- the same keys, order, indentation and
    /// placeholder, the digest where the finding has facts. Technique:
    /// equivalence -- two dimensions of the hardware, and a held finding
    /// with a digest. Oracle: the form as S-ACK-4 writes it, spelled out,
    /// and the one writer's item of the same warning.
    #[test]
    fn a_hardware_hold_and_a_held_finding_propose_one_writer_s_items() {
        use atomos_config::warnings::{Stop, Stopped, Warning};
        use atomos_hardware::judged::{Dimension, Shortfall, Unmet};
        use atomos_hardware::requirements::Bound;

        let shortfall = |dimension, needed: &str, found: &str| Shortfall {
            dimension,
            bound: Bound::Recommended,
            needed: needed.to_owned(),
            found: found.to_owned(),
            told: None,
        };
        let hardware = super::unacknowledged(&Unmet::Unacknowledged {
            shortfalls: vec![
                shortfall(Dimension::Capabilities, "AES instructions", "none"),
                shortfall(Dimension::Memory, "8 GiB", "4 GiB"),
            ],
            findings: Vec::new(),
        })
        .expect("a hold to acknowledge");
        assert_eq!(
            copied(&hardware),
            "acknowledge:\n  - warning: below-recommended-capabilities\n    because: <why it is \
             right anyway>\n  - warning: below-recommended-memory\n    because: <why it is right \
             anyway>\n"
        );
        // Byte for byte the item the one writer writes of the same warning
        // (the brief's "requirements.rs's refusal and a held finding's write
        // byte-equal items for the same warning").
        let memory = atomos_config::requirements::below_recommended(&shortfall(
            Dimension::Memory,
            "8 GiB",
            "4 GiB",
        ))
        .acknowledgement_item(atomos_config::warnings::BECAUSE_PROPOSED, None);
        let indented: String = memory.lines().flat_map(|line| ["  ", line, "\n"]).collect();
        assert!(
            copied(&hardware).contains(&indented),
            "{indented} in {}",
            copied(&hardware)
        );
        let held = Warning::held(
            &atomos_config::warnings::DNS_WITHOUT_DNSSEC,
            "dns.dnssec: false",
            "the resolver does not check answers",
        );
        let digest = held.digest().expect("a held finding's");
        let stopped = Stopped {
            path: "gw.atomos.yaml".to_owned(),
            in_the_project: false,
            stops: vec![Stop {
                warning: held,
                in_the_project: false,
                lapsed: None,
            }],
            listed: None,
        };
        assert_eq!(
            stopped.block(),
            format!(
                "acknowledge:\n  - warning: dns-without-dnssec\n    digest: {digest}\n    \
                 because: <why it is right anyway>\n"
            )
        );
    }
}
