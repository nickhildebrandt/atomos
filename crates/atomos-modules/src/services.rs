// SPDX-License-Identifier: Apache-2.0

//! `services` -- a program run as a native service of the operator's own
//! (M3.22, Q-314): a general building block, not a module per kind of
//! application.
//!
//! A service says what it *is* -- its program, the Debian package that brings
//! it, its ports and the networks that reach them, what it reads -- and this
//! module writes its unit through [`crate::systemd`], under the baseline every
//! unit of atomos's carries. Nothing a service says loosens it (§12, §5b); what
//! the unit is granted beyond it is decided here, each grant with its reason
//! beside it in [`unit`]:
//!
//! - **An account of its own**, named as the service, which owns what it
//!   keeps from one start to the next: never a user of the moment, whose
//!   files would be left to whoever is given its uid next (§12b) -- what it
//!   keeps lives in a dataset named by it, on a machine with a pool
//!   (decision 0094). Its files readable by nobody else.
//! - **The devices it names, and no other**: each a word of the one device
//!   vocabulary it shares with the kiosk (Q-193,
//!   [`atomos_config::schema::devices`]), whose row says the classes the
//!   unit's device policy admits and the groups the unit joins -- the
//!   machine's `/dev`, every other device closed to it by the policy. A
//!   service that names none has a `/dev` of its own, the pseudo devices in
//!   it and nothing else: device access is a positive grant (§12). Where a
//!   word's files have no group of the distribution's, atomos gives them
//!   one, by a rule of udev's ([`atomos_config::schema::devices::RULES`]).
//! - **Started after the services it requires**, and stopped or restarted
//!   with them when they are on purpose (`Requires=`, `After=`): a
//!   requirement of a service the file does not declare, and requirements
//!   that go round, are refused before the build.
//! - **The internet's address families beside local sockets**, and no network
//!   namespace of its own: it answers on its ports, and may ask the network.
//!   What reaches it is the firewall's, from [`atomos_config::openings`].
//! - **No capability, but the one that binds a port below 1024**, where it
//!   answers on one -- ambient as well, as a program that is not root has no
//!   other way to hold it.
//! - **A runtime and a state directory named after it**, `/run/<name>` and
//!   `/var/lib/<name>`, the only places it writes: the second a dataset of
//!   the state pool named by the service, which the storage module mounts
//!   and systemd waits for, on a machine with a pool, and in memory, said as
//!   the state model's gap, on one without. No logs directory: what it says
//!   goes to the journal, and no service atomos runs keeps a log file of its
//!   own (§12d).
//! - **What it reads, read-only and required**: a path missing keeps it from
//!   starting, and a mount that brings it is waited for.
//! - **Started again when it fails**, and never when it was stopped on
//!   purpose.
//!
//! **A package's own units do not start.** The package brings the program;
//! the service is the unit atomos writes. A unit the package enables as it is
//! installed would run the same program a second time, unconfined and on the
//! same port, so the image's preset disables it: no module has a line for
//! it, and the package facility applies the preset after every install
//! (Q-398) -- the package's units themselves stay as they were shipped
//! (§12a).

use atomos_config::schema::devices::{self, Device as Word};
use atomos_config::schema::services::Service as Declared;
use atomos_config::schema::{Config, at};
use atomos_modulekit::build::Build;
use atomos_modulekit::declare::Accounts;
use atomos_modulekit::effects::Place;
use atomos_modulekit::material::Generated;
use atomos_modulekit::module::{Error, Legacy, Module, ModuleId};
use atomos_modulekit::rootfs::Rootfs;
use atomos_modulekit::step::Step;
use atomos_objects::Name;
use atomos_program_manifest::{
    Alone, Capability, Directories, Kind, Network, ProgramManifest, Restart, User,
};

use crate::account;
use crate::apt::{self, Request};
use crate::systemd::{self, DIRECTORY, PACKAGED, Service, Stage};
use crate::systemfile;

/// The name the configuration and the build log use.
pub const ID: ModuleId = ModuleId::new("services");

/// What a step that installs a package is told to install.
const INSTALLS: &str = "installs";

/// What separates the words of a command, and the paths a service reads, in a
/// step's inputs: neither can hold one, which the check step refuses.
const SEPARATOR: char = '\n';

/// What a step that gives devices atomos's own groups is told: every word
/// the services are granted, a space apart.
const GRANTED: &str = "granted";

/// The module.
#[derive(Debug)]
pub struct Services;

impl Module for Services {
    fn id(&self) -> ModuleId {
        ID
    }

    fn after(&self) -> &'static [ModuleId] {
        &[systemfile::ID, systemd::ID, apt::ID]
    }

    fn legacy(&self) -> Option<&dyn Legacy> {
        Some(self)
    }
}

impl Legacy for Services {
    fn steps(&self, config: &Config, _generated: &Generated) -> Result<Vec<Step>, Error> {
        // The packages in steps of their own, one a package, which the plan
        // can put first: a port changed is not a package installed again
        // (Q-106).
        let mut packages: Vec<(&str, Vec<&str>, &Declared)> = Vec::new();
        for service in &config.services {
            let Some(package) = &service.package else {
                continue;
            };
            match packages
                .iter_mut()
                .find(|(name, _, _)| *name == package.value)
            {
                Some((_, running, _)) => running.push(&service.name.value),
                None => packages.push((&package.value, vec![&service.name.value], service)),
            }
        }
        packages.sort_by_key(|(name, _, _)| *name);
        let mut steps: Vec<Step> = packages
            .into_iter()
            .map(|(package, running, first)| {
                apt::installing(
                    Step::new(
                        ID,
                        format!("Install {package}, which {} runs", running.join(", ")),
                        crate::limits::INSTALLS,
                    ),
                    [package],
                )
                .declared("services.package", first.package.as_ref().map(at))
                .with(INSTALLS, package)
            })
            .collect();
        steps.extend(own_groups(config)?);
        for service in &config.services {
            steps.push(step(service)?);
        }
        Ok(steps)
    }

    /// Each service's account, which owns what it keeps (§12b), in the
    /// order the file declares the services; and each group atomos gives a
    /// device a service is granted, where the step that writes their rules
    /// is planned (`granted`, roadmap M3.207).
    fn declare(&self, config: &Config, out: &mut Accounts<'_, '_>) -> Result<(), Error> {
        for service in &config.services {
            account::of_project_service(out, &service.name.value)?;
        }
        if let Some(granted) = granted(config) {
            for (group, _) in devices::own_groups(granted) {
                account::group(out, group)?;
            }
        }
        Ok(())
    }

    fn run(&self, step: &Step, build: &mut Build<'_>) -> Result<(), Error> {
        if let Some(package) = step.inputs.get(INSTALLS) {
            return install(build, package);
        }
        if let Some(granted) = step.inputs.get(GRANTED) {
            return give_the_devices_groups(build, &words(granted)?);
        }
        let input = |name: &str| {
            step.inputs
                .get(name)
                .map(String::as_str)
                .ok_or_else(|| Error::Unsupported {
                    module: ID,
                    problem: format!(
                        "a step with no {name} in it, which the planner does not produce"
                    ),
                })
        };
        let name = input("name")?;
        let command: Vec<String> = input("command")?
            .split(SEPARATOR)
            .map(str::to_owned)
            .collect();
        let reads: Vec<String> = input("reads")?
            .split(SEPARATOR)
            .filter(|read| !read.is_empty())
            .map(str::to_owned)
            .collect();
        let privileged = input("privileged")? == "yes";
        let devices = words(input("devices")?)?;
        let requires: Vec<String> = input("requires")?
            .split_whitespace()
            .map(str::to_owned)
            .collect();
        nothing_of_a_package_s_is_its_own(build.image, name)?;
        its_devices_groups_are_the_image_s(build.image, name, &devices)?;
        systemd::install(
            build.image,
            ID,
            &unit(
                name,
                command,
                privileged,
                reads,
                Granted { devices, requires },
            ),
        )
    }
}

/// The step that writes a service's unit: what it reads in the image -- a
/// package's unit and directory of the service's name, which it refuses,
/// and the groups its devices' files are of -- and the unit and the link
/// that enables it, which it writes.
///
/// # Errors
///
/// [`Error::Unsupported`] where the vocabulary refuses a group's name.
fn step(service: &Declared) -> Result<Step, Error> {
    let name = &service.name.value;
    let unit = service.unit();
    let mut ports: Vec<String> = service.ports().map(|(port, _)| port.written()).collect();
    ports.sort();
    // The groups its devices' files are of, whose identifiers it reads in
    // the image: after the accounts' composer, which makes those atomos
    // gives devices (its `declare`).
    let mut step = crate::systemd::presets::deciding(Step::new(
        ID,
        format!("Run the service {name}"),
        crate::limits::WRITES,
    ));
    for word in &service.devices {
        for group in word.value.grant().groups {
            let group =
                Name::read(group).map_err(Error::vocabulary(ID, "a device's group's name"))?;
            step = step.reading_group(&group);
        }
    }
    Ok(step
        .reads(Place::path(format!("{PACKAGED}/{unit}")))
        .reads(Place::path(atomos_config::schema::services::state_of(name)))
        .writes(Place::path(format!("{DIRECTORY}/{unit}")))
        .writes(crate::systemd::profile_beside(&unit))
        .writes(Place::path(format!(
            "{DIRECTORY}/{}.wants/{unit}",
            Stage::MultiUser.target()
        )))
        .declared("services.name", at(&service.name))
        .with("name", name.as_str())
        .with(
            "command",
            service.command.value.words().join(&SEPARATOR.to_string()),
        )
        .with("ports", ports.join(" "))
        .with(
            "privileged",
            if service.binds_privileged() {
                "yes"
            } else {
                "no"
            },
        )
        .with(
            "reads",
            service
                .reads
                .iter()
                .map(|read| read.value.as_str())
                .collect::<Vec<_>>()
                .join(&SEPARATOR.to_string()),
        )
        .with(
            "devices",
            service
                .devices
                .iter()
                .map(|word| word.value.word())
                .collect::<Vec<_>>()
                .join(" "),
        )
        .with(
            "requires",
            service
                .requires
                .iter()
                .map(|required| required.value.as_str())
                .collect::<Vec<_>>()
                .join(" "),
        ))
}

/// The words the services are granted, each once, where one needs a group
/// atomos gives devices ([`devices::own_groups`]): none where no service
/// is granted such a word. The one condition of the step that writes
/// their rules and of the groups' declarations.
fn granted(config: &Config) -> Option<Vec<Word>> {
    let mut granted: Vec<Word> = config
        .services
        .iter()
        .flat_map(|service| service.devices.iter().map(|word| word.value))
        .collect();
    granted.sort();
    granted.dedup();
    devices::rules(granted.iter().copied())?;
    Some(granted)
}

/// The step that gives devices the groups atomos declares for them, where
/// a service is granted a word that needs one ([`granted`]): the one file
/// of udev's rules that gives the groups their files. None where no
/// service is granted such a word.
fn own_groups(config: &Config) -> Result<Option<Step>, Error> {
    let Some(granted) = granted(config) else {
        return Ok(None);
    };
    let mut step = Step::new(
        ID,
        "Give the devices the services are granted the groups atomos makes for them",
        crate::limits::WRITES,
    )
    .writes(Place::path(devices::RULES))
    .with(
        GRANTED,
        granted
            .iter()
            .map(|word| word.word())
            .collect::<Vec<_>>()
            .join(" "),
    );
    // The groups the rules name, as the accounts' composer made them: what
    // the step reads of the image, and nothing else, so that it comes after
    // the composer and waits for no other step (roadmap M3.207).
    for (group, _) in devices::own_groups(granted) {
        let group = Name::read(group).map_err(Error::vocabulary(ID, "a device's group's name"))?;
        step = step.reading_group(&group);
    }
    Ok(Some(step))
}

/// Write the rules that give the groups the granted words need their
/// files: each a group alone and no account, which the module declares
/// and the accounts' composer makes ([`Legacy::declare`]).
fn give_the_devices_groups(build: &mut Build<'_>, granted: &[Word]) -> Result<(), Error> {
    let Some(rules) = devices::rules(granted.iter().copied()) else {
        return Ok(());
    };
    // The text the claim holds the machine to, its header in it.
    systemfile::install_value(
        build.image,
        &systemfile::SystemFile {
            path: devices::RULES.to_owned(),
            contents: rules,
            because: "the devices atomos gives a group of its own (services, Q-193)".to_owned(),
        },
    )
}

/// The words of a step's input, as the step wrote them.
fn words(said: &str) -> Result<Vec<Word>, Error> {
    said.split_whitespace()
        .map(|word| {
            Word::ALL
                .into_iter()
                .find(|known| known.word() == word)
                .ok_or_else(|| Error::Unsupported {
                    module: ID,
                    problem: format!(
                        "a step that grants the device {word:?}, which the planner does not \
                         produce"
                    ),
                })
        })
        .collect()
}

/// What a service is granted beyond the baseline that another declaration
/// of the project's says: its devices, and the services it requires.
#[derive(Debug, Default)]
struct Granted {
    /// The words of the device vocabulary it is granted.
    devices: Vec<Word>,
    /// The services it requires, by their names.
    requires: Vec<String>,
}

/// Each group a service's devices belong to is one the image has: a unit
/// that joins a group nobody made does not start, and udev gives the files
/// no group it does not have. Read once the accounts' composer has made
/// the groups atomos gives devices; refused at the build, naming the word.
///
/// # Errors
///
/// [`Error::Accounts`] where the image's account databases do not read;
/// [`Error::Unsupported`] for a group the image has not got.
fn its_devices_groups_are_the_image_s(
    image: &Rootfs,
    name: &str,
    devices: &[Word],
) -> Result<(), Error> {
    for word in devices {
        for group in word.grant().groups {
            if account::gid(image, group)?.is_none() {
                return Err(Error::Unsupported {
                    module: ID,
                    problem: format!(
                        "the service {name} is granted {word}, whose files are the group \
                         {group}'s, and the image has no group {group}: nothing gives the files \
                         to it, and the service could not join it"
                    ),
                });
            }
        }
    }
    Ok(())
}

/// The unit a service runs under, each grant beyond the baseline with why.
fn unit(
    name: &str,
    command: Vec<String>,
    privileged: bool,
    reads: Vec<String>,
    granted: Granted,
) -> Service {
    let Granted { devices, requires } = granted;
    // Each service it requires: started before it, and it not while one of
    // them does not run -- stopped with it, where it is stopped.
    let required: Vec<String> = requires
        .iter()
        .map(|required| format!("{required}.service"))
        .collect();
    // The groups its devices' files are of, each once.
    let mut groups: Vec<String> = devices
        .iter()
        .flat_map(|word| word.grant().groups.iter().map(|group| (*group).to_owned()))
        .collect();
    groups.sort();
    groups.dedup();
    let mut service = Service::declared(ProgramManifest {
        start: command,
        // Up once the program has been started: one that is not there, or
        // cannot be run, is a unit that failed and says so.
        kind: Kind::Exec,
        // An account of its own, named as the service: what it keeps
        // outlives a start, and a user of the moment would leave it to
        // whoever is given its uid next (§12b).
        user: User::Fixed(name.to_owned()),
        // Started again when it fails, never when it was stopped on purpose.
        restart: Restart::OnFailure,
        // It answers on its ports, and may ask the network: the internet's
        // address families beside local sockets. Who reaches it is the
        // firewall's to say.
        network: Network::Internet,
        // Below 1024 a port is root's; binding one is the one thing it is
        // granted of root's power, and only where it answers on one.
        capabilities: if privileged {
            vec![Capability::BindPrivilegedPort]
        } else {
            Vec::new()
        },
        // The devices it is granted, by the one vocabulary's words, and the
        // groups their files are of: the machine's /dev, every device but
        // these closed to it by the unit's policy -- each word's device as
        // the manifest names it, the named one where one is (decision
        // 0323). None granted, a /dev of its own, with the pseudo devices
        // alone.
        private_devices: devices.is_empty(),
        devices: devices
            .into_iter()
            .map(|word| word.grant().admits)
            .collect(),
        groups,
        // The two places it writes, both its own and named after it: what
        // lasts until it stops, and what lasts beyond. Never a logs
        // directory: what it says is the journal's (§12d).
        // Its state directory its own, which the image's audit knows by
        // the mark: a dataset named by it on a machine with a pool, which
        // systemd waits for; in memory, the state model's gap, on one
        // without (decision 0094). Its own alone to enter: the names of
        // what it keeps are no other service's business.
        directories: Directories {
            runtime: vec![name.to_owned()],
            state: vec![name.to_owned()],
            operator_service: true,
            alone: Alone {
                state: true,
                ..Alone::default()
            },
            ..Directories::default()
        },
        // What it reads beyond the system's files: there, or it does not
        // start.
        readable: reads.clone(),
        ..ProgramManifest::new(
            name,
            format!("The service {name}, which the configuration declares"),
        )
    });
    // Its state directory's dataset, where the machine has a pool, and
    // what it reads beyond the system's files: waited for, where a mount
    // brings it -- never the layer underneath.
    service.mounts = std::iter::once(atomos_config::schema::services::state_of(name))
        .chain(reads)
        .collect();
    service.requires.clone_from(&required);
    service.after = required;
    service.at_boot(
        Stage::MultiUser,
        "a service the configuration declares runs from the start, as it declares",
    )
}

/// A service's unit and its state directory are its own: refused where a
/// package has either already -- a unit of ours of a package's name would
/// replace the package's (§12a), and a package's directory would be the
/// service's to write.
fn nothing_of_a_package_s_is_its_own(image: &Rootfs, name: &str) -> Result<(), Error> {
    let unit = format!("{PACKAGED}/{name}.service");
    let state = atomos_config::schema::services::state_of(name);
    let (taken, what) = if image.exists(&unit) {
        (
            unit,
            "a unit a package ships, which atomos never writes over (§12a)",
        )
    } else if image.exists(&state) {
        (
            state,
            "a directory a package keeps, which would be the service's state directory",
        )
    } else {
        return Ok(());
    };
    Err(Error::Unsupported {
        module: ID,
        problem: format!(
            "the service {name}: {taken} is {what}; name the service otherwise, for what it serves"
        ),
    })
}

/// Install a service's package. What its scripts enabled the image's preset
/// disables, as the package facility applies it after the install (Q-398):
/// the service is the unit atomos writes, and the package's own would run
/// the program a second time, unconfined.
fn install(build: &mut Build<'_>, package: &str) -> Result<(), Error> {
    apt::install(build, &Request::of([package])?)
}
