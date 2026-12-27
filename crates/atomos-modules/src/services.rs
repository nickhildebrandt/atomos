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
//! - **A user systemd makes up for it**, named as the service and gone when it
//!   stops: nothing in `/etc/passwd`, nothing a later service inherits, files
//!   it makes readable by nobody else.
//! - **A `/dev` of its own**, the pseudo devices in it and nothing else: device
//!   access is a positive grant (§12), and a service of the operator's is
//!   granted none in this slice.
//! - **The internet's address families beside local sockets**, and no network
//!   namespace of its own: it answers on its ports, and may ask the network.
//!   What reaches it is the firewall's, from [`atomos_config::openings`].
//! - **No capability, but the one that binds a port below 1024**, where it
//!   answers on one -- ambient as well, as a program that is not root has no
//!   other way to hold it.
//! - **A runtime and a state directory named after it**, `/run/<name>` and
//!   `/var/lib/<name>`, the only places it writes. No logs directory: what it
//!   says goes to the journal, and no service atomos runs keeps a log file of
//!   its own (§12d).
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

use atomos_config::schema::services::Service as Declared;
use atomos_config::schema::{Config, at};
use atomos_modulekit::build::Build;
use atomos_modulekit::effects::Place;
use atomos_modulekit::material::Generated;
use atomos_modulekit::module::{Error, Legacy, Module, ModuleId};
use atomos_modulekit::rootfs::Rootfs;
use atomos_modulekit::step::Step;
use atomos_program_manifest::{
    Capability, Directories, Kind, Network, ProgramManifest, Restart, User,
};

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
        steps.extend(config.services.iter().map(step));
        Ok(steps)
    }

    fn run(&self, step: &Step, build: &mut Build<'_>) -> Result<(), Error> {
        if let Some(package) = step.inputs.get(INSTALLS) {
            return install(build, package);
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
        nothing_of_a_package_s_is_its_own(build.image, name)?;
        systemd::install(build.image, ID, &unit(name, command, privileged, reads))
    }
}

/// The step that writes a service's unit: what it reads in the image -- a
/// package's unit and directory of the service's name, which it refuses --
/// and the unit and the link that enables it, which it writes.
fn step(service: &Declared) -> Step {
    let name = &service.name.value;
    let unit = service.unit();
    let mut ports: Vec<String> = service.ports().map(|(port, _)| port.written()).collect();
    ports.sort();
    crate::systemd::presets::deciding(Step::new(
        ID,
        format!("Run the service {name}"),
        crate::limits::WRITES,
    ))
    .reads(Place::path(format!("{PACKAGED}/{unit}")))
    .reads(Place::path(state_of(name)))
    .writes(Place::path(format!("{DIRECTORY}/{unit}")))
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
}

/// Where a service keeps what lasts beyond a stop: `/var/lib/<name>`.
fn state_of(name: &str) -> String {
    format!("/var/lib/{name}")
}

/// The unit a service runs under, each grant beyond the baseline with why.
fn unit(name: &str, command: Vec<String>, privileged: bool, reads: Vec<String>) -> Service {
    let mut service = Service::declared(ProgramManifest {
        start: command,
        // Up once the program has been started: one that is not there, or
        // cannot be run, is a unit that failed and says so.
        kind: Kind::Exec,
        // A user systemd makes up for it, named as the service, gone when it
        // stops: nothing in /etc/passwd, nothing a later service inherits.
        user: User::Dynamic,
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
        // No device: a /dev of its own, with the pseudo devices alone.
        private_devices: true,
        // The two places it writes, both its own and named after it: what
        // lasts until it stops, and what lasts beyond. Never a logs
        // directory: what it says is the journal's (§12d).
        // Its state directory its own, which the image's audit knows by
        // the mark: a gap the state model names, in memory until a service
        // may keep its data on a dataset (decision 0094).
        directories: Directories {
            runtime: vec![name.to_owned()],
            state: vec![name.to_owned()],
            operator_service: true,
            ..Directories::default()
        },
        // What it reads beyond the system's files: there, or it does not
        // start; and waited for, where a mount brings it.
        readable: reads.clone(),
        ..ProgramManifest::new(
            name,
            format!("The service {name}, which the configuration declares"),
        )
    });
    service.mounts = reads;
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
    let state = state_of(name);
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
