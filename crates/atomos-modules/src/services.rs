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
//!   other way to hold it -- and those its project grants it, each by the
//!   kernel's name and each a held finding acknowledged with its reason (the
//!   owner's F2): capabilities, address families beside its network's, the
//!   tunnel's device, and root last, which is full root and said so
//!   ([`Root::Granted`]), with no account of its own.
//! - **Native code from the image alone** (D-30): `ExecPaths=/usr -/opt`
//!   and `NoExecPaths=/`, so that no binary or shared object it fetched,
//!   unpacked or was handed is executed or mapped to execute; what an
//!   interpreter of the image reads as data is outside it.
//! - **Its credentials, given by the keyring** as it starts (Q-128,
//!   decision 0033): `LoadCredential=` from the keyring's socket, after the
//!   keyring, and the services' part of the keyring's table naming the
//!   vault's entry for each -- never in the image or its environment.
//! - **What its program makes outside its state directory** (D-26): a link
//!   in the image at the path the program insists on, to the same path below
//!   its state directory, whose directory systemd makes its own.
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

use atomos_config::openings::Of;
use atomos_config::schema::devices::{self, Device as Word};
use atomos_config::schema::services::{
    GrantedCapability, GrantedFamily, KeptAt, Service as Declared,
};
use atomos_config::schema::vault::{GIVE, KEYRING_UNIT};
use atomos_config::schema::{Config, at};
use atomos_modulekit::build::Build;
use atomos_modulekit::effects::Place;
use atomos_modulekit::material::Generated;
use atomos_modulekit::module::{Error, Legacy, Module, ModuleId};
use atomos_modulekit::rootfs::Rootfs;
use atomos_modulekit::step::Step;
use atomos_program_manifest::rights::{Bound, Entry, Rights};
use atomos_program_manifest::{
    AddressFamily, Alone, Capability, Directories, Executes, Kind, Network, ProgramManifest,
    Restart, Root, Stopped, User,
};

use crate::account::{self, Account};
use crate::apt::{self, Request};
use crate::systemd::exposure::Exposure;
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
        &[systemfile::ID, systemd::ID, apt::ID, account::ID]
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
        steps.extend(own_groups(config));
        steps.extend(credentials(config));
        // Each started only where its state's dataset and what it reads
        // are mounted, where a key opens them (Q-499).
        for service in &config.services {
            steps.push(systemd::Keyed::carried(step(config, service)?, config));
        }
        Ok(steps)
    }

    fn run(&self, step: &Step, build: &mut Build<'_>) -> Result<(), Error> {
        if let Some(package) = step.inputs.get(INSTALLS) {
            return install(build, package);
        }
        if let Some(table) = step.inputs.get(TABLE) {
            // Root's alone, as every part of the table is: the names are
            // nobody else's business.
            return build
                .image
                .write(
                    &atomos_config::schema::services::credential_table(),
                    table.as_bytes(),
                    0o600,
                )
                .map_err(|error| Error::tree(ID, "its part of the keyring's table", error));
        }
        if let Some(granted) = step.inputs.get(GRANTED) {
            return give_the_devices_groups(build, &words(granted)?);
        }
        let described = described(step)?;
        let name = described.name.as_str();
        nothing_of_a_package_s_is_its_own(build.image, name)?;
        nothing_it_keeps_is_the_image_s(build.image, name, &described.granted.kept)?;
        its_devices_groups_are_the_image_s(build.image, name, &described.granted.devices)?;
        // Its own account, which owns what it keeps (§12b) -- but where its
        // project granted it root, which owns it then.
        if !described.granted.root {
            account::install(build.image, &Account::declared_service(name))?;
        }
        // The links to what it keeps of what its program makes outside its
        // state directory: each where the program insists on it, laid by
        // the image, the place it leads to the state directory's.
        for kept in &described.granted.kept {
            build
                .image
                .link(&kept.path(), &kept.kept_in(name))
                .map_err(|error| {
                    Error::tree(ID, format!("the link to what {name} keeps"), error)
                })?;
        }
        let mut service = described.unit();
        service.keyed = systemd::Keyed::declared(step)?;
        systemd::install(build.image, ID, &service)
    }
}

/// A service as the step that writes its unit describes it: what [`unit`]
/// is made from.
#[derive(Clone)]
struct Described {
    /// Its name.
    name: String,
    /// Its program and the program's words.
    command: Vec<String>,
    /// Whether it binds a port below 1024.
    privileged: bool,
    /// What it reads beyond the system's files.
    reads: Vec<String>,
    /// What it is granted beyond the baseline.
    granted: Granted,
}

impl Described {
    /// The unit it runs under.
    fn unit(self) -> Service {
        unit(
            &self.name,
            self.command,
            self.privileged,
            self.reads,
            self.granted,
        )
    }
}

/// The service the step that writes its unit describes, read from the
/// step's inputs: the one reading of them, which the build runs and
/// [`exposures`] scores.
fn described(step: &Step) -> Result<Described, Error> {
    let input = |name: &str| {
        step.inputs
            .get(name)
            .map(String::as_str)
            .ok_or_else(|| Error::Unsupported {
                module: ID,
                problem: format!("a step with no {name} in it, which the planner does not produce"),
            })
    };
    let name = input("name")?.to_owned();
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
    let credentials: Vec<String> = input(CREDENTIALS)?
        .split_whitespace()
        .map(str::to_owned)
        .collect();
    let kept = kept(input(KEPT)?)?;
    let capabilities = capabilities(input(CAPABILITIES)?)?;
    let families = families(input(FAMILIES)?)?;
    let root = input(ROOT)? == "yes";
    let listed = listed_from(input(LISTED)?)?;
    Ok(Described {
        name,
        command,
        privileged,
        reads,
        granted: Granted {
            devices,
            requires,
            credentials,
            kept,
            capabilities,
            families,
            root,
            listed,
        },
    })
}

/// What a service the configuration declares is held to, for the risk
/// analysis to show beside its grants (the owner's F2: the exposure
/// measured and shown): the ceiling its unit says, which the running
/// machine holds it to (`services:confined/<name>`), and the one the same
/// service would say were its project to grant it nothing beyond the
/// baseline -- no capability, family, device or root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Exposed {
    /// The service, by its name.
    pub service: String,
    /// The ceiling its unit says, its grants among its walls.
    pub ceiling: Exposure,
    /// The ceiling it would say granted nothing.
    pub ungranted: Exposure,
}

/// Each service `config` declares, in its order, with the ceiling the unit
/// builder derives for its unit ([`systemd::ceiling`]) -- the unit the
/// build writes, read from the step that writes it, and so by the one
/// derivation of M4.116 -- and the one it would derive granted nothing.
///
/// # Errors
///
/// [`Error::Unsupported`] where a service's unit says what a unit file
/// cannot carry, which the build refuses too.
pub fn exposures(config: &Config) -> Result<Vec<Exposed>, Error> {
    config
        .services
        .iter()
        .map(|service| {
            let granted = described(&step(config, service)?)?;
            let mut ungranted = granted.clone();
            ungranted.granted = Granted {
                devices: Vec::new(),
                capabilities: Vec::new(),
                families: Vec::new(),
                root: false,
                ..ungranted.granted
            };
            Ok(Exposed {
                service: service.name.value.clone(),
                ceiling: systemd::ceiling(&granted.unit())?,
                ungranted: systemd::ceiling(&ungranted.unit())?,
            })
        })
        .collect()
}

/// What a step that writes a service's unit is told of the credentials it
/// is handed: their names, a space apart.
const CREDENTIALS: &str = "credentials";

/// What it is told of what its program makes outside its state directory:
/// a line each, its kind and its path a tab apart.
const KEPT: &str = "kept";

/// What it is told of its capabilities beyond the baseline: the kernel's
/// names, a space apart.
const CAPABILITIES: &str = "capabilities";

/// What it is told of its address families beside its network's: the
/// kernel's names, a space apart.
const FAMILIES: &str = "families";

/// Whether it runs as root: `yes` or `no`.
const ROOT: &str = "root";

/// What a step that writes the keyring's table of the services' credentials
/// is told: the table's lines.
const TABLE: &str = "table";

/// A step's input that the planner does not produce.
fn unplanned(problem: &str) -> Error {
    Error::Unsupported {
        module: ID,
        problem: format!("a step that {problem}, which the planner does not produce"),
    }
}

/// The paths a step says the program makes outside its state directory,
/// each with its kind.
fn kept(said: &str) -> Result<Vec<Kept>, Error> {
    said.lines()
        .map(|line| match line.split_once('\t') {
            Some(("file", path)) => Ok(Kept::File(path.to_owned())),
            Some(("directory", path)) => Ok(Kept::Directory(path.to_owned())),
            _ => Err(unplanned(&format!("keeps {line:?}"))),
        })
        .collect()
}

/// The capabilities a step grants, by the kernel's names.
fn capabilities(said: &str) -> Result<Vec<Capability>, Error> {
    said.split_whitespace()
        .map(|word| {
            GrantedCapability::ALL
                .into_iter()
                .find(|known| known.word() == word)
                .map(GrantedCapability::granted)
                .ok_or_else(|| unplanned(&format!("grants the capability {word:?}")))
        })
        .collect()
}

/// The address families a step grants, by the kernel's names.
fn families(said: &str) -> Result<Vec<AddressFamily>, Error> {
    said.split_whitespace()
        .map(|word| {
            GrantedFamily::ALL
                .into_iter()
                .find(|known| known.word() == word)
                .map(GrantedFamily::granted)
                .ok_or_else(|| unplanned(&format!("grants the family {word:?}")))
        })
        .collect()
}

/// A path the program makes outside its state directory, as the step that
/// writes its unit reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Kept {
    /// A file there.
    File(String),
    /// A directory there.
    Directory(String),
}

impl Kept {
    /// The schema's form of it, which says where it is kept.
    fn at(&self) -> KeptAt<'_> {
        match self {
            Self::File(path) => KeptAt::File(path),
            Self::Directory(path) => KeptAt::Directory(path),
        }
    }

    /// The path the program insists on.
    fn path(&self) -> String {
        self.at().path()
    }

    /// Its place in the state directory of `name`.
    fn kept_in(&self, name: &str) -> String {
        self.at().kept_in(name)
    }
}

/// The step that writes a service's unit: what it reads in the image -- a
/// package's unit and directory of the service's name, which it refuses --
/// and the unit and the link that enables it, which it writes.
///
/// # Errors
///
/// [`Error::Unsupported`] where a line of its listing cannot be written as
/// a row ([`listed_text`]).
fn step(config: &Config, service: &Declared) -> Result<Step, Error> {
    let name = &service.name.value;
    let unit = service.unit();
    let listed_rows = listed_text(&listed(config, name))?;
    let mut ports: Vec<String> = service.ports().map(|(port, _)| port.written()).collect();
    ports.sort();
    // Its account, written into the account files, where it reads the
    // groups its devices' files are of: after the step that makes those
    // atomos makes ([`own_groups`]).
    let step = account::DATABASES.iter().fold(
        crate::systemd::presets::deciding(Step::new(
            ID,
            format!("Run the service {name}"),
            crate::limits::WRITES,
        )),
        |step, file| step.reads(Place::path(file)).writes(Place::path(file)),
    );
    let step = service.kept().fold(step, |step, kept| {
        // The link where the program insists on its path, and what the
        // image has there, which the link may not replace.
        step.reads(Place::path(kept.path()))
            .writes(Place::path(kept.path()))
    });
    // The directories of its name in /etc and /usr/lib, which what it
    // keeps may lie in only where the image lays neither.
    let [etc, _, lib] = atomos_config::schema::services::kept_from(name);
    let step = if service.state.is_empty() {
        step
    } else {
        step.reads(Place::path(etc)).reads(Place::path(lib))
    };
    let step = step
        .reads(Place::path(format!("{PACKAGED}/{unit}")))
        .reads(Place::path(atomos_config::schema::services::state_of(name)))
        .writes(Place::path(format!("{DIRECTORY}/{unit}")))
        .writes(crate::systemd::rights_beside(&unit))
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
        .with(LISTED, listed_rows)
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
        );
    Ok(with_what_it_is_granted(step, service))
}

/// What its project grants a service beyond the baseline -- its
/// capabilities, families and root -- and what it is handed and keeps, as a
/// step's inputs.
fn with_what_it_is_granted(step: Step, service: &Declared) -> Step {
    step.with(
        CREDENTIALS,
        service
            .credentials
            .iter()
            .map(|credential| credential.value.name.value.as_str())
            .collect::<Vec<_>>()
            .join(" "),
    )
    .with(
        KEPT,
        service
            .kept()
            .map(|kept| match kept {
                KeptAt::File(path) => format!("file\t{path}"),
                KeptAt::Directory(path) => format!("directory\t{path}"),
            })
            .collect::<Vec<_>>()
            .join("\n"),
    )
    .with(
        CAPABILITIES,
        service
            .capabilities
            .iter()
            .map(|capability| capability.value.word())
            .collect::<Vec<_>>()
            .join(" "),
    )
    .with(
        FAMILIES,
        service
            .families
            .iter()
            .map(|family| family.value.word())
            .collect::<Vec<_>>()
            .join(" "),
    )
    .with(ROOT, if service.as_root() { "yes" } else { "no" })
}

/// The step that writes the services' part of the keyring's table: for
/// each credential a service is handed, its unit, the name and the vault's
/// entry (Q-128, decision 0033). None where no service is handed one.
fn credentials(config: &Config) -> Option<Step> {
    let mut lines: Vec<String> = config
        .services
        .iter()
        .flat_map(|service| {
            let unit = service.unit();
            service.credentials.iter().map(move |credential| {
                format!(
                    "give\t{unit}\t{}\t{}",
                    credential.value.name.value,
                    credential.value.secret.value.entry()
                )
            })
        })
        .collect();
    let first = config
        .services
        .iter()
        .find_map(|service| service.credentials.first())?;
    lines.sort();
    Some(
        Step::new(
            ID,
            "Give the services the credentials they are handed, from the vault",
            crate::limits::WRITES,
        )
        // What it writes is its inputs alone: nothing of the image's is read.
        .reads_nothing()
        .writes(Place::path(
            atomos_config::schema::services::credential_table(),
        ))
        .declared("services.credentials", Some(at(first)))
        .with(
            TABLE,
            format!(
                "# Written by atomos: each service is given the vault's entries its\n\
                 # credentials name (services.credentials, Q-128).\n{}\n",
                lines.join("\n")
            ),
        ),
    )
}

/// The step that gives devices the groups atomos makes for them, where a
/// service is granted a word that needs one ([`devices::own_groups`]):
/// each group, and the one file of udev's rules that gives them their
/// files. None where no service is granted such a word.
fn own_groups(config: &Config) -> Option<Step> {
    let mut granted: Vec<Word> = config
        .services
        .iter()
        .flat_map(|service| service.devices.iter().map(|word| word.value))
        .collect();
    granted.sort();
    granted.dedup();
    devices::rules(granted.iter().copied())?;
    let step = Step::new(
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
    // The account files, which each group is written into.
    Some(account::DATABASES.iter().fold(step, |step, file| {
        step.reads(Place::path(file)).writes(Place::path(file))
    }))
}

/// Make each group the granted words need, a group alone and no account,
/// and write the rules that give them their files.
fn give_the_devices_groups(build: &mut Build<'_>, granted: &[Word]) -> Result<(), Error> {
    for (group, _) in devices::own_groups(granted.iter().copied()) {
        account::install_group(build.image, group)?;
    }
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
/// of the project's says: its devices, the services it requires, its
/// credentials, what its program makes outside its state directory, the
/// capabilities, families and root its project grants it, and what its
/// listing says of where it is opened and what holds what it keeps.
#[derive(Debug, Clone, Default)]
struct Granted {
    /// The words of the device vocabulary it is granted.
    devices: Vec<Word>,
    /// The services it requires, by their names.
    requires: Vec<String>,
    /// The names of the credentials it is handed.
    credentials: Vec<String>,
    /// What its program makes outside its state directory.
    kept: Vec<Kept>,
    /// The capabilities it is granted beyond the baseline.
    capabilities: Vec<Capability>,
    /// The address families it opens beside its network's.
    families: Vec<AddressFamily>,
    /// Whether its project granted it root.
    root: bool,
    /// What its listing says beyond its manifest ([`listed`]).
    listed: Vec<(Bound, Entry)>,
}

/// Each group a service's devices belong to is one the image has: a unit
/// that joins a group nobody made does not start, and udev gives the files
/// no group it does not have. Refused at the build, naming the word.
fn its_devices_groups_are_the_image_s(
    image: &Rootfs,
    name: &str,
    devices: &[Word],
) -> Result<(), Error> {
    let missing = devices.iter().find_map(|word| {
        word.grant()
            .groups
            .iter()
            .find(|group| account::gid(image, group).is_none())
            .map(|group| (word, group))
    });
    let Some((word, group)) = missing else {
        return Ok(());
    };
    Err(Error::Unsupported {
        module: ID,
        problem: format!(
            "the service {name} is granted {word}, whose files are the group {group}'s, and the \
             image has no group {group}: nothing gives the files to it, and the service could \
             not join it"
        ),
    })
}

/// What the service `declared` of `config` may do, from the manifest its
/// unit is written from (decision 0411, rule 1), and where the firewall
/// opens it and what holds what it keeps, as its step carries them: the
/// listing the build lays beside its unit, made before the machine is
/// built -- what `atomos coverage show` shows of it. The unit is the one
/// the build writes, read from the step that writes it, as [`exposures`]
/// reads it.
///
/// # Errors
///
/// [`Error::Unsupported`] where the service's unit says what a unit file
/// cannot carry, or, naming the service, for a grant its manifest gives no
/// reason for: none of a declared service's, whose every grant beyond the
/// baseline is reasoned as its unit is made.
pub fn rights(config: &Config, declared: &Declared) -> Result<Rights, Error> {
    let service = described(&step(config, declared)?)?.unit();
    systemd::rights_of(&service).map_err(|unreasoned| Error::Unsupported {
        module: ID,
        problem: format!(
            "the {} service: {}",
            declared.name.value,
            atomos_error::said(&unreasoned)
        ),
    })
}

/// The step's input that carries [`listed`] to the step that lays the
/// listing: a line an entry, its part's word, its grant and why, by tabs.
const LISTED: &str = "listed";

/// What the listing of the service `name` of `config` says beyond its
/// manifest (decision 0411 item 5, realuse-r20's addendum): each port the
/// firewall's one list of openings opens to it ([`atomos_config::openings`]),
/// by the network that reaches it and how much one address may have of
/// it; and where what it keeps is -- its dataset on the pool that holds
/// the machine's state, or memory where the machine has none (decision
/// 0094).
fn listed(config: &Config, name: &str) -> Vec<(Bound, Entry)> {
    let kept = atomos_config::schema::storage::Kept::Service(name);
    let held = match config.state_holder() {
        Some(pool) => {
            let dataset = kept.on(pool);
            Entry::of(
                format!(
                    "{} on the dataset {}/{}",
                    dataset.path, pool.name.value, dataset.name
                ),
                "what it keeps there outlives a boot, on the pool that holds the machine's \
                 state (decision 0094)",
            )
        }
        None => Entry::of(
            format!("{} in memory", kept.path()),
            "the machine has no pool to keep it on: what it keeps there is lost at every boot \
             (decision 0094)",
        ),
    };
    std::iter::once((Bound::Files, held))
        .chain(
            atomos_config::openings::openings(config)
                .into_iter()
                .filter(|opening| matches!(opening.of(), Of::Service(of) if of == name))
                .map(|opening| {
                    (
                        Bound::Network,
                        Entry::of(
                            format!(
                                "{}/{} opened from the network {}",
                                opening.protocol().word(),
                                opening.port(),
                                opening.network()
                            ),
                            format!(
                                "the firewall's one list of openings opens it there, {} from \
                                 one address at most: {}",
                                opening.limit().said(),
                                opening.because()
                            ),
                        ),
                    )
                }),
        )
        .collect()
}

/// The form of what the step carries as [`LISTED`]: a row an entry, by its
/// part's heading, its grant and its reason -- written and read by the one
/// reader of tab-separated values (decision D-20261226-2153).
const LISTED_FORM: atomos_tsv::Form<3> = atomos_tsv::Form::new(["part", "grant", "because"]);

/// `listed` as the step carries it ([`LISTED`]): each entry a row of
/// [`LISTED_FORM`].
///
/// # Errors
///
/// [`Error::Unsupported`] for an entry the form cannot write: a grant or a
/// reason empty, or holding a tab or a line's end, which would part it --
/// refused here, never read back as another entry.
fn listed_text(listed: &[(Bound, Entry)]) -> Result<String, Error> {
    let rows = listed
        .iter()
        .map(|(bound, entry)| {
            LISTED_FORM
                .write([bound.title(), &entry.grant, &entry.because])
                .map_err(|unwritable| Error::Unsupported {
                    module: ID,
                    problem: format!(
                        "a listed entry {:?} its step cannot carry: {}",
                        entry.grant,
                        atomos_error::said(&unwritable)
                    ),
                })
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows.join("\n"))
}

/// What the step carries as [`LISTED`], read back by [`LISTED_FORM`].
///
/// # Errors
///
/// [`Error::Unsupported`] for a line no planner writes.
fn listed_from(text: &str) -> Result<Vec<(Bound, Entry)>, Error> {
    text.lines()
        .map(|line| {
            let unwritten = |why: String| Error::Unsupported {
                module: ID,
                problem: format!(
                    "a step whose listed line {line:?} the planner does not write: {why}"
                ),
            };
            let [title, grant, because] = LISTED_FORM
                .row(line)
                .map_err(|misfit| unwritten(atomos_error::said(&misfit)))?;
            Bound::ALL
                .into_iter()
                .find(|bound| bound.title() == title)
                .map(|bound| (bound, Entry::of(grant, because)))
                .ok_or_else(|| unwritten(format!("no part is headed {title:?}")))
        })
        .collect()
}

/// The unit a service runs under, each grant beyond the baseline with why.
fn unit(
    name: &str,
    command: Vec<String>,
    privileged: bool,
    reads: Vec<String>,
    granted: Granted,
) -> Service {
    let Granted {
        devices,
        requires,
        credentials,
        kept,
        capabilities,
        families,
        root,
        listed,
    } = granted;
    // Each service it requires: started before it, and it not while one of
    // them does not run -- stopped with it, where it is stopped.
    let required: Vec<String> = requires
        .iter()
        .map(|required| format!("{required}.service"))
        .collect();
    // The groups its devices' files are of, each once, each with the
    // device that asks it.
    let mut groups: Vec<String> = devices
        .iter()
        .flat_map(|word| word.grant().groups.iter().map(|group| (*group).to_owned()))
        .collect();
    groups.sort();
    groups.dedup();
    let reasons = devices
        .iter()
        .flat_map(|word| {
            word.grant().groups.iter().map(move |group| {
                (
                    (*group).to_owned(),
                    format!("the files of the device {word} it is granted are this group's"),
                )
            })
        })
        .collect();
    let mut service = Service::declared(ProgramManifest {
        start: command,
        // Up once the program has been started: one that is not there, or
        // cannot be run, is a unit that failed and says so.
        kind: Kind::Exec,
        // An account of its own, named as the service: what it keeps
        // outlives a start, and a user of the moment would leave it to
        // whoever is given its uid next (§12b). Root where its project
        // granted it root, its acknowledged finding (the owner's F2).
        user: if root {
            User::Root(Root::Granted)
        } else {
            User::Fixed(name.to_owned())
        },
        // Started again when it fails, never when it was stopped on purpose.
        restart: Restart::OnFailure,
        // As root, the first process of a PID namespace of its own, which
        // `SIGTERM` reaches only where its program handles it -- which
        // atomos cannot know of a program it did not write: stopped by
        // `SIGTERM`, and by `SIGKILL` five seconds after, never by
        // systemd's minute and a half (measurement 0358). Otherwise as
        // anything is.
        stopped: if root {
            Stopped::Within(std::time::Duration::from_secs(5))
        } else {
            Stopped::AsAnything
        },
        // It answers on its ports, and may ask the network: the internet's
        // address families beside local sockets. Who reaches it is the
        // firewall's to say.
        network: Network::Internet,
        // Below 1024 a port is root's; binding one is granted where it
        // answers on one. Beside it, what its project grants it, each its
        // acknowledged finding (the owner's F2).
        capabilities: privileged
            .then_some(Capability::BindPrivilegedPort)
            .into_iter()
            .chain(capabilities)
            .collect(),
        // The address families its project grants it beside its
        // network's, each its acknowledged finding.
        families,
        // Code from the image alone: its program, the libraries it loads
        // and whatever it starts (D-30).
        executes: Executes::TheImage,
        // Its credentials, each read from the vault by the keyring as it
        // starts: in memory, its alone, never in its environment.
        credentials: credentials
            .into_iter()
            .map(|credential| (credential, GIVE.to_owned()))
            .collect(),
        // The devices it is granted, by the one vocabulary's words, and the
        // groups their files are of: the machine's /dev, every device but
        // these closed to it by the unit's policy -- each word's device as
        // the manifest names it, the named one where one is (decision
        // 0323). None granted, a /dev of its own, with the pseudo devices
        // alone.
        // `CAP_SYS_RAWIO`, which `PrivateDevices=` takes out of the bounding
        // set again, stands only beside a device word (`validate` refuses it
        // alone), so it is never beside a /dev of its own.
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
        // What its program makes outside it has its directory in it,
        // reached through the image's link.
        directories: Directories {
            runtime: vec![name.to_owned()],
            state: kept_directories(name, &kept),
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
        reasons,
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
    if !service.program.credentials.is_empty() {
        // The keyring gives its credentials, and answers once it is up.
        service.after.push(KEYRING_UNIT.to_owned());
    }
    service.listed = listed;
    service.at_boot(
        Stage::MultiUser,
        "a service the configuration declares runs from the start, as it declares",
    )
}

/// The state directories of the service `name`: its own, and below it,
/// each once, the directory each path its program makes outside it lies in
/// there -- systemd makes them its own as it starts it.
fn kept_directories(name: &str, kept: &[Kept]) -> Vec<String> {
    let mut below: Vec<String> = kept.iter().map(|kept| kept.at().directory(name)).collect();
    below.sort();
    below.dedup();
    std::iter::once(name.to_owned()).chain(below).collect()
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

/// The directories of `/etc` and `/usr/lib` that systemd, as root, reads by
/// their name even where the image lays none: the credentials it hands the
/// units it starts (`credstore`, systemd.exec(5)) and the system and
/// configuration extensions it merges over `/usr` and `/etc`
/// (`extensions`, `confexts`, systemd-sysext(8)). A service of one of these
/// names that kept a path in its directory there would hand root what its
/// program writes.
const READ_BY_ROOT_UNLAID: [&str; 3] = ["credstore", "extensions", "confexts"];

/// What a service keeps through links is its own alone: refused where the
/// image lays something at a kept path already -- a package's file, or a
/// link such as `/etc/os-release`, which the service's link would replace
/// -- or where a kept path lies in the directory of the service's name in
/// `/etc` or `/usr/lib` that the image's own programs read, root among
/// them: one the image lays (`/etc/udev` for a service named `udev`), or
/// one systemd reads though the image lays none ([`READ_BY_ROOT_UNLAID`]).
/// Its directory in `/opt` may be the image's: its program's own, which
/// the image lays there.
fn nothing_it_keeps_is_the_image_s(image: &Rootfs, name: &str, kept: &[Kept]) -> Result<(), Error> {
    let [etc, _, lib] = atomos_config::schema::services::kept_from(name);
    let read = |path: &str| {
        [&etc, &lib].into_iter().find(|directory| {
            path.strip_prefix(directory.as_str())
                .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
                && (image.exists(directory) || READ_BY_ROOT_UNLAID.contains(&name))
        })
    };
    let taken = kept.iter().map(Kept::path).find_map(|path| {
        if image.exists(&path) {
            Some((
                path,
                "a path the image lays already, which the link would replace",
            ))
        } else {
            read(&path).map(|directory| {
                let what = if image.exists(directory) {
                    "a directory the image lays, which its own programs read"
                } else {
                    "a directory systemd reads as root, though the image lays none"
                };
                (directory.clone(), what)
            })
        }
    });
    match taken {
        None => Ok(()),
        Some((taken, what)) => Err(Error::Unsupported {
            module: ID,
            problem: format!(
                "the service {name} keeps what its program makes at {taken}: {what}; keep it \
                 where the image lays nothing, in the directory of the service's own name"
            ),
        }),
    }
}

/// Install a service's package. What its scripts enabled the image's preset
/// disables, as the package facility applies it after the install (Q-398):
/// the service is the unit atomos writes, and the package's own would run
/// the program a second time, unconfined.
fn install(build: &mut Build<'_>, package: &str) -> Result<(), Error> {
    apt::install(build, &Request::of([package])?)
}

#[cfg(test)]
mod tests {
    use atomos_modulekit::rootfs::Rootfs;
    use atomos_program_manifest::rights::{Bound, Entry};

    use super::{
        Kept, READ_BY_ROOT_UNLAID, listed_from, listed_text, nothing_it_keeps_is_the_image_s,
    };

    #[test]
    fn a_service_keeps_nothing_in_a_directory_root_reads_though_the_image_lays_none() {
        let image = Rootfs::new();
        for name in READ_BY_ROOT_UNLAID {
            for kept in [
                Kept::File(format!("/etc/{name}/node.key")),
                Kept::Directory(format!("/usr/lib/{name}")),
            ] {
                let refused = nothing_it_keeps_is_the_image_s(&image, name, &[kept]);
                assert!(refused.is_err(), "{name}: {refused:?}");
            }
        }
        let kept = [Kept::File("/etc/tunnel/node.key".to_owned())];
        assert!(nothing_it_keeps_is_the_image_s(&image, "tunnel", &kept).is_ok());
    }

    /// Requirement: REQ-SEC-283 with D-20261226-2153 -- what a service's
    /// listing says beyond its manifest is carried from the planner to the
    /// step by one table form: every entry reads back as it was written,
    /// and a grant or a reason that holds a tab or a line's end is refused
    /// as the step is planned, never read back as another entry.
    /// Technique: equivalence partitioning -- plain text, then a tab and a
    /// newline in the grant and in the reason. Oracle: the entries written.
    #[test]
    fn a_listed_entry_reads_back_as_written_and_a_separator_is_refused() {
        let written = vec![
            (
                Bound::Files,
                Entry::of(
                    "/var/lib/web on the dataset tank/web",
                    "it keeps its state there",
                ),
            ),
            (
                Bound::Network,
                Entry::of(
                    "tcp/443 opened from the network home",
                    "the firewall opens it",
                ),
            ),
        ];
        let text = listed_text(&written).expect("plain entries are written");
        assert_eq!(listed_from(&text).expect("read back"), written);
        for entry in [
            Entry::of("tank\tweb", "it keeps its state there"),
            Entry::of("tank/web", "it keeps\nits state there"),
        ] {
            assert!(
                listed_text(&[(Bound::Files, entry.clone())]).is_err(),
                "{entry:?} is refused"
            );
        }
    }
}
