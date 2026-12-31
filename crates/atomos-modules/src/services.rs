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

use atomos_config::openings::Of;
use atomos_config::schema::devices::{self, Device as Word};
use atomos_config::schema::services::Service as Declared;
use atomos_config::schema::storage::Kept;
use atomos_config::schema::{Config, at};
use atomos_modulekit::build::Build;
use atomos_modulekit::effects::Place;
use atomos_modulekit::material::Generated;
use atomos_modulekit::module::{Error, Legacy, Module, ModuleId};
use atomos_modulekit::rootfs::Rootfs;
use atomos_modulekit::step::Step;
use atomos_program_manifest::rights::{Bound, Entry, Rights, Unreasoned};
use atomos_program_manifest::{
    Alone, Capability, Directories, Kind, Network, ProgramManifest, Restart, User,
};

use crate::account::{self, Account};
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
        for service in &config.services {
            steps.push(step(config, service)?);
        }
        Ok(steps)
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
        let listed = listed_from(input(LISTED)?)?;
        nothing_of_a_package_s_is_its_own(build.image, name)?;
        its_devices_groups_are_the_image_s(build.image, name, &devices)?;
        // Its own account, which owns what it keeps (§12b).
        account::install(build.image, &Account::declared_service(name))?;
        systemd::install(
            build.image,
            ID,
            &unit(
                name,
                command,
                privileged,
                reads,
                Granted {
                    devices,
                    requires,
                    listed,
                },
            ),
        )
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
    Ok(step
        .reads(Place::path(format!("{PACKAGED}/{unit}")))
        .reads(Place::path(atomos_config::schema::services::state_of(name)))
        .writes(Place::path(format!("{DIRECTORY}/{unit}")))
        .writes(crate::systemd::profile_beside(&unit))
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
        ))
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
/// of the project's says: its devices, the services it requires, and what
/// its listing says of where it is opened and what holds what it keeps.
#[derive(Debug, Default)]
struct Granted {
    /// The words of the device vocabulary it is granted.
    devices: Vec<Word>,
    /// The services it requires, by their names.
    requires: Vec<String>,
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
/// built -- what `atomos coverage show` shows of it.
///
/// # Errors
///
/// [`Unreasoned`], for a grant its manifest gives no reason for: none of
/// a declared service's, whose every grant beyond the baseline is reasoned
/// as its unit is made.
pub fn rights(config: &Config, declared: &Declared) -> Result<Rights, Unreasoned> {
    let name = &declared.name.value;
    let service = unit(
        name,
        declared.command.value.words().to_vec(),
        declared.binds_privileged(),
        declared
            .reads
            .iter()
            .map(|read| read.value.clone())
            .collect(),
        Granted {
            devices: declared.devices.iter().map(|word| word.value).collect(),
            requires: declared
                .requires
                .iter()
                .map(|required| required.value.clone())
                .collect(),
            listed: listed(config, name),
        },
    );
    systemd::rights_of(&service)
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
    let kept = Kept::Service(name);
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
    service.listed = listed;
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

#[cfg(test)]
mod tests {
    use atomos_program_manifest::rights::{Bound, Entry};

    use super::{listed_from, listed_text};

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
