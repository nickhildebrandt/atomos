// SPDX-License-Identifier: Apache-2.0

//! `authority` -- atomos's own polkit, on every image (decision 0297 point
//! 4; roadmap M4.125).
//!
//! logind asks polkit before it switches a seat's console for a caller
//! without `CAP_SYS_ADMIN`, systemd before it starts a unit for one, and
//! every mechanism that guards an action of its own asks the same name on
//! the system bus, `org.freedesktop.PolicyKit1`. Every image has an
//! answer there: `atomos-authority`, never polkitd.
//!
//! - **Its account, its unit, its name.** A system service of its own
//!   account, which the bus's policy names as the one that may own the
//!   name, under the unit baseline but for `ProtectProc`
//!   ([`atomos_program_manifest::Exception::Authority`]): it reads the
//!   processes it decides for, whoever's they are. Started by the bus
//!   through systemd for its name's first call, and ready once the name is
//!   its own.
//! - **Its table, compiled at build.** The image's actions' files, its
//!   packages' rules files, its `/etc/passwd` and `/etc/group`, the
//!   administrators holding `full` and the persons the project declares,
//!   compiled by [`atomos_authority_model::table::compile`] into one JSON
//!   file on the verified root ([`atomos_authority_interface::TABLE`]),
//!   which the program reads at its start: no XML read at run time. The
//!   build fails where the model refuses -- an actions' file that does not
//!   read, an action no row classifies that a person could be granted, a
//!   rule that would grant root to anybody but the administrators -- before
//!   the image is. An actions' file of a mechanism the image does not hold
//!   -- no activation file, unit or Varlink socket answers under its name
//!   -- is a package file no machine runs, and is left out first (the
//!   coordinator, 2026-12-27; block unusedfiles takes it over).
//! - **Who is an administrator here** is the project's: those of its
//!   administrators who hold `full` (decision 0096) and have an account on
//!   the machine; one without an account has no process here to authorise.

use atomos_authority_model::table::{Sources, compile};
use atomos_config::schema::Config;
use atomos_modulekit::build::Build;
use atomos_modulekit::effects::Place;
use atomos_modulekit::material::Generated;
use atomos_modulekit::module::{Error, Legacy, Module, ModuleId, Runs};
use atomos_modulekit::rootfs::Content;
use atomos_modulekit::step::Step;
use atomos_program_manifest::{
    Exception, Kind, Limits, Network, ProgramManifest, Recovery, Restart, User,
};

use crate::account::{self, Account};
use crate::systemd::{self, Service};
use crate::systemfile::{self, SystemFile};

/// The name the configuration and the build log use.
pub const ID: ModuleId = ModuleId::new("authority");

/// The authority's unit, without `.service`, and its account.
pub const UNIT: &str = atomos_config::accounts::AUTHORITY.name;

/// The system bus's policy of the authority's name.
pub const POLICY: &str = "/usr/share/dbus-1/system.d/atomos-authority.conf";

/// The system bus's file that starts the authority for its name.
pub const BUS_FILE: &str = "/usr/share/dbus-1/system-services/org.freedesktop.PolicyKit1.service";

/// Where the image's packages lay their actions' files.
pub const ACTIONS: &str = "/usr/share/polkit-1/actions";

/// Where the image's packages lay their rules files, and where an
/// administrator's would be.
pub const RULES: [&str; 2] = ["/usr/share/polkit-1/rules.d", "/etc/polkit-1/rules.d"];

/// The directory the table is laid in.
const TABLE_DIRECTORY: &str = "/usr/lib/atomos-authority";

/// Where the image's mechanisms say the names they answer under: the
/// system bus's activation files (`Name=`), and the system manager's units
/// -- a service's `BusName=`, a socket's address, whose last part is a
/// Varlink service's name.
const MECHANISMS: [&str; 3] = [
    "/usr/share/dbus-1/system-services",
    "/usr/lib/systemd/system",
    "/etc/systemd/system",
];

/// The image's accounts and groups, as the table reads them.
const PASSWD: &str = "/etc/passwd";
const GROUP: &str = "/etc/group";

/// Which of the module's steps a step is.
const PART: &str = "part";

/// The step that lays the authority.
const LAID: &str = "laid";

/// The step that compiles its table.
const COMPILED: &str = "compiled";

/// The step's input: the administrators holding `full`, by name.
const ADMINISTRATORS: &str = "administrators";

/// The step's input: the persons the project declares, by name.
const PERSONS: &str = "persons";

/// The module.
#[derive(Debug)]
pub struct Authority;

impl Module for Authority {
    fn id(&self) -> ModuleId {
        ID
    }

    fn after(&self) -> &'static [ModuleId] {
        // The conventions it writes through have to be registered; where its
        // steps run is worked out from what they read and write (Q-106).
        &[systemfile::ID, systemd::ID, account::ID]
    }

    fn programs(&self) -> &'static [Runs] {
        &[Runs {
            program: &atomos_programs::AUTHORITY,
            mode: 0o755,
        }]
    }

    /// For every machine (decision 0297 point 4): logind and systemd ask
    /// polkit's name on every one.
    fn runs(&self, _: &Config, _: &atomos_programs::Program) -> bool {
        true
    }

    fn legacy(&self) -> Option<&dyn Legacy> {
        Some(self)
    }
}

impl Legacy for Authority {
    fn steps(&self, config: &Config, _generated: &Generated) -> Result<Vec<Step>, Error> {
        // Not a field (§11b): a machine whose mechanisms find nobody to ask
        // refuses its person the console switch, and everything else.
        let laid = Step::new(
            ID,
            "Install atomos's own polkit (atomos-authority): its account, its unit and its name on \
             the system bus",
            crate::limits::INSTALLS,
        );
        let laid = account::DATABASES.iter().fold(laid, |step, file| {
            step.reads(Place::path(file)).writes(Place::path(file))
        });
        let laid = systemd::written_by(&unit())
            .into_iter()
            .fold(laid, Step::writes)
            .writes(Place::path(POLICY))
            .writes(Place::path(BUS_FILE))
            .with(PART, LAID);
        let administrators = config
            .administration
            .iter()
            .flat_map(|administration| &administration.administrators)
            .map(String::as_str)
            .collect::<Vec<_>>()
            .join(" ");
        let persons = config
            .desktop
            .iter()
            .flat_map(|desktop| &desktop.value.users)
            .map(|person| person.value.as_str())
            .collect::<Vec<_>>()
            .join(" ");
        let compiled = Step::new(
            ID,
            "Compile the image's polkit actions into the authority's table",
            crate::limits::WRITES,
        )
        .reads(Place::under(ACTIONS))
        .reads(Place::under(RULES[0]))
        .reads(Place::under(RULES[1]))
        .reads(Place::path(PASSWD))
        .reads(Place::path(GROUP))
        .reads(Place::under(MECHANISMS[0]))
        .reads(Place::under(MECHANISMS[1]))
        .reads(Place::under(MECHANISMS[2]))
        .writes(Place::under(ACTIONS))
        .writes(Place::path(NETWORKD_RULES))
        .writes(Place::under(TABLE_DIRECTORY))
        .with(PART, COMPILED)
        .with(ADMINISTRATORS, administrators)
        .with(PERSONS, persons);
        Ok(vec![laid, compiled])
    }

    fn run(&self, step: &Step, build: &mut Build<'_>) -> Result<(), Error> {
        match step.inputs.get(PART).map(String::as_str) {
            Some(LAID) => laid(build),
            Some(COMPILED) => compiled(step, build),
            _ => Err(Error::Unsupported {
                module: ID,
                problem: "a step of the authority's that is neither its laying nor its table's"
                    .to_owned(),
            }),
        }
    }
}

/// atomos's own polkit (decision 0297 point 4): a service of its own
/// account, which the bus policy names as the one that may own its name,
/// with no capability, reaching local sockets alone, the system bus's among
/// them, and every process's files readable to it
/// ([`Exception::Authority`]). Started by the bus through systemd for its
/// name's first call, and ready once the name is its own. One process, one
/// thread, one task spare.
///
/// Its memory holds a call of the system bus's largest size, 32 MiB, the
/// calls its connection keeps while it waits (16 MiB), the calls waiting
/// on the bus's word (`atomos_authority::service::Bounds::SERVICE`) and
/// the table. Should it end, it is started again after a wait that grows,
/// never given up on: every mechanism asks it, and an authority stopped for
/// good would refuse every later check.
#[must_use]
pub fn unit() -> Service {
    Service::declared(ProgramManifest {
        kind: Kind::Notify,
        user: User::Fixed(UNIT.to_owned()),
        restart: Restart::Recovering(RECOVERY),
        limits: Limits {
            memory: Some("96M".to_owned()),
            tasks: Some(2),
            ..Limits::default()
        },
        ..ProgramManifest::new(
            UNIT,
            "Answer polkit's checks by the image's table (atomos's own authority)",
        )
        .program(
            &atomos_programs::AUTHORITY,
            &[atomos_authority_interface::TABLE],
        )
        .reaching(Network::Unix)
        .excepted(Exception::Authority)
    })
}

/// The waits before the authority is started again after a failure: from a
/// second to a minute.
const RECOVERY: Recovery = Recovery {
    first: "1s",
    steps: 6,
    last: "1min",
};

/// The system bus's policy of the authority's name: its account alone may
/// own it, and every account may call it.
#[must_use]
pub fn policy() -> String {
    atomos_authority_interface::policy(UNIT)
}

/// The system bus's file that starts the authority for its name: by
/// systemd, never by the bus itself, as its account.
#[must_use]
pub fn bus_file() -> String {
    format!(
        "[D-BUS Service]\n\
         Name={}\n\
         Exec=/bin/false\n\
         User={UNIT}\n\
         SystemdService={UNIT}.service\n",
        atomos_authority_interface::NAME
    )
}

/// The authority laid into the image: its account, its unit, and the bus's
/// policy and activation file of its name.
fn laid(build: &mut Build<'_>) -> Result<(), Error> {
    account::install(
        build.image,
        &Account::service(&atomos_config::accounts::AUTHORITY),
    )?;
    systemd::install(build.image, ID, &unit())?;
    // XML, which a line of `#` would make no configuration at all: the
    // policy says its origin in a comment of its own.
    systemfile::install_value(
        build.image,
        &SystemFile {
            path: POLICY.to_owned(),
            contents: policy(),
            because: "who may own and call the authority's name on the system bus (authority)"
                .to_owned(),
        },
    )?;
    systemfile::install(
        build.image,
        &SystemFile {
            path: BUS_FILE.to_owned(),
            contents: bus_file(),
            because: "the authority started for its name on the system bus (authority)".to_owned(),
        },
    )
}

/// The files of the image below `directory` whose names end in `suffix`,
/// each by its name and its bytes.
fn files<'a>(build: &'a Build<'_>, directory: &str, suffix: &str) -> Vec<(&'a str, &'a [u8])> {
    build
        .image
        .under(directory)
        .into_iter()
        .filter_map(|(path, entry)| match &entry.content {
            Content::File(bytes) => {
                Some((path.rsplit('/').next().unwrap_or(path), bytes.as_slice()))
            }
            _ => None,
        })
        .filter(|(name, _)| name.ends_with(suffix))
        .collect()
}

/// The names the image's mechanisms answer under ([`MECHANISMS`]), in
/// lower case.
fn mechanisms(build: &Build<'_>) -> Vec<String> {
    MECHANISMS
        .iter()
        .flat_map(|directory| files(build, directory, ""))
        .flat_map(|(_, bytes)| {
            String::from_utf8_lossy(bytes)
                .lines()
                .filter_map(|line| {
                    let line = line.trim();
                    line.strip_prefix("Name=")
                        .or_else(|| line.strip_prefix("BusName="))
                        .or_else(|| {
                            line.strip_prefix("ListenStream=")
                                .and_then(|address| address.rsplit('/').next())
                        })
                        .map(str::to_ascii_lowercase)
                })
                .collect::<Vec<_>>()
        })
        .collect()
}

/// Whether the actions' file `name` is of a mechanism the image holds: one
/// that answers under the file's name, or a name it begins -- polkit's
/// files are named for their mechanism, as
/// `org.freedesktop.NetworkManager.policy`, in another case, as
/// `org.freedesktop.upower.policy` for `org.freedesktop.UPower`, or
/// shorter, as `org.freedesktop.color.policy` for
/// `org.freedesktop.ColorManager`. A doubt keeps the file: kept, an owner
/// that is no account still fails the build; left out, its actions would
/// be refused as not registered.
fn served(name: &str, mechanisms: &[String]) -> bool {
    let stem = name
        .strip_suffix(".policy")
        .unwrap_or(name)
        .to_ascii_lowercase();
    mechanisms
        .iter()
        .any(|mechanism| mechanism.starts_with(&stem))
}

/// The actions' files of a mechanism the image does not hold, left out: a
/// package's file no machine runs, as `org.freedesktop.timesync1.policy`,
/// which systemd's own package lays while systemd-timesyncd's, the one
/// that answers under its name, is on no image -- and whose owner,
/// systemd-timesync, has no account here (the coordinator, 2026-12-27).
/// Block unusedfiles (D-20261226-1707), which leaves out the package files
/// no machine runs, takes this over once it is on the base.
fn left_out(build: &mut Build<'_>) -> Result<(), Error> {
    let mechanisms = mechanisms(build);
    let orphaned: Vec<(String, &str)> = files(build, ACTIONS, ".policy")
        .into_iter()
        .map(|(name, _)| name)
        .filter(|name| !served(name, &mechanisms))
        .map(|name| {
            (
                format!("{ACTIONS}/{name}"),
                "no mechanism of the image answers under its name, a package file no machine \
                 runs",
            )
        })
        .collect();
    for (path, because) in orphaned
        .into_iter()
        .chain([(NETWORKD_RULES.to_owned(), NETWORKD)])
    {
        let doing = format!("leaving out {path}: {because}");
        tracing::debug!("{doing}");
        build
            .image
            .remove(&path)
            .map_err(|source| Error::tree(ID, doing, source))?;
    }
    Ok(())
}

/// systemd-networkd's polkit rules, which grant its account the machine's
/// host name, time zone and product UUID.
const NETWORKD_RULES: &str = "/usr/share/polkit-1/rules.d/systemd-networkd.rules";

/// Why they are left out: networkd runs on no image, and its polkit files
/// leave every image (D-20261226-1707) -- block unusedfiles lays that, and
/// takes this over; until then they would grant an account the machine's
/// configuration, which the authority refuses to compile.
const NETWORKD: &str = "systemd-networkd runs on no image, and its polkit files leave every \
     image (D-20261226-1707; block unusedfiles takes this over)";

/// The authority's table compiled from the image as the step finds it, and
/// laid where the program reads it, once the actions' files of no
/// mechanism here are left out ([`left_out`]): the build fails where the
/// model refuses.
fn compiled(step: &Step, build: &mut Build<'_>) -> Result<(), Error> {
    left_out(build)?;
    let words = |key: &str| -> Vec<String> {
        step.inputs.get(key).map_or_else(Vec::new, |words| {
            words
                .split(' ')
                .filter(|word| !word.is_empty())
                .map(str::to_owned)
                .collect()
        })
    };
    let (administrators, persons) = (words(ADMINISTRATORS), words(PERSONS));
    let text = |path: &str| {
        String::from_utf8_lossy(build.image.read(path).unwrap_or_default()).into_owned()
    };
    let (passwd, group) = (text(PASSWD), text(GROUP));
    // An administrator with no account here has no process to authorise.
    let accounts: Vec<&str> = passwd
        .lines()
        .filter_map(|line| line.split(':').next())
        .collect();
    let administrators: Vec<&str> = administrators
        .iter()
        .map(String::as_str)
        .filter(|name| accounts.contains(name))
        .collect();
    let persons: Vec<&str> = persons.iter().map(String::as_str).collect();
    let policies = files(build, ACTIONS, ".policy");
    let scripts: Vec<(&str, &[u8])> = RULES
        .iter()
        .flat_map(|directory| files(build, directory, ".rules"))
        .collect();
    let table = compile(&Sources {
        policies: &policies,
        scripts: &scripts,
        passwd: &passwd,
        group: &group,
        administrators: &administrators,
        // The signed list's field that declares the prompt's absence is
        // M4.125's item 3: nobody is declared without it yet.
        unprompted: &[],
        persons: &persons,
        groups: &[],
        ordinary: &[],
    })
    .and_then(|table| table.json())
    .map_err(|why| Error::Unsupported {
        module: ID,
        problem: format!(
            "the image's polkit actions do not compile into the authority's table: {}",
            atomos_error::said(&why)
        ),
    })?;
    systemfile::install_value(
        build.image,
        &SystemFile {
            path: atomos_authority_interface::TABLE.to_owned(),
            contents: table,
            because: "the image's polkit actions, compiled for the authority (authority)"
                .to_owned(),
        },
    )
}
