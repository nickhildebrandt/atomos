// SPDX-License-Identifier: Apache-2.0

//! `telemetry` -- the machine's journal shipped to the project's telemetry
//! receiver (roadmap M7.5), by `atomos-node ship-journal`, a program of
//! atomos's own (`atomos_node::program`).
//!
//! What the build writes for it, where the machine ships its journal
//! ([`Config::ships_its_journal`]):
//!
//! - **Its settings**, `/etc/atomos/telemetry`, written by the program's own
//!   writer ([`atomos_node::settings::Settings::written`]): the receiver,
//!   the file of the one authority the receiver is taken by (decision
//!   0122, item 7) -- the project's root, which the `trust` module puts
//!   there, for a receiver under the project's domain, and the receiver's
//!   own authority as the project names it, written here
//!   ([`atomos_config::schema::telemetry::AUTHORITY`]), for one outside it -- and the
//!   directory journald keeps the journal in -- on the pool where the
//!   machine keeps it there, in memory otherwise. Names only, never a
//!   secret.
//! - **Its unit**, through the unit module and so under the baseline every
//!   unit carries: an account of its own, in the journal's group to read
//!   journald's files and the directory alone read-only, the internet to
//!   reach the receiver, a state directory for its cursor -- which shares
//!   the journal's fate, kept on the pool where the journal is
//!   (`atomos_config::state::CURSOR`, decision 0094) -- and the
//!   machine's certificate and key as the credential the keyring gives it
//!   as it starts (decision 0033) -- read into the unit's own credential
//!   directory, in memory. It tells systemd it is ready and that it is
//!   alive, and is started again after it failed or hung. Its memory is
//!   held to what one round holds at its largest
//!   ([`atomos_node::program::MEMORY`]), which the journal's reader bounds
//!   whatever the files it reads say.
//! - **The keyring's table** for it: the unit's credential is the machine's
//!   own entry of the project's vault (`telemetry_<machine>`), and nothing
//!   else is given it.
//! - **Debian's libraries**: the OpenSSL it speaks TLS with, and the two
//!   decompressors of what journald compressed. Not Debian's
//!   `ca-certificates`: no authority of the machine's store is one the
//!   shipper takes the receiver by.
//!
//! Where the project names a security receiver (`telemetry.security`,
//! roadmap M7.55), the same again for it: its settings,
//! `/etc/atomos/telemetry-security`, its authority outside the domain, and
//! a unit of its own, `atomos-node-security.service`, which runs
//! `atomos-node ship-security` -- the same program, account, certificate
//! and state directory, its cursor a file of its own beside the journal's
//! -- so that a receiver that is away holds back nothing the other takes.
//!
//! The program itself is not written here: it is one of the programs atomos
//! ships for the target, beside the keyring, and the build puts it into the
//! image with the vault it needs.

use std::fmt::Write as _;

use atomos_config::layers::Layer;
use atomos_config::project::Trust;
use atomos_config::schema::journal::GROUP;
use atomos_config::schema::telemetry::{
    AUTHORITY, PROGRAM, SECURITY_AUTHORITY, SECURITY_UNIT, UNIT, entry,
};
use atomos_config::schema::vault::{CREDENTIAL_TABLES, GIVE};
use atomos_config::schema::{Config, at};
use atomos_config::state::CURSOR;
use atomos_modulekit::build::Build;
use atomos_modulekit::effects::Place;
use atomos_modulekit::material::Generated;
use atomos_modulekit::module::{Error, Module, ModuleId, Runs};
use atomos_modulekit::step::Step;
use atomos_node::program::MEMORY;
use atomos_node::selection::Selection;
use atomos_node::settings::{CREDENTIAL, FILE, PERSISTENT, SECURITY_FILE, Settings, VOLATILE};

use crate::account::{self, Account};
use crate::apt::{self, Request};
use crate::systemd::{self, Directories, Kind, Limits, Network, Recovery, Restart, Service, User};
use crate::systemfile::{self, SystemFile};

/// The name the configuration and the build log use.
pub const ID: ModuleId = ModuleId::new("telemetry");

/// The libraries the program is linked against (decision 0039): Debian's
/// OpenSSL, and its Zstandard and XZ, which journald compresses a field
/// with.
const PACKAGES: [&str; 3] = ["libssl3t64", "libzstd1", "liblzma5"];

/// How long the shipper may go without a sign of life before systemd takes
/// it for hung: it says one at every round and every half of this while it
/// waits, and the longest round sends one request, which its client gives
/// up after a minute (`atomos_node::shipping::configuration`).
const WATCHDOG: &str = "3min";

/// How the shipper is started again after it failed or hung: soon, and
/// never given up -- the journal waits on the machine meanwhile.
const RECOVERY: Recovery = Recovery {
    first: "1s",
    steps: 6,
    last: "1min",
};

/// The input naming the receiver.
const TO: &str = "to";

/// The input naming the journal's directory.
const JOURNAL: &str = "journal";

/// The input naming the vault's entry the keyring gives the unit.
const ENTRY: &str = "entry";

/// The input holding the authority a receiver outside the project's domain
/// is certified by, where the project names one.
const RECEIVER_AUTHORITY: &str = "authority";

/// The input naming the security receiver, where the project names one.
const SECURITY_TO: &str = "security-to";

/// The input holding the authority the security receiver is certified by
/// outside the project's domain.
const SECURITY_RECEIVER_AUTHORITY: &str = "security-authority";

/// What each shipper is: its selection, its unit, its settings' file, the
/// file of its receiver's authority outside the domain, and what its unit
/// says it does.
const SHIPPERS: [(Selection, &str, &str, &str, &str); 2] = [
    (
        Selection::Journal,
        UNIT,
        FILE,
        AUTHORITY,
        "Ship the machine's journal to the project's telemetry receiver",
    ),
    (
        Selection::Security,
        SECURITY_UNIT,
        SECURITY_FILE,
        SECURITY_AUTHORITY,
        "Ship the machine's security events to the project's security receiver",
    ),
];

/// The program's part of the keyring's table.
fn table() -> String {
    format!("{CREDENTIAL_TABLES}/telemetry")
}

/// The unit of the shipper of `selection`, its name `name` and its
/// description `said`, reading the journal in `journal`: the account that
/// owns its cursor, in the journal's group, the directory read-only, the
/// internet, and the credential the keyring gives it -- once journald moved
/// what it kept in memory to the pool, once there is a way out and a name
/// can be asked, and once the keyring answers.
fn unit(journal: &str, (selection, name, said): (Selection, &str, &str)) -> Service {
    Service {
        kind: Kind::Notify,
        watchdog: Some(WATCHDOG.to_owned()),
        restart: Restart::Recovering(RECOVERY),
        user: User::Fixed(CURSOR.user.to_owned()),
        groups: vec![GROUP.to_owned()],
        readable: vec![journal.to_owned()],
        directories: Directories {
            state: vec![CURSOR.directory().to_owned()],
            ..Directories::default()
        },
        credentials: vec![(CREDENTIAL.to_owned(), GIVE.to_owned())],
        // What one round holds at its largest, which the reader bounds
        // whatever the journal's files say (`atomos_node::program::MEMORY`).
        limits: Limits {
            memory: Some(format!("{}M", MEMORY >> 20)),
            ..Limits::default()
        },
        after: vec![
            "systemd-journal-flush.service".to_owned(),
            "network-online.target".to_owned(),
            "nss-lookup.target".to_owned(),
            atomos_config::schema::vault::KEYRING_UNIT.to_owned(),
        ],
        wants: vec!["network-online.target".to_owned()],
        ..Service::new(name.trim_end_matches(".service"), said)
            .in_layer(Layer::Agent)
            .running(&[PROGRAM, selection.command()])
            .reaching(Network::Internet)
            .wanted_by("multi-user.target")
    }
}

/// The module.
#[derive(Debug)]
pub struct Telemetry;

impl Module for Telemetry {
    fn id(&self) -> ModuleId {
        ID
    }

    fn after(&self) -> &'static [ModuleId] {
        &[systemfile::ID, systemd::ID, apt::ID, account::ID]
    }

    /// `atomos-node`, everyone's to run.
    fn programs(&self) -> &'static [Runs] {
        &[Runs {
            program: &atomos_programs::NODE,
            mode: 0o755,
        }]
    }

    /// Where the machine ships its journal, the condition its units are
    /// written on, or is a member of a site's cluster, whose units of k3s's
    /// run it to lay the cluster's authorities down (decision 0148).
    fn runs(&self, config: &Config, _: &atomos_programs::Program) -> bool {
        config.runs_node()
    }

    fn steps(&self, config: &Config, _generated: &Generated) -> Result<Vec<Step>, Error> {
        // A project that names a receiver, a machine whose vault opens at
        // boot -- nothing else would give the program its certificate --
        // and no class's device: elsewhere nothing of it is written, and
        // the warning `unbuilt-telemetry` says so.
        let Some(telemetry) = config
            .telemetry
            .as_ref()
            .filter(|_| config.ships_its_journal())
        else {
            return Ok(Vec::new());
        };
        let to = &telemetry.value.to;
        // Where journald keeps it: on the pool the machine keeps its journal
        // on, or in memory (the journal module).
        let journal = if config.journal_pool().is_some() {
            PERSISTENT
        } else {
            VOLATILE
        };
        let mut step = systemd::presets::deciding(Step::new(
            ID,
            format!("Ship the journal to {}", to.value),
            crate::limits::WRITES,
        ))
        .reads(Place::path(format!("{}/{UNIT}", systemd::PACKAGED)))
        .writes(Place::path(FILE))
        .writes(Place::path(table()))
        .declared("telemetry.to", at(to))
        .with(TO, to.value.as_str())
        .with(JOURNAL, journal)
        .with(ENTRY, entry(&config.name.value));
        if let Some(authority) = &telemetry.value.authority {
            step = step
                .writes(Place::path(AUTHORITY))
                .declared("telemetry.authority", at(authority))
                .with(RECEIVER_AUTHORITY, authority.value.as_str());
        }
        if let Some(security) = telemetry.value.security() {
            step = step
                .writes(Place::path(SECURITY_FILE))
                .declared("telemetry.security.to", at(security.to))
                .with(SECURITY_TO, security.to.value.as_str());
            if let Some(authority) = security.authority {
                step = step
                    .writes(Place::path(SECURITY_AUTHORITY))
                    .declared("telemetry.security.authority", at(authority))
                    .with(SECURITY_RECEIVER_AUTHORITY, authority.value.as_str());
            }
        }
        for (selection, name, _, _, said) in shippers(&step) {
            for place in systemd::written_by(&unit(journal, (selection, name, said))) {
                step = step.writes(place);
            }
        }
        // The packages in a step of their own, which the plan can put first:
        // another receiver is not a package installed again (Q-106) -- and
        // the account with them, whose files the step declares it writes.
        Ok(vec![
            apt::installing(
                Step::new(
                    ID,
                    "Install the OpenSSL, Zstandard and XZ atomos-node links, and make its \
                     account",
                    crate::limits::INSTALLS,
                ),
                PACKAGES,
            )
            .declared("telemetry.to", at(to)),
            step,
        ])
    }

    fn run(&self, step: &Step, build: &mut Build<'_>) -> Result<(), Error> {
        if !step.installs.is_empty() {
            apt::install(build, &Request::declared(step)?)?;
            account::install(build.image, &Account::service(CURSOR.user))?;
            return Ok(());
        }
        let input = |name: &str| {
            step.inputs.get(name).ok_or_else(|| Error::Unsupported {
                module: ID,
                problem: format!("a step with no {name} in it, which the planner does not produce"),
            })
        };
        let (journal, entry) = (input(JOURNAL)?, input(ENTRY)?);
        let mut given = String::from(
            "# Written by atomos: atomos-node is given the machine's certificate for\n\
             # the telemetry receivers, its chain and its key, the machine's own entry\n\
             # of the project's vault (roadmap M7.5, M7.55).\n",
        );
        for (selection, name, file, authority_file, said) in shippers(step) {
            let (to, authority) = match selection {
                Selection::Journal => (input(TO)?, step.inputs.get(RECEIVER_AUTHORITY)),
                Selection::Security => (
                    input(SECURITY_TO)?,
                    step.inputs.get(SECURITY_RECEIVER_AUTHORITY),
                ),
            };
            // The one authority the receiver is taken by: its own, where
            // the project names one for a receiver outside its domain, and
            // the project's root, which the trust module puts there, where
            // not.
            let root = match authority {
                Some(authority) => {
                    systemfile::install_value(
                        build.image,
                        &SystemFile {
                            path: authority_file.to_owned(),
                            contents: authority.clone(),
                            because: format!(
                                "the authority atomos-node takes the receiver by, outside the \
                                 project's domain ({})",
                                field(selection, "authority")
                            ),
                        },
                    )?;
                    authority_file
                }
                None => Trust::FILE,
            };
            systemfile::install(
                build.image,
                &SystemFile {
                    path: file.to_owned(),
                    contents: Settings {
                        to: to.clone(),
                        root: root.to_owned(),
                        journal: journal.clone(),
                    }
                    .written(),
                    because: format!(
                        "where atomos-node ships {} to, and where it reads the journal ({})",
                        match selection {
                            Selection::Journal => "the journal",
                            Selection::Security => "the security events",
                        },
                        field(selection, "to")
                    ),
                },
            )?;
            let _ = writeln!(given, "give\t{name}\t{CREDENTIAL}\t{entry}");
            systemd::install(build.image, ID, &unit(journal, (selection, name, said)))?;
        }
        // Root's alone, as every part of the table is: the names are nobody
        // else's business.
        build
            .image
            .write(&table(), given.as_bytes(), 0o600)
            .map_err(|error| Error::tree(ID, "its part of the keyring's table", error))
    }
}

/// The field of `selection`'s receiver named `key`: `telemetry.to`,
/// `telemetry.security.authority`.
fn field(selection: Selection, key: &str) -> String {
    match selection {
        Selection::Journal => format!("telemetry.{key}"),
        Selection::Security => format!("telemetry.security.{key}"),
    }
}

/// The shippers `step` writes: the journal's, and the security events'
/// where it names a security receiver.
fn shippers(
    step: &Step,
) -> Vec<(
    Selection,
    &'static str,
    &'static str,
    &'static str,
    &'static str,
)> {
    SHIPPERS
        .into_iter()
        .filter(|(selection, ..)| {
            *selection == Selection::Journal || step.inputs.contains_key(SECURITY_TO)
        })
        .collect()
}
