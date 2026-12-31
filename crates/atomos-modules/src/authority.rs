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
//! - **Its table, compiled at build** -- not by this module: by the
//!   build's phase that makes the image's caches over the finished tree,
//!   as the journal's catalogue is made (`atomos_engine::image_caches`),
//!   from the image's actions' and rules files, its accounts and who the
//!   project declares, into one JSON file on the verified root
//!   ([`atomos_authority_model::table::LAID`]), which the program reads at
//!   its start: no XML read at run time, and the build fails where the
//!   model refuses.

use atomos_composition::resource::{Content, Value};
use atomos_config::schema::Config;
use atomos_modulekit::declare::{Declarations, Input};
use atomos_modulekit::module::{Error, Module, ModuleId, Runs};
use atomos_objects::{Line, NormalPath, UnitName};
use atomos_program_manifest::{
    Enforcement, Exception, Kind, Limits, Network, ProgramManifest, Recovery, Restart, User,
};

use crate::account;
use crate::systemd::{self, Service};
use crate::systemfile;

/// The name the configuration and the build log use.
pub const ID: ModuleId = ModuleId::new("authority");

/// The authority's unit, without `.service`, and its account.
pub const UNIT: &str = atomos_config::accounts::AUTHORITY.name;

/// The system bus's policy of the authority's name.
pub const POLICY: &str = "/usr/share/dbus-1/system.d/atomos-authority.conf";

/// The system bus's file that starts the authority for its name.
pub const BUS_FILE: &str = "/usr/share/dbus-1/system-services/org.freedesktop.PolicyKit1.service";

/// The module.
#[derive(Debug)]
pub struct Authority;

impl Module for Authority {
    fn id(&self) -> ModuleId {
        ID
    }

    fn after(&self) -> &'static [ModuleId] {
        // The base modules it declares through, each registered before it.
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

    /// Every machine's, declared whole (decision 0275, roadmap M3.207):
    /// the authority's account, which its unit runs as and the bus's policy
    /// names, made by the accounts' composer; its unit, compiled from its
    /// manifest by the unit module's constructor, its enforced profile
    /// declared beside it and loaded by the one loader of every enforced
    /// profile, which the hardening module lays; and the bus's policy and
    /// activation file of its name, the latter naming the unit the
    /// constructor declared. Not a field (§11b): a machine whose
    /// mechanisms find nobody to ask refuses its person the console
    /// switch, and everything else.
    fn declare(&self, _: &Input<'_>, out: &mut Declarations<'_>) -> Result<(), Error> {
        account::service(&mut out.accounts(), &atomos_config::accounts::AUTHORITY)?;
        let unit = systemd::service(out, &unit())?;
        // XML, which a line of `#` would make no configuration at all: the
        // policy says its origin in a comment of its own.
        file(out, POLICY, &policy())?;
        file(
            out,
            BUS_FILE,
            &format!(
                "{}{}",
                atomos_composition::header(
                    "the authority started for its name on the system bus (authority)"
                ),
                bus_file(unit.name())
            ),
        )
    }
}

/// Declare the system file at `path` holding `text`, line by line.
fn file(out: &mut Declarations<'_>, path: &str, text: &str) -> Result<(), Error> {
    let path = NormalPath::read(path).map_err(Error::vocabulary(ID, "the path"))?;
    let lines = text
        .lines()
        .map(|line| Line::read(line).map(Value::text))
        .collect::<Result<Vec<_>, _>>()
        .map_err(Error::vocabulary(ID, "a line of the file"))?;
    systemfile::system_file(out, path, Content::Lines(lines)).map(|_| ())
}

/// atomos's own polkit (decision 0297 point 4): a service of its own
/// account, which the bus policy names as the one that may own its name,
/// with no capability, reaching local sockets alone, the system bus's among
/// them, and every process's files readable to it
/// ([`Exception::Authority`]). Started by the bus through systemd for its
/// name's first call, and ready once the name is its own. One process, one
/// thread, one task spare. It runs under its own `AppArmor` profile,
/// enforced: a new unit brings its own profile (D-20261230-0038-3),
/// compiled from this manifest.
///
/// It reads its table, which it cannot start without, and logind's
/// records of the sessions and of the users
/// ([`atomos_program_manifest::SESSION_RECORDS`]), by which it tells
/// whether a caller's session is active and local. Both are its manifest's,
/// not rows of the record of observed reach: a guest's trace sees the table,
/// read at the start, but never the records, first read at a check.
///
/// Its memory holds a call of the system bus's largest size, 32 MiB, the
/// calls its connection keeps while it waits (16 MiB), the calls waiting
/// on the bus's word (the program's `Bounds::SERVICE`) and
/// the table. Should it end, it is started again after a wait that grows,
/// never given up on: every mechanism asks it, and an authority stopped for
/// good would refuse every later check.
#[must_use]
pub fn unit() -> Service {
    Service::declared(ProgramManifest {
        kind: Kind::Notify,
        user: User::Fixed(UNIT.to_owned()),
        restart: Restart::Recovering(RECOVERY),
        apparmor: Enforcement::Enforced,
        readable: [atomos_authority_model::table::LAID]
            .into_iter()
            .chain(atomos_program_manifest::SESSION_RECORDS)
            .map(str::to_owned)
            .collect(),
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
            &[atomos_authority_model::table::LAID],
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
    atomos_authority_model::bus::policy(UNIT)
}

/// The system bus's file that starts the authority for its name: by
/// systemd, as the unit `unit` -- the one the unit module's constructor
/// declared, by the name its handle says ([`systemd::UnitRef::name`]) --, never by
/// the bus itself, as its account.
#[must_use]
pub fn bus_file(unit: &UnitName) -> String {
    format!(
        "[D-BUS Service]\n\
         Name={}\n\
         Exec=/bin/false\n\
         User={UNIT}\n\
         SystemdService={}\n",
        atomos_authority_model::bus::NAME,
        unit.text()
    )
}
