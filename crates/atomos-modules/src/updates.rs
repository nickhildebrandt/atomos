// SPDX-License-Identifier: Apache-2.0

//! `updates` -- a newer version written into the free slot, and the boots
//! of a new one counted ([decision 0061], [decision 0067]).
//!
//! A machine on a disk holds two slots, the system it runs in one and the
//! other empty or the version before. An update is three files and the
//! manifest an administrator signed over them, which `atomos publish`
//! pushes to the machine (decision 0098). This module writes what takes
//! them and what decides whether the new version stays:
//!
//! - **The updater**, for a machine of a project that admits an
//!   administrator: `atomos-update`. This module writes what the program is
//!   told -- the project, the machine, the administrators, the recovery key
//!   where the project has one, and the velocity brake's limits it counts
//!   what an update does to them by (decision 0097) -- the account its
//!   receiver runs as, `atomos-receive`, the keyring's table that gives
//!   the receiver the key its project made for the machine, and the
//!   packages it needs; the build writes the program and its units beside
//!   it, as it writes the keyring's, the writer being root, which the unit
//!   module offers no service of. An administrator's `atomos publish`
//!   reaches the receiver over mutual TLS, with a certificate their key
//!   issued for this machine's principal and no other; the receiver hands
//!   the connection to the free slot's socket, and systemd starts that
//!   slot's *writer* for it: it reaches no network and no manager, and of
//!   the devices only its own slot's two partitions, by the names udev
//!   links them by. The writer trusts nothing the connection hands it: the
//!   manifest's signature is checked against the administrators the build
//!   wrote, each part's hash as it is written, and the UKI put on the ESP
//!   only once everything held. The running slot is neither allowed nor
//!   written, a version not newer than the running one never taken, a
//!   manifest past its thirty days refused, one built for another machine
//!   or past a barrier the running version has not reached refused, and a
//!   version whose tries ran out not tried again. Once one is written, the
//!   machine restarts into it, and the report -- the same receiver, the
//!   report's principal -- says whether it proved itself.
//! - **The boots counted**: systemd-boot starts the newest version's UKI,
//!   counting a try off its name on each start -- the running version's
//!   given boots to count when a new one is written, as systemd-boot ranks
//!   an uncounted entry of the same version above it; `systemd-bless-boot` takes
//!   the count off once `boot-complete.target` is reached, which
//!   `systemd-boot-check-no-failures` holds back while any unit failed. A
//!   version whose three tries all end before that is sorted last, and the
//!   machine starts the one before (`updates:blessed`).
//!
//! What a package's script enabled and this module does not want stays
//! taken back (Q-398): `systemd-boot-update.service` above all, which would
//! put the package's unsigned systemd-boot onto an ESP whose loader the
//! build signed.
//!
//! [decision 0061]: ../../../docs/decisions/0061-the-system-on-partitions-of-its-own.md
//! [decision 0067]: ../../../docs/decisions/0067-atomos-writes-its-own-updates.md

use atomos_config::schema::Config;
use atomos_config::schema::update::{
    ADMINISTRATORS, BRAKE, Published, RECEIVE_ACCOUNT, RECEIVER, RECEIVER_KEY, RECEIVER_TABLE,
    RECOVERY, SETTINGS,
};
use atomos_config::schema::vault::receiver_entry;
use atomos_modulekit::build::Build;
use atomos_modulekit::effects::Place;
use atomos_modulekit::material::Generated;
use atomos_modulekit::module::{Error, Module};
use atomos_modulekit::step::Step;

use crate::account::{self, Account};
use crate::apt::{self, Request};
use crate::systemd::{self, DIRECTORY};
use crate::systemfile::{self, SystemFile};

/// The name the configuration and the build log use.
pub const ID: &str = "updates";

/// `systemd-bless-boot` and the check that holds it back.
const PACKAGES: &[&str] = &["systemd-boot"];

/// The library `atomos-update` is linked against and the tools its units
/// keep the minimum version in the TPM with (decision 0078), for a machine
/// an administrator pushes versions to.
const UPDATING: &[&str] = &["libssl3t64", "tpm2-tools"];

/// What holds `boot-complete.target` back while any unit failed.
const CHECK: &str = "systemd-boot-check-no-failures.service";

/// The units the packages' scripts may enable that this module decides:
/// the check, required by `boot-complete.target`; the rest left off.
const DECIDED: &[&str] = &[CHECK, "systemd-boot-update.service"];

/// The module.
#[derive(Debug)]
pub struct Updates;

impl Module for Updates {
    fn id(&self) -> &'static str {
        ID
    }

    fn cache_epoch(&self) -> u64 {
        crate::epochs::of(ID)
    }

    fn installs_packages(&self) -> bool {
        crate::epochs::installs(ID)
    }

    fn after(&self) -> &'static [&'static str] {
        // The conventions it writes through have to be registered first.
        &[apt::ID, systemfile::ID]
    }

    fn package_units(&self) -> &'static [&'static str] {
        DECIDED
    }

    fn steps(&self, config: &Config, _: &Generated) -> Result<Vec<Step>, Error> {
        let published = config.published.as_ref();
        let packages = PACKAGES
            .iter()
            .chain(published.map_or(&[][..], |_| UPDATING))
            .copied();
        let mut step = apt::installing(
            Step::new(
                ID,
                if published.is_some() {
                    "Take a version an administrator pushes into the free slot, and count a new \
                     version's boots"
                } else {
                    "Count a new version's boots"
                },
                crate::limits::INSTALLS,
            ),
            packages,
        )
        .writes(Place::path(requiring(CHECK)))
        .writes(Place::path(format!(
            "{DIRECTORY}/{CHECK}.d/{}",
            systemd::BOOT_CHECK
        )));
        if let Some(published) = published {
            step = step
                .declared("administrators", published.at)
                .with("settings", settings(config, published))
                .with("administrators", administrators(published))
                .with("brake", published.brake.text())
                .writes(Place::path(SETTINGS))
                .writes(Place::path(ADMINISTRATORS))
                .writes(Place::path(BRAKE));
            if let Some(recovery) = &published.recovery {
                step = step
                    .with("recovery", format!("{}\n", recovery.key))
                    .writes(Place::path(RECOVERY));
            }
        }
        // The receiver's account and its key, where its vault gives it one
        // and versions are pushed, not taken by stick alone (decision 0098).
        if config.receives_pushes() {
            step = step
                .with("receiver", receiver_entry(&config.name.value))
                .writes(Place::path(RECEIVER_TABLE));
        }
        Ok(vec![step])
    }

    fn run(&self, step: &Step, build: &mut Build<'_>) -> Result<(), Error> {
        // What the step declared it installs: the updater's libraries
        // beside systemd-boot where the machine takes updates.
        apt::install(build, &Request::declared(step)?)?;
        systemd::boot_critical(build.image, CHECK)?;
        let (Some(settings), Some(administrators), Some(brake)) = (
            step.inputs.get("settings"),
            step.inputs.get("administrators"),
            step.inputs.get("brake"),
        ) else {
            return Ok(());
        };
        let recovery = step.inputs.get("recovery").map(|recovery| {
            (
                RECOVERY,
                recovery,
                "the project's recovery key, the one signature that admits a second \
                 administrator and releases what the velocity brake blocks on its own",
            )
        });
        let files = [
            (SETTINGS, settings, "the project and the machine it is"),
            (
                ADMINISTRATORS,
                administrators,
                "whose signature the machine takes an update under",
            ),
            (
                BRAKE,
                brake,
                "how many acts of each class one administrator and the project may make \
                 before the velocity brake blocks the next",
            ),
        ];
        if let Some(entry) = step.inputs.get("receiver") {
            account::install(build.image, &Account::service(RECEIVE_ACCOUNT))?;
            give_the_key(build.image, entry)?;
        }
        for (path, contents, because) in files.into_iter().chain(recovery) {
            systemfile::install(
                build.image,
                &SystemFile {
                    path: path.to_owned(),
                    contents: contents.clone(),
                    because: format!("updates: {because}"),
                },
            )?;
        }
        Ok(())
    }
}

/// What the build tells `atomos-update` of the machine: its project and its
/// name as the project names it.
fn settings(config: &Config, published: &Published) -> String {
    format!(
        "project {}\nmachine {}\n",
        published.project, config.name.value
    )
}

/// The keyring's table of the receiver's key: this module's part of the
/// keyring's. The receiver -- each instance of its template, one for each
/// connection -- is given the key the project made for the machine, the
/// vault's entry `entry` (decision 0098), under the name its credential has.
fn give_the_key(image: &mut atomos_modulekit::rootfs::Rootfs, entry: &str) -> Result<(), Error> {
    let table = format!(
        "# Written by atomos: the receiver is given the key the project made for\n\
         # this machine, which its vault holds (decision 0098).\n\
         give\t{RECEIVER}\t{RECEIVER_KEY}\t{entry}\n"
    );
    image
        .write(RECEIVER_TABLE, table.as_bytes(), 0o600)
        .map_err(|error| Error::tree(ID, "the table of the receiver's key", error))
}

/// The administrators the project admits, a line each: the name, the day
/// the key was made, the day it expires and the key.
fn administrators(published: &Published) -> String {
    published
        .administrators
        .iter()
        .fold(String::new(), |text, entry| {
            text + &format!(
                "{} {} {} {}\n",
                entry.name, entry.created, entry.expires, entry.key
            )
        })
}

/// The link that makes `boot-complete.target` require `unit`, as
/// [`systemd::boot_critical`] makes it.
fn requiring(unit: &str) -> String {
    format!("{DIRECTORY}/boot-complete.target.requires/{unit}")
}
