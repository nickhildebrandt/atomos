// SPDX-License-Identifier: Apache-2.0

//! `updates` -- a newer version written into the free slot, and the boots
//! of a new one counted ([decision 0061], [decision 0067]).
//!
//! A machine on a disk holds two slots, the system it runs in one and the
//! other empty or the version before. An update is three files and the
//! manifest an administrator signed over them, under the project's update
//! address, in a directory of the machine's name: what `atomos release`
//! writes. This module writes what takes them and what decides whether the
//! new version stays:
//!
//! - **The updater**, for a machine whose project says where its updates
//!   come from (`update.from`): `atomos-update`, in two processes. This
//!   module writes what the program is told -- the project, the machine,
//!   the address, the administrators -- and the packages it needs; the build
//!   writes the program and its units beside it, as it writes the keyring's,
//!   the writer being root, which the unit module offers no service of. Its timer
//!   asks, once the boot completed, for the *writer*'s instance of each
//!   slot, `atomos-update-write@a.service` and `@b`, and systemd runs the free
//!   slot's alone, its first condition refusing the slot the machine runs
//!   from: it reaches no network and no manager, and of the devices only
//!   its own slot's two partitions, by the names udev links them by; it
//!   asks
//!   the *fetcher* for each file over a socket, a process of a user of its
//!   own started for each connection, which reaches the network and no
//!   device. The writer trusts nothing the fetcher hands it: the manifest's
//!   signature is checked against the administrators the build wrote, each
//!   part's hash as it is written, and the UKI put on the ESP only once
//!   everything held. The running slot is neither allowed nor written, a
//!   version not newer than the running one never taken, a manifest past
//!   its thirty days refused, and a version whose tries ran out not tried
//!   again. Once one is written, the machine restarts into it.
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
use atomos_config::schema::update::{ADMINISTRATORS, Published, SETTINGS};
use atomos_modulekit::build::Build;
use atomos_modulekit::effects::Place;
use atomos_modulekit::material::Generated;
use atomos_modulekit::module::{Error, Module};
use atomos_modulekit::step::Step;

use crate::apt::{self, Request};
use crate::systemd::{self, DIRECTORY};
use crate::systemfile::{self, SystemFile};

/// The name the configuration and the build log use.
pub const ID: &str = "updates";

/// `systemd-bless-boot` and the check that holds it back.
const PACKAGES: &[&str] = &["systemd-boot"];

/// The library `atomos-update` is linked against, the certificates its
/// fetcher checks the update address's against, and the tools its units
/// keep the minimum version in the TPM with (decision 0078), for a machine
/// that takes its updates from one.
const FETCHING: &[&str] = &["libssl3t64", "ca-certificates", "tpm2-tools"];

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
            .chain(published.map_or(&[][..], |_| FETCHING))
            .copied();
        let mut step = apt::installing(
            Step::new(
                ID,
                if published.is_some() {
                    "Write a newer version into the free slot, and count a new version's boots"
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
                .declared("update.from", published.at)
                .with("settings", settings(config, published))
                .with("administrators", administrators(published))
                .writes(Place::path(SETTINGS))
                .writes(Place::path(ADMINISTRATORS));
        }
        Ok(vec![step])
    }

    fn run(&self, step: &Step, build: &mut Build<'_>) -> Result<(), Error> {
        // What the step declared it installs: the fetcher's libraries
        // beside systemd-boot where the machine takes updates.
        apt::install(build, &Request::declared(step)?)?;
        systemd::boot_critical(build.image, CHECK)?;
        let (Some(settings), Some(administrators)) = (
            step.inputs.get("settings"),
            step.inputs.get("administrators"),
        ) else {
            return Ok(());
        };
        for (path, contents, because) in [
            (
                SETTINGS,
                settings,
                "where the machine takes its updates from",
            ),
            (
                ADMINISTRATORS,
                administrators,
                "whose signature the machine takes an update under",
            ),
        ] {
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

/// What the build tells `atomos-update` of the machine: its project, its
/// name as the project names it, and the update address.
fn settings(config: &Config, published: &Published) -> String {
    format!(
        "project {}\nmachine {}\nfrom {}\n",
        published.project, config.name.value, published.from
    )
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
