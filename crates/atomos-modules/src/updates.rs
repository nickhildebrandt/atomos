// SPDX-License-Identifier: Apache-2.0

//! `updates` -- the system written into the other slot, and the boots of a
//! new one counted ([decision 0061]).
//!
//! A machine on a disk holds two slots, the system it runs in one and the
//! other empty or the version before. An update is three files: the system,
//! its verity partition and the UKI that starts it, each named for the
//! update's version and the partitions its root hash names
//! (`atomos_image::disk::Update`). This module writes what applies them and
//! what decides whether the new version stays:
//!
//! - **The transfers** `systemd-sysupdate` reads, one per file, under
//!   `/etc/sysupdate.d`: the system and its verity partition into the slot
//!   whose partitions are `_empty` or hold the older version, named for the
//!   new one and given the UUIDs its root hash names; the UKI onto the ESP,
//!   under `EFI/Linux/`, with three boots to count. The running version is
//!   never written over (`ProtectVersion=%A`, the version `atomos-init`
//!   wrote into `/etc/os-release` from the slot's name), and no more than
//!   two versions are kept, as there are two slots.
//! - **Where an update is taken from**, for now ([Q-406] decides the
//!   lasting source): the files in `/var/lib/atomos/update`, root's alone,
//!   put there by an administrator, who starts `atomos-update.service`; it
//!   applies what is there and restarts the machine into the new version.
//!   Nothing yet checks a version's signature or the TPM's minimum (Q-383),
//!   so no source a person without root could fill is offered -- no medium
//!   mounted when it appears. The source is the transfers' `[Source]` and
//!   this one service: what [Q-406]'s answer replaces.
//! - **The boots counted**: systemd-boot starts the newest version's UKI,
//!   counting a try off its name on each start; `systemd-bless-boot` takes
//!   the count off once `boot-complete.target` is reached, which
//!   `systemd-boot-check-no-failures` holds back while any unit failed. A
//!   version whose three tries all end before that is sorted last, and the
//!   machine starts the one before (`updates:blessed`).
//!
//! What a package's script enabled and this module does not want stays
//! taken back (Q-398): `systemd-boot-update.service` above all, which would
//! put the package's unsigned systemd-boot onto an ESP whose loader the
//! build signed; and `systemd-sysupdate`'s own timers, which would ask a
//! source the machine has none of.
//!
//! Nothing for a machine booted over the network, which has no slot.
//!
//! [decision 0061]: ../../../docs/decisions/0061-the-system-on-partitions-of-its-own.md
//! [Q-406]: ../../../docs/QUESTIONS.md

use atomos_config::schema::{Config, Target};
use atomos_modulekit::build::Build;
use atomos_modulekit::effects::Place;
use atomos_modulekit::material::Generated;
use atomos_modulekit::module::{Error, Module};
use atomos_modulekit::step::Step;

use crate::apt::{self, Request};
use crate::systemd::{DIRECTORY, PACKAGED};
use crate::systemfile::{self, SystemFile};

/// The name the configuration and the build log use.
pub const ID: &str = "updates";

/// `systemd-bless-boot` and the check that holds it back, and
/// `systemd-sysupdate`, which Debian ships with the container tools.
const PACKAGES: &[&str] = &["systemd-boot", "systemd-container"];

/// Where an update is taken from, for now.
pub const FROM: &str = "/var/lib/atomos/update";

/// The service that applies an update.
pub const SERVICE: &str = "atomos-update.service";

/// What holds `boot-complete.target` back while any unit failed.
const CHECK: &str = "systemd-boot-check-no-failures.service";

/// The units the packages' scripts may enable that this module decides:
/// the check, required by `boot-complete.target`; the rest left off.
const DECIDED: &[&str] = &[
    CHECK,
    "systemd-boot-update.service",
    "systemd-sysupdate.timer",
    "systemd-sysupdate-reboot.timer",
    "machines.target",
];

/// Where `systemd-sysupdate` reads its transfers.
const TRANSFERS: &str = "/etc/sysupdate.d";

/// The transfers, by file name: the system, its verity partition, the UKI.
/// Each version a moment, letters and digits alone, so that the `_` after
/// it in a file's name ends it.
const TRANSFER_FILES: &[(&str, &str, &str)] = &[
    (
        "50-system.transfer",
        "the system into the other slot",
        "\
[Transfer]
ProtectVersion=%A

[Source]
Type=regular-file
Path=/var/lib/atomos/update
MatchPattern=atomos_@v_@u.root.raw

[Target]
Type=partition
Path=auto
MatchPattern=atomos_@v
MatchPartitionType=root
InstancesMax=2
",
    ),
    (
        "60-verity.transfer",
        "the system's verity partition into the other slot",
        "\
[Transfer]
ProtectVersion=%A

[Source]
Type=regular-file
Path=/var/lib/atomos/update
MatchPattern=atomos_@v_@u.root-verity.raw

[Target]
Type=partition
Path=auto
MatchPattern=atomos_@v_verity
MatchPartitionType=root-verity
InstancesMax=2
",
    ),
    (
        "70-uki.transfer",
        "the UKI onto the ESP, its boots counted",
        "\
[Transfer]
ProtectVersion=%A

[Source]
Type=regular-file
Path=/var/lib/atomos/update
MatchPattern=atomos_@v.efi

[Target]
Type=regular-file
Path=/EFI/Linux
PathRelativeTo=esp
MatchPattern=atomos_@v+@l-@d.efi atomos_@v+@l.efi atomos_@v.efi
Mode=0444
TriesLeft=3
TriesDone=0
InstancesMax=2
",
    ),
];

/// The service that applies what is in [`FROM`] and restarts the machine
/// into it: nothing where there is nothing, and nothing where nothing there
/// is newer. No network: what it reads is on the machine.
const SERVICE_TEXT: &str = "\
[Unit]
Description=Apply the update in /var/lib/atomos/update to the other slot
ConditionDirectoryNotEmpty=/var/lib/atomos/update

[Service]
Type=oneshot
ExecStart=/usr/lib/systemd/systemd-sysupdate --reboot update
PrivateNetwork=yes
ProtectHome=yes
NoNewPrivileges=yes
";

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
        if config.target_or_default() == Target::NetworkBoot {
            return Ok(Vec::new());
        }
        let mut step = apt::installing(
            Step::new(
                ID,
                "Update into the other slot, and count a new version's boots",
                crate::limits::INSTALLS,
            ),
            PACKAGES.iter().copied(),
        );
        for (name, _, _) in TRANSFER_FILES {
            step = step.writes(Place::path(format!("{TRANSFERS}/{name}")));
        }
        Ok(vec![
            step.writes(Place::path(format!("{DIRECTORY}/{SERVICE}")))
                .writes(Place::path(requiring(CHECK))),
        ])
    }

    fn run(&self, _: &Step, build: &mut Build<'_>) -> Result<(), Error> {
        let packages = PACKAGES.iter().map(|name| (*name).to_owned()).collect();
        apt::install(build, &Request { packages })?;
        for (name, because, contents) in TRANSFER_FILES {
            systemfile::install(
                build.image,
                &SystemFile {
                    path: format!("{TRANSFERS}/{name}"),
                    contents: (*contents).to_owned(),
                    because: format!("updates: {because}"),
                },
            )?;
        }
        systemfile::install(
            build.image,
            &SystemFile {
                path: format!("{DIRECTORY}/{SERVICE}"),
                contents: SERVICE_TEXT.to_owned(),
                because: "updates: the update taken from /var/lib/atomos/update".to_owned(),
            },
        )?;
        let linked = build
            .image
            .link(&requiring(CHECK), &format!("{PACKAGED}/{CHECK}"));
        linked.map_err(|source| Error::tree(ID, "holding boot-complete.target back", source))
    }
}

/// The link that makes `boot-complete.target` require `unit`, as its
/// `RequiredBy=` asks `systemctl enable` for.
fn requiring(unit: &str) -> String {
    format!("{DIRECTORY}/boot-complete.target.requires/{unit}")
}

#[cfg(test)]
mod tests {
    use super::{FROM, SERVICE_TEXT, TRANSFER_FILES};

    #[test]
    fn every_transfer_takes_from_where_the_service_looks_for_an_update() {
        for (name, _, text) in TRANSFER_FILES {
            assert!(text.contains(&format!("\nPath={FROM}\n")), "{name}");
            assert!(text.contains("\nProtectVersion=%A\n"), "{name}");
        }
        assert!(SERVICE_TEXT.contains(&format!("ConditionDirectoryNotEmpty={FROM}\n")));
        // Where a test image mounts the update the test hands it, and what
        // it starts once it is there: this module's.
        assert_eq!(atomos_engine::deliver::UPDATE_FROM, FROM);
        assert_eq!(atomos_engine::deliver::UPDATE_SERVICE, super::SERVICE);
    }
}
