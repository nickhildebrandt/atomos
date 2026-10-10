// SPDX-License-Identifier: Apache-2.0

//! `storage` — the image's half of the pools (Q-061).
//!
//! A pool is made by whoever has its disks in front of them -- the installer,
//! on the machine -- and found by its name: the label of its filesystem is the
//! pool's name. What the image holds is everything else: the tools to look at
//! a pool, and one mount unit per subvolume, at its own `mount` or where the
//! service that keeps its state on it keeps it (Q-093).
//!
//! ## What this module decides, and no configuration can
//!
//! - **A missing pool fails the mount, within seconds, and visibly.** Every
//!   mount waits ten seconds for its pool rather than the minute and a half
//!   systemd waits for a device by default: a machine whose data is not there
//!   is broken, and should look broken rather than slow (Q-061). A service that
//!   keeps its state there does not start without it.
//! - **Nothing on a pool is a device node or a way to more rights**: every
//!   mount is `nodev` and `nosuid`, through [`systemd::mount`].
//! - **No `/etc/fstab`** (master prompt D-30): mount units, named as systemd
//!   names them after their paths.
//!
//! A virtual machine's pools are made by nobody yet ([Q-114]): its partitions
//! are laid out empty, so it gets no mount units -- a mount that could only ever
//! fail is not one to write. A machine booted over the network has no pools at
//! all; the check step refuses them.
//!
//! [Q-114]: ../../../docs/QUESTIONS.md

use atomos_config::Config;
use atomos_config::schema::{Target, at};
use atomos_modulekit::{Build, Error, Generated, Module, Step};

use crate::apt::{self, Request};
use crate::systemd::{self, Mount};
use crate::systemfile;

/// The name the configuration and the build log use.
pub const ID: &str = "storage";

/// What a pool is looked at with: the claims ask `btrfs filesystem show`, and
/// a machine with a pool is one somebody will need to look at.
const PACKAGE: &str = "btrfs-progs";

/// The input a mount is under: `mount:/srv`, saying `<pool>\n<subvolume>`.
const MOUNT: &str = "mount:";

/// The module.
#[derive(Debug)]
pub struct Storage;

impl Module for Storage {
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
        &[systemfile::ID, systemd::ID, apt::ID]
    }

    fn steps(&self, config: &Config, _generated: &Generated) -> Result<Vec<Step>, Error> {
        let Some(storage) = &config.storage else {
            return Ok(Vec::new());
        };
        // Only a machine somebody installs has its pools made for it (Q-114).
        if config.target_or_default() != Target::Installation {
            return Ok(Vec::new());
        }
        let mounted = storage.mounted(&config.services);
        let Some(first) = mounted.first() else {
            return Ok(Vec::new());
        };
        let paths: Vec<&str> = mounted.iter().map(|one| one.path.as_str()).collect();
        let mut step = apt::installing(
            Step::new(ID, format!("Configure mounts: {}", paths.join(", "))),
            [PACKAGE],
        )
        .declared("storage.pools.name", at(&first.pool.name));
        for one in &mounted {
            step = step.with(
                format!("{MOUNT}{}", one.path),
                format!("{}\n{}", one.pool.name.value, one.subvolume.name.value),
            );
        }
        Ok(vec![step])
    }

    fn run(&self, step: &Step, build: &mut Build<'_>) -> Result<(), Error> {
        let mounts: Vec<(&str, &str, &str)> = step
            .inputs
            .iter()
            .filter_map(|(key, value)| {
                let path = key.strip_prefix(MOUNT)?;
                let (pool, subvolume) = value.split_once('\n')?;
                Some((path, pool, subvolume))
            })
            .collect();
        if mounts.is_empty() {
            return Err(Error::Unsupported {
                module: ID,
                problem: "a step with nothing to mount, which the planner does not produce"
                    .to_owned(),
            });
        }

        apt::install(
            build,
            &Request {
                packages: vec![PACKAGE.to_owned()],
            },
        )?;
        for (path, pool, subvolume) in mounts {
            systemd::mount(
                build.image,
                &Mount {
                    what: format!("/dev/disk/by-label/{pool}"),
                    path: path.to_owned(),
                    kind: "btrfs".to_owned(),
                    options: vec![format!("subvol=/{subvolume}")],
                    because: format!("The subvolume {subvolume} of the pool {pool}"),
                },
            )?;
        }
        Ok(())
    }
}
