// SPDX-License-Identifier: Apache-2.0

//! `memory` -- what an image does with its memory, on every image: swap to
//! compressed memory, zRAM.
//!
//! Everything an image writes without a pool lands in memory: `atomos-init`
//! lays a RAM overlay over the read-only root, and the journal, the runtime
//! vault and every service's state without a pool are there too. Those are
//! the pages zRAM compresses well -- configuration, logs, text -- so half the
//! memory is a compressed swap device that the kernel moves what is not used
//! to, and a machine runs on with more written than it has memory for
//! (round 14, the system's defaults).
//!
//! systemd's own generator makes the device at boot from one file: half the
//! memory, zstd, and preferred to any other swap. zstd because it compresses
//! text best of what the kernel offers at a speed nothing on these machines
//! notices.

use atomos_config::Config;
use atomos_modulekit::{Build, Error, Generated, Module, Step};

use crate::apt::{self, Request};
use crate::systemfile::{self, SystemFile};

/// The name the configuration and the build log use.
pub const ID: &str = "memory";

/// What makes the device at boot: systemd's generator, Debian's package.
const PACKAGE: &str = "systemd-zram-generator";

/// What the generator reads.
const CONFIGURATION: &str = "/etc/systemd/zram-generator.conf";

/// The device: half the memory, zstd, before any other swap.
const SETTINGS: &str = "\
[zram0]
# Half the memory: what the root, the journal and every service without a
# pool write is text, which compresses well.
zram-size = ram / 2
compression-algorithm = zstd
# Before any other swap: memory that is compressed is still memory.
swap-priority = 100
";

/// Swap to compressed memory: the generator, and what it makes.
fn compressed(build: &mut Build<'_>) -> Result<(), Error> {
    apt::install(
        build,
        &Request {
            packages: vec![PACKAGE.to_owned()],
        },
    )?;
    systemfile::install(
        build.image,
        &SystemFile {
            path: CONFIGURATION.to_owned(),
            contents: SETTINGS.to_owned(),
            because: "half the memory as compressed swap, zstd (round 14)".to_owned(),
        },
    )
}

/// The module.
#[derive(Debug)]
pub struct Memory;

impl Module for Memory {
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
        &[systemfile::ID, apt::ID]
    }

    fn steps(&self, _: &Config, _: &Generated) -> Result<Vec<Step>, Error> {
        // Not a field: a machine whose memory fills with what it wrote and
        // stops is not one this project builds (§11b).
        Ok(vec![apt::installing(
            Step::new(ID, "Swap to compressed memory (zRAM, zstd)"),
            [PACKAGE],
        )])
    }

    fn run(&self, _: &Step, build: &mut Build<'_>) -> Result<(), Error> {
        compressed(build)
    }
}
