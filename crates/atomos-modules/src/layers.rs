// SPDX-License-Identifier: Apache-2.0

//! `layers` -- the base and the workload, on every image (decision 0152).
//!
//! What a machine provides at a lower layer -- its storage, its network,
//! its keys, its clock, the agent that looks after it -- never depends on
//! what runs above it, and never starves for it. Every unit atomos writes is
//! placed in its layer's slice as the unit is written
//! ([`atomos_config::layers`]); this module has the unit module write the
//! two slices the protection is said on ([`crate::systemd::slices`]):
//!
//! - **`base.slice`**, whose children hold the storage, the network, the
//!   keys and the agent, keeps a floor of memory the kernel never reclaims
//!   from it (`MemoryMin=`). Not `MemoryLow=`: an image swaps only to
//!   compressed memory, and below the floor the kernel took a protected
//!   service's pages anyway where nothing else could be reclaimed
//!   (measurement 0140).
//! - **`workload.slice`**, everything above, is throttled below what the
//!   machine has once it holds more than its share (`MemoryHigh=`), and
//!   stopped short of it (`MemoryMax=`): a workload that fills the memory is
//!   reclaimed and slowed rather than taking the kernel's out-of-memory path,
//!   which is not isolated by slice and stalled the base by milliseconds at
//!   every kill. Its swap is bounded (`MemorySwapMax=`), to a quarter of the
//!   compressed swap, zRAM, which an image keeps in memory and whose pages
//!   the kernel charges to no slice: the rest is the base's, and the room
//!   kept beside the two counts the workload's swap whole, as what an
//!   attacker swaps need not compress. Its processes and threads together
//!   are bounded (`TasksMax=`), so that a fork bomb above leaves the base
//!   the processes it starts.
//!
//! How much memory that is, only the machine knows: `atomos-init` works the
//! floor and the workload's bounds out of the memory at every start and lays
//! them over the two slices (`atomos_init::layers`). There is no field:
//! the rule is the same on every machine, and a machine with nothing above
//! the base has an empty workload slice.

use atomos_config::schema::Config;
use atomos_modulekit::build::Build;
use atomos_modulekit::effects::Place;
use atomos_modulekit::material::Generated;
use atomos_modulekit::module::{Error, Module};
use atomos_modulekit::step::Step;

use crate::systemd::slices;
use crate::systemfile;

/// The name the configuration and the build log use.
pub const ID: &str = "layers";

/// The module.
#[derive(Debug)]
pub struct Layers;

impl Module for Layers {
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
        &[systemfile::ID]
    }

    fn steps(&self, _: &Config, _: &Generated) -> Result<Vec<Step>, Error> {
        // Not a field: the rule is the same on every machine (§11b, the
        // owner's of 2026-12-20).
        Ok(vec![slices::paths().into_iter().fold(
            Step::new(
                ID,
                "Place the base and the workload in slices of their own",
                crate::limits::WRITES,
            ),
            |step, path| step.writes(Place::path(path)),
        )])
    }

    fn run(&self, _: &Step, build: &mut Build<'_>) -> Result<(), Error> {
        slices::install(build.image)
    }
}
