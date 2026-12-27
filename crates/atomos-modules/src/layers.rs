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
//!   the kernel charges to no slice: the rest is the base's, and the bound
//!   leaves the workload's swap whole beside it, as what an attacker swaps
//!   need not compress. Its processes and threads together
//!   are bounded (`TasksMax=`), so that a fork bomb above leaves the base
//!   the processes it starts.
//!
//! How much memory that is, only the machine knows: `atomos-layers-generator`,
//! a systemd generator this module places on every image, works the floor
//! and the workload's bounds out of the memory at every start and lays them
//! over the two slices, by the one arithmetic of them
//! (`atomos_init_interface::layers`). What the machine holds of its own
//! while it runs -- the kernel, systemd and the base's services, as the
//! requirements measured them for this configuration
//! ([`atomos_config::requirements::own`]) -- the image carries beside them
//! ([`atomos_init_interface::layers::OWN_MEMORY_TEXT`]), and the workload's
//! bound leaves it where it is more than the floor, the room and what the
//! other slices keep (decision 0152 §5, amended 2026-12-27). There is no
//! field: the rule is the same on every machine, and a machine with nothing
//! above the base has an empty workload slice.

use atomos_config::schema::Config;
use atomos_modulekit::build::Build;
use atomos_modulekit::effects::Place;
use atomos_modulekit::material::Generated;
use atomos_modulekit::module::{Error, Legacy, Module, ModuleId, Runs};
use atomos_modulekit::step::Step;

use crate::systemd::{self, slices};
use crate::systemfile;

/// The step's input that says what the machine holds of its own, as the
/// image carries it ([`atomos_init_interface::layers::Own::text`]).
const OWN: &str = "own";

/// The name the configuration and the build log use.
pub const ID: ModuleId = ModuleId::new("layers");

/// Where every image carries `atomos-layers-generator`, which systemd runs
/// from the link this module places.
pub const LAYERS_GENERATOR: &str = atomos_programs::LAYERS_GENERATOR.path;

/// The module.
#[derive(Debug)]
pub struct Layers;

impl Module for Layers {
    fn id(&self) -> ModuleId {
        ID
    }

    fn after(&self) -> &'static [ModuleId] {
        &[systemfile::ID]
    }

    /// `atomos-layers-generator`, everyone's to run, as systemd runs every
    /// generator its directory of generators names (decision 0152).
    fn programs(&self) -> &'static [Runs] {
        &[Runs {
            program: &atomos_programs::LAYERS_GENERATOR,
            mode: 0o755,
        }]
    }

    /// For every machine: the rule is the same on each (decision 0152).
    fn runs(&self, _: &Config, _: &atomos_programs::Program) -> bool {
        true
    }

    fn legacy(&self) -> Option<&dyn Legacy> {
        Some(self)
    }
}

impl Legacy for Layers {
    fn steps(&self, config: &Config, _: &Generated) -> Result<Vec<Step>, Error> {
        // Not a field: the rule is the same on every machine (§11b, the
        // owner's of 2026-12-20); what the machine holds of its own follows
        // from what it runs. The generator's link, which an absolute path of
        // a program always has.
        Ok(vec![
            slices::paths()
                .into_iter()
                .chain(systemd::generator_link(LAYERS_GENERATOR))
                .fold(
                    Step::new(
                        ID,
                        "Place the base and the workload in slices of their own",
                        crate::limits::WRITES,
                    ),
                    |step, path| step.writes(Place::path(path)),
                )
                .with(OWN, atomos_config::requirements::own(config).text()),
        ])
    }

    fn run(&self, step: &Step, build: &mut Build<'_>) -> Result<(), Error> {
        let own = step.inputs.get(OWN).ok_or_else(|| Error::Unsupported {
            module: ID,
            problem: "a step that says nothing the machine holds of its own, which the planner \
                      does not produce"
                .to_owned(),
        })?;
        slices::install(build.image, own)?;
        // What lays the machine's memory over them at every start.
        systemd::generator(build.image, LAYERS_GENERATOR)
    }
}
