// SPDX-License-Identifier: Apache-2.0

//! `packages` — what a system needs, written down.
//!
//! [§5b]'s small face on [`crate::apt`]: a list of names, and nothing else.
//! There is no field for recommends, no field for a version, no field for a
//! mirror — what those would be is decided in the module this calls, once,
//! for every image.
//!
//! **One step for the whole list**, not one per package. apt resolves a set,
//! and installing the same set one package at a time is both slower and a
//! different result; a step per package would also carry the tree in and out
//! of the sandbox once each, which is the expensive part of the work.
//!
//! [§5b]: ../../../CONTRIBUTING.md

use atomos_config::schema::{Config, at};
use atomos_modulekit::build::Build;
use atomos_modulekit::material::Generated;
use atomos_modulekit::module::{Error, Legacy, Module, ModuleId};
use atomos_modulekit::step::Step;

use crate::apt::{self, Request};

/// The name the configuration and the build log use.
pub const ID: ModuleId = ModuleId::new("packages");

/// The module.
#[derive(Debug)]
pub struct Packages;

impl Module for Packages {
    fn id(&self) -> ModuleId {
        ID
    }

    fn after(&self) -> &'static [ModuleId] {
        &[apt::ID]
    }

    fn legacy(&self) -> Option<&dyn Legacy> {
        Some(self)
    }
}

impl Legacy for Packages {
    fn steps(&self, config: &Config, _generated: &Generated) -> Result<Vec<Step>, Error> {
        let Some(first) = config.packages.first() else {
            return Ok(Vec::new());
        };

        // Sorted and each once, so that two configurations listing the same
        // packages in different orders say the same step in the build log, as
        // they have the same key (§13).
        let mut names: Vec<&str> = config
            .packages
            .iter()
            .map(|package| package.value.as_str())
            .collect();
        names.sort_unstable();
        names.dedup();

        Ok(vec![
            apt::installing(
                Step::new(
                    ID,
                    format!("Install packages: {}", names.join(", ")),
                    crate::limits::INSTALLS,
                ),
                names.iter().copied(),
            )
            .declared("packages", at(first)),
        ])
    }

    fn run(&self, step: &Step, build: &mut Build<'_>) -> Result<(), Error> {
        apt::install(build, &Request::declared(step)?)
    }
}
