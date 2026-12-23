// SPDX-License-Identifier: Apache-2.0

//! The stand-in modules a test's plan is made of: one that reads what it is
//! told to, and one that writes a file of its own name.

use atomos_config::schema::Config;
use atomos_modulekit::build::Build;
use atomos_modulekit::effects::Place;
use atomos_modulekit::limit::Limit;
use atomos_modulekit::material::Generated;
use atomos_modulekit::module::{Error, Module};
use atomos_modulekit::sources::Need;
use atomos_modulekit::step::Step;

/// A module whose one step reads whatever the test told it to, in that order,
/// and changes nothing.
pub(crate) struct Reads(pub(crate) Vec<Need>);

impl Module for Reads {
    fn id(&self) -> atomos_modulekit::module::ModuleId {
        atomos_modulekit::module::ModuleId::new("reads")
    }
    fn cache_epoch(&self) -> u64 {
        1
    }
    fn installs_packages(&self) -> bool {
        false
    }
    fn steps(&self, _: &Config, _: &Generated) -> Result<Vec<Step>, Error> {
        Ok(vec![self.0.iter().cloned().fold(
            Step::new(
                atomos_modulekit::module::ModuleId::new("reads"),
                "place what the configuration shipped",
                Limit::minutes(1),
            ),
            Step::reading,
        )])
    }
    fn run(&self, _: &Step, _: &mut Build<'_>) -> Result<(), Error> {
        Ok(())
    }
}

/// A module that writes one file, `/etc/<id>` holding its id, after the
/// modules named, and says whether it installs packages.
pub(crate) struct Writes {
    pub(crate) id: &'static str,
    pub(crate) after: &'static [&'static str],
    pub(crate) installs: bool,
}

impl Module for Writes {
    fn id(&self) -> atomos_modulekit::module::ModuleId {
        atomos_modulekit::module::ModuleId::new(self.id)
    }
    fn cache_epoch(&self) -> u64 {
        1
    }
    fn installs_packages(&self) -> bool {
        self.installs
    }
    fn after(&self) -> &'static [atomos_modulekit::module::ModuleId] {
        Box::leak(
            self.after
                .iter()
                .map(|&name| atomos_modulekit::module::ModuleId::new(name))
                .collect(),
        )
    }
    fn steps(&self, _: &Config, _: &Generated) -> Result<Vec<Step>, Error> {
        Ok(vec![
            Step::new(self.id(), format!("write {}", self.id), Limit::minutes(1))
                .reads_nothing()
                .writes(Place::path(format!("/etc/{}", self.id))),
        ])
    }
    fn run(&self, _: &Step, build: &mut Build<'_>) -> Result<(), Error> {
        build
            .image
            .write(&format!("/etc/{}", self.id), self.id.as_bytes(), 0o644)
            .map_err(|source| {
                Error::tree(
                    atomos_modulekit::module::ModuleId::new("writes"),
                    "writing",
                    source,
                )
            })
    }
}
