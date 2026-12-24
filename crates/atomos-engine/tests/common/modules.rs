// SPDX-License-Identifier: Apache-2.0

//! The stand-in modules a test's plan is made of: one that reads what it is
//! told to, one that writes a file of its own name, and one that adds an
//! account to the image.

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
    fn id(&self) -> &'static str {
        "reads"
    }
    fn steps(&self, _: &Config, _: &Generated) -> Result<Vec<Step>, Error> {
        Ok(vec![self.0.iter().cloned().fold(
            Step::new(
                "reads",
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
/// modules named.
pub(crate) struct Writes {
    pub(crate) id: &'static str,
    pub(crate) after: &'static [&'static str],
}

impl Module for Writes {
    fn id(&self) -> &'static str {
        self.id
    }
    fn after(&self) -> &'static [&'static str] {
        self.after
    }
    fn steps(&self, _: &Config, _: &Generated) -> Result<Vec<Step>, Error> {
        Ok(vec![
            Step::new(self.id, format!("write {}", self.id), Limit::minutes(1))
                .reads_nothing()
                .writes(Place::path(format!("/etc/{}", self.id))),
        ])
    }
    fn run(&self, _: &Step, build: &mut Build<'_>) -> Result<(), Error> {
        build
            .image
            .write(&format!("/etc/{}", self.id), self.id.as_bytes(), 0o644)
            .map_err(|source| Error::tree("writes", "writing", source))
    }
}

/// A module that adds one line, `line`, to the image's `/etc/passwd` after
/// the modules named: an account nobody declared, as a package's script or
/// a module could make one.
pub(crate) struct AddsAnAccount {
    pub(crate) line: &'static str,
    pub(crate) after: &'static [&'static str],
}

impl Module for AddsAnAccount {
    fn id(&self) -> &'static str {
        "adds"
    }
    fn after(&self) -> &'static [&'static str] {
        self.after
    }
    fn steps(&self, _: &Config, _: &Generated) -> Result<Vec<Step>, Error> {
        Ok(vec![
            Step::new("adds", "add an account", Limit::minutes(1))
                .reads(Place::path("/etc/passwd"))
                .writes(Place::path("/etc/passwd"))
                // dpkg wrote the file first, in the packages' step.
                .taking_over("/etc/passwd"),
        ])
    }
    fn run(&self, _: &Step, build: &mut Build<'_>) -> Result<(), Error> {
        let mut passwd = build
            .image
            .read("/etc/passwd")
            .map_or_default(<[u8]>::to_vec);
        passwd.extend_from_slice(self.line.as_bytes());
        build
            .image
            .write("/etc/passwd", &passwd, 0o644)
            .map_err(|source| Error::tree("adds", "writing", source))
    }
}
