// SPDX-License-Identifier: Apache-2.0

//! A machine of a project, assembled as `atomos validate` assembles it --
//! the one way a machine is read: from its file and its project's, in the
//! language a person writes (Q-271) -- with every choice a test leaves out
//! written as atomos recommends it ([`atomos_config::recommended`]).

use atomos_config::error::Error;
use atomos_config::schema::Config;

/// What the tests' machine is called.
pub(crate) const NAME: &str = "gw";
/// The tests' machine's file.
pub(crate) const FILE: &str = "gw.atomos.yaml";

/// The machine `name` of the project `project_source`, read from its file's
/// text `source` and assembled with every other machine of the project,
/// each of whose files is empty.
pub(crate) fn machine(project_source: &str, name: &str, source: &str) -> Result<Config, Error> {
    atomos_config::recommended::machine(project_source, name, source)
}

/// Every machine of the project `project_source`, each read from its text
/// in `sources`, in the order the project lists them, and assembled.
pub(crate) fn every(project_source: &str, sources: &[&str]) -> Result<Vec<Config>, Error> {
    atomos_config::recommended::every(project_source, sources)
}

/// The pairwise variant `variant` ([`atomos_testkit::variants`]): the one
/// machine of its project, read from the two files it is written as and
/// assembled, as the acceptance tests boot it.
pub(crate) fn variant(variant: &atomos_testkit::variants::Variant) -> Result<Config, Error> {
    machine(&variant.project, &variant.name, &variant.machine)
}

/// The machine `gw`'s file `source`, read as the one machine of a project
/// that declares nothing else.
pub(crate) fn alone(source: &str) -> Result<Config, Error> {
    atomos_config::recommended::alone(FILE, NAME, source)
}

/// The machine `gw`'s file `source`, in a project whose file is `blocks` --
/// its networks, sites, tests, what the machine is on -- and its name and
/// its one machine, `gw`, written after them, so that a line of `blocks`
/// is the project file's line.
pub(crate) fn on(blocks: &str, source: &str) -> Result<Config, Error> {
    atomos_config::recommended::on(blocks, source)
}

/// The project file whose blocks are `blocks`, with its name and its one
/// machine, `gw`, after them.
pub(crate) fn project_of(blocks: &str) -> String {
    atomos_config::recommended::project_of(blocks)
}
