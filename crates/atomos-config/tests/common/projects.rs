// SPDX-License-Identifier: Apache-2.0

//! A machine of a project, assembled as `atomos validate` assembles it --
//! the one way a machine is read: from its file and its project's, in the
//! language a person writes (Q-271) -- with every choice a test leaves out
//! written as atomos recommends it ([`atomos_config::recommended`]), so that
//! a test states only what it is about. A test of a choice's own refusal
//! reads through [`atomos_config::project`].

use atomos_config::error::Error;
use atomos_config::recommended;
use atomos_config::schema::Config;

/// What the tests' machine is called, and its file.
pub(crate) const NAME: &str = "gw";
/// The tests' machine's file.
pub(crate) const FILE: &str = "gw.atomos.yaml";

/// The machine `name` of the project `project_source`, read from its file's
/// text `source` and assembled with every other machine of the project,
/// each of whose files is empty.
pub(crate) fn machine(project_source: &str, name: &str, source: &str) -> Result<Config, Error> {
    recommended::machine(project_source, name, source)
}

/// The machine `gw`'s file `source`, read as the one machine of a project
/// that declares nothing else.
pub(crate) fn alone(source: &str) -> Result<Config, Error> {
    recommended::alone(FILE, NAME, source)
}

/// The machine `gw`'s file `source`, in a project whose file is `blocks` --
/// its networks, sites, tests, what the machine is on -- and its name and
/// its one machine, `gw`, written after them, so that a line of `blocks`
/// is the project file's line.
pub(crate) fn on(blocks: &str, source: &str) -> Result<Config, Error> {
    recommended::on(blocks, source)
}

/// The machine `gw` of a project whose file opens with `blocks`, its own
/// file empty: so that a line of `blocks` is the project file's line.
pub(crate) fn of_a_project(blocks: &str) -> Result<Config, Error> {
    on(blocks, "")
}

/// The finding `id` that holds `config` until it is acknowledged, where it
/// does.
pub(crate) fn held_by(config: &Config, id: &str) -> Option<atomos_config::warnings::Stop> {
    match atomos_config::warnings::acknowledged(FILE, &config.clone().into()) {
        Ok(()) => None,
        Err(Error::Unacknowledged(unacknowledged)) => unacknowledged
            .stops()
            .map(|(_, stop)| stop)
            .find(|stop| stop.warning.id() == id)
            .cloned(),
        Err(other) => panic!("{other:?}"),
    }
}

/// The project file whose blocks are `blocks`, with its name and its one
/// machine, `gw`, after them.
pub(crate) fn project_of(blocks: &str) -> String {
    recommended::project_of(blocks)
}

/// The machine `name` of a project's `machines`, as assembled.
pub(crate) fn named<'a>(machines: &'a [Config], name: &str) -> &'a Config {
    machines
        .iter()
        .find(|machine| machine.name.value == name)
        .unwrap_or_else(|| panic!("no machine {name}"))
}
