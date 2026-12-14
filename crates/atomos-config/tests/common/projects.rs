// SPDX-License-Identifier: Apache-2.0

//! A machine of a project, assembled as `atomos validate` assembles it --
//! the one way a machine is read: from its file and its project's, in the
//! language a person writes (Q-271).

use atomos_config::error::Error;
use atomos_config::project;
use atomos_config::schema::Config;

/// What the tests' machine is called, and its file.
pub(crate) const NAME: &str = "gw";
/// The tests' machine's file.
pub(crate) const FILE: &str = "gw.atomos.yaml";

/// The machine `name` of the project `project_source`, read from its file's
/// text `source` and assembled with every other machine of the project,
/// each of whose files is empty.
pub(crate) fn machine(project_source: &str, name: &str, source: &str) -> Result<Config, Error> {
    let project = project::read(project::FILE, project_source)?;
    let mut read = Vec::new();
    for entry in &project.machines {
        let file = entry.file();
        let text = if entry.name.value == name { source } else { "" };
        read.push((entry, file.clone(), project::machine(&file, text)?));
    }
    let found = project::assemble_every(&project, project::FILE, read)?
        .into_iter()
        .find_map(|(entry, _, config)| (entry.name.value == name).then_some(config));
    Ok(found.unwrap_or_else(|| panic!("the project has no machine called {name:?}")))
}

/// The machine `gw`'s file `source`, read as the one machine of a project
/// that declares nothing else.
pub(crate) fn alone(source: &str) -> Result<Config, Error> {
    project::alone(FILE, NAME, source)
}

/// The machine `gw`'s file `source`, in a project whose file is `blocks` --
/// its networks, sites, tests, what the machine is on -- and its name and
/// its one machine, `gw`, written after them, so that a line of `blocks`
/// is the project file's line.
pub(crate) fn on(blocks: &str, source: &str) -> Result<Config, Error> {
    machine(&project_of(blocks), NAME, source)
}

/// The project file whose blocks are `blocks`, with its name and its one
/// machine, `gw`, after them.
pub(crate) fn project_of(blocks: &str) -> String {
    format!("{blocks}name: {NAME}\nmachines:\n  - name: {NAME}\n    instances: one\n")
}
