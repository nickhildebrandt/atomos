// SPDX-License-Identifier: Apache-2.0

//! A machine of a project, assembled as `atomos validate` assembles it.

use atomos_config::error::Error;
use atomos_config::project;
use atomos_config::schema::Config;

/// The machine `name` of the project `project_source`, read from its file's
/// text `source` and assembled with the project's blocks it is on.
pub(crate) fn machine(project_source: &str, name: &str, source: &str) -> Result<Config, Error> {
    let project = project::read("atomos.project.yaml", project_source)?;
    let entry = project
        .machines
        .iter()
        .find(|entry| entry.name.value == name)
        .expect("an entry");
    let file = entry.file();
    let read = project::machine(&file, source, entry)?;
    project::assemble(&project, "atomos.project.yaml", entry, read, &file)
}
