// SPDX-License-Identifier: Apache-2.0

//! The repository's own files read as `atomos validate` reads them: each
//! file's variables resolved, and put in where `${name}` stands, a project's
//! known in every machine's file of it (decision 0282, T4).
//!
//! The resolution phase is `atomos-engine`'s, which depends on this crate and
//! so is not a dependency of its tests: resolved here as it resolves them --
//! a literal as written, a file's text and a command's output read as text, a
//! number where written the way it prints (`variables::detected`), or as YAML
//! with `parse: yaml` -- for the files the repository keeps, whose commands
//! print a fixed answer.

use std::path::Path;

use atomos_config::error::Error;
use atomos_config::project::{MachineFile, Project};
use atomos_config::schema::variables::{self, From, Parse, Variable};
use atomos_config::substitution::{Inherited, Scope, Values};
use atomos_yaml::Spanned;

/// A project's file read with its variables' values put in, and those
/// values, which its machines' files know.
pub(crate) struct Read {
    /// The project, as its file was shown.
    pub(crate) shown: String,
    /// The project.
    pub(crate) project: Project,
    /// Its variables' values.
    pub(crate) values: Values,
}

/// The values of the variables `source` declares, a file in `directory`.
pub(crate) fn values_of(directory: &Path, source: &str) -> Values {
    let declared = variables::declared("the file", source).expect("its variables");
    values(directory, &declared)
}

/// The values of `declared`, written beside `directory`.
fn values(directory: &Path, declared: &[Spanned<Variable>]) -> Values {
    declared
        .iter()
        .map(|variable| {
            let read = |text: String| match variable.value.parse.as_ref().map(|parse| parse.value) {
                Some(Parse::Yaml) => variables::structured(&text).expect("structured output"),
                None => variables::detected(&text),
            };
            let datum = match variable.value.from() {
                Some(From::Literal(datum)) => datum,
                Some(From::File(path)) => {
                    read(std::fs::read_to_string(directory.join(path)).expect("a file beside"))
                }
                Some(From::Command {
                    argv,
                    working_directory,
                    ..
                }) => {
                    let (program, arguments) = argv.split_first().expect("a program");
                    let output = atomos_testkit::run::command(program)
                        .args(arguments)
                        .current_dir(directory.join(working_directory.unwrap_or_default()))
                        .output()
                        .expect("the command runs");
                    assert!(output.status.success(), "{argv:?}: {output:?}");
                    read(String::from_utf8(output.stdout).expect("text"))
                }
                None => panic!("a variable of no source: {variable:?}"),
            };
            (variable.value.name.value.clone(), datum)
        })
        .collect()
}

/// The project's file `source`, shown as `shown`, in `directory`, read with
/// its variables resolved.
///
/// # Errors
///
/// As `project::read_with`.
pub(crate) fn project(directory: &Path, shown: &str, source: &str) -> Result<Read, Error> {
    let declared = variables::declared(shown, source)?;
    let values = values(directory, &declared);
    let project = atomos_config::project::read_with(
        shown,
        source,
        &Scope {
            own: Some(&values),
            project: None,
        },
    )?;
    Ok(Read {
        shown: shown.to_owned(),
        project,
        values,
    })
}

/// A machine's file `source` of the project `read`, shown as `at`, in
/// `directory`, read with its own variables resolved and its project's.
///
/// # Errors
///
/// As `project::machine_with`.
pub(crate) fn machine(
    directory: &Path,
    at: &str,
    source: &str,
    read: &Read,
) -> Result<MachineFile, Error> {
    let declared = variables::declared(at, source)?;
    let own = values(directory, &declared);
    atomos_config::project::machine_with(
        at,
        source,
        &Scope {
            own: Some(&own),
            project: Some(Inherited {
                file: &read.shown,
                declared: &read.project.variables,
                values: &read.values,
            }),
        },
    )
}
