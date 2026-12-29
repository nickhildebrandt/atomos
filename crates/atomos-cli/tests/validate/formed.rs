// SPDX-License-Identifier: Apache-2.0

//! An acceptance fixture formed as its test forms it before it builds it,
//! for the check that every fixture validates as its tests build it.

use super::common;

/// The passphrase of the administrator's key the fixtures are validated
/// with ([`super::an_administrator`]).
pub(super) const PASSPHRASE_OF_THE_FIXTURES: &str = "a passphrase for a test of the fixtures";

/// `form`'s fixture copied to `to` with the administrator `administrator`
/// admitted, whose key is at `key`, and changed as its test changes it
/// before it builds it: its machine's file and its project changed, what
/// its test gives it given -- the administrator admitted by `atomos admin
/// init` then, which makes the vault, and its secrets stored there -- and
/// what it raises acknowledged.
pub(super) fn formed(
    form: &common::fixtures::Form,
    to: &std::path::Path,
    (administrator, key): (&str, &std::path::Path),
) -> std::path::PathBuf {
    let project = super::copied(
        &std::path::Path::new("data/machines").join(form.fixture),
        to,
        form.given.is_none().then_some(administrator),
    );
    if let Some((machine, change)) = form.machine {
        let file = project.join(machine);
        let text = std::fs::read_to_string(&file).expect("the machine");
        std::fs::write(&file, change(&text)).expect("the machine, changed");
    }
    if let Some(change) = form.project {
        let file = project.join("atomos.project.yaml");
        let text = std::fs::read_to_string(&file).expect("the project");
        std::fs::write(&file, change(&text)).expect("the project, changed");
    }
    if let Some(given) = form.given {
        // Admitted as its test admits it, by `atomos admin init`, which
        // makes the vault its secrets are stored in.
        common::administrator::admitted_at(key, project.as_os_str(), PASSPHRASE_OF_THE_FIXTURES);
        given(&project, &|entry, secret| {
            common::administrator::atomos_stored_as(
                key,
                (project.as_os_str(), entry),
                (PASSPHRASE_OF_THE_FIXTURES, secret),
            );
        });
    }
    match form.machine {
        Some((machine, _)) => {
            common::administrator::acknowledging(&project, machine, form.acknowledges);
        }
        None => assert!(
            form.acknowledges.is_empty(),
            "{}: what it acknowledges is of no machine's file",
            form.name
        ),
    }
    project
}
