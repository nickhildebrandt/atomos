// SPDX-License-Identifier: Apache-2.0

//! `atomos journal verify`: whether a machine's journal was changed after it
//! was written -- which nothing can tell yet, and the command says so
//! rather than proving nothing ([the journal's
//! page](../../../manual/src/concepts/journal-integrity.md)).
//!
//! journald's own sealing is off on every machine (Q-439 as amended
//! 2026-12-22): it broke by itself, at every restart and under a wrong
//! clock, and what it would have proved, a root intruder could undo. Until
//! atomos seals the journal itself, as checkpoints of its one log engine
//! (roadmap M4.123), a journal kept on a pool is not tamper-evident: the
//! command says of such a machine the warning every other command gives it
//! (`unbuilt-journal-sealing`, [`atomos_config::unbuilt::journal_seal`]),
//! of one that keeps its journal in memory that it lasts one boot, and
//! exits with [`INCOMPLETE`] either way: no verdict.

use std::process::ExitCode;

use anyhow::Error;
use atomos_config::schema::Config;
use atomos_config::unbuilt::journal_seal;
use atomos_output::Output;

use crate::command_line::arguments::Journals;
use crate::reading::{self, Place};
use crate::scan::INCOMPLETE;

/// `atomos journal <verb>`, as the command line asks it: what it exits
/// with.
///
/// # Errors
///
/// A configuration that is not one machine of a project, or one that does
/// not assemble.
pub(crate) fn command(what: &Journals, output: &Output) -> Result<ExitCode, Error> {
    let Journals::Verify(arguments) = what;
    let (name, config) = machine(arguments.config.as_deref(), output)?;
    match journal_seal(&config) {
        Some(unbuilt) => reading::warn(output, &unbuilt.warning()),
        None => output.note(&in_memory(&name)),
    }
    Ok(ExitCode::from(INCOMPLETE))
}

/// The machine `config` names: its name and its configuration, assembled
/// with its project.
///
/// # Errors
///
/// A configuration that is not one machine of a project, or one that does
/// not assemble.
fn machine(config: Option<&std::path::Path>, output: &Output) -> Result<(String, Config), Error> {
    let places = reading::places(config)?;
    let [place] = places.as_slice() else {
        anyhow::bail!(
            "a journal is one machine's, and this names {}: name the machine",
            places.len()
        );
    };
    let Place::Machine { project, name, .. } = place else {
        anyhow::bail!("a journal is a machine's of a project: name the machine's file");
    };
    Ok((name.clone(), project.alone(name, output)?.machine.config))
}

/// What the command says of the machine `name`, which keeps its journal in
/// memory.
fn in_memory(name: &str) -> String {
    format!(
        "the journal of {name} is kept in memory and lasts one boot: it is not sealed, so \
         nothing about it can be verified"
    )
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};
    use std::process::ExitCode;

    use atomos_output::Output;

    use super::{INCOMPLETE, command, in_memory, machine};
    use crate::command_line::arguments::{JournalVerifyArguments, Journals};

    /// A directory of the test's own.
    fn directory() -> tempfile::TempDir {
        tempfile::Builder::new()
            .prefix("atomos-cli-journal-")
            .tempdir()
            .expect("a directory of the test's own")
    }

    /// A project of two machines in `at`, `keeper` with its journal in
    /// memory and `files` with it on a pool: their files.
    fn project(at: &Path) -> [PathBuf; 2] {
        std::fs::write(
            at.join("atomos.project.yaml"),
            "name: office\nsites:\n  - name: berlin\n    timezone: Europe/Berlin\n    people: 4\nnetworks:\n  \
             - name: lab\n    range: 10.9.0.0/24\n    internet: none\nmachines:\n  - name: \
             keeper\n    instances: one\n  - name: files\n    instances: one\n",
        )
        .expect("a project");
        for (machine, rest) in [
            (
                "keeper",
                "networks:\n  - network: lab\n    address: 10.9.0.2\n",
            ),
            (
                "files",
                "target: vm\nnetworks:\n  - network: lab\n    address: 10.9.0.20\npools:\n  - \
                 name: data\n    disks: 1\n    capacity: 8GiB\n    \
                 datasets:\n      - name: srv\n        path: /srv\n",
            ),
        ] {
            std::fs::write(at.join(format!("{machine}.atomos.yaml")), rest).expect("a machine");
        }
        atomos_config::recommended::write(at).expect("its choices written");
        [at.join("keeper.atomos.yaml"), at.join("files.atomos.yaml")]
    }

    #[test]
    fn a_journal_is_one_machine_s_of_a_project_and_answered_with_no_verdict() {
        let at = directory();
        let [keeper, files] = project(at.path());
        let run = |config: &Path| {
            let (output, kept) = Output::kept(false);
            let ran = command(
                &Journals::Verify(JournalVerifyArguments {
                    config: Some(config.to_owned()),
                }),
                &output,
            );
            (ran, kept.status())
        };
        let mut said = Vec::new();
        for file in [&keeper, &files] {
            let (ran, status) = run(file);
            assert_eq!(
                ran.expect("one machine"),
                ExitCode::from(INCOMPLETE),
                "{}",
                file.display()
            );
            said.push(status);
        }
        assert_eq!(
            said[0],
            "note: the journal of keeper is kept in memory and lasts one boot: it is not sealed, \
             so nothing about it can be verified\n",
            "{}",
            said[0]
        );
        assert!(
            said[1].starts_with(
                "warning[unbuilt-journal-sealing]: the journal's seal is not built yet: journald \
                 seals nothing, and atomos's own sealer is not built (M4.123) -- until then a \
                 journal kept on a pool is not tamper-evident"
            ),
            "{}",
            said[1]
        );
        let (name, config) = machine(Some(&files), &Output::kept(false).0).expect("one machine");
        assert_eq!(name, "files");
        assert!(config.journal_pool().is_some());
        let (name, config) = machine(Some(&keeper), &Output::kept(false).0).expect("one machine");
        assert_eq!(name, "keeper");
        assert!(config.journal_pool().is_none());
        let refused = format!(
            "{:#}",
            run(&at.path().join("atomos.project.yaml"))
                .0
                .expect_err("two machines")
        );
        assert!(
            refused.contains("this names 2: name the machine"),
            "{refused}"
        );
        let image = at.path().join("gw.img");
        std::fs::write(&image, [0; 1024]).expect("an image");
        let refused = format!("{:#}", run(&image).0.expect_err("an image"));
        assert!(refused.contains("a machine's of a project"), "{refused}");
    }

    #[test]
    fn a_journal_in_memory_is_said_to_last_one_boot_and_unverifiable() {
        assert_eq!(
            in_memory("keeper"),
            "the journal of keeper is kept in memory and lasts one boot: it is not sealed, so \
             nothing about it can be verified"
        );
    }
}
