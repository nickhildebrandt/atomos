// SPDX-License-Identifier: Apache-2.0

//! `atomos journal verify`: whether what a project wrote was changed after
//! it was written -- the project ledger, verified whole, and a machine's
//! journal, which nothing can tell yet and the command says so rather than
//! proving nothing ([the journal's
//! page](../../../manual/src/concepts/journal-integrity.md)). One verb for
//! the one verdict, a [`Verdict`] of each part (decision 0349 as amended on
//! 2026-12-27): the project ledger's check joined this command rather than
//! a second verb of its own.
//!
//! The project ledger is the project's replica, held to the trust the
//! project's vault keeps of it and verified against its admission register
//! ([`crate::ledger::verdict`]): it holds, or it does not and the command
//! exits with [`DOES_NOT_HOLD`]; a project that never began one, or whose
//! register here lags behind its ledger, has no verdict yet.
//! A machine's journal is asked only where one machine is named, by its
//! file or its name: a project names none of its machines, so that what the command
//! says of a project is the same however many machines it has.
//!
//! journald's own sealing is off on every machine (Q-439 as amended
//! 2026-12-22): it broke by itself, at every restart and under a wrong
//! clock, and what it would have proved, a root intruder could undo. Until
//! atomos seals the journal itself, as checkpoints of its one log engine
//! (roadmap M4.123), a journal kept on a pool is not tamper-evident: the
//! command says of such a machine the warning every other command gives it
//! (`unbuilt-journal-sealing`, [`atomos_config::unbuilt::journal_seal`]),
//! and of one that keeps its journal in memory that it lasts one boot: no
//! verdict either way. The command exits with [`INCOMPLETE`] where any part
//! has none.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::Error;
use atomos_config::schema::Config;
use atomos_config::unbuilt::journal_seal;
use atomos_output::Output;

use crate::command_line::arguments::Journals;
use crate::reading::{self, Place};
use crate::scan::INCOMPLETE;

/// What `atomos journal verify` exits with where what it verified does not
/// hold: the exit table's code of a signature or seal that does not verify
/// (`docs/cli/standard.md`, CLI-050), apart from a fault of atomos's (1).
pub(crate) const DOES_NOT_HOLD: u8 = 4;

/// What `atomos journal verify` says of one thing it was asked to verify:
/// the command's one verdict, its exit the worst of its parts' -- the
/// highest of 4 and 3, as CLI-050 has it. A part that cannot be read at
/// all is an error, as every command's (1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Verdict {
    /// Verified, and it holds.
    Holds,
    /// Nothing about it can be verified yet: no verdict.
    Unverifiable,
    /// Verified, and it does not hold: changed after it was written.
    Fails,
}

impl Verdict {
    /// What the command exits with where this is its worst part's.
    fn exit(self) -> ExitCode {
        match self {
            Self::Holds => ExitCode::SUCCESS,
            Self::Unverifiable => ExitCode::from(INCOMPLETE),
            Self::Fails => ExitCode::from(DOES_NOT_HOLD),
        }
    }
}

/// `atomos journal <verb>`, as the command line asks it: what it exits
/// with.
///
/// # Errors
///
/// A configuration that is not a project or one machine of it, one that
/// does not assemble, and a project ledger or register that cannot be
/// read -- the ledger's trust read from the project's vault, opened as
/// `asking` asks, where a ledger was begun.
pub(crate) fn command(
    what: &Journals,
    asking: &crate::vault::Asking,
    output: &Output,
) -> Result<ExitCode, Error> {
    let Journals::Verify(arguments) = what;
    let named = arguments.config.as_deref();
    let (project, journal) = if let Some((project, name, config)) = machine(named, output)? {
        if let Some(unbuilt) = journal_seal(&config) {
            reading::warn(output, &unbuilt.warning());
        } else {
            output.note(&in_memory(&name));
        }
        (project, Verdict::Unverifiable)
    } else {
        output.note(SEVERAL);
        (reading::found(named)?, Verdict::Holds)
    };
    let ledger = crate::ledger::verdict(&project, asking, output)?;
    Ok(journal.max(ledger).exit())
}

/// The machine `config` names, where it names one -- by its file, or by
/// its name in the project's directory, as `atomos build` takes it: its
/// project's file, its name and its configuration, assembled with its
/// project. The project -- its file, its directory, or none named -- names
/// no machine, however many it has: its journals are each one machine's,
/// asked by the machine, so that what the command says of a project is the
/// same whatever its machines.
///
/// # Errors
///
/// A configuration that is no project and no machine of one, a name that
/// names a pair's two machines, and a machine that does not assemble.
fn machine(
    config: Option<&Path>,
    output: &Output,
) -> Result<Option<(PathBuf, String, Config)>, Error> {
    let located = reading::located(config)?;
    if located.project.is_some() {
        return Ok(None);
    }
    let [Place::Machine { project, name, .. }] = located.places.as_slice() else {
        anyhow::bail!("a journal is a machine's of a project: name the project or one machine");
    };
    Ok(Some((
        project.file().to_owned(),
        name.clone(),
        project.alone(name, output)?.machine.config.into_config(),
    )))
}

/// What the command says where it is given the project, not one of its
/// machines' files: the journals are each one machine's.
const SEVERAL: &str = "the journals are each one machine's: name a machine to hear of its journal";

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

    use super::{DOES_NOT_HOLD, INCOMPLETE, Verdict, command, in_memory, machine};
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
        // Technique: equivalence classes (a machine whose journal is on a
        // pool, one whose journal is in memory, the project of both, an
        // image); oracle: decision 0075's exits and Q-439 as amended -- no
        // journal is sealed, so no verdict; a project names no one
        // machine's journal, and keeps no ledger here: no verdict either.
        let at = directory();
        let [keeper, files] = project(at.path());
        let run = |config: &Path| {
            let (output, kept) = Output::kept(false);
            let ran = command(
                &Journals::Verify(JournalVerifyArguments {
                    config: Some(config.to_owned()),
                }),
                &crate::vault::Asking::new(true),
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
            format!(
                "note: the journal of keeper is kept in memory and lasts one boot: it is not \
                 sealed, so nothing about it can be verified\nnote: {} keeps no project ledger \
                 yet, so nothing of it can be verified\n",
                at.path().join("atomos.project.yaml").display()
            ),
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
        let (_, name, config) = machine(Some(&files), &Output::kept(false).0)
            .expect("one machine")
            .expect("named");
        assert_eq!(name, "files");
        assert!(config.journal_pool().is_some());
        let (project, name, config) = machine(Some(&keeper), &Output::kept(false).0)
            .expect("one machine")
            .expect("named");
        assert_eq!(project, at.path().join("atomos.project.yaml"));
        assert_eq!(name, "keeper");
        assert!(config.journal_pool().is_none());
        let project = at.path().join("atomos.project.yaml");
        assert!(
            machine(Some(&project), &Output::kept(false).0)
                .expect("two machines")
                .is_none()
        );
        assert_eq!(
            run(&project).0.expect("the project"),
            ExitCode::from(INCOMPLETE)
        );
        let image = at.path().join("gw.img");
        std::fs::write(&image, [0; 1024]).expect("an image");
        let refused = format!("{:#}", run(&image).0.expect_err("an image"));
        assert!(refused.contains("a machine's of a project"), "{refused}");
    }

    #[test]
    fn the_verdict_is_the_worst_part_s_and_holds_exits_with_success() {
        // Technique: decision table over the three verdicts; oracle:
        // decision 0075 and CLI-050 -- 0 where everything verified holds, 3
        // where a part has no verdict, 4 where one does not hold, the
        // highest winning.
        assert!(Verdict::Holds < Verdict::Unverifiable && Verdict::Unverifiable < Verdict::Fails);
        assert_eq!(
            Verdict::Holds.max(Verdict::Unverifiable),
            Verdict::Unverifiable
        );
        assert_eq!(Verdict::Unverifiable.max(Verdict::Fails), Verdict::Fails);
        assert_eq!(Verdict::Holds.exit(), ExitCode::SUCCESS);
        assert_eq!(Verdict::Unverifiable.exit(), ExitCode::from(INCOMPLETE));
        assert_eq!(Verdict::Fails.exit(), ExitCode::from(DOES_NOT_HOLD));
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
