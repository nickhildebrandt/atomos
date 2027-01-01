// SPDX-License-Identifier: Apache-2.0

//! Whether a run's jobs may start ([`ready`]): the host's tools and the
//! oracle groups' programs there, and atomos's sysroot held to its pins
//! before the first job that reads it (REQ-CI-6186); and what the driver
//! hands every job of a run before any other ([`environment_of`],
//! [`handed_the_run`]).

use std::path::{Path, PathBuf};

use atomos_output::Output;

use super::{Error, found, kept_from_the_machine, placing};
use crate::model::{Stage, kept_word};
use crate::plan::Plan;
use crate::{inputs, oracle_tools, process, tools};

/// Whether the jobs of `plan` may start in the workspace at `root`: every
/// tool they need is there, from the list of the repository at `root`,
/// every program the oracle groups run comes from a package the list
/// brings, and atomos's sysroot is laid where one of them reads it
/// ([`Plan::reads_the_sysroot`]), against the change's base `handed` as the
/// run hands it to its jobs ([`based`](super::based)) -- each lack said on
/// `output`, before any job: never a missing tool or a sysroot not laid
/// found halfway through a run, and a machine set up from the list alone
/// runs every group. Where the run held the sysroot to its pins, what that
/// took ([`crate::sysroot::Held`]), which the run keeps apart from its
/// jobs'.
///
/// # Errors
///
/// The list that could not be read, or the check or the laying that
/// could not be started or ran past its deadline
/// ([`crate::sysroot::held`]).
pub(super) fn ready(
    plan: &Plan,
    root: &Path,
    handed: Option<&str>,
    output: &Output,
) -> Result<Readiness, Error> {
    let listed = tools::read_file(&root.join(atomos_conformance::tools::LIST))?;
    let planned: Vec<Stage> = plan.jobs.iter().map(|job| job.stage).collect();
    let missing = tools::missing(root, &listed, &planned);
    if !missing.is_empty() {
        output.error(&tools::said_missing(&missing));
        return Ok(Readiness::Unready);
    }
    let undeclared = oracle_tools::undeclared_here(root, &listed, &planned)?;
    if !undeclared.is_empty() {
        output.error(&oracle_tools::said(&undeclared));
        return Ok(Readiness::Unready);
    }
    // atomos's sysroot, before any job that reads it -- one that compiles
    // against it, or the generated bindings' where the change moved one of
    // its own, against the base the run hands that job: checked by its own
    // crate's program, and laid where it is not its pins, by the program
    // that links the facility -- each within its deadline, what they say
    // relayed on `output` as another program's lines.
    let reads = plan.reads_the_sysroot(|| crate::binding::reads_the_sysroot(root, handed));
    if !reads || !crate::sysroot::declared(root) {
        return Ok(Readiness::Ready(None));
    }
    let held = crate::sysroot::held(
        &crate::sysroot::checking(root),
        &crate::sysroot::laying(root),
        (
            crate::sysroot::CHECKED_WITHIN,
            crate::sysroot::LAYING_DEADLINE,
        ),
        &|said| output.relayed(said),
    )?;
    if !held.pins {
        output.error(
            "the sysroot is not laid, so the run starts no job: its check or its laying said why, \
             above",
        );
        return Ok(Readiness::Unready);
    }
    Ok(Readiness::Ready(Some(held)))
}

/// Whether a run's jobs may start ([`ready`]).
pub(super) enum Readiness {
    /// Not: what lacks is said.
    Unready,
    /// They may, the sysroot held to its pins before them where the run
    /// reads it.
    Ready(Option<crate::sysroot::Held>),
}

/// What the driver hands every job of a run of `plan` before any other:
/// its tier, the tier its times are kept under, the machine's history
/// `history`, whether a skip fails, what the machine keeps, and the run's
/// own directory `directory`.
pub(super) fn environment_of(
    plan: &Plan,
    history: &Path,
    directory: &Path,
) -> Vec<(String, String)> {
    let mut environment = vec![
        (inputs::TIER.to_owned(), plan.tier.word().to_owned()),
        (inputs::KEPT.to_owned(), kept_word(plan.kept).to_owned()),
        (
            "ATOMOS_CI_HISTORY".to_owned(),
            history.display().to_string(),
        ),
        (
            inputs::STRICT.to_owned(),
            if plan.strict { "1" } else { "0" }.to_owned(),
        ),
    ];
    environment.extend(kept_from_the_machine());
    environment.extend(placing(directory));
    environment
}

/// The run's temporary directory, said once with its file system as each
/// job's own over it is, and the driver's own program, which a stage asks
/// to judge its times, handed to every job in `environment`
/// ([`process::temporary`]): a stage told no driver refuses to run, as it
/// does outside the driver. The driver's program.
pub(super) fn handed_the_run(
    environment: &mut Vec<(String, String)>,
    output: &Output,
) -> Result<PathBuf, Error> {
    let (temporary, said) = process::temporary();
    output.note(&said);
    environment.push(("TMPDIR".to_owned(), temporary.display().to_string()));
    // Each job's own, which its slot hands it over the run's: said once,
    // with the file system it lies on (archreview-r104 R104-4 (i)).
    output.note(&crate::job_places::temporary_said(&temporary));
    let driver = found(std::env::current_exe())?;
    environment.push((inputs::DRIVER.to_owned(), driver.display().to_string()));
    Ok(driver)
}
