// SPDX-License-Identifier: Apache-2.0

//! Whether a run's jobs may start ([`ready`]): the host's tools and the
//! oracle groups' programs there, and atomos's sysroot held to its pins
//! before the first job that reads it (REQ-CI-6186).

use std::path::Path;

use atomos_output::Output;

use super::Error;
use crate::model::Stage;
use crate::plan::Plan;
use crate::{oracle_tools, tools};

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
    let listed = tools::read_file(&root.join(tools::LIST))?;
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
