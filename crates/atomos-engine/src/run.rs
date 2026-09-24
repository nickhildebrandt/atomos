// SPDX-License-Identifier: Apache-2.0

//! Doing what the plan says.
//!
//! The plan decided everything; this does it. That split is why a failure here
//! is short to describe — the step, the module, and what the module said —
//! rather than a trace through a planner that was still making decisions while
//! it worked.
//!
//! Steps run in the order the plan lists them, one at a time. §14 says the
//! build is linear to begin with and that parallelism arrives only when a
//! measurement shows it pays; a build that is hard to follow is a build nobody
//! can debug, and that cost comes first.

use atomos_modulekit::{Registry, Rootfs, Sources};

use crate::plan::{Plan, Planned};

/// What went wrong while building.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A step names a module the registry does not have.
    ///
    /// Only possible if the plan and the registry came from different places,
    /// which is worth saying rather than treating as impossible.
    #[error(
        "step {position} of {total} names the module {module:?}, which is not registered. \
         The plan and the modules available to this build do not match"
    )]
    Unknown {
        /// Which step, counting from one.
        position: usize,
        /// How many there are.
        total: usize,
        /// What it named.
        module: &'static str,
    },

    /// A module failed.
    #[error("step {position} of {total}, {summary:?}: {source}")]
    Step {
        /// Which step, counting from one.
        position: usize,
        /// How many there are.
        total: usize,
        /// What it was doing, in the module's own words.
        summary: String,
        /// What the module said.
        #[source]
        source: atomos_modulekit::module::Error,
    },
}

/// What a build did, for the log and for the manifest.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Report {
    /// The steps that ran, in order.
    pub ran: Vec<String>,
}

/// Run every step of a plan.
///
/// # Errors
///
/// [`Error`], naming which step of how many failed. A build that says only
/// "failed" leaves a person counting steps by hand.
pub fn run(
    plan: &Plan,
    registry: &Registry,
    image: &mut Rootfs,
    sources: &Sources,
) -> Result<Report, Error> {
    let total = plan.len();
    let mut report = Report::default();

    for (index, planned) in plan.steps.iter().enumerate() {
        let position = index + 1;
        let Planned { step, module, .. } = planned;

        let Some(implementation) = registry.get(module) else {
            return Err(Error::Unknown {
                position,
                total,
                module,
            });
        };
        implementation
            .run(step, image, sources)
            .map_err(|source| Error::Step {
                position,
                total,
                summary: step.summary.clone(),
                source,
            })?;
        report.ran.push(step.summary.clone());
    }
    Ok(report)
}
